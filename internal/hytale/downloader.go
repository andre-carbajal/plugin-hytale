package hytale

import (
	"archive/zip"
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	sdk "github.com/andre-carbajal/naviserver-plugin-sdk"
)

const (
	DefaultDownloaderURL        = "https://downloader.hytale.com/hytale-downloader.zip"
	downloaderHost              = "downloader.hytale.com"
	credentialsFileName         = ".hytale-downloader-credentials.json"
	maxDownloaderZipBytes int64 = 64 << 20
	maxDownloaderBinBytes int64 = 64 << 20
	authSessionTimeout          = 10 * time.Minute
)

var (
	oauthVerifyURLPattern = regexp.MustCompile(`https://oauth\.accounts\.hytale\.com/[^\s]+`)
	authCodePattern       = regexp.MustCompile(`(?i)Authorization code:\s*([A-Za-z0-9-]+)`)
	hytaleVersionPattern  = regexp.MustCompile(`^[0-9]{4}\.[0-9]{2}\.[0-9]{2}(?:-[0-9A-Za-z._-]+)?$|^[0-9A-Za-z][0-9A-Za-z._-]{1,63}$`)
)

type authResult struct {
	Authenticated   bool     `json:"authenticated"`
	AuthPending     bool     `json:"authPending,omitempty"`
	VerificationURL string   `json:"verificationUrl,omitempty"`
	UserCode        string   `json:"userCode,omitempty"`
	LatestVersion   string   `json:"latestVersion,omitempty"`
	Message         string   `json:"message,omitempty"`
	Versions        []string `json:"versions"`
}

type authSession struct {
	mu              sync.Mutex
	patchline       string
	verificationURL string
	userCode        string
	version         string
	err             error
	done            bool
	readyOnce       sync.Once
	readyCh         chan struct{}
	cancel          context.CancelFunc
}

func (s *authSession) markReady() {
	s.readyOnce.Do(func() {
		close(s.readyCh)
	})
}

func (a *Adapter) resolveStateDir() (string, error) {
	if strings.TrimSpace(a.StateDir) != "" {
		return a.StateDir, nil
	}
	base, err := os.UserConfigDir()
	if err != nil || strings.TrimSpace(base) == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "naviserver-hytale"), nil
}

func (a *Adapter) downloaderBinaryName() (string, error) {
	if a.Arch != archAMD64 {
		return "", &sdk.RPCError{Code: sdk.RPCCodeUnsupportedHost, Message: "hytale-downloader requires an x86_64/amd64 host"}
	}
	switch a.OS {
	case osLinux:
		return "hytale-downloader-linux-amd64", nil
	case osWindows:
		return "hytale-downloader-windows-amd64.exe", nil
	default:
		return "", &sdk.RPCError{Code: sdk.RPCCodeUnsupportedHost, Message: "hytale-downloader requires Linux or Windows"}
	}
}

func (a *Adapter) ensureDownloader(ctx context.Context) (string, string, error) {
	binName, err := a.downloaderBinaryName()
	if err != nil {
		return "", "", err
	}
	stateDir, err := a.resolveStateDir()
	if err != nil {
		return "", "", err
	}
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		return "", "", err
	}
	binPath := filepath.Join(stateDir, binName)
	credsPath := filepath.Join(stateDir, credentialsFileName)
	if info, err := os.Stat(binPath); err == nil && !info.IsDir() && info.Size() > 0 {
		return binPath, credsPath, nil
	}

	dlURL := strings.TrimSpace(a.DownloaderURL)
	if dlURL == "" {
		dlURL = DefaultDownloaderURL
	}
	parsed, err := url.Parse(dlURL)
	if err != nil || !a.allowedURL(parsed, []string{downloaderHost}) {
		return "", "", errors.New("invalid Hytale downloader URL")
	}

	res, err := a.openStream(ctx, dlURL, maxDownloaderZipBytes, downloaderHost)
	if err != nil {
		return "", "", err
	}
	defer res.Body.Close()

	tmpZip, err := os.CreateTemp(stateDir, ".hytale-dl-*.zip")
	if err != nil {
		return "", "", err
	}
	tmpZipPath := tmpZip.Name()
	defer os.Remove(tmpZipPath)

	written, copyErr := io.Copy(tmpZip, io.LimitReader(res.Body, maxDownloaderZipBytes+1))
	closeErr := tmpZip.Close()
	if copyErr != nil {
		return "", "", copyErr
	}
	if closeErr != nil {
		return "", "", closeErr
	}
	if written > maxDownloaderZipBytes {
		return "", "", errors.New(errProviderSizeLimit)
	}

	zr, err := zip.OpenReader(tmpZipPath)
	if err != nil {
		return "", "", err
	}
	defer zr.Close()

	var found *zip.File
	for _, f := range zr.File {
		if filepath.Base(filepath.FromSlash(f.Name)) == binName && !f.FileInfo().IsDir() {
			if f.Mode()&os.ModeSymlink != 0 {
				return "", "", errors.New("unsafe symlink in hytale-downloader archive")
			}
			found = f
			break
		}
	}
	if found == nil {
		return "", "", fmt.Errorf("hytale-downloader archive missing %s", binName)
	}

	rc, err := found.Open()
	if err != nil {
		return "", "", err
	}
	defer rc.Close()

	tmpBin, err := os.CreateTemp(stateDir, ".hytale-bin-*")
	if err != nil {
		return "", "", err
	}
	tmpBinPath := tmpBin.Name()
	cleanupBin := true
	defer func() {
		if cleanupBin {
			_ = os.Remove(tmpBinPath)
		}
	}()

	binWritten, copyErr := io.Copy(tmpBin, io.LimitReader(rc, maxDownloaderBinBytes+1))
	closeBinErr := tmpBin.Close()
	if copyErr != nil {
		return "", "", copyErr
	}
	if closeBinErr != nil {
		return "", "", closeBinErr
	}
	if binWritten > maxDownloaderBinBytes {
		return "", "", errors.New(errProviderSizeLimit)
	}
	if a.OS != osWindows {
		if err := os.Chmod(tmpBinPath, 0700); err != nil {
			return "", "", err
		}
	}
	if err := os.Rename(tmpBinPath, binPath); err != nil {
		return "", "", err
	}
	cleanupBin = false
	return binPath, credsPath, nil
}

func (a *Adapter) checkOrStartAuth(ctx context.Context, patchline string, startIfMissing, resetAuth bool) (authResult, error) {
	return a.checkOrStartAuthAttempt(ctx, patchline, startIfMissing, resetAuth, false)
}

func isAuthCredentialError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{"401", "unauthorized", "invalid_grant", "expired", "credential", "refresh token", "access token", "oauth"} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

func (a *Adapter) checkOrStartAuthAttempt(ctx context.Context, patchline string, startIfMissing, resetAuth, retriedStale bool) (authResult, error) {
	if patchline == "" {
		patchline = defaultPatchline
	}
	if patchline != "release" && patchline != "pre-release" {
		return authResult{}, fmt.Errorf("invalid Hytale patchline %q", patchline)
	}
	if _, err := a.downloaderBinaryName(); err != nil {
		return authResult{}, err
	}
	stateDir, err := a.resolveStateDir()
	if err != nil {
		return authResult{}, err
	}
	credsPath := filepath.Join(stateDir, credentialsFileName)

	a.authMu.Lock()
	if a.authSessions == nil {
		a.authSessions = map[string]*authSession{}
	}
	if resetAuth {
		if existing := a.authSessions[patchline]; existing != nil {
			existing.cancel()
			delete(a.authSessions, patchline)
		}
		_ = os.Remove(credsPath)
	}
	session := a.authSessions[patchline]
	if session != nil {
		session.mu.Lock()
		isDone := session.done
		ver := session.version
		sessErr := session.err
		session.mu.Unlock()
		if isDone {
			delete(a.authSessions, patchline)
			if sessErr == nil && ver != "" {
				a.authMu.Unlock()
				return authResult{
					Authenticated: true,
					LatestVersion: ver,
					Versions:      []string{ver},
				}, nil
			}
			session = nil
		}
	}
	credsExist := fileExists(credsPath)
	if session == nil && !credsExist && !startIfMissing {
		a.authMu.Unlock()
		return authResult{
			Authenticated: false,
			AuthPending:   false,
			Message:       "Not signed in to Hytale.",
			Versions:      []string{},
		}, nil
	}
	a.authMu.Unlock()

	var binPath string
	if session == nil {
		var dlErr error
		binPath, credsPath, dlErr = a.ensureDownloader(ctx)
		if dlErr != nil {
			return authResult{}, dlErr
		}
	}

	a.authMu.Lock()
	if a.authSessions == nil {
		a.authSessions = map[string]*authSession{}
	}
	session = a.authSessions[patchline]
	if session != nil {
		session.mu.Lock()
		isDone := session.done
		ver := session.version
		sessErr := session.err
		session.mu.Unlock()
		if isDone {
			delete(a.authSessions, patchline)
			if sessErr == nil && ver != "" {
				a.authMu.Unlock()
				return authResult{
					Authenticated: true,
					LatestVersion: ver,
					Versions:      []string{ver},
				}, nil
			}
			session = nil
		}
	}
	credsExist = fileExists(credsPath)
	if session == nil && !credsExist && !startIfMissing {
		a.authMu.Unlock()
		return authResult{
			Authenticated: false,
			AuthPending:   false,
			Message:       "Not signed in to Hytale.",
			Versions:      []string{},
		}, nil
	}
	if session == nil {
		session = a.launchAuthSession(binPath, credsPath, patchline, startIfMissing)
		a.authSessions[patchline] = session
	}
	a.authMu.Unlock()

	waitTimer := time.NewTimer(12 * time.Second)
	defer waitTimer.Stop()
	select {
	case <-session.readyCh:
	case <-waitTimer.C:
	case <-ctx.Done():
		return authResult{}, ctx.Err()
	}

	session.mu.Lock()
	isDone := session.done
	ver := session.version
	sessErr := session.err
	vURL := session.verificationURL
	code := session.userCode
	session.mu.Unlock()

	if isDone {
		a.authMu.Lock()
		if a.authSessions[patchline] == session {
			delete(a.authSessions, patchline)
		}
		a.authMu.Unlock()
		if sessErr != nil {
			if credsExist && !retriedStale && isAuthCredentialError(sessErr) {
				_ = os.Remove(credsPath)
				if startIfMissing {
					return a.checkOrStartAuthAttempt(ctx, patchline, startIfMissing, false, true)
				}
				return authResult{
					Authenticated: false,
					AuthPending:   false,
					Message:       "Hytale session expired. Sign in again to continue.",
					Versions:      []string{},
				}, nil
			}
			return authResult{
				Authenticated: false,
				AuthPending:   false,
				Message:       sessErr.Error(),
				Versions:      []string{},
			}, nil
		}
		return authResult{
			Authenticated: true,
			LatestVersion: ver,
			Versions:      []string{ver},
		}, nil
	}

	return authResult{
		Authenticated:   false,
		AuthPending:     true,
		VerificationURL: vURL,
		UserCode:        code,
		Message:         "Waiting for Hytale OAuth2 authentication…",
		Versions:        []string{},
	}, nil
}

func (a *Adapter) logoutAuth() (authResult, error) {
	stateDir, err := a.resolveStateDir()
	if err != nil {
		return authResult{}, err
	}
	a.authMu.Lock()
	for k, s := range a.authSessions {
		s.cancel()
		delete(a.authSessions, k)
	}
	a.authMu.Unlock()
	_ = os.Remove(filepath.Join(stateDir, credentialsFileName))
	return authResult{
		Authenticated: false,
		AuthPending:   false,
		Message:       "Signed out of Hytale downloader.",
		Versions:      []string{},
	}, nil
}

func (a *Adapter) launchAuthSession(binPath, credsPath, patchline string, allowInteractive bool) *authSession {
	baseCtx := a.Lifetime
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	sessCtx, cancel := context.WithTimeout(baseCtx, authSessionTimeout)
	sess := &authSession{
		patchline: patchline,
		readyCh:   make(chan struct{}),
		cancel:    cancel,
	}

	go func() {
		defer cancel()
		defer sess.markReady()

		cmd := exec.CommandContext(sessCtx, binPath,
			"-skip-update-check",
			"-credentials-path", credsPath,
			"-patchline", patchline,
			"-print-version",
		)
		pr, pw, err := os.Pipe()
		if err != nil {
			sess.mu.Lock()
			sess.err = err
			sess.done = true
			sess.mu.Unlock()
			return
		}
		cmd.Stdout = pw
		cmd.Stderr = pw

		if err := cmd.Start(); err != nil {
			_ = pr.Close()
			_ = pw.Close()
			sess.mu.Lock()
			sess.err = err
			sess.done = true
			sess.mu.Unlock()
			return
		}
		_ = pw.Close()

		var lines []string
		var authPrompted bool
		scanner := bufio.NewScanner(io.LimitReader(pr, 256<<10))
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			lines = append(lines, line)
			if !allowInteractive && (oauthVerifyURLPattern.MatchString(line) || authCodePattern.MatchString(line)) {
				authPrompted = true
				cancel()
				break
			}
			sess.mu.Lock()
			if m := oauthVerifyURLPattern.FindString(line); m != "" {
				sess.verificationURL = m
				if parsedURL, parseErr := url.Parse(m); parseErr == nil {
					if qCode := strings.TrimSpace(parsedURL.Query().Get("user_code")); qCode != "" && sess.userCode == "" {
						sess.userCode = qCode
					}
				}
			}
			if m := authCodePattern.FindStringSubmatch(line); len(m) == 2 {
				sess.userCode = m[1]
				if sess.verificationURL == "" {
					sess.verificationURL = "https://oauth.accounts.hytale.com/oauth2/device/verify"
				}
			}
			hasPrompt := sess.verificationURL != "" && sess.userCode != ""
			sess.mu.Unlock()
			if hasPrompt {
				sess.markReady()
			}
		}
		_ = pr.Close()
		waitErr := cmd.Wait()

		ver := parseDownloaderVersion(lines)
		sess.mu.Lock()
		sess.done = true
		if authPrompted {
			sess.err = errors.New("Hytale session expired. Sign in again to continue.")
		} else if waitErr != nil {
			msg := lastNonEmptyLine(lines)
			if msg != "" {
				sess.err = fmt.Errorf("hytale-downloader failed: %s", msg)
			} else {
				sess.err = fmt.Errorf("hytale-downloader failed: %w", waitErr)
			}
		} else if ver == "" {
			sess.err = errors.New("hytale-downloader did not return a game version")
		} else {
			sess.version = ver
		}
		sess.mu.Unlock()
	}()

	return sess
}

func parseDownloaderVersion(lines []string) string {
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.Contains(line, " ") || strings.Contains(line, "://") {
			continue
		}
		if hytaleVersionPattern.MatchString(line) {
			return line
		}
	}
	return ""
}

func lastNonEmptyLine(lines []string) string {
	for i := len(lines) - 1; i >= 0; i-- {
		if t := strings.TrimSpace(lines[i]); t != "" {
			return t
		}
	}
	return ""
}

func (a *Adapter) downloadGameArchive(ctx context.Context, patchline, destZipPath string) error {
	if patchline == "" {
		patchline = defaultPatchline
	}
	if patchline != "release" && patchline != "pre-release" {
		return fmt.Errorf("invalid Hytale patchline %q", patchline)
	}
	binPath, credsPath, err := a.ensureDownloader(ctx)
	if err != nil {
		return err
	}
	if !fileExists(credsPath) {
		return errors.New("Hytale account authentication required before downloading server files")
	}

	dlCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	cmd := exec.CommandContext(dlCtx, binPath,
		"-skip-update-check",
		"-credentials-path", credsPath,
		"-patchline", patchline,
		"-download-path", destZipPath,
	)
	pr, pw, err := os.Pipe()
	if err != nil {
		return err
	}
	cmd.Stdout = pw
	cmd.Stderr = pw

	if err := cmd.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return err
	}
	_ = pw.Close()

	var authPrompted bool
	var lastLine string
	scanner := bufio.NewScanner(io.LimitReader(pr, 512<<10))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		lastLine = line
		if oauthVerifyURLPattern.MatchString(line) || authCodePattern.MatchString(line) {
			authPrompted = true
			cancel()
			break
		}
	}
	_ = pr.Close()
	waitErr := cmd.Wait()
	if authPrompted {
		return errors.New("Hytale downloader authentication expired; re-authenticate before installing")
	}
	if waitErr != nil {
		if lastLine != "" {
			return fmt.Errorf("hytale-downloader failed: %s", lastLine)
		}
		return fmt.Errorf("hytale-downloader failed: %w", waitErr)
	}
	if info, err := os.Stat(destZipPath); err != nil || info.IsDir() || info.Size() == 0 {
		return errors.New("hytale-downloader did not produce a server archive")
	}
	return nil
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
