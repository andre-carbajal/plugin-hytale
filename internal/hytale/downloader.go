package hytale

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultOAuthBaseURL       = "https://oauth.accounts.hytale.com"
	DefaultAccountDataBaseURL = "https://account-data.hytale.com"

	oauthHost       = "oauth.accounts.hytale.com"
	accountDataHost = "account-data.hytale.com"

	oauthClientID     = "hytale-downloader"
	oauthScope        = "openid offline auth:downloader"
	credentialsBranch = "release"
	goUserAgent       = "Go-http-client/1.1"

	credentialsFileName       = ".hytale-downloader-credentials.json"
	authClientTimeout         = 10 * time.Second
	expiryDelta               = 10 * time.Second
	authSessionTimeout        = 10 * time.Minute
	maxSignedURLResponseBytes = int64(64 << 10)
	maxManifestBytes          = int64(1 << 20)
	maxGameArchiveBytes       = int64(16 << 30)
)

var (
	hytaleVersionPattern = regexp.MustCompile(`^[0-9]{4}\.[0-9]{2}\.[0-9]{2}(?:-[0-9A-Za-z._-]+)?$|^[0-9A-Za-z][0-9A-Za-z._-]{1,63}$`)
	patchlineNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)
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
	versions        []string
	err             error
	done            bool
	cancel          context.CancelFunc
}

type oauthToken struct {
	AccessToken  string
	TokenType    string
	RefreshToken string
	ExpiresAt    float64
}

func (t oauthToken) typeHeader() string {
	switch strings.ToLower(strings.TrimSpace(t.TokenType)) {
	case "bearer", "":
		return "Bearer"
	case "mac":
		return "MAC"
	case "basic":
		return "Basic"
	default:
		return t.TokenType
	}
}

func (t oauthToken) expired(now time.Time) bool {
	if t.ExpiresAt == 0 {
		return false
	}
	return (t.ExpiresAt - expiryDelta.Seconds()) < float64(now.UnixNano())/1e9
}

func (t oauthToken) valid(now time.Time) bool {
	return t.AccessToken != "" && !t.expired(now)
}

type sessionFile struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresAt    int64  `json:"expires_at"`
	Branch       string `json:"branch"`
}

type deviceAuthResponse struct {
	DeviceCode              string
	UserCode                string
	VerificationURI         string
	VerificationURIComplete string
	Expiry                  time.Time
	Interval                int
}

type assetManifest struct {
	Version     string `json:"version"`
	DownloadURL string `json:"download_url"`
	SHA256      string `json:"sha256"`
}

type patchlineInfo struct {
	Name          string `json:"name"`
	ExpiresAt     int64  `json:"expiresAt"`
	NextPatchline string `json:"nextPatchline"`
}

type resolvedRelease struct {
	Patchline string
	Manifest  assetManifest
}

type oauthRetrieveError struct {
	StatusCode       int
	Status           string
	ErrorCode        string
	ErrorDescription string
	ErrorURI         string
	Body             string
}

func (e *oauthRetrieveError) Error() string {
	if e.ErrorCode != "" {
		msg := fmt.Sprintf("oauth2: %q", e.ErrorCode)
		if e.ErrorDescription != "" {
			msg += fmt.Sprintf(" %q", e.ErrorDescription)
		}
		return msg
	}
	if e.Body != "" {
		return fmt.Sprintf("oauth2: cannot fetch token: %s (%s)", e.Status, e.Body)
	}
	return fmt.Sprintf("oauth2: cannot fetch token: %s", e.Status)
}

const (
	authStyleInHeader = 1
	authStyleInParams = 2
)

func (a *Adapter) oauthBase() string {
	if s := strings.TrimRight(strings.TrimSpace(a.OAuthBaseURL), "/"); s != "" {
		return s
	}
	return DefaultOAuthBaseURL
}

func (a *Adapter) accountDataBase() string {
	if s := strings.TrimRight(strings.TrimSpace(a.AccountDataBaseURL), "/"); s != "" {
		return s
	}
	return DefaultAccountDataBaseURL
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

func (a *Adapter) httpClient() *http.Client {
	if a.Client != nil {
		return a.Client
	}
	return sharedHTTPClient()
}

func (a *Adapter) validateEndpointURL(rawURL, expectedHost string) (*url.URL, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.User != nil {
		return nil, errors.New("invalid Hytale service URL")
	}
	if !a.allowedURL(u, []string{expectedHost}) {
		return nil, fmt.Errorf("unexpected Hytale service URL %q", u.Hostname())
	}
	return u, nil
}

func (a *Adapter) validateSignedAssetURL(rawURL string) (*url.URL, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.User != nil || strings.TrimSpace(u.Hostname()) == "" {
		return nil, errors.New("invalid signed Hytale asset URL")
	}
	if a.AllowTestHTTP && isLoopbackHTTP(u.String()) {
		return u, nil
	}
	if u.Scheme != "https" || (u.Port() != "" && u.Port() != "443") {
		return nil, errors.New("unexpected signed Hytale asset URL")
	}
	return u, nil
}

func (a *Adapter) doHTTP(ctx context.Context, method, rawURL string, headers map[string]string, body io.Reader, timeout time.Duration, expectedHost string, signedAsset bool) (*http.Response, error) {
	var parsed *url.URL
	var err error
	if signedAsset {
		parsed, err = a.validateSignedAssetURL(rawURL)
	} else {
		parsed, err = a.validateEndpointURL(rawURL, expectedHost)
	}
	if err != nil {
		return nil, err
	}

	reqCtx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		reqCtx, cancel = context.WithTimeout(ctx, timeout)
	}

	req, err := http.NewRequestWithContext(reqCtx, method, parsed.String(), body)
	if err != nil {
		if cancel != nil {
			cancel()
		}
		return nil, err
	}
	req.Header.Set("User-Agent", goUserAgent)
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	baseClient := a.httpClient()
	clientCopy := *baseClient
	clientCopy.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if signedAsset {
			if _, redirErr := a.validateSignedAssetURL(r.URL.String()); redirErr != nil {
				return redirErr
			}
			r.Header.Del("Authorization")
		} else {
			if _, redirErr := a.validateEndpointURL(r.URL.String(), expectedHost); redirErr != nil {
				return redirErr
			}
		}
		if len(via) >= 10 {
			return errors.New("too many Hytale service redirects")
		}
		return nil
	}

	res, err := clientCopy.Do(req)
	if err != nil {
		if cancel != nil {
			cancel()
		}
		return nil, err
	}
	if cancel != nil {
		res.Body = &cancelReadCloser{ReadCloser: res.Body, cancel: cancel}
	}
	return res, nil
}

type cancelReadCloser struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelReadCloser) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}

func loadSession(credsPath string) (*oauthToken, error) {
	raw, err := os.ReadFile(credsPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var sf sessionFile
	if err := json.Unmarshal(raw, &sf); err != nil {
		return nil, fmt.Errorf("invalid credentials file: %w", err)
	}
	if sf.Branch != "" && sf.Branch != credentialsBranch {
		return nil, fmt.Errorf("credentials were created for %q environment, expected %q", sf.Branch, credentialsBranch)
	}
	return &oauthToken{
		AccessToken:  sf.AccessToken,
		RefreshToken: sf.RefreshToken,
		ExpiresAt:    float64(sf.ExpiresAt),
	}, nil
}

func saveSession(credsPath string, tok oauthToken) error {
	if err := os.MkdirAll(filepath.Dir(credsPath), 0700); err != nil {
		return err
	}
	payload := sessionFile{
		AccessToken:  tok.AccessToken,
		RefreshToken: tok.RefreshToken,
		ExpiresAt:    int64(tok.ExpiresAt),
		Branch:       credentialsBranch,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return writeAtomic(credsPath, encoded, 0600)
}

func (a *Adapter) newTokenRequest(ctx context.Context, tokenEndpoint string, values url.Values, style int) (*http.Response, error) {
	form := url.Values{}
	for k, vs := range values {
		form[k] = append([]string(nil), vs...)
	}
	headers := map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
		"Accept":       "application/json",
	}
	if style == authStyleInParams {
		form.Set("client_id", oauthClientID)
	} else {
		raw := url.QueryEscape(oauthClientID) + ":"
		headers["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(raw))
	}
	return a.doHTTP(ctx, http.MethodPost, tokenEndpoint, headers, strings.NewReader(form.Encode()), authClientTimeout, oauthHost, false)
}

func parseTokenResponse(res *http.Response) (oauthToken, error) {
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxManifestBytes+1))
	if err != nil {
		return oauthToken{}, err
	}
	if int64(len(body)) > maxManifestBytes {
		return oauthToken{}, errors.New(errProviderSizeLimit)
	}

	retErr := &oauthRetrieveError{
		StatusCode: res.StatusCode,
		Status:     res.Status,
		Body:       strings.TrimSpace(string(body)),
	}
	failure := res.StatusCode < 200 || res.StatusCode > 299

	ct := strings.ToLower(strings.TrimSpace(strings.Split(res.Header.Get("Content-Type"), ";")[0]))
	var tok oauthToken
	if ct == "application/x-www-form-urlencoded" || ct == "text/plain" {
		vals, parseErr := url.ParseQuery(string(body))
		if parseErr != nil {
			if failure {
				return oauthToken{}, retErr
			}
			return oauthToken{}, fmt.Errorf("oauth2: cannot parse response: %w", parseErr)
		}
		retErr.ErrorCode = vals.Get("error")
		retErr.ErrorDescription = vals.Get("error_description")
		retErr.ErrorURI = vals.Get("error_uri")
		var expIn int64
		if rawExp := vals.Get("expires_in"); rawExp != "" {
			_, _ = fmt.Sscan(rawExp, &expIn)
		}
		tok = oauthToken{
			AccessToken:  vals.Get("access_token"),
			TokenType:    vals.Get("token_type"),
			RefreshToken: vals.Get("refresh_token"),
		}
		if expIn > 0 {
			tok.ExpiresAt = float64(time.Now().Unix()) + float64(expIn)
		}
	} else {
		var tj struct {
			AccessToken      string `json:"access_token"`
			TokenType        string `json:"token_type"`
			RefreshToken     string `json:"refresh_token"`
			ExpiresIn        int64  `json:"expires_in"`
			Error            string `json:"error"`
			ErrorDescription string `json:"error_description"`
			ErrorURI         string `json:"error_uri"`
		}
		if jsonErr := json.Unmarshal(body, &tj); jsonErr != nil {
			if failure {
				return oauthToken{}, retErr
			}
			return oauthToken{}, fmt.Errorf("oauth2: cannot parse json: %w", jsonErr)
		}
		retErr.ErrorCode = tj.Error
		retErr.ErrorDescription = tj.ErrorDescription
		retErr.ErrorURI = tj.ErrorURI
		tok = oauthToken{
			AccessToken:  tj.AccessToken,
			TokenType:    tj.TokenType,
			RefreshToken: tj.RefreshToken,
		}
		if tj.ExpiresIn > 0 {
			tok.ExpiresAt = float64(time.Now().Unix()) + float64(tj.ExpiresIn)
		}
	}

	if failure || retErr.ErrorCode != "" {
		return oauthToken{}, retErr
	}
	if tok.AccessToken == "" {
		return oauthToken{}, errors.New("oauth2: server response missing access_token")
	}
	return tok, nil
}

func (a *Adapter) retrieveToken(ctx context.Context, values url.Values) (oauthToken, error) {
	tokenEndpoint := a.oauthBase() + "/oauth2/token"

	a.authMu.Lock()
	style := a.authStyle
	a.authMu.Unlock()

	needsProbe := style == 0
	if needsProbe {
		style = authStyleInHeader
	}

	res, err := a.newTokenRequest(ctx, tokenEndpoint, values, style)
	var tok oauthToken
	if err == nil {
		tok, err = parseTokenResponse(res)
	}
	if err != nil && needsProbe {
		style = authStyleInParams
		var res2 *http.Response
		res2, err = a.newTokenRequest(ctx, tokenEndpoint, values, style)
		if err == nil {
			tok, err = parseTokenResponse(res2)
		}
	}
	if err != nil {
		return oauthToken{}, err
	}
	if needsProbe {
		a.authMu.Lock()
		a.authStyle = style
		a.authMu.Unlock()
	}
	if tok.RefreshToken == "" {
		tok.RefreshToken = values.Get("refresh_token")
	}
	return tok, nil
}

func (a *Adapter) ensureValidToken(ctx context.Context, credsPath string) (oauthToken, error) {
	a.tokenMu.Lock()
	defer a.tokenMu.Unlock()

	tok, err := loadSession(credsPath)
	if err != nil {
		return oauthToken{}, err
	}
	if tok == nil {
		return oauthToken{}, errors.New("Hytale account authentication required")
	}
	if tok.valid(time.Now()) {
		return *tok, nil
	}
	if tok.RefreshToken == "" {
		return oauthToken{}, errors.New("oauth2: token expired and refresh token is not set")
	}
	vals := url.Values{}
	vals.Set("grant_type", "refresh_token")
	vals.Set("refresh_token", tok.RefreshToken)
	refreshed, err := a.retrieveToken(ctx, vals)
	if err != nil {
		return oauthToken{}, err
	}
	if err := saveSession(credsPath, refreshed); err != nil {
		return oauthToken{}, err
	}
	return refreshed, nil
}

func (a *Adapter) requestDeviceAuth(ctx context.Context) (deviceAuthResponse, error) {
	form := url.Values{}
	form.Set("client_id", oauthClientID)
	form.Set("scope", oauthScope)

	started := time.Now()
	headers := map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
		"Accept":       "application/json",
	}
	res, err := a.doHTTP(ctx, http.MethodPost, a.oauthBase()+"/oauth2/device/auth", headers, strings.NewReader(form.Encode()), authClientTimeout, oauthHost, false)
	if err != nil {
		return deviceAuthResponse{}, err
	}
	defer res.Body.Close()

	body, err := io.ReadAll(io.LimitReader(res.Body, maxManifestBytes+1))
	if err != nil {
		return deviceAuthResponse{}, err
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return deviceAuthResponse{}, &oauthRetrieveError{
			StatusCode: res.StatusCode,
			Status:     res.Status,
			Body:       strings.TrimSpace(string(body)),
		}
	}

	var obj struct {
		DeviceCode              string `json:"device_code"`
		UserCode                string `json:"user_code"`
		VerificationURI         string `json:"verification_uri"`
		VerificationURL         string `json:"verification_url"`
		VerificationURIComplete string `json:"verification_uri_complete"`
		ExpiresIn               int64  `json:"expires_in"`
		Interval                int    `json:"interval"`
	}
	if err := json.Unmarshal(body, &obj); err != nil {
		return deviceAuthResponse{}, err
	}
	vURI := obj.VerificationURI
	if vURI == "" {
		vURI = obj.VerificationURL
	}
	if obj.DeviceCode == "" || obj.UserCode == "" || (vURI == "" && obj.VerificationURIComplete == "") {
		return deviceAuthResponse{}, errors.New("Hytale OAuth2 device response missing required fields")
	}
	var expiry time.Time
	if obj.ExpiresIn > 0 {
		expiry = started.Add(time.Duration(obj.ExpiresIn) * time.Second)
	}
	interval := obj.Interval
	if interval <= 0 {
		interval = 5
	}
	return deviceAuthResponse{
		DeviceCode:              obj.DeviceCode,
		UserCode:                obj.UserCode,
		VerificationURI:         vURI,
		VerificationURIComplete: obj.VerificationURIComplete,
		Expiry:                  expiry,
		Interval:                interval,
	}, nil
}

func (a *Adapter) getAuthorizedJSON(ctx context.Context, credsPath, rawURL, expectedHost string, dst any) error {
	tok, err := a.ensureValidToken(ctx, credsPath)
	if err != nil {
		return err
	}
	headers := map[string]string{
		"Authorization": tok.typeHeader() + " " + tok.AccessToken,
		"Accept":        "application/json",
	}
	res, err := a.doHTTP(ctx, http.MethodGet, rawURL, headers, nil, authClientTimeout, expectedHost, false)
	if err != nil {
		return err
	}
	defer res.Body.Close()

	body, err := io.ReadAll(io.LimitReader(res.Body, maxSignedURLResponseBytes+1))
	if err != nil {
		return err
	}
	if int64(len(body)) > maxSignedURLResponseBytes {
		return errors.New(errProviderSizeLimit)
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("provider HTTP %s", res.Status)
	}
	return json.Unmarshal(body, dst)
}

func (a *Adapter) getSignedURL(ctx context.Context, credsPath, assetPath string) (string, error) {
	cleanPath := strings.TrimLeft(strings.TrimSpace(assetPath), "/")
	if cleanPath == "" {
		return "", errors.New("empty Hytale asset path")
	}
	var signed struct {
		URL string `json:"url"`
	}
	endpoint := a.accountDataBase() + "/game-assets/" + cleanPath
	if err := a.getAuthorizedJSON(ctx, credsPath, endpoint, accountDataHost, &signed); err != nil {
		return "", err
	}
	if strings.TrimSpace(signed.URL) == "" {
		return "", errors.New("Hytale service returned empty signed URL")
	}
	return signed.URL, nil
}

func (a *Adapter) fetchPatchlineManifest(ctx context.Context, credsPath, patchline string) (assetManifest, error) {
	if patchline == "" {
		patchline = defaultPatchline
	}
	if !patchlineNamePattern.MatchString(patchline) {
		return assetManifest{}, fmt.Errorf("invalid Hytale patchline %q", patchline)
	}
	signedURL, err := a.getSignedURL(ctx, credsPath, "version/"+patchline+".json")
	if err != nil {
		return assetManifest{}, fmt.Errorf("could not get signed URL for manifest: %w", err)
	}
	// Signed R2 URLs must be requested WITHOUT Authorization (sending Bearer returns 400).
	res, err := a.doHTTP(ctx, http.MethodGet, signedURL, map[string]string{"Accept": "application/json"}, nil, authClientTimeout, "", true)
	if err != nil {
		return assetManifest{}, err
	}
	defer res.Body.Close()

	body, err := io.ReadAll(io.LimitReader(res.Body, maxManifestBytes+1))
	if err != nil {
		return assetManifest{}, err
	}
	if int64(len(body)) > maxManifestBytes {
		return assetManifest{}, errors.New(errProviderSizeLimit)
	}
	if res.StatusCode != http.StatusOK {
		return assetManifest{}, fmt.Errorf("provider HTTP %s", res.Status)
	}
	var manifest assetManifest
	if err := json.Unmarshal(body, &manifest); err != nil {
		return assetManifest{}, fmt.Errorf("could not decode Hytale manifest: %w", err)
	}
	manifest.Version = strings.TrimSpace(manifest.Version)
	manifest.DownloadURL = strings.TrimSpace(manifest.DownloadURL)
	manifest.SHA256 = strings.ToLower(strings.TrimSpace(manifest.SHA256))
	if manifest.Version == "" || !hytaleVersionPattern.MatchString(manifest.Version) {
		return assetManifest{}, errors.New("Hytale manifest missing valid game version")
	}
	if manifest.DownloadURL == "" {
		return assetManifest{}, errors.New("Hytale manifest missing download_url")
	}
	return manifest, nil
}

func (a *Adapter) fetchAccountPatchlines(ctx context.Context, credsPath string) ([]patchlineInfo, error) {
	var resp struct {
		Patchlines []patchlineInfo `json:"patchlines"`
	}
	endpoint := a.accountDataBase() + "/my-account/get-patchlines"
	if err := a.getAuthorizedJSON(ctx, credsPath, endpoint, accountDataHost, &resp); err != nil {
		return nil, err
	}
	return resp.Patchlines, nil
}

func compareHytaleVersionsDesc(a, b string) int {
	aParts := parseNumericVersionSegments(a)
	bParts := parseNumericVersionSegments(b)
	if aParts != nil && bParts != nil {
		for i := 0; i < max(len(aParts), len(bParts)); i++ {
			av, bv := 0, 0
			if i < len(aParts) {
				av = aParts[i]
			}
			if i < len(bParts) {
				bv = bParts[i]
			}
			if av != bv {
				if av > bv {
					return -1
				}
				return 1
			}
		}
		return strings.Compare(b, a)
	}
	return strings.Compare(b, a)
}

func parseNumericVersionSegments(raw string) []int {
	base, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(raw), "v"), "-")
	if base == "" {
		return nil
	}
	parts := strings.Split(base, ".")
	out := make([]int, 0, len(parts))
	for _, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return nil
		}
		out = append(out, n)
	}
	return out
}

func (a *Adapter) fetchAvailableReleases(ctx context.Context, credsPath, channel string) ([]resolvedRelease, error) {
	if channel == "" {
		channel = defaultPatchline
	}
	if channel != "release" && channel != "pre-release" {
		return nil, fmt.Errorf("invalid Hytale patchline %q", channel)
	}
	if channel == "pre-release" {
		manifest, err := a.fetchPatchlineManifest(ctx, credsPath, "pre-release")
		if err != nil {
			return nil, err
		}
		return []resolvedRelease{{Patchline: "pre-release", Manifest: manifest}}, nil
	}

	candidateNames := []string{"release"}
	patchlines, plErr := a.fetchAccountPatchlines(ctx, credsPath)
	if plErr != nil {
		if isAuthCredentialError(plErr) {
			return nil, plErr
		}
	} else {
		nowMs := time.Now().UnixMilli()
		for _, pl := range patchlines {
			name := strings.TrimSpace(pl.Name)
			if name == "" || name == "release" || name == "pre-release" || !patchlineNamePattern.MatchString(name) {
				continue
			}
			if pl.ExpiresAt > 0 && nowMs >= pl.ExpiresAt {
				continue
			}
			if !slices.Contains(candidateNames, name) {
				candidateNames = append(candidateNames, name)
			}
		}
	}

	results := make([]resolvedRelease, len(candidateNames))
	errs := make([]error, len(candidateNames))
	var wg sync.WaitGroup
	for i, plName := range candidateNames {
		wg.Add(1)
		go func(idx int, name string) {
			defer wg.Done()
			m, err := a.fetchPatchlineManifest(ctx, credsPath, name)
			results[idx] = resolvedRelease{Patchline: name, Manifest: m}
			errs[idx] = err
		}(i, plName)
	}
	wg.Wait()

	if errs[0] != nil {
		return nil, errs[0]
	}

	out := make([]resolvedRelease, 0, len(candidateNames))
	seenVersions := map[string]bool{}
	for i := range candidateNames {
		if errs[i] != nil {
			continue
		}
		ver := results[i].Manifest.Version
		if seenVersions[ver] {
			continue
		}
		seenVersions[ver] = true
		out = append(out, results[i])
	}
	if len(out) > 1 {
		primary := out[0]
		rest := out[1:]
		sort.SliceStable(rest, func(i, j int) bool {
			return compareHytaleVersionsDesc(rest[i].Manifest.Version, rest[j].Manifest.Version) < 0
		})
		out = append([]resolvedRelease{primary}, rest...)
	}
	return out, nil
}

func releaseVersionsList(releases []resolvedRelease) []string {
	versions := make([]string, 0, len(releases))
	for _, r := range releases {
		versions = append(versions, r.Manifest.Version)
	}
	return versions
}

func isAuthCredentialError(err error) bool {
	if err == nil {
		return false
	}
	var retErr *oauthRetrieveError
	if errors.As(err, &retErr) {
		if retErr.StatusCode == http.StatusUnauthorized {
			return true
		}
		switch retErr.ErrorCode {
		case "invalid_grant", "invalid_token", "expired_token", "unauthorized_client":
			return true
		}
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{"401", "unauthorized", "invalid_grant", "expired", "credential", "refresh token", "access token", "oauth2: cannot fetch token"} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

func (a *Adapter) checkOrStartAuth(ctx context.Context, patchline string, startIfMissing, resetAuth bool) (authResult, error) {
	return a.checkOrStartAuthAttempt(ctx, patchline, startIfMissing, resetAuth, false)
}

func (a *Adapter) checkOrStartAuthAttempt(ctx context.Context, patchline string, startIfMissing, resetAuth, retriedStale bool) (authResult, error) {
	if patchline == "" {
		patchline = defaultPatchline
	}
	if patchline != "release" && patchline != "pre-release" {
		return authResult{}, fmt.Errorf("invalid Hytale patchline %q", patchline)
	}
	if err := a.host(); err != nil {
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
		vers := slices.Clone(session.versions)
		sessErr := session.err
		vURL := session.verificationURL
		code := session.userCode
		session.mu.Unlock()
		if !isDone {
			a.authMu.Unlock()
			return authResult{
				Authenticated:   false,
				AuthPending:     true,
				VerificationURL: vURL,
				UserCode:        code,
				Message:         "Waiting for Hytale OAuth2 authentication…",
				Versions:        []string{},
			}, nil
		}
		delete(a.authSessions, patchline)
		if sessErr == nil && len(vers) > 0 {
			a.authMu.Unlock()
			return authResult{
				Authenticated: true,
				LatestVersion: vers[0],
				Versions:      vers,
			}, nil
		}
		if sessErr != nil && !resetAuth {
			a.authMu.Unlock()
			return authResult{
				Authenticated: false,
				AuthPending:   false,
				Message:       sessErr.Error(),
				Versions:      []string{},
			}, nil
		}
	}
	credsExist := fileExists(credsPath)
	if !credsExist && !startIfMissing {
		a.authMu.Unlock()
		return authResult{
			Authenticated: false,
			AuthPending:   false,
			Message:       "Not signed in to Hytale.",
			Versions:      []string{},
		}, nil
	}
	a.authMu.Unlock()

	if credsExist {
		releases, err := a.fetchAvailableReleases(ctx, credsPath, patchline)
		if err == nil && len(releases) > 0 {
			versions := releaseVersionsList(releases)
			return authResult{
				Authenticated: true,
				LatestVersion: versions[0],
				Versions:      versions,
			}, nil
		}
		if isAuthCredentialError(err) {
			_ = os.Remove(credsPath)
			if !startIfMissing || retriedStale {
				return authResult{
					Authenticated: false,
					AuthPending:   false,
					Message:       "Hytale session expired. Sign in again to continue.",
					Versions:      []string{},
				}, nil
			}
		} else {
			return authResult{
				Authenticated: false,
				AuthPending:   false,
				Message:       err.Error(),
				Versions:      []string{},
			}, nil
		}
	}

	da, err := a.requestDeviceAuth(ctx)
	if err != nil {
		return authResult{
			Authenticated: false,
			AuthPending:   false,
			Message:       fmt.Sprintf("error requesting device code: %v", err),
			Versions:      []string{},
		}, nil
	}
	vURL := da.VerificationURIComplete
	if vURL == "" {
		vURL = da.VerificationURI
	}

	a.authMu.Lock()
	if existing := a.authSessions[patchline]; existing != nil {
		existing.cancel()
	}
	session = a.launchAuthSession(credsPath, patchline, da, vURL)
	a.authSessions[patchline] = session
	a.authMu.Unlock()

	return authResult{
		Authenticated:   false,
		AuthPending:     true,
		VerificationURL: vURL,
		UserCode:        da.UserCode,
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

func (a *Adapter) launchAuthSession(credsPath, patchline string, da deviceAuthResponse, displayURL string) *authSession {
	baseCtx := a.Lifetime
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	sessCtx, cancel := context.WithTimeout(baseCtx, authSessionTimeout)
	sess := &authSession{
		patchline:       patchline,
		verificationURL: displayURL,
		userCode:        da.UserCode,
		cancel:          cancel,
	}

	go func() {
		defer cancel()

		tok, err := a.pollDeviceToken(sessCtx, da)
		if err != nil {
			sess.mu.Lock()
			sess.err = err
			sess.done = true
			sess.mu.Unlock()
			return
		}
		if err := saveSession(credsPath, tok); err != nil {
			sess.mu.Lock()
			sess.err = fmt.Errorf("error saving session: %w", err)
			sess.done = true
			sess.mu.Unlock()
			return
		}
		releases, err := a.fetchAvailableReleases(sessCtx, credsPath, patchline)
		sess.mu.Lock()
		sess.done = true
		if err != nil {
			sess.err = err
		} else if len(releases) == 0 {
			sess.err = errors.New("no Hytale versions returned for patchline")
		} else {
			sess.versions = releaseVersionsList(releases)
		}
		sess.mu.Unlock()
	}()

	return sess
}

func (a *Adapter) pollDeviceToken(ctx context.Context, da deviceAuthResponse) (oauthToken, error) {
	vals := url.Values{}
	vals.Set("client_id", oauthClientID)
	vals.Set("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
	vals.Set("device_code", da.DeviceCode)
	vals.Set("scope", oauthScope)

	interval := max(1, da.Interval)
	for {
		wait := time.Duration(interval) * time.Second
		if !da.Expiry.IsZero() {
			remaining := time.Until(da.Expiry)
			if remaining <= 0 {
				return oauthToken{}, context.DeadlineExceeded
			}
			if wait > remaining {
				wait = remaining
			}
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return oauthToken{}, ctx.Err()
		case <-timer.C:
		}
		if !da.Expiry.IsZero() && !time.Now().Before(da.Expiry) {
			return oauthToken{}, context.DeadlineExceeded
		}

		tok, err := a.retrieveToken(ctx, vals)
		if err == nil {
			return tok, nil
		}
		var retErr *oauthRetrieveError
		if errors.As(err, &retErr) {
			switch retErr.ErrorCode {
			case "slow_down":
				interval += 5
				continue
			case "authorization_pending":
				continue
			}
		}
		return oauthToken{}, err
	}
}

func (a *Adapter) downloadGameArchive(ctx context.Context, patchline, requestedVersion, destZipPath string, onProgress func(float64)) error {
	if patchline == "" {
		patchline = defaultPatchline
	}
	if patchline != "release" && patchline != "pre-release" {
		return fmt.Errorf("invalid Hytale patchline %q", patchline)
	}
	stateDir, err := a.resolveStateDir()
	if err != nil {
		return err
	}
	credsPath := filepath.Join(stateDir, credentialsFileName)
	if !fileExists(credsPath) {
		return errors.New("Hytale account authentication required before downloading server files")
	}

	releases, err := a.fetchAvailableReleases(ctx, credsPath, patchline)
	if err != nil {
		return err
	}
	if len(releases) == 0 {
		return errors.New("no Hytale server versions available")
	}
	manifest := releases[0].Manifest
	reqVer := strings.TrimSpace(requestedVersion)
	if reqVer != "" && reqVer != "latest" {
		matched := false
		for _, r := range releases {
			if r.Manifest.Version == reqVer {
				manifest = r.Manifest
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("requested Hytale version %q is unavailable", requestedVersion)
		}
	}
	signedURL, err := a.getSignedURL(ctx, credsPath, manifest.DownloadURL)
	if err != nil {
		return fmt.Errorf("could not get signed URL for download: %w", err)
	}

	res, err := a.doHTTP(ctx, http.MethodGet, signedURL, nil, nil, 0, "", true)
	if err != nil {
		return err
	}
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("error downloading Hytale archive: HTTP %s", res.Status)
	}
	if res.ContentLength > maxGameArchiveBytes {
		return errors.New(errProviderSizeLimit)
	}

	out, err := os.OpenFile(destZipPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	hasher := sha256.New()
	reader := io.LimitReader(res.Body, maxGameArchiveBytes+1)
	buf := make([]byte, 64*1024)
	var written int64
	lastPercent := -1

	for {
		if err := ctx.Err(); err != nil {
			_ = out.Close()
			return err
		}
		n, readErr := reader.Read(buf)
		if n > 0 {
			written += int64(n)
			if written > maxGameArchiveBytes {
				_ = out.Close()
				return errors.New(errProviderSizeLimit)
			}
			if _, wErr := out.Write(buf[:n]); wErr != nil {
				_ = out.Close()
				return wErr
			}
			_, _ = hasher.Write(buf[:n])
			if onProgress != nil && res.ContentLength > 0 {
				pct := int(float64(written) / float64(res.ContentLength) * 100)
				if pct != lastPercent {
					lastPercent = pct
					onProgress(float64(written) / float64(res.ContentLength))
				}
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			_ = out.Close()
			return readErr
		}
	}
	if err := out.Close(); err != nil {
		return err
	}
	if written == 0 {
		return errors.New("Hytale server archive download produced empty file")
	}
	if manifest.SHA256 != "" {
		actual := hex.EncodeToString(hasher.Sum(nil))
		if actual != manifest.SHA256 {
			_ = os.Remove(destZipPath)
			return fmt.Errorf("checksum mismatch: expected %s, got %s", manifest.SHA256, actual)
		}
	}
	return nil
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
