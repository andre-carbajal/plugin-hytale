package hytale

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/andre-carbajal/naviserver-plugin-sdk"
)

func call(t *testing.T, a *Adapter, m string, c sdk.ServerContext) (any, error) {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return a.Handle(context.Background(), m, b)
}

func approved(c sdk.ServerContext) sdk.ServerContext {
	for _, r := range requirements() {
		c.Consent = append(c.Consent, sdk.ConsentReceipt{
			ID:         r.ID,
			Version:    r.Version,
			AcceptedAt: "2026-10-04T00:00:00Z",
			UserID:     "fixture-user",
		})
	}
	return c
}

func archiveFixture(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for k, v := range entries {
		w, err := z.Create(k)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(v)); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type mockHytaleBackend struct {
	mu               sync.Mutex
	requests         int
	version          string
	gameZip          []byte
	shaOverride      string
	tokenPolls       int
	pollsBeforeToken int
	failTokenCode    string
	failTokenStatus  int
	validAccessToken string
	validRefreshTok  string
}

func newMockHytaleBackend(t *testing.T, gameZip []byte, version string) (*mockHytaleBackend, *httptest.Server) {
	t.Helper()
	b := &mockHytaleBackend{
		version:          version,
		gameZip:          gameZip,
		pollsBeforeToken: 1,
		validAccessToken: "tok-v1",
		validRefreshTok:  "ref-v1",
	}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		b.requests++
		ver := b.version
		zipBytes := b.gameZip
		shaOverride := b.shaOverride
		pollsBefore := b.pollsBeforeToken
		failCode := b.failTokenCode
		failStatus := b.failTokenStatus
		validAccess := b.validAccessToken
		validRefresh := b.validRefreshTok
		b.mu.Unlock()

		switch r.URL.Path {
		case "/oauth2/device/auth":
			_ = r.ParseForm()
			if r.Form.Get("client_id") != oauthClientID {
				http.Error(w, "invalid client_id", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":               "dev-code-1",
				"user_code":                 "TEST-CODE",
				"verification_uri":          "https://oauth.accounts.hytale.com/oauth2/device/verify",
				"verification_uri_complete": "https://oauth.accounts.hytale.com/oauth2/device/verify?user_code=TEST-CODE",
				"expires_in":                300,
				"interval":                  1,
			})
		case "/oauth2/token":
			_ = r.ParseForm()
			w.Header().Set("Content-Type", "application/json")
			if failCode != "" {
				status := failStatus
				if status == 0 {
					status = http.StatusBadRequest
				}
				w.WriteHeader(status)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"error":             failCode,
					"error_description": "mock token error",
				})
				return
			}
			grantType := r.Form.Get("grant_type")
			if grantType == "refresh_token" {
				if r.Form.Get("refresh_token") != validRefresh {
					w.WriteHeader(http.StatusUnauthorized)
					_ = json.NewEncoder(w).Encode(map[string]string{
						"error":             "invalid_grant",
						"error_description": "refresh token expired",
					})
					return
				}
				b.mu.Lock()
				b.validAccessToken = "tok-refreshed"
				b.mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "tok-refreshed",
					"token_type":    "Bearer",
					"refresh_token": validRefresh,
					"expires_in":    3600,
				})
				return
			}
			b.mu.Lock()
			b.tokenPolls++
			n := b.tokenPolls
			b.mu.Unlock()
			if n <= pollsBefore {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "authorization_pending"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  validAccess,
				"token_type":    "Bearer",
				"refresh_token": validRefresh,
				"expires_in":    3600,
			})
		case "/game-assets/version/release.json", "/game-assets/version/pre-release.json":
			if r.Header.Get("User-Agent") != goUserAgent {
				http.Error(w, "cloudflare 1010", http.StatusForbidden)
				return
			}
			if r.Header.Get("Authorization") != "Bearer "+validAccess {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"url": srv.URL + "/signed/manifest.json",
			})
		case "/signed/manifest.json":
			if r.Header.Get("Authorization") != "" {
				http.Error(w, "R2 rejects Authorization header", http.StatusBadRequest)
				return
			}
			sum := sha256.Sum256(zipBytes)
			hexSum := hex.EncodeToString(sum[:])
			if shaOverride != "" {
				hexSum = shaOverride
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"version":      ver,
				"download_url": "builds/" + ver + ".zip",
				"sha256":       hexSum,
			})
		case "/game-assets/builds/" + ver + ".zip":
			if r.Header.Get("Authorization") != "Bearer "+validAccess {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"url": srv.URL + "/signed/game.zip",
			})
		case "/signed/game.zip":
			if r.Header.Get("Authorization") != "" {
				http.Error(w, "R2 rejects Authorization header", http.StatusBadRequest)
				return
			}
			_, _ = w.Write(zipBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return b, srv
}

func fixtureAdapter(t *testing.T, gameZipBytes []byte, version string) (*Adapter, *mockHytaleBackend, *httptest.Server) {
	t.Helper()
	backend, srv := newMockHytaleBackend(t, gameZipBytes, version)

	javaBin := filepath.Join(t.TempDir(), "java")
	if err := os.WriteFile(javaBin, []byte("#!/bin/sh\necho 'openjdk version \"25.0.1\"' >&2\n"), 0700); err != nil {
		t.Fatal(err)
	}

	return &Adapter{
		Client:             srv.Client(),
		OAuthBaseURL:       srv.URL,
		AccountDataBaseURL: srv.URL,
		StateDir:           t.TempDir(),
		JavaBinary:         javaBin,
		OS:                 osLinux,
		Arch:               archAMD64,
		AllowTestHTTP:      true,
		Lifetime:           context.Background(),
	}, backend, srv
}

func TestManifestIsValid(t *testing.T) {
	m := Manifest()
	if err := sdk.ValidateManifest(m); err != nil {
		t.Fatalf("manifest invalid: %v", err)
	}
	if len(m.Platforms) != 6 {
		t.Fatalf("expected 6 declared platforms, got %d: %+v", len(m.Platforms), m.Platforms)
	}
}

func TestConsentAndHostCheckedBeforeNetwork(t *testing.T) {
	gameZip := archiveFixture(t, map[string]string{
		"Server/HytaleServer.jar": "jar",
		"Assets.zip":              "assets",
	})
	a, backend, _ := fixtureAdapter(t, gameZip, "0.8.3")
	if _, err := call(t, a, "provision.install", sdk.ServerContext{Directory: t.TempDir()}); err == nil || backend.requests != 0 {
		t.Fatalf("expected consent error before network, err=%v requests=%d", err, backend.requests)
	}

	for _, tc := range []struct {
		osName  string
		arch    string
		allowed bool
	}{
		{osLinux, archAMD64, true},
		{osLinux, archARM64, true},
		{osDarwin, archAMD64, true},
		{osDarwin, archARM64, true},
		{osWindows, archAMD64, true},
		{osWindows, archARM64, true},
		{"freebsd", archAMD64, false},
		{osLinux, "386", false},
	} {
		a.OS = tc.osName
		a.Arch = tc.arch
		err := a.host()
		if tc.allowed && err != nil {
			t.Fatalf("expected %s/%s to be supported, got %v", tc.osName, tc.arch, err)
		}
		if !tc.allowed {
			var rpcErr *sdk.RPCError
			if !errors.As(err, &rpcErr) || rpcErr.Code != sdk.RPCCodeUnsupportedHost {
				t.Fatalf("expected RPCCodeUnsupportedHost for %s/%s, got %#v", tc.osName, tc.arch, err)
			}
		}
	}

	a.OS = osLinux
	a.Arch = "386"
	_, err := call(t, a, "provision.install", approved(sdk.ServerContext{Directory: t.TempDir()}))
	if err == nil || backend.requests != 0 {
		t.Fatalf("expected host error before network, err=%v requests=%d", err, backend.requests)
	}
}

func TestOAuthDeviceAuthAndInstallUpdateExecutionPlan(t *testing.T) {
	v1Zip := archiveFixture(t, map[string]string{
		"Server/HytaleServer.jar": "jar-v1",
		"Server/HytaleServer.aot": "aot-v1",
		"Assets.zip":              "assets-v1",
	})
	a, backend, _ := fixtureAdapter(t, v1Zip, "0.8.3")

	// Initial create.options triggers device auth prompt immediately
	res, err := a.Handle(context.Background(), "create.options", json.RawMessage(`{"typeId":"hytale","params":{"patchline":"release"}}`))
	if err != nil {
		t.Fatalf("create.options failed: %v", err)
	}
	authRes := res.(authResult)
	if authRes.Authenticated || !authRes.AuthPending || authRes.UserCode != "TEST-CODE" || !strings.Contains(authRes.VerificationURL, "TEST-CODE") {
		t.Fatalf("unexpected initial auth result: %+v", authRes)
	}

	// Poll until native Go poller finishes OAuth and saves credentials
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		res, err = a.Handle(context.Background(), "create.options", json.RawMessage(`{"typeId":"hytale","params":{"patchline":"release"}}`))
		if err != nil {
			t.Fatal(err)
		}
		authRes = res.(authResult)
		if authRes.Authenticated {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !authRes.Authenticated || len(authRes.Versions) != 1 || authRes.Versions[0] != "0.8.3" {
		t.Fatalf("expected authenticated version after polling, got %+v", authRes)
	}

	// Install server
	dir := filepath.Join(t.TempDir(), "hytale-srv")
	provRes, err := call(t, a, "provision.install", approved(sdk.ServerContext{
		TypeID:    ID,
		Directory: dir,
		Version:   "0.8.3",
		Port:      5522,
		Configuration: map[string]any{
			"ServerName": "My Hytale Realm",
			"Password":   "secretpw",
			"ram":        6144,
			"customArgs": "-XX:+UseG1GC",
		},
	}))
	if err != nil {
		t.Fatalf("provision.install failed: %v", err)
	}
	prov := provRes.(sdk.ProvisionResult)
	if prov.Version != "0.8.3" {
		t.Fatalf("unexpected version: %q", prov.Version)
	}

	cfgBytes, err := os.ReadFile(filepath.Join(dir, configJSONFile))
	if err != nil {
		t.Fatal(err)
	}
	var cfgDoc map[string]any
	if err := json.Unmarshal(cfgBytes, &cfgDoc); err != nil {
		t.Fatal(err)
	}
	if cfgDoc["ServerName"] != "My Hytale Realm" || cfgDoc["Password"] != "secretpw" {
		t.Fatalf("unexpected config.json: %#v", cfgDoc)
	}

	planRes, err := call(t, a, "execution.plan", sdk.ServerContext{
		TypeID:        ID,
		Directory:     dir,
		Port:          5522,
		Configuration: prov.Configuration,
	})
	if err != nil {
		t.Fatalf("execution.plan failed: %v", err)
	}
	plan := planRes.(sdk.ExecutionPlan)
	if plan.Executable != a.JavaBinary {
		t.Fatalf("expected Java 25 executable %q, got %q", a.JavaBinary, plan.Executable)
	}
	if plan.Stop.Command != "stop" {
		t.Fatalf("unexpected stop command: %q", plan.Stop.Command)
	}
	if len(plan.Endpoints) != 1 || plan.Endpoints[0].Protocol != "udp" || plan.Endpoints[0].Port != 5522 {
		t.Fatalf("unexpected endpoints: %#v", plan.Endpoints)
	}
	for _, wantArg := range []string{"-Xms6144M", "-Xmx6144M", "-XX:+UseG1GC", "-XX:AOTCache=" + filepath.Join(dir, "Server", serverAOTName), "--bind", "0.0.0.0:5522"} {
		if !slices.Contains(plan.Args, wantArg) {
			t.Fatalf("execution plan args missing %q: %#v", wantArg, plan.Args)
		}
	}

	// Update server preserves universe & config.json
	if err := os.MkdirAll(filepath.Join(dir, "universe", "worlds", "default"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "universe", "worlds", "default", "world.dat"), []byte("world-data"), 0644); err != nil {
		t.Fatal(err)
	}
	v2Zip := archiveFixture(t, map[string]string{
		"Server/HytaleServer.jar": "jar-v2",
		"Assets.zip":              "assets-v2",
	})
	backend.mu.Lock()
	backend.version = "0.8.4"
	backend.gameZip = v2Zip
	backend.mu.Unlock()

	updRes, err := call(t, a, "provision.update", approved(sdk.ServerContext{
		TypeID:        ID,
		Directory:     dir,
		Version:       "0.8.4",
		Configuration: prov.Configuration,
	}))
	if err != nil {
		t.Fatalf("provision.update failed: %v", err)
	}
	if updRes.(sdk.ProvisionResult).Version != "0.8.4" {
		t.Fatalf("unexpected updated version: %#v", updRes)
	}
	jarData, _ := os.ReadFile(filepath.Join(dir, "Server", serverJarName))
	if string(jarData) != "jar-v2" {
		t.Fatalf("HytaleServer.jar not updated: %q", jarData)
	}
	worldData, _ := os.ReadFile(filepath.Join(dir, "universe", "worlds", "default", "world.dat"))
	if string(worldData) != "world-data" {
		t.Fatalf("universe data lost on update: %q", worldData)
	}

	// Logout clears credentials
	if _, err := a.Handle(context.Background(), "account.logout", json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	statusRes, err := a.Handle(context.Background(), "account.status", json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if statusRes.(authResult).Authenticated {
		t.Fatal("expected unauthenticated after logout")
	}
}

func TestRefreshExpiredTokenAndSHA256Mismatch(t *testing.T) {
	gameZip := archiveFixture(t, map[string]string{
		"Server/HytaleServer.jar": "jar-ok",
		"Assets.zip":              "assets-ok",
	})
	a, backend, _ := fixtureAdapter(t, gameZip, "0.8.3")

	credsPath := filepath.Join(a.StateDir, credentialsFileName)
	expiredCreds, _ := json.Marshal(sessionFile{
		AccessToken:  "old-expired-token",
		RefreshToken: "ref-v1",
		ExpiresAt:    time.Now().Add(-1 * time.Hour).Unix(),
		Branch:       credentialsBranch,
	})
	if err := os.WriteFile(credsPath, expiredCreds, 0600); err != nil {
		t.Fatal(err)
	}

	res, err := a.Handle(context.Background(), "account.status", json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("account.status failed: %v", err)
	}
	auth := res.(authResult)
	if !auth.Authenticated || auth.LatestVersion != "0.8.3" {
		t.Fatalf("expected token refresh to authenticate, got %+v", auth)
	}
	updatedSession, err := loadSession(credsPath)
	if err != nil || updatedSession == nil || updatedSession.AccessToken != "tok-refreshed" {
		t.Fatalf("expected refreshed token saved to disk, got %+v err=%v", updatedSession, err)
	}

	// Corrupt expected SHA-256 and ensure install rejects the archive
	backend.mu.Lock()
	backend.shaOverride = strings.Repeat("0", 64)
	backend.mu.Unlock()

	_, err = call(t, a, "provision.install", approved(sdk.ServerContext{
		TypeID:    ID,
		Directory: filepath.Join(t.TempDir(), "bad-sha"),
		Version:   "0.8.3",
	}))
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected checksum mismatch error, got %v", err)
	}
}

func TestImportRestoreAndTunnelDescribe(t *testing.T) {
	a := &Adapter{OS: osLinux, Arch: archAMD64}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "Server"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Server", serverJarName), []byte("jar"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, assetsZipName), []byte("assets"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, configJSONFile), []byte(`{"Version":4,"ServerName":"Imported Hytale","MaxPlayers":42,"RequireJoinPermission":true,"DefaultModsEnabled":false,"LocalCompressionEnabled":true,"Defaults":{"World":"oasis","GameMode":"Creative","HardcoreMode":"PerPlayer"},"Modules":{"PathPlugin":{}}}`), 0600); err != nil {
		t.Fatal(err)
	}

	res, err := call(t, a, "provision.import", sdk.ServerContext{TypeID: ID, Directory: dir, Version: "0.8.3"})
	if err != nil {
		t.Fatalf("import failed: %v", err)
	}
	imported := res.(sdk.ProvisionResult).Configuration
	if imported["ServerName"] != "Imported Hytale" || imported["MaxPlayers"] != 42 || imported["DefaultWorld"] != "oasis" || imported["GameMode"] != "Creative" || imported["HardcoreMode"] != "PerPlayer" || imported["RequireJoinPermission"] != true || imported["DefaultModsEnabled"] != false {
		t.Fatalf("unexpected imported config: %#v", imported)
	}
	if _, hasCompression := imported["LocalCompressionEnabled"]; hasCompression {
		t.Fatalf("deprecated LocalCompressionEnabled should not be retained in schema config: %#v", imported)
	}

	// Legacy LocalCompressionEnabled in stored configuration is ignored cleanly and removed from config.json.
	if _, err := call(t, a, "configuration.apply", sdk.ServerContext{
		TypeID:        ID,
		Directory:     dir,
		Configuration: map[string]any{"ServerName": "Updated Hytale", "LocalCompressionEnabled": true, "HardcoreMode": "Global", "RequireJoinPermission": true, "DefaultModsEnabled": false},
	}); err != nil {
		t.Fatalf("configuration.apply failed: %v", err)
	}
	appliedBytes, err := os.ReadFile(filepath.Join(dir, configJSONFile))
	if err != nil {
		t.Fatal(err)
	}
	var appliedDoc map[string]any
	if err := json.Unmarshal(appliedBytes, &appliedDoc); err != nil {
		t.Fatal(err)
	}
	if _, hasCompression := appliedDoc["LocalCompressionEnabled"]; hasCompression {
		t.Fatalf("expected LocalCompressionEnabled to be removed from config.json: %#v", appliedDoc)
	}
	if appliedDoc["RequireJoinPermission"] != true || appliedDoc["DefaultModsEnabled"] != false {
		t.Fatalf("unexpected top-level flags in config.json: %#v", appliedDoc)
	}
	if appliedDoc["Defaults"].(map[string]any)["HardcoreMode"] != "Global" {
		t.Fatalf("expected HardcoreMode=Global in Defaults: %#v", appliedDoc["Defaults"])
	}
	if _, hasModules := appliedDoc["Modules"]; !hasModules {
		t.Fatalf("expected existing Modules section to be preserved: %#v", appliedDoc)
	}

	restoreCtx := sdk.RestoreContext{
		ServerContext: sdk.ServerContext{
			TypeID:        ID,
			Directory:     dir,
			Status:        "STOPPED",
			Version:       "0.8.3",
			Port:          5520,
			Configuration: map[string]any{"ServerName": "Restored", "port": 5520},
		},
		TargetConfiguration: map[string]any{"port": 5599},
	}
	rawRestore, _ := json.Marshal(restoreCtx)
	restoreRes, err := a.Handle(context.Background(), "restore.prepare", rawRestore)
	if err != nil {
		t.Fatalf("restore.prepare failed: %v", err)
	}
	if restoreRes.(sdk.ProvisionResult).Configuration["port"] != 5599 {
		t.Fatalf("expected target port preserved: %#v", restoreRes)
	}

	descRes, err := call(t, a, sdk.MethodTunnelDescribe, sdk.ServerContext{TypeID: ID, Port: 5525})
	if err != nil {
		t.Fatal(err)
	}
	desc := descRes.(sdk.TunnelDescriptor)
	if !desc.Supported || desc.Protocol != "udp" || desc.LocalPort != 5525 || desc.ProviderHints["playit.tunnelType"] != "hytale" {
		t.Fatalf("unexpected tunnel descriptor: %#v", desc)
	}
}

func TestArchiveSecurityAndValidation(t *testing.T) {
	badZip := filepath.Join(t.TempDir(), "bad.zip")
	if err := os.WriteFile(badZip, archiveFixture(t, map[string]string{"../escape": "x"}), 0644); err != nil {
		t.Fatal(err)
	}
	if err := extractHytaleArchive(context.Background(), badZip, t.TempDir(), func(float64, string) {}); err == nil {
		t.Fatal("expected ZipSlip error")
	}

	a := &Adapter{OS: osLinux, Arch: archAMD64}
	for _, tc := range []struct {
		name string
		cfg  map[string]any
	}{
		{name: "bad world", cfg: map[string]any{"DefaultWorld": "../evil"}},
		{name: "override -jar", cfg: map[string]any{"customArgs": "-jar evil.jar"}},
		{name: "override -jar=", cfg: map[string]any{"customArgs": "-jar=evil.jar"}},
		{name: "override --assets", cfg: map[string]any{"customArgs": "--assets /tmp/a"}},
		{name: "override --assets=", cfg: map[string]any{"customArgs": "--assets=/tmp/a"}},
		{name: "override --bind", cfg: map[string]any{"customArgs": "--bind 0.0.0.0:9999"}},
		{name: "override --bind=", cfg: map[string]any{"customArgs": "--bind=0.0.0.0:9999"}},
		{name: "override -b", cfg: map[string]any{"customArgs": "-b 0.0.0.0:9999"}},
		{name: "override -b=", cfg: map[string]any{"customArgs": "-b=0.0.0.0:9999"}},
		{name: "override -b concatenated", cfg: map[string]any{"customArgs": "-b0.0.0.0:9999"}},
		{name: "bad patchline", cfg: map[string]any{"patchline": "nightly"}},
		{name: "bad hardcoreMode", cfg: map[string]any{"HardcoreMode": "Extreme"}},
		{name: "low ram", cfg: map[string]any{"ram": 128}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := call(t, a, "configuration.validate", sdk.ServerContext{TypeID: ID, Configuration: tc.cfg}); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestJSONRPCHandshakeAndReconcile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("pipe test runs on POSIX")
	}
	clientRead, serverWrite := io.Pipe()
	serverRead, clientWrite := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	a := &Adapter{OS: osLinux, Arch: archAMD64}
	done := make(chan error, 1)
	go func() {
		done <- sdk.Serve(ctx, serverRead, serverWrite, a.Handle)
	}()

	client := sdk.NewClient(clientRead, clientWrite)
	defer client.Close()

	var manifest sdk.Manifest
	if err := client.Call(ctx, "handshake", map[string]int{"protocolMajor": 1}, &manifest); err != nil {
		t.Fatalf("handshake failed: %v", err)
	}
	if manifest.ID != ID || len(manifest.Types) != 1 || len(manifest.UI) != 2 {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}
	if !manifest.Types[0].Capabilities.Addons {
		t.Fatalf("expected Hytale manifest to advertise Addons capability")
	}
	if manifest.PluginConfiguration == nil || !manifest.PluginConfiguration.Properties["curseforgeKey"].Secret {
		t.Fatalf("expected secret curseforgeKey in PluginConfiguration: %#v", manifest.PluginConfiguration)
	}
	if err := client.Call(ctx, "reconcile", []sdk.ServerContext{}, nil); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	_ = clientWrite.Close()
	if err := <-done; err != nil {
		t.Fatalf("serve failed: %v", err)
	}
}

func TestConfigNullFieldsClearedPasswordAndBackupMods(t *testing.T) {
	a := &Adapter{OS: osLinux, Arch: archAMD64}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "Server"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Server", serverJarName), []byte("jar"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, assetsZipName), []byte("assets"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, configJSONFile), []byte(`{"ServerName":"NullTest","MOTD":null,"Password":null}`), 0600); err != nil {
		t.Fatal(err)
	}

	res, err := call(t, a, "provision.import", sdk.ServerContext{TypeID: ID, Directory: dir, Version: "0.8.3"})
	if err != nil {
		t.Fatalf("import with null fields failed: %v", err)
	}
	imported := res.(sdk.ProvisionResult).Configuration
	if imported["ServerName"] != "NullTest" || imported["MOTD"] != "" {
		t.Fatalf("unexpected imported config: %#v", imported)
	}

	if _, err := call(t, a, "configuration.apply", sdk.ServerContext{
		TypeID:        ID,
		Directory:     dir,
		Configuration: map[string]any{"ServerName": "WithPW", "Password": "secret"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := call(t, a, "configuration.apply", sdk.ServerContext{
		TypeID:        ID,
		Directory:     dir,
		Configuration: map[string]any{"ServerName": "ClearedPW"},
	}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, configJSONFile))
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["Password"] != "" {
		t.Fatalf("expected cleared Password to be empty in config.json, got %#v", doc["Password"])
	}

	policyRes, err := call(t, a, "backup.policy", sdk.ServerContext{TypeID: ID})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(policyRes.(sdk.BackupPolicy).Includes, "mods") {
		t.Fatalf("expected backup.policy to include mods: %#v", policyRes)
	}
}

func TestStaleCredentialsAutoRecoverToFreshDeviceCode(t *testing.T) {
	gameZip := archiveFixture(t, map[string]string{
		"Server/HytaleServer.jar": "jar",
		"Assets.zip":              "assets",
	})
	a, backend, _ := fixtureAdapter(t, gameZip, "0.8.3")
	backend.validAccessToken = "fresh-only"

	credsPath := filepath.Join(a.StateDir, credentialsFileName)
	stale, _ := json.Marshal(sessionFile{
		AccessToken:  "stale-access",
		RefreshToken: "",
		ExpiresAt:    time.Now().Add(time.Hour).Unix(),
		Branch:       credentialsBranch,
	})
	if err := os.WriteFile(credsPath, stale, 0600); err != nil {
		t.Fatal(err)
	}

	res, err := a.Handle(context.Background(), "create.options", json.RawMessage(`{"typeId":"hytale","params":{"patchline":"release"}}`))
	if err != nil {
		t.Fatalf("create.options failed on stale creds: %v", err)
	}
	auth := res.(authResult)
	if auth.Authenticated || !auth.AuthPending || auth.UserCode != "TEST-CODE" {
		t.Fatalf("expected automatic stale-credential recovery to fresh device auth, got %+v", auth)
	}
	if fileExists(credsPath) {
		t.Fatalf("expected stale credentials %s to be deleted", credsPath)
	}
}

func TestCreateOptionsWithVersionDoesNotSpawnPendingAuthWhenUnauthenticated(t *testing.T) {
	gameZip := archiveFixture(t, map[string]string{
		"Server/HytaleServer.jar": "jar",
		"Assets.zip":              "assets",
	})
	a, backend, _ := fixtureAdapter(t, gameZip, "0.8.3")

	for _, payload := range []string{
		`{"typeId":"hytale","params":{"patchline":"release","version":"0.8.3"}}`,
		`{"typeId":"hytale","params":{"patchline":"release","version":"0.8.3","resetAuth":true}}`,
	} {
		res, err := a.Handle(context.Background(), "create.options", json.RawMessage(payload))
		if err != nil {
			t.Fatalf("create.options with version failed: %v", err)
		}
		auth := res.(authResult)
		if auth.Authenticated || auth.AuthPending || auth.VerificationURL != "" || auth.UserCode != "" {
			t.Fatalf("expected non-pending unauthenticated response for %s, got %+v", payload, auth)
		}
		a.authMu.Lock()
		pendingCount := len(a.authSessions)
		a.authMu.Unlock()
		if pendingCount != 0 {
			t.Fatalf("expected 0 pending auth sessions for %s, got %d", payload, pendingCount)
		}
	}
	if backend.requests != 0 {
		t.Fatalf("expected 0 network requests when checking create.options with version while unauthenticated, got %d", backend.requests)
	}
}

func TestCreateOptionsWithVersionDoesNotSpawnPendingAuthOnExpiredCredentials(t *testing.T) {
	gameZip := archiveFixture(t, map[string]string{
		"Server/HytaleServer.jar": "jar",
		"Assets.zip":              "assets",
	})
	a, backend, _ := fixtureAdapter(t, gameZip, "0.8.3")
	backend.validAccessToken = "something-else"

	credsPath := filepath.Join(a.StateDir, credentialsFileName)
	stale, _ := json.Marshal(sessionFile{
		AccessToken:  "expired",
		RefreshToken: "",
		ExpiresAt:    time.Now().Add(time.Hour).Unix(),
		Branch:       credentialsBranch,
	})
	if err := os.WriteFile(credsPath, stale, 0600); err != nil {
		t.Fatal(err)
	}

	res, err := a.Handle(context.Background(), "create.options", json.RawMessage(`{"typeId":"hytale","params":{"patchline":"release","version":"0.8.3"}}`))
	if err != nil {
		t.Fatalf("create.options failed: %v", err)
	}
	auth := res.(authResult)
	if auth.Authenticated || auth.AuthPending || auth.VerificationURL != "" || auth.UserCode != "" {
		t.Fatalf("expected non-pending expired auth response, got %+v", auth)
	}
	if fileExists(credsPath) {
		t.Fatalf("expected stale credentials file %s to be removed", credsPath)
	}
	a.authMu.Lock()
	pendingCount := len(a.authSessions)
	a.authMu.Unlock()
	if pendingCount != 0 {
		t.Fatalf("expected 0 pending auth sessions, got %d", pendingCount)
	}
}

func TestPatchlinesListAndInstallOlderVersion(t *testing.T) {
	v8Zip := archiveFixture(t, map[string]string{
		"Server/HytaleServer.jar": "jar-0.8.3",
		"Assets.zip":              "assets-0.8.3",
	})
	v7Zip := archiveFixture(t, map[string]string{
		"Server/HytaleServer.jar": "jar-0.7.7",
		"Assets.zip":              "assets-0.7.7",
	})
	v6Zip := archiveFixture(t, map[string]string{
		"Server/HytaleServer.jar": "jar-0.6.9",
		"Assets.zip":              "assets-0.6.9",
	})
	vPreZip := archiveFixture(t, map[string]string{
		"Server/HytaleServer.jar": "jar-0.9.0-pre.2",
		"Assets.zip":              "assets-pre",
	})

	zipsByPatchline := map[string]struct {
		ver  string
		data []byte
	}{
		"release":     {ver: "0.8.3", data: v8Zip},
		"v0.7":        {ver: "0.7.7", data: v7Zip},
		"v0.6":        {ver: "0.6.9", data: v6Zip},
		"pre-release": {ver: "0.9.0-pre.2", data: vPreZip},
	}

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/my-account/get-patchlines":
			if r.Header.Get("Authorization") != "Bearer tok-ok" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"patchlines": []map[string]any{
					{"name": "release"},
					{"name": "pre-release"},
					{"name": "v0.6"},
					{"name": "v0.7"},
					{"name": "v0.3", "expiresAt": time.Now().Add(-time.Hour).UnixMilli()},
				},
			})
		case strings.HasPrefix(r.URL.Path, "/game-assets/version/") && strings.HasSuffix(r.URL.Path, ".json"):
			if r.Header.Get("Authorization") != "Bearer tok-ok" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			pl := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/game-assets/version/"), ".json")
			if _, ok := zipsByPatchline[pl]; !ok {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{
				"url": srv.URL + "/signed/manifest/" + pl,
			})
		case strings.HasPrefix(r.URL.Path, "/signed/manifest/"):
			if r.Header.Get("Authorization") != "" {
				http.Error(w, "R2 rejects Authorization", http.StatusBadRequest)
				return
			}
			pl := strings.TrimPrefix(r.URL.Path, "/signed/manifest/")
			entry, ok := zipsByPatchline[pl]
			if !ok {
				http.NotFound(w, r)
				return
			}
			sum := sha256.Sum256(entry.data)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"version":      entry.ver,
				"download_url": "builds/" + pl + ".zip",
				"sha256":       hex.EncodeToString(sum[:]),
			})
		case strings.HasPrefix(r.URL.Path, "/game-assets/builds/"):
			if r.Header.Get("Authorization") != "Bearer tok-ok" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			pl := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/game-assets/builds/"), ".zip")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"url": srv.URL + "/signed/archive/" + pl,
			})
		case strings.HasPrefix(r.URL.Path, "/signed/archive/"):
			if r.Header.Get("Authorization") != "" {
				http.Error(w, "R2 rejects Authorization", http.StatusBadRequest)
				return
			}
			pl := strings.TrimPrefix(r.URL.Path, "/signed/archive/")
			entry, ok := zipsByPatchline[pl]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(entry.data)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	stateDir := t.TempDir()
	creds, _ := json.Marshal(sessionFile{
		AccessToken:  "tok-ok",
		RefreshToken: "ref-ok",
		ExpiresAt:    time.Now().Add(time.Hour).Unix(),
		Branch:       credentialsBranch,
	})
	if err := os.WriteFile(filepath.Join(stateDir, credentialsFileName), creds, 0600); err != nil {
		t.Fatal(err)
	}
	javaBin := filepath.Join(t.TempDir(), "java")
	if err := os.WriteFile(javaBin, []byte("#!/bin/sh\necho 'openjdk version \"25.0.1\"' >&2\n"), 0700); err != nil {
		t.Fatal(err)
	}

	a := &Adapter{
		Client:             srv.Client(),
		OAuthBaseURL:       srv.URL,
		AccountDataBaseURL: srv.URL,
		StateDir:           stateDir,
		JavaBinary:         javaBin,
		OS:                 osLinux,
		Arch:               archAMD64,
		AllowTestHTTP:      true,
		Lifetime:           context.Background(),
	}

	relRes, err := a.Handle(context.Background(), "create.options", json.RawMessage(`{"typeId":"hytale","params":{"patchline":"release"}}`))
	if err != nil {
		t.Fatalf("create.options release failed: %v", err)
	}
	relAuth := relRes.(authResult)
	wantVersions := []string{"0.8.3", "0.7.7", "0.6.9"}
	if !relAuth.Authenticated || !slices.Equal(relAuth.Versions, wantVersions) {
		t.Fatalf("expected versions %v, got %+v", wantVersions, relAuth)
	}

	preRes, err := a.Handle(context.Background(), "create.options", json.RawMessage(`{"typeId":"hytale","params":{"patchline":"pre-release"}}`))
	if err != nil {
		t.Fatalf("create.options pre-release failed: %v", err)
	}
	preAuth := preRes.(authResult)
	if !preAuth.Authenticated || !slices.Equal(preAuth.Versions, []string{"0.9.0-pre.2"}) {
		t.Fatalf("expected pre-release version [0.9.0-pre.2], got %+v", preAuth)
	}

	// Install older version 0.6.9 and confirm v0.6 payload was extracted
	dir := filepath.Join(t.TempDir(), "hytale-069")
	provRes, err := call(t, a, "provision.install", approved(sdk.ServerContext{
		TypeID:    ID,
		Directory: dir,
		Version:   "0.6.9",
	}))
	if err != nil {
		t.Fatalf("provision.install 0.6.9 failed: %v", err)
	}
	if provRes.(sdk.ProvisionResult).Version != "0.6.9" {
		t.Fatalf("expected installed version 0.6.9, got %#v", provRes)
	}
	jarBytes, _ := os.ReadFile(filepath.Join(dir, "Server", serverJarName))
	if string(jarBytes) != "jar-0.6.9" {
		t.Fatalf("expected 0.6.9 jar, got %q", jarBytes)
	}
}

func TestAdapterAddonsRPCDispatch(t *testing.T) {
	var cf *httptest.Server
	cf = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") != "cf-secret" {
			http.Error(w, "unauthorized", http.StatusForbidden)
			return
		}
		switch {
		case r.URL.Path == "/categories" && r.URL.Query().Get("classesOnly") == "true":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"id": 910, "name": "Mods", "slug": "mods", "isClass": true}}})
		case r.URL.Path == "/games/70216/versions":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"type": 1, "versions": []string{"Early Access"}}}})
		case r.URL.Path == "/mods/search":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{
					"id":   55,
					"name": "Example Mod",
					"slug": "example-mod",
					"latestFiles": []map[string]any{{
						"id":          777,
						"modId":       55,
						"displayName": "1.0",
						"fileName":    "example-mod.jar",
						"releaseType": 1,
						"fileDate":    "2026-12-10T00:00:00Z",
						"downloadUrl": cf.URL + "/dl/example-mod.jar",
					}},
				}},
				"pagination": map[string]any{"index": 0, "resultCount": 1, "totalCount": 1},
			})
		case r.URL.Path == "/mods/55/files":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{
					"id":          777,
					"modId":       55,
					"displayName": "1.0",
					"fileName":    "example-mod.jar",
					"releaseType": 1,
					"fileDate":    "2026-12-10T00:00:00Z",
					"downloadUrl": cf.URL + "/dl/example-mod.jar",
				}},
				"pagination": map[string]any{"index": 0, "resultCount": 1, "totalCount": 1},
			})
		case r.URL.Path == "/dl/example-mod.jar":
			_, _ = w.Write([]byte("mod-bytes"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer cf.Close()

	a := &Adapter{
		Client:            cf.Client(),
		CurseForgeBaseURL: cf.URL,
		OS:                osLinux,
		Arch:              archAMD64,
		AllowTestHTTP:     true,
	}
	dir := t.TempDir()

	// Missing API key in PluginConfiguration must reject search
	noKeyPayload, _ := json.Marshal(map[string]any{
		"serverId":  "srv-hytale",
		"typeId":    ID,
		"directory": dir,
		"status":    "STOPPED",
		"source":    "curseforge",
	})
	if _, err := a.Handle(context.Background(), "addons.search", noKeyPayload); err == nil || !strings.Contains(strings.ToLower(err.Error()), "curseforge api key is not configured") {
		t.Fatalf("expected missing key error, got %v", err)
	}

	searchPayload, _ := json.Marshal(map[string]any{
		"serverId":            "srv-hytale",
		"typeId":              ID,
		"directory":           dir,
		"status":              "STOPPED",
		"version":             "2026.12.10-b1",
		"pluginConfiguration": map[string]any{"curseforgeKey": "cf-secret"},
		"source":              "curseforge",
		"query":               "example",
	})
	searchRes, err := a.Handle(context.Background(), "addons.search", searchPayload)
	if err != nil {
		t.Fatalf("addons.search failed: %v", err)
	}
	encodedSearch, _ := json.Marshal(searchRes)
	if !strings.Contains(string(encodedSearch), `"projectId":"55"`) {
		t.Fatalf("unexpected search output: %s", encodedSearch)
	}

	installPayload, _ := json.Marshal(map[string]any{
		"serverId":            "srv-hytale",
		"typeId":              ID,
		"directory":           dir,
		"status":              "STOPPED",
		"pluginConfiguration": map[string]any{"curseforgeKey": "cf-secret"},
		"request":             map[string]any{"source": "curseforge", "projectId": "55", "fileId": 777},
	})
	if _, err := a.Handle(context.Background(), "addons.install", installPayload); err != nil {
		t.Fatalf("addons.install failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "mods", "example-mod.jar")); err != nil {
		t.Fatalf("expected installed mod: %v", err)
	}
}
