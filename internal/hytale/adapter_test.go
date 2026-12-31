package hytale

import (
	"archive/zip"
	"bytes"
	"context"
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

func writeFakeDownloaderZip(t *testing.T, gameZipBytes []byte, version string) []byte {
	t.Helper()
	gameZipPath := filepath.Join(t.TempDir(), "payload.zip")
	if err := os.WriteFile(gameZipPath, gameZipBytes, 0644); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
set -eu
creds=""
print_ver=0
dl_path=""
while [ $# -gt 0 ]; do
  case "$1" in
    -credentials-path) creds="$2"; shift 2 ;;
    -patchline) shift 2 ;;
    -print-version) print_ver=1; shift ;;
    -download-path) dl_path="$2"; shift 2 ;;
    -skip-update-check) shift ;;
    *) shift ;;
  esac
done
if [ ! -f "$creds" ]; then
  echo "Please visit the following URL to authenticate:"
  echo "https://oauth.accounts.hytale.com/oauth2/device/verify?user_code=TEST-CODE"
  echo "Authorization code: TEST-CODE"
  # Wait briefly for test harness or exit with error if download requested
  if [ -n "$dl_path" ]; then
    exit 1
  fi
  sleep 0.2
  printf '{"access_token":"tok","refresh_token":"ref"}\n' > "$creds"
fi
if [ "$print_ver" = "1" ]; then
  echo "` + version + `"
  exit 0
fi
if [ -n "$dl_path" ]; then
  cp "` + gameZipPath + `" "$dl_path"
  exit 0
fi
`
	return archiveFixture(t, map[string]string{
		"hytale-downloader-linux-amd64":       script,
		"hytale-downloader-windows-amd64.exe": "win",
	})
}

func fixtureAdapter(t *testing.T, gameZipBytes []byte, version string) (*Adapter, *int) {
	t.Helper()
	dlZip := writeFakeDownloaderZip(t, gameZipBytes, version)
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.Path == "/hytale-downloader.zip" {
			_, _ = w.Write(dlZip)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)

	javaBin := filepath.Join(t.TempDir(), "java")
	if err := os.WriteFile(javaBin, []byte("#!/bin/sh\necho 'openjdk version \"25.0.1\"' >&2\n"), 0700); err != nil {
		t.Fatal(err)
	}

	return &Adapter{
		Client:        srv.Client(),
		DownloaderURL: srv.URL + "/hytale-downloader.zip",
		StateDir:      t.TempDir(),
		JavaBinary:    javaBin,
		OS:            osLinux,
		Arch:          archAMD64,
		AllowTestHTTP: true,
		Lifetime:      context.Background(),
	}, &requests
}

func TestManifestIsValid(t *testing.T) {
	if err := sdk.ValidateManifest(Manifest()); err != nil {
		t.Fatalf("manifest invalid: %v", err)
	}
}

func TestConsentAndHostCheckedBeforeNetwork(t *testing.T) {
	gameZip := archiveFixture(t, map[string]string{
		"Server/HytaleServer.jar": "jar",
		"Assets.zip":              "assets",
	})
	a, n := fixtureAdapter(t, gameZip, "2026.05.13-99ade04")
	if _, err := call(t, a, "provision.install", sdk.ServerContext{Directory: t.TempDir()}); err == nil || *n != 0 {
		t.Fatalf("expected consent error before network, err=%v requests=%d", err, *n)
	}

	a.Arch = "arm64"
	_, err := call(t, a, "provision.install", approved(sdk.ServerContext{Directory: t.TempDir()}))
	if err == nil || *n != 0 {
		t.Fatalf("expected host error before network, err=%v requests=%d", err, *n)
	}
	var rpcErr *sdk.RPCError
	if !errors.As(err, &rpcErr) || rpcErr.Code != sdk.RPCCodeUnsupportedHost {
		t.Fatalf("expected RPCCodeUnsupportedHost, got %#v", err)
	}
}

func TestOAuthDeviceAuthAndInstallUpdateExecutionPlan(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake downloader requires POSIX")
	}
	v1Zip := archiveFixture(t, map[string]string{
		"Server/HytaleServer.jar": "jar-v1",
		"Server/HytaleServer.aot": "aot-v1",
		"Assets.zip":              "assets-v1",
	})
	a, _ := fixtureAdapter(t, v1Zip, "2026.05.13-99ade04")

	// Initial create.options triggers device auth prompt
	res, err := a.Handle(context.Background(), "create.options", json.RawMessage(`{"typeId":"hytale","params":{"patchline":"release"}}`))
	if err != nil {
		t.Fatalf("create.options failed: %v", err)
	}
	authRes := res.(authResult)
	if authRes.Authenticated || !authRes.AuthPending || authRes.UserCode != "TEST-CODE" || !strings.Contains(authRes.VerificationURL, "TEST-CODE") {
		t.Fatalf("unexpected initial auth result: %+v", authRes)
	}

	// Poll until fake downloader finishes OAuth and saves credentials
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		res, err = a.Handle(context.Background(), "create.options", json.RawMessage(`{"typeId":"hytale","params":{"patchline":"release"}}`))
		if err != nil {
			t.Fatal(err)
		}
		authRes = res.(authResult)
		if authRes.Authenticated {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !authRes.Authenticated || len(authRes.Versions) != 1 || authRes.Versions[0] != "2026.05.13-99ade04" {
		t.Fatalf("expected authenticated version after polling, got %+v", authRes)
	}

	// Install server
	dir := filepath.Join(t.TempDir(), "hytale-srv")
	provRes, err := call(t, a, "provision.install", approved(sdk.ServerContext{
		TypeID:    ID,
		Directory: dir,
		Version:   "2026.05.13-99ade04",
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
	if prov.Version != "2026.05.13-99ade04" {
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
	a2, _ := fixtureAdapter(t, v2Zip, "2026.06.01-abcdef1")
	a2.StateDir = a.StateDir // reuse credentials
	// Overwrite fake downloader script in shared StateDir so it serves v2Zip
	_ = os.Remove(filepath.Join(a.StateDir, "hytale-downloader-linux-amd64"))

	updRes, err := call(t, a2, "provision.update", approved(sdk.ServerContext{
		TypeID:        ID,
		Directory:     dir,
		Version:       "2026.06.01-abcdef1",
		Configuration: prov.Configuration,
	}))
	if err != nil {
		t.Fatalf("provision.update failed: %v", err)
	}
	if updRes.(sdk.ProvisionResult).Version != "2026.06.01-abcdef1" {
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
	if _, err := a2.Handle(context.Background(), "account.logout", json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	statusRes, err := a2.Handle(context.Background(), "account.status", json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if statusRes.(authResult).Authenticated {
		t.Fatal("expected unauthenticated after logout")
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
	if err := os.WriteFile(filepath.Join(dir, configJSONFile), []byte(`{"ServerName":"Imported Hytale","MaxPlayers":42,"Defaults":{"World":"oasis","GameMode":"Creative"}}`), 0600); err != nil {
		t.Fatal(err)
	}

	res, err := call(t, a, "provision.import", sdk.ServerContext{TypeID: ID, Directory: dir, Version: "2026.05.13-99ade04"})
	if err != nil {
		t.Fatalf("import failed: %v", err)
	}
	imported := res.(sdk.ProvisionResult).Configuration
	if imported["ServerName"] != "Imported Hytale" || imported["MaxPlayers"] != 42 || imported["DefaultWorld"] != "oasis" || imported["GameMode"] != "Creative" {
		t.Fatalf("unexpected imported config: %#v", imported)
	}

	restoreCtx := sdk.RestoreContext{
		ServerContext: sdk.ServerContext{
			TypeID:        ID,
			Directory:     dir,
			Status:        "STOPPED",
			Version:       "2026.05.13-99ade04",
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
		{name: "override --assets", cfg: map[string]any{"customArgs": "--assets /tmp/evil.zip"}},
		{name: "override --assets=", cfg: map[string]any{"customArgs": "--assets=/tmp/evil.zip"}},
		{name: "override --bind", cfg: map[string]any{"customArgs": "--bind 0.0.0.0:9999"}},
		{name: "override --bind=", cfg: map[string]any{"customArgs": "--bind=0.0.0.0:9999"}},
		{name: "override -b", cfg: map[string]any{"customArgs": "-b 0.0.0.0:9999"}},
		{name: "override -b=", cfg: map[string]any{"customArgs": "-b=0.0.0.0:9999"}},
		{name: "override -b concatenated", cfg: map[string]any{"customArgs": "-b0.0.0.0:9999"}},
		{name: "bad patchline", cfg: map[string]any{"patchline": "nightly"}},
		{name: "low ram", cfg: map[string]any{"ram": 128}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := call(t, a, "configuration.validate", sdk.ServerContext{TypeID: ID, Configuration: tc.cfg}); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
	if _, err := call(t, a, "configuration.validate", sdk.ServerContext{
		TypeID:        ID,
		Configuration: map[string]any{"customArgs": "-XX:+UseG1GC -XX:MaxGCPauseMillis=50"},
	}); err != nil {
		t.Fatalf("expected valid JVM customArgs to succeed, got %v", err)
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

	res, err := call(t, a, "provision.import", sdk.ServerContext{TypeID: ID, Directory: dir, Version: "2026.05.13-99ade04"})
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
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake downloader requires POSIX")
	}
	script := `#!/bin/sh
set -eu
creds=""
while [ $# -gt 0 ]; do
  case "$1" in
    -credentials-path) creds="$2"; shift 2 ;;
    -patchline) shift 2 ;;
    *) shift ;;
  esac
done
if [ -f "$creds" ]; then
  echo "HTTP 401 Unauthorized: refresh token expired" >&2
  exit 1
fi
echo "https://oauth.accounts.hytale.com/oauth2/device/verify?user_code=NEW-CODE"
echo "Authorization code: NEW-CODE"
sleep 0.2
printf '{"access_token":"fresh"}\n' > "$creds"
echo "2026.05.13-99ade04"
`
	dlZip := archiveFixture(t, map[string]string{
		"hytale-downloader-linux-amd64":       script,
		"hytale-downloader-windows-amd64.exe": "win",
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(dlZip)
	}))
	defer srv.Close()

	stateDir := t.TempDir()
	credsPath := filepath.Join(stateDir, credentialsFileName)
	if err := os.WriteFile(credsPath, []byte(`{"access_token":"stale"}`), 0600); err != nil {
		t.Fatal(err)
	}

	a := &Adapter{
		Client:        srv.Client(),
		DownloaderURL: srv.URL + "/hytale-downloader.zip",
		StateDir:      stateDir,
		OS:            osLinux,
		Arch:          archAMD64,
		AllowTestHTTP: true,
		Lifetime:      context.Background(),
	}
	res, err := a.Handle(context.Background(), "create.options", json.RawMessage(`{"typeId":"hytale","params":{"patchline":"release"}}`))
	if err != nil {
		t.Fatalf("create.options failed on stale creds: %v", err)
	}
	auth := res.(authResult)
	if auth.Authenticated || !auth.AuthPending || auth.UserCode != "NEW-CODE" {
		t.Fatalf("expected automatic stale-credential recovery to fresh device auth, got %+v", auth)
	}
}

func TestCreateOptionsWithVersionDoesNotSpawnPendingAuthWhenUnauthenticated(t *testing.T) {
	gameZip := archiveFixture(t, map[string]string{
		"Server/HytaleServer.jar": "jar",
		"Assets.zip":              "assets",
	})
	a, reqs := fixtureAdapter(t, gameZip, "2026.05.13-99ade04")

	for _, payload := range []string{
		`{"typeId":"hytale","params":{"patchline":"release","version":"2026.05.13-99ade04"}}`,
		`{"typeId":"hytale","params":{"patchline":"release","version":"2026.05.13-99ade04","resetAuth":true}}`,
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
	if *reqs != 0 {
		t.Fatalf("expected 0 network requests when checking create.options with version while unauthenticated, got %d", *reqs)
	}
}

func TestCreateOptionsWithVersionDoesNotSpawnPendingAuthOnExpiredCredentials(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake downloader requires POSIX")
	}
	cases := []struct {
		name   string
		script string
	}{
		{
			name: "exit-401",
			script: `#!/bin/sh
echo "HTTP 401 Unauthorized: refresh token expired" >&2
exit 1
`,
		},
		{
			name: "interactive-oauth-prompt-fallback",
			script: `#!/bin/sh
echo "Please visit the following URL to authenticate:"
echo "https://oauth.accounts.hytale.com/oauth2/device/verify?user_code=EXPIRED-PROMPT"
echo "Authorization code: EXPIRED-PROMPT"
sleep 10
exit 1
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dlZip := archiveFixture(t, map[string]string{
				"hytale-downloader-linux-amd64":       tc.script,
				"hytale-downloader-windows-amd64.exe": "win",
			})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write(dlZip)
			}))
			defer srv.Close()

			stateDir := t.TempDir()
			credsPath := filepath.Join(stateDir, credentialsFileName)
			if err := os.WriteFile(credsPath, []byte(`{"access_token":"expired"}`), 0600); err != nil {
				t.Fatal(err)
			}

			a := &Adapter{
				Client:        srv.Client(),
				DownloaderURL: srv.URL + "/hytale-downloader.zip",
				StateDir:      stateDir,
				OS:            osLinux,
				Arch:          archAMD64,
				AllowTestHTTP: true,
				Lifetime:      context.Background(),
			}

			start := time.Now()
			res, err := a.Handle(context.Background(), "create.options", json.RawMessage(`{"typeId":"hytale","params":{"patchline":"release","version":"2026.05.13-99ade04"}}`))
			if err != nil {
				t.Fatalf("create.options failed: %v", err)
			}
			if elapsed := time.Since(start); elapsed > 3*time.Second {
				t.Fatalf("create.options with version blocked too long (%v)", elapsed)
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
		})
	}
}
