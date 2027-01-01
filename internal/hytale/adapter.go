// Package hytale implements the official Hytale Dedicated Server plugin.
package hytale

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	sdk "github.com/andre-carbajal/naviserver-plugin-sdk"
	"github.com/andre-carbajal/plugin-hytale/internal/addons"
	"github.com/andre-carbajal/plugin-hytale/internal/iconassets"
	"github.com/andre-carbajal/plugin-hytale/internal/jvm"
)

var PluginVersion = "1.0.0"

const (
	ID = "hytale"

	defaultPatchline = "release"
	serverJarName    = "HytaleServer.jar"
	serverAOTName    = "HytaleServer.aot"
	assetsZipName    = "Assets.zip"
	configJSONFile   = "config.json"

	keyPort         = "port"
	keyPatchline    = "patchline"
	keyRAM          = "ram"
	keyCustomArgs   = "customArgs"
	keyServerName            = "ServerName"
	keyMOTD                  = "MOTD"
	keyPassword              = "Password"
	keyMaxPlayers            = "MaxPlayers"
	keyMaxView               = "MaxViewRadius"
	keyDefaultWorld          = "DefaultWorld"
	keyGameMode              = "GameMode"
	keyHardcoreMode          = "HardcoreMode"
	keyRequireJoinPermission = "RequireJoinPermission"
	keyDefaultModsEnabled    = "DefaultModsEnabled"
	keyCompression           = "LocalCompressionEnabled"
	keyUseAOTCache           = "useAOTCache"

	osLinux   = "linux"
	osDarwin  = "darwin"
	osWindows = "windows"
	archAMD64 = "amd64"
	archARM64 = "arm64"

	maxExpandedArtifactBytes int64 = 24 << 30
	errProviderSizeLimit           = "provider response exceeds size limit"
	errServerMissing               = "HytaleServer.jar or Assets.zip missing"
)

var (
	defaultClientOnce sync.Once
	defaultHTTPClient *http.Client

	manifestOnce   sync.Once
	cachedManifest sdk.Manifest

	defaultAdapterOnce sync.Once
	defaultAdapter     *Adapter
)

// Adapter implements the Hytale dedicated server lifecycle and OAuth2 downloader integration.
type Adapter struct {
	Client             *http.Client
	OAuthBaseURL       string
	AccountDataBaseURL string
	CurseForgeBaseURL  string
	StateDir           string
	JavaBinary         string
	OS, Arch           string
	AllowTestHTTP      bool
	Lifetime           context.Context

	tokenMu        sync.Mutex
	authMu         sync.Mutex
	authStyle      int
	authSessions   map[string]*authSession
	addonMu        sync.Mutex
	addonManagers  map[string]*addons.Manager
	addonUsage     map[string]uint64
	addonUsageSeq  uint64
}

func sharedHTTPClient() *http.Client {
	defaultClientOnce.Do(func() {
		transport := &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		}
		defaultHTTPClient = &http.Client{Transport: transport}
	})
	return defaultHTTPClient
}

func New() *Adapter {
	return &Adapter{
		Client:             sharedHTTPClient(),
		OAuthBaseURL:       DefaultOAuthBaseURL,
		AccountDataBaseURL: DefaultAccountDataBaseURL,
		OS:                 runtime.GOOS,
		Arch:               runtime.GOARCH,
		Lifetime:           context.Background(),
	}
}

func numPtr(v float64) *float64 { return &v }
func intPtr(v int) *int         { return &v }

func Manifest() sdk.Manifest {
	manifestOnce.Do(func() {
		cachedManifest = sdk.Manifest{
			SchemaVersion:   sdk.SchemaVersion,
			ID:              ID,
			Name:            "Hytale",
			Version:         PluginVersion,
			NaviServerRange: ">=0.0.0",
			ProtocolMajor:   sdk.ProtocolMajor,
			EntryPoint:      sdk.EntryPoint(ID),
			Icon:            "assets/" + iconassets.Hytale,
			PluginConfiguration: &sdk.Schema{
				Type: "object",
				Properties: map[string]sdk.Schema{
					"curseforgeKey": {
						Type:        "string",
						Title:       "CurseForge API key",
						Description: "Used to search, view, and install Hytale mods from CurseForge.",
						Secret:      true,
					},
				},
			},
			Operations: []sdk.OperationDescriptor{
				{Method: "create.options", Scope: "create", Permission: "admin"},
				{Method: "account.status", Scope: "global", Permission: "admin"},
				{Method: "account.login", Scope: "global", Permission: "admin"},
				{Method: "account.logout", Scope: "global", Permission: "admin"},
			},
			UI: []sdk.UIContribution{
				{
					ID:         "create-hytale",
					Title:      "Hytale",
					Scope:      "create",
					TypeID:     ID,
					Path:       "create.html",
					Operations: []string{"create.options"},
				},
				{
					ID:         "hytale-account",
					Title:      "Hytale Account",
					Scope:      "global",
					Path:       "account.html",
					Operations: []string{"account.status", "account.login", "account.logout"},
				},
			},
			Platforms: []sdk.Platform{
				{OS: osLinux, Arch: archAMD64},
				{OS: osLinux, Arch: archARM64},
				{OS: osDarwin, Arch: archAMD64},
				{OS: osDarwin, Arch: archARM64},
				{OS: osWindows, Arch: archAMD64},
				{OS: osWindows, Arch: archARM64},
			},
			Types: []sdk.ServerType{{
				ID:           ID,
				Name:         "Hytale",
				Capabilities: sdk.Capabilities{Console: true, Files: true, Backups: true, Addons: true, Tunnels: true},
				PortAllocations: []sdk.PortAllocation{
					{Name: "game", Protocol: "udp", ConfigKey: keyPort, Primary: true},
				},
				Configuration: sdk.Schema{
					Type: "object",
					Properties: map[string]sdk.Schema{
						keyPort: {Type: "integer", Default: 5520},
						keyPatchline: {
							Type:        "string",
							Title:       "Release Channel",
							Default:     defaultPatchline,
							Enum:        []any{"release", "pre-release"},
							EnumLabels:  map[string]string{"release": "Release", "pre-release": "Pre-release"},
							Description: "Hytale update channel used by hytale-downloader.",
						},
						keyServerName: {
							Type:        "string",
							Title:       "Server Name",
							Default:     "Hytale Server",
							MinLength:   intPtr(1),
							MaxLength:   intPtr(100),
							Description: "Display name shown in the server list.",
						},
						keyMOTD: {
							Type:        "string",
							Title:       "MOTD",
							Default:     "",
							MaxLength:   intPtr(256),
							Description: "Message of the day displayed to players.",
						},
						keyPassword: {
							Type:        "string",
							Title:       "Server Password",
							Secret:      true,
							MaxLength:   intPtr(128),
							Description: "Optional password required to join.",
						},
						keyDefaultWorld: {
							Type:        "string",
							Title:       "Default World",
							Default:     "default",
							MinLength:   intPtr(1),
							MaxLength:   intPtr(64),
							Description: "World directory name under universe/worlds/.",
						},
						keyGameMode: {
							Type:        "string",
							Title:       "Default Game Mode",
							Default:     "Adventure",
							Enum:        []any{"Adventure", "Creative"},
							Description: "Default game mode assigned to players.",
						},
						keyHardcoreMode: {
							Type:        "string",
							Title:       "Hardcore Mode",
							Default:     "None",
							Enum:        []any{"None", "PerPlayer", "Global"},
							EnumLabels:  map[string]string{"None": "None", "PerPlayer": "Per-Player", "Global": "Global"},
							Description: "Hardcore death/lives mode configured under Defaults.HardcoreMode.",
						},
						keyRequireJoinPermission: {
							Type:        "boolean",
							Title:       "Require Join Permission",
							Default:     false,
							Description: "Require players to hold an explicit join permission to connect.",
						},
						keyDefaultModsEnabled: {
							Type:        "boolean",
							Title:       "Default Mods Enabled",
							Default:     true,
							Description: "Automatically load default and installed mods on server startup.",
						},
						keyRAM: {
							Type:        "integer",
							Title:       "Memory (MiB)",
							Section:     "performance",
							Default:     4096,
							Minimum:     numPtr(1024),
							Maximum:     numPtr(65536),
							Description: "Maximum JVM heap memory allocated to HytaleServer.jar in MiB.",
						},
						keyMaxPlayers: {
							Type:        "integer",
							Title:       "Max Players",
							Section:     "performance",
							Default:     100,
							Minimum:     numPtr(1),
							Maximum:     numPtr(1000),
							Description: "Maximum concurrent players allowed.",
						},
						keyMaxView: {
							Type:        "integer",
							Title:       "Max View Radius",
							Section:     "performance",
							Default:     12,
							Minimum:     numPtr(2),
							Maximum:     numPtr(32),
							Description: "Maximum render distance in chunks.",
						},
						keyUseAOTCache: {
							Type:        "boolean",
							Title:       "Use AOT Cache",
							Section:     "performance",
							Default:     true,
							Description: "Pass -XX:AOTCache=HytaleServer.aot when the AOT cache file is present.",
						},
						keyCustomArgs: {
							Type:        "string",
							Title:       "Custom JVM Arguments",
							Section:     "performance",
							Default:     "",
							MaxLength:   intPtr(512),
							Description: "Additional JVM flags passed before -jar HytaleServer.jar.",
						},
					},
				},
			}},
		}
	})
	return cachedManifest
}

func requirements() []sdk.ConsentRequirement {
	return []sdk.ConsentRequirement{
		{ID: "hytale-eula", Title: "Hytale End-User License Agreement (EULA)", URL: "https://hytale.com/eula", Version: "current"},
		{ID: "hytale-server-policy", Title: "Hytale Server Operator Policies", URL: "https://hytale.com/server-operator-policies", Version: "current"},
	}
}

func accepted(c sdk.ServerContext) bool {
	return sdk.HasAllConsents(c.Consent, requirements())
}

func (a *Adapter) host() error {
	if a.Arch != archAMD64 && a.Arch != archARM64 {
		return &sdk.RPCError{Code: sdk.RPCCodeUnsupportedHost, Message: "Hytale dedicated server requires an amd64 or arm64 host"}
	}
	if a.OS != osLinux && a.OS != osDarwin && a.OS != osWindows {
		return &sdk.RPCError{Code: sdk.RPCCodeUnsupportedHost, Message: "Hytale dedicated server requires Linux, macOS, or Windows"}
	}
	return nil
}

func configuration(c sdk.ServerContext) (map[string]any, error) {
	props := Manifest().Types[0].Configuration.Properties
	out := make(map[string]any, len(props))
	for k, s := range props {
		if s.Default != nil {
			out[k] = s.Default
		}
	}
	for k, v := range c.Configuration {
		if k == keyCompression {
			// Removed in Hytale config.json v4; ignore legacy persisted values cleanly.
			continue
		}
		if _, ok := props[k]; !ok {
			return nil, fmt.Errorf("unsupported Hytale setting %s", k)
		}
		out[k] = v
	}
	if c.Port != 0 {
		if _, ok := c.Configuration[keyPort]; !ok {
			out[keyPort] = c.Port
		}
	}
	for k, s := range props {
		val, exists := out[k]
		if !exists {
			continue
		}
		validated, err := validateConfigField(k, s, val)
		if err != nil {
			return nil, err
		}
		out[k] = validated
	}
	if err := validateHytaleSettings(out); err != nil {
		return nil, err
	}
	return out, nil
}

func validateConfigField(key string, spec sdk.Schema, val any) (any, error) {
	switch spec.Type {
	case "integer":
		return validateIntegerField(key, spec, val)
	case "boolean":
		if _, ok := val.(bool); !ok {
			return nil, fmt.Errorf("%s must be boolean", key)
		}
		return val, nil
	case "string":
		if err := validateStringField(key, spec, val); err != nil {
			return nil, err
		}
		return val, nil
	default:
		return val, nil
	}
}

func validateIntegerField(key string, spec sdk.Schema, val any) (int, error) {
	n, ok := val.(int)
	if !ok {
		f, yes := val.(float64)
		if !yes || f != float64(int(f)) {
			return 0, fmt.Errorf("%s must be integer", key)
		}
		n = int(f)
	}
	if spec.Minimum != nil && float64(n) < *spec.Minimum {
		return 0, fmt.Errorf("invalid %s", key)
	}
	if spec.Maximum != nil && float64(n) > *spec.Maximum {
		return 0, fmt.Errorf("invalid %s", key)
	}
	if key == keyPort && (n < 1 || n > 65535) {
		return 0, fmt.Errorf("invalid %s", key)
	}
	return n, nil
}

func validateStringField(key string, spec sdk.Schema, val any) error {
	str, ok := val.(string)
	if !ok || strings.ContainsAny(str, "\r\n\x00") {
		return fmt.Errorf("invalid %s", key)
	}
	if spec.MinLength != nil && len(str) < *spec.MinLength {
		return fmt.Errorf("invalid %s", key)
	}
	if spec.MaxLength != nil && len(str) > *spec.MaxLength {
		return fmt.Errorf("invalid %s", key)
	}
	if len(spec.Enum) > 0 && !slices.Contains(spec.Enum, any(str)) {
		return fmt.Errorf("invalid %s", key)
	}
	return nil
}

func validateHytaleSettings(out map[string]any) error {
	world, _ := out[keyDefaultWorld].(string)
	trimmed := strings.TrimSpace(world)
	if trimmed == "" || trimmed == "." || trimmed == ".." || strings.ContainsAny(trimmed, "/\\\x00") {
		return errors.New("DefaultWorld must be a single valid directory name")
	}
	out[keyDefaultWorld] = trimmed

	customArgs, _ := out[keyCustomArgs].(string)
	for _, token := range strings.Fields(customArgs) {
		flag, _, _ := strings.Cut(token, "=")
		if flag == "-jar" || flag == "--assets" || flag == "--bind" || flag == "-b" || strings.HasPrefix(token, "-b") {
			return fmt.Errorf("customArgs cannot override %s", flag)
		}
	}
	return nil
}

func Handle(ctx context.Context, m string, p json.RawMessage) (any, error) {
	defaultAdapterOnce.Do(func() {
		defaultAdapter = New()
	})
	return defaultAdapter.Handle(ctx, m, p)
}

func (a *Adapter) Handle(ctx context.Context, m string, p json.RawMessage) (any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	switch m {
	case "create.options":
		return a.handleCreateOptions(ctx, p)
	case "account.status":
		return a.checkOrStartAuth(ctx, defaultPatchline, false, false)
	case "account.login":
		return a.checkOrStartAuth(ctx, defaultPatchline, true, false)
	case "account.logout":
		return a.logoutAuth()
	}
	if res, handled, err := handleStatelessMethod(m, p); handled {
		return res, err
	}
	var c sdk.ServerContext
	if err := json.Unmarshal(p, &c); err != nil {
		return nil, err
	}
	if c.TypeID != "" && c.TypeID != ID {
		return nil, fmt.Errorf("unsupported Hytale server type %q", c.TypeID)
	}
	if strings.HasPrefix(m, "addons.") {
		return a.handleAddons(ctx, m, c, p)
	}
	conf, err := configuration(c)
	if err != nil {
		return nil, err
	}
	return a.handleServerMethod(ctx, m, c, conf)
}

func (a *Adapter) handleCreateOptions(ctx context.Context, p json.RawMessage) (any, error) {
	var request struct {
		TypeID string `json:"typeId"`
		Params struct {
			Patchline string `json:"patchline"`
			Version   string `json:"version"`
			ResetAuth bool   `json:"resetAuth"`
		} `json:"params"`
	}
	if err := json.Unmarshal(p, &request); err != nil {
		return nil, err
	}
	if request.TypeID != ID {
		return nil, errors.New("invalid creation type")
	}
	patchline := strings.TrimSpace(request.Params.Patchline)
	if patchline == "" {
		patchline = defaultPatchline
	}
	startIfMissing := strings.TrimSpace(request.Params.Version) == ""
	resetAuth := request.Params.ResetAuth && startIfMissing
	return a.checkOrStartAuth(ctx, patchline, startIfMissing, resetAuth)
}

func handleStatelessMethod(m string, p json.RawMessage) (any, bool, error) {
	switch m {
	case sdk.MethodTunnelDescribe:
		res, err := handleTunnelDescribe(p)
		return res, true, err
	case sdk.MethodTunnelSync:
		return sdk.TunnelSyncResult{Handled: false}, true, nil
	case "restore.prepare":
		var restore sdk.RestoreContext
		if err := json.Unmarshal(p, &restore); err != nil {
			return nil, true, err
		}
		res, err := prepareRestore(restore)
		return res, true, err
	case "handshake":
		return Manifest(), true, nil
	case "reconcile":
		return map[string]bool{"ack": true}, true, nil
	case "consent.requirements":
		return requirements(), true, nil
	case "metrics":
		return sdk.Metrics{}, true, nil
	default:
		return nil, false, nil
	}
}

func handleTunnelDescribe(p json.RawMessage) (sdk.TunnelDescriptor, error) {
	var c sdk.ServerContext
	if err := json.Unmarshal(p, &c); err != nil {
		return sdk.TunnelDescriptor{}, err
	}
	localPort := c.Port
	if localPort <= 0 {
		localPort = sdk.ConfigInt(c.Configuration, keyPort, 5520)
	}
	return sdk.TunnelDescriptor{
		Supported:     true,
		Protocol:      "udp",
		LocalPort:     localPort,
		ProviderHints: map[string]string{"playit.tunnelType": ID},
	}, nil
}

func (a *Adapter) handleServerMethod(ctx context.Context, m string, c sdk.ServerContext, conf map[string]any) (any, error) {
	switch m {
	case "configuration.validate":
		return conf, nil
	case "configuration.apply":
		if err := applyHytaleConfig(c.Directory, conf, true); err != nil {
			return nil, err
		}
		return conf, nil
	case "backup.policy":
		return sdk.BackupPolicy{Includes: []string{"universe", configJSONFile, "permissions.json", "bans.json", "whitelist.json", "mods"}}, nil
	case "execution.plan":
		return a.handleExecutionPlan(ctx, c, conf)
	case "provision.import":
		return a.handleImport(ctx, c)
	case "provision.install", "provision.update":
		if !accepted(c) {
			return nil, errors.New("Hytale EULA and server operator policies consent required before any download")
		}
		if err := a.host(); err != nil {
			return nil, err
		}
		version, err := a.install(ctx, c, m == "provision.update", conf)
		if err != nil {
			return nil, err
		}
		sdk.ReportServerProgress(ctx, c, 100, "Installation complete")
		return sdk.ProvisionResult{Version: version, Configuration: conf}, nil
	default:
		return nil, fmt.Errorf("unsupported method %q", m)
	}
}

const maxCachedAddonManagers = 128

func (a *Adapter) getAddonManager(c sdk.ServerContext, curseForgeKey string) *addons.Manager {
	srv := &addons.ServerContext{ID: c.ServerID, Version: c.Version, Status: c.Status}
	client := a.Client
	if strings.TrimSpace(c.ServerID) == "" {
		mgr := addons.NewManager(srv, c.Directory, curseForgeKey, client)
		mgr.CurseForgeBaseURL = a.CurseForgeBaseURL
		return mgr
	}

	a.addonMu.Lock()
	defer a.addonMu.Unlock()
	if a.addonManagers == nil {
		a.addonManagers = make(map[string]*addons.Manager)
		a.addonUsage = make(map[string]uint64)
	}
	a.addonUsageSeq++
	if mgr, ok := a.addonManagers[c.ServerID]; ok {
		mgr.UpdateAdapterContext(srv, c.Directory, curseForgeKey)
		if a.CurseForgeBaseURL != "" {
			mgr.CurseForgeBaseURL = a.CurseForgeBaseURL
		}
		a.addonUsage[c.ServerID] = a.addonUsageSeq
		return mgr
	}
	if len(a.addonManagers) >= maxCachedAddonManagers {
		var oldestKey string
		var oldestSeq uint64
		for id := range a.addonManagers {
			seq := a.addonUsage[id]
			if oldestKey == "" || seq < oldestSeq {
				oldestKey = id
				oldestSeq = seq
			}
		}
		if oldestKey != "" {
			delete(a.addonManagers, oldestKey)
			delete(a.addonUsage, oldestKey)
		}
	}
	mgr := addons.NewManager(srv, c.Directory, curseForgeKey, client)
	mgr.CurseForgeBaseURL = a.CurseForgeBaseURL
	a.addonManagers[c.ServerID] = mgr
	a.addonUsage[c.ServerID] = a.addonUsageSeq
	return mgr
}

func (a *Adapter) handleAddons(ctx context.Context, method string, c sdk.ServerContext, raw json.RawMessage) (any, error) {
	var p struct {
		Query               string          `json:"query"`
		Source              string          `json:"source"`
		Offset              int             `json:"offset"`
		Limit               int             `json:"limit"`
		GameVersion         string          `json:"gameVersion"`
		Categories          []string        `json:"categories"`
		ReleaseTypes        []string        `json:"releaseTypes"`
		AddonID             string          `json:"addonId"`
		Disabled            bool            `json:"disabled"`
		IncludeDependencies bool            `json:"includeDependencies"`
		Request             json.RawMessage `json:"request"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	curseForgeKey, _ := c.PluginConfiguration["curseforgeKey"].(string)
	mgr := a.getAddonManager(c, curseForgeKey)
	switch method {
	case "addons.list":
		return mgr.ListAddons(ctx, c.ServerID)
	case "addons.sync":
		return mgr.SyncAddons(ctx, c.ServerID)
	case "addons.categories":
		return mgr.ListAddonCategories(ctx, c.ServerID, p.Source)
	case "addons.search":
		return mgr.SearchAddonsWithOptions(ctx, c.ServerID, addons.SearchRequest{
			Query:        p.Query,
			Source:       p.Source,
			Offset:       p.Offset,
			Limit:        p.Limit,
			GameVersion:  p.GameVersion,
			Categories:   p.Categories,
			ReleaseTypes: p.ReleaseTypes,
		})
	case "addons.versions":
		var r addons.VersionsRequest
		if err := json.Unmarshal(p.Request, &r); err != nil {
			return nil, err
		}
		return mgr.ListAddonVersions(ctx, c.ServerID, r)
	case "addons.preview":
		var r addons.InstallPreviewRequest
		if err := json.Unmarshal(p.Request, &r); err != nil {
			return nil, err
		}
		return mgr.PreviewInstallAddon(ctx, c.ServerID, r)
	case "addons.install":
		var r addons.InstallRequest
		if err := json.Unmarshal(p.Request, &r); err != nil {
			return nil, err
		}
		return nil, mgr.InstallAddon(ctx, c.ServerID, r)
	case "addons.delete":
		return nil, mgr.DeleteAddon(c.ServerID, p.AddonID)
	case "addons.disable":
		return nil, mgr.SetAddonDisabled(c.ServerID, p.AddonID, p.Disabled)
	case "addons.update":
		return nil, mgr.UpdateAddon(ctx, c.ServerID, p.AddonID, p.IncludeDependencies)
	case "addons.update-all":
		return mgr.UpdateAllAddons(ctx, c.ServerID, p.IncludeDependencies)
	case "addons.update-server-version":
		return mgr.UpdateAddonsForServerVersion(ctx, c.ServerID, p.IncludeDependencies)
	default:
		return nil, fmt.Errorf("unsupported addon operation %q", method)
	}
}

func (a *Adapter) ensureJava25(ctx context.Context, c sdk.ServerContext) (string, error) {
	if strings.TrimSpace(a.JavaBinary) != "" {
		return a.JavaBinary, nil
	}
	if strings.TrimSpace(c.RuntimesPath) == "" {
		return "", errors.New("runtimesPath is required for Java 25")
	}
	return jvm.NewManager(c.RuntimesPath).EnsureJava(ctx, jvm.RequiredJavaVersion)
}

func findServerFiles(dir string) (jarPath, aotPath, assetsPath string, err error) {
	candidates := []string{
		filepath.Join(dir, "Server", serverJarName),
		filepath.Join(dir, serverJarName),
	}
	for _, p := range candidates {
		if fileExists(p) {
			jarPath = p
			aotCandidate := filepath.Join(filepath.Dir(p), serverAOTName)
			if fileExists(aotCandidate) {
				aotPath = aotCandidate
			}
			break
		}
	}
	assetsCandidate := filepath.Join(dir, assetsZipName)
	if fileExists(assetsCandidate) {
		assetsPath = assetsCandidate
	}
	if jarPath == "" || assetsPath == "" {
		return "", "", "", errors.New(errServerMissing)
	}
	return jarPath, aotPath, assetsPath, nil
}

func (a *Adapter) handleExecutionPlan(ctx context.Context, c sdk.ServerContext, conf map[string]any) (sdk.ExecutionPlan, error) {
	if err := a.host(); err != nil {
		return sdk.ExecutionPlan{}, err
	}
	jarPath, aotPath, assetsPath, err := findServerFiles(c.Directory)
	if err != nil {
		return sdk.ExecutionPlan{}, err
	}
	javaPath, err := a.ensureJava25(ctx, c)
	if err != nil {
		return sdk.ExecutionPlan{}, err
	}
	if err := applyHytaleConfig(c.Directory, conf, false); err != nil {
		return sdk.ExecutionPlan{}, err
	}

	ram := sdk.ConfigInt(conf, keyRAM, 4096)
	port := sdk.ConfigInt(conf, keyPort, 5520)
	useAOT := sdk.ConfigBool(conf, keyUseAOTCache, true)
	customArgs := strings.Fields(sdk.ConfigString(conf, keyCustomArgs, ""))

	args := []string{
		fmt.Sprintf("-Xms%dM", ram),
		fmt.Sprintf("-Xmx%dM", ram),
	}
	args = append(args, customArgs...)
	if useAOT && aotPath != "" {
		args = append(args, "-XX:AOTCache="+aotPath)
	}
	args = append(args,
		"-jar", jarPath,
		"--assets", assetsPath,
		"--bind", "0.0.0.0:"+strconv.Itoa(port),
	)

	return sdk.ExecutionPlan{
		Executable:   javaPath,
		Args:         args,
		Directory:    c.Directory,
		Endpoints:    []sdk.Endpoint{{Name: "game", Protocol: "udp", Port: port}},
		Stop:         sdk.StopPlan{Command: "stop", TimeoutSeconds: 30},
		ReadyPattern: `(?i)Hytale Server Booted|Server Booted`,
	}, nil
}

func (a *Adapter) handleImport(ctx context.Context, c sdk.ServerContext) (sdk.ProvisionResult, error) {
	sdk.ReportServerProgress(ctx, c, 10, "Validating existing Hytale installation")
	if err := a.host(); err != nil {
		return sdk.ProvisionResult{}, err
	}
	if _, _, _, err := findServerFiles(c.Directory); err != nil {
		return sdk.ProvisionResult{}, err
	}
	imported, err := readHytaleConfig(c.Directory, c.Configuration)
	if err != nil {
		return sdk.ProvisionResult{}, err
	}
	sdk.ReportServerProgress(ctx, c, 100, "Import complete")
	return sdk.ProvisionResult{Version: c.Version, Configuration: imported}, nil
}

func (a *Adapter) install(ctx context.Context, c sdk.ServerContext, update bool, conf map[string]any) (string, error) {
	progress := func(percent float64, message string) {
		if update {
			percent = 25 + percent*0.6
		}
		sdk.ReportServerProgress(ctx, c, percent, message)
	}
	patchline := sdk.ConfigString(conf, keyPatchline, defaultPatchline)
	progress(5, "Preparing Hytale downloader and Java 25")
	if _, err := a.ensureJava25(ctx, c); err != nil {
		return "", err
	}

	authRes, err := a.checkOrStartAuth(ctx, patchline, false, false)
	if err != nil {
		return "", err
	}
	if !authRes.Authenticated || len(authRes.Versions) == 0 {
		if authRes.Message != "" {
			return "", fmt.Errorf("Hytale account authentication required before installation: %s", authRes.Message)
		}
		return "", errors.New("Hytale account authentication required before installation")
	}
	targetVersion := authRes.Versions[0]
	if reqVer := strings.TrimSpace(c.Version); reqVer != "" && reqVer != "latest" {
		if !slices.Contains(authRes.Versions, reqVer) {
			return "", fmt.Errorf("requested Hytale version %q is unavailable (available on %s: %s)", c.Version, patchline, strings.Join(authRes.Versions, ", "))
		}
		targetVersion = reqVer
	}

	progress(20, "Downloading Hytale server package")
	parent := filepath.Dir(c.Directory)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return "", err
	}
	tmpZip, err := os.CreateTemp(parent, ".hytale-game-*.zip")
	if err != nil {
		return "", err
	}
	tmpZipPath := tmpZip.Name()
	_ = tmpZip.Close()
	defer os.Remove(tmpZipPath)

	if err := a.downloadGameArchive(ctx, patchline, targetVersion, tmpZipPath, func(ratio float64) {
		progress(20+35*ratio, "Downloading Hytale server package")
	}); err != nil {
		return "", err
	}

	stage, err := os.MkdirTemp(parent, ".hytale-stage-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(stage)

	progress(55, "Extracting Hytale server files")
	if err := extractHytaleArchive(ctx, tmpZipPath, stage, progress); err != nil {
		return "", err
	}
	if _, _, _, err := findServerFiles(stage); err != nil {
		return "", err
	}
	if err := a.publishInstall(ctx, c, parent, stage, update, conf, progress); err != nil {
		return "", err
	}
	return targetVersion, nil
}

func extractHytaleArchive(ctx context.Context, archivePath, stage string, progress func(float64, string)) error {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return err
	}
	defer zr.Close()

	cleanStage, err := filepath.Abs(stage)
	if err != nil {
		return err
	}

	var expanded int64
	step := max(1, len(zr.File)/20)
	for i, f := range zr.File {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := extractHytaleEntry(f, cleanStage, &expanded); err != nil {
			return err
		}
		if i%step == 0 || i == len(zr.File)-1 {
			progress(55+30*float64(i+1)/float64(len(zr.File)), "Extracting Hytale server files")
		}
	}
	return nil
}

func extractHytaleEntry(f *zip.File, cleanStage string, expanded *int64) error {
	if f.Mode()&os.ModeSymlink != 0 {
		return errors.New("unsafe symlink in Hytale archive")
	}
	name := filepath.FromSlash(f.Name)
	if strings.ContainsAny(f.Name, "\\:") || strings.HasPrefix(f.Name, "/") {
		return errors.New("unsafe Hytale archive entry")
	}
	for _, seg := range strings.Split(strings.TrimSuffix(f.Name, "/"), "/") {
		if seg == ".." {
			return errors.New("unsafe Hytale archive entry")
		}
	}
	clean := filepath.Clean(name)
	if clean == "." || clean == "" {
		return nil
	}
	target := filepath.Join(cleanStage, clean)
	rel, err := filepath.Rel(cleanStage, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return errors.New("unsafe Hytale archive entry")
	}
	remaining := maxExpandedArtifactBytes - *expanded
	if remaining < 0 || f.UncompressedSize64 > uint64(remaining) {
		return errors.New("Hytale archive exceeds expanded size limit")
	}
	if f.FileInfo().IsDir() {
		return os.MkdirAll(target, 0755)
	}
	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		return err
	}
	rc, err := f.Open()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0644)
	if err != nil {
		_ = rc.Close()
		return err
	}
	written, copyErr := io.Copy(out, io.LimitReader(rc, remaining+1))
	closeInErr := rc.Close()
	closeOutErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeInErr != nil {
		return closeInErr
	}
	if closeOutErr != nil {
		return closeOutErr
	}
	*expanded += written
	if *expanded > maxExpandedArtifactBytes {
		return errors.New("Hytale archive exceeds expanded size limit")
	}
	return nil
}

func (a *Adapter) publishInstall(ctx context.Context, c sdk.ServerContext, parent, stage string, update bool, conf map[string]any, progress func(float64, string)) error {
	if !update {
		entries, err := os.ReadDir(c.Directory)
		if err == nil && len(entries) > 0 {
			return errors.New("install directory must be empty; use import for existing data")
		}
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := applyHytaleConfig(stage, conf, false); err != nil {
			return err
		}
		progress(95, "Publishing installation")
		if err := os.Remove(c.Directory); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := os.Rename(stage, c.Directory); err != nil {
			return err
		}
		progress(100, "Installation complete")
		return nil
	}

	merged, err := os.MkdirTemp(parent, ".hytale-merged-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(merged)
	if err := copyTree(ctx, c.Directory, merged, false); err != nil {
		return err
	}
	if err := copyTree(ctx, stage, merged, true); err != nil {
		return err
	}
	progress(90, "Preparing replacement")
	if err := sdk.SwapDirectory(c.Directory, merged); err != nil {
		return err
	}
	progress(100, "Update complete")
	return nil
}

func copyTree(ctx context.Context, src, dst string, runtimeOnly bool) error {
	return sdk.CopyDir(ctx, src, dst, sdk.CopyDirOptions{
		Skip: func(rel string, _ os.DirEntry) bool {
			if !runtimeOnly {
				return false
			}
			first, _, _ := strings.Cut(rel, "/")
			return first == "universe" ||
				first == configJSONFile ||
				first == "permissions.json" ||
				first == "bans.json" ||
				first == "whitelist.json" ||
				first == "mods" ||
				first == "logs"
		},
		SymlinkErr:      errors.New("symlink in Hytale installation is not supported"),
		EnsureParentDir: true,
	})
}

func applyHytaleConfig(dir string, conf map[string]any, requireExisting bool) error {
	cfgPath := filepath.Join(dir, configJSONFile)
	doc := map[string]any{}
	if raw, err := os.ReadFile(cfgPath); err == nil {
		if len(strings.TrimSpace(string(raw))) > 0 {
			if err := json.Unmarshal(raw, &doc); err != nil {
				return fmt.Errorf("invalid %s: %w", configJSONFile, err)
			}
		}
	} else if requireExisting || !os.IsNotExist(err) {
		return err
	}

	doc[keyServerName] = sdk.ConfigString(conf, keyServerName, "Hytale Server")
	if motd, ok := conf[keyMOTD].(string); ok {
		doc[keyMOTD] = motd
	}
	if password, ok := conf[keyPassword].(string); ok {
		doc[keyPassword] = password
	} else {
		doc[keyPassword] = ""
	}
	doc[keyMaxPlayers] = sdk.ConfigInt(conf, keyMaxPlayers, 100)
	doc[keyMaxView] = sdk.ConfigInt(conf, keyMaxView, 12)
	doc[keyRequireJoinPermission] = sdk.ConfigBool(conf, keyRequireJoinPermission, false)
	doc[keyDefaultModsEnabled] = sdk.ConfigBool(conf, keyDefaultModsEnabled, true)
	delete(doc, keyCompression)

	defaults, _ := doc["Defaults"].(map[string]any)
	if defaults == nil {
		defaults = map[string]any{}
	}
	defaults["World"] = sdk.ConfigString(conf, keyDefaultWorld, "default")
	defaults["GameMode"] = sdk.ConfigString(conf, keyGameMode, "Adventure")
	defaults["HardcoreMode"] = sdk.ConfigString(conf, keyHardcoreMode, "None")
	doc["Defaults"] = defaults

	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	return writeAtomic(cfgPath, encoded, 0600)
}

func readHytaleConfig(dir string, baseConfig map[string]any) (map[string]any, error) {
	values := map[string]any{}
	for k, v := range baseConfig {
		values[k] = v
	}
	cfgPath := filepath.Join(dir, configJSONFile)
	if raw, err := os.ReadFile(cfgPath); err == nil && len(strings.TrimSpace(string(raw))) > 0 {
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("invalid %s: %w", configJSONFile, err)
		}
		for _, k := range []string{keyServerName, keyMOTD, keyPassword, keyMaxPlayers, keyMaxView, keyRequireJoinPermission, keyDefaultModsEnabled} {
			if v, ok := doc[k]; ok && v != nil {
				values[k] = v
			}
		}
		if defaults, ok := doc["Defaults"].(map[string]any); ok {
			if w, ok := defaults["World"].(string); ok && w != "" {
				values[keyDefaultWorld] = w
			}
			if gm, ok := defaults["GameMode"].(string); ok && gm != "" {
				values[keyGameMode] = gm
			}
			if hc, ok := defaults["HardcoreMode"].(string); ok && hc != "" {
				values[keyHardcoreMode] = hc
			}
		}
	} else if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return configuration(sdk.ServerContext{Configuration: values})
}

func writeAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (a *Adapter) allowedURL(u *url.URL, allowedHosts []string) bool {
	if a.AllowTestHTTP && isLoopbackHTTP(u.String()) {
		return u.User == nil
	}
	if u.Scheme != "https" || u.User != nil || (u.Port() != "" && u.Port() != "443") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return slices.Contains(allowedHosts, host)
}

func isLoopbackHTTP(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost" || u.Hostname() == "::1")
}

func prepareRestore(r sdk.RestoreContext) (sdk.ProvisionResult, error) {
	return sdk.PrepareRestore(r, func(r sdk.RestoreContext) (sdk.ProvisionResult, error) {
		archived, err := readHytaleConfig(r.Directory, r.Configuration)
		if err != nil {
			return sdk.ProvisionResult{}, err
		}
		target := r.TargetConfiguration
		if target == nil {
			target = r.Configuration
		}
		targetCtx := r.ServerContext
		targetCtx.Configuration = target
		network, err := configuration(targetCtx)
		if err != nil {
			return sdk.ProvisionResult{}, err
		}
		archived[keyPort] = network[keyPort]
		if _, err := configuration(sdk.ServerContext{Configuration: archived}); err != nil {
			return sdk.ProvisionResult{}, err
		}
		if err := applyHytaleConfig(r.Directory, archived, false); err != nil {
			return sdk.ProvisionResult{}, err
		}
		return sdk.ProvisionResult{Version: r.Version, Configuration: archived}, nil
	})
}
