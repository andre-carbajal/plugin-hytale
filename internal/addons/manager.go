package addons

import (
	"context"
	"crypto/sha1"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	statusStopped          = "STOPPED"
	errServerMustBeStopped = "server must be stopped to modify addons"
	errProjectIDRequired   = "projectId is required"
	errAddonIDRequired     = "addon id is required"
	modsDirName            = "mods"
)

type Manager struct {
	CurseForgeBaseURL string

	adapterMu            sync.RWMutex
	adapterServer        *ServerContext
	adapterRoot          string
	adapterCurseForgeKey string

	httpClient *http.Client
	userAgent  string

	addonCacheMu sync.Mutex
	addonCache   map[string]addonCacheEntry

	categoryCacheMu sync.Mutex
	categoryCache   map[string]categoryCacheEntry

	metaMu                sync.Mutex
	modsClassID           int
	modsClassFetched      bool
	modsClassExpiresAt    time.Time
	gameVersions          []string
	gameVersionsFetched   bool
	gameVersionsExpiresAt time.Time

	provenanceMu sync.Mutex
}

func NewManager(srv *ServerContext, root, curseForgeKey string, client *http.Client) *Manager {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	mgr := &Manager{
		httpClient:    client,
		userAgent:     "andre-carbajal/naviserver-hytale",
		addonCache:    make(map[string]addonCacheEntry),
		categoryCache: make(map[string]categoryCacheEntry),
	}
	mgr.UpdateAdapterContext(srv, root, curseForgeKey)
	return mgr
}

func (m *Manager) UpdateAdapterContext(srv *ServerContext, root, curseForgeKey string) {
	m.adapterMu.Lock()
	if srv != nil {
		copySrv := *srv
		m.adapterServer = &copySrv
	} else {
		m.adapterServer = nil
	}
	m.adapterRoot = root
	m.adapterCurseForgeKey = curseForgeKey
	m.adapterMu.Unlock()
}

func (m *Manager) resolveCurseForgeAPIKey() string {
	m.adapterMu.RLock()
	key := m.adapterCurseForgeKey
	m.adapterMu.RUnlock()
	return strings.TrimSpace(key)
}

func (m *Manager) resolveContext(serverID string, createDir bool) (ServerContext, string, string, error) {
	m.adapterMu.RLock()
	srv := m.adapterServer
	root := m.adapterRoot
	m.adapterMu.RUnlock()
	if srv == nil {
		return ServerContext{}, "", "", fmt.Errorf("server context not configured")
	}
	if serverID != srv.ID {
		return ServerContext{}, "", "", fmt.Errorf("server context mismatch")
	}
	addonDir := filepath.Join(root, modsDirName)
	if createDir {
		if err := os.MkdirAll(addonDir, 0755); err != nil {
			return ServerContext{}, "", "", fmt.Errorf("failed to create mods directory: %w", err)
		}
	}
	return *srv, root, addonDir, nil
}

func (m *Manager) ListAddons(ctx context.Context, serverID string) (*ListResponse, error) {
	return m.listAddons(ctx, serverID, false, true)
}

func (m *Manager) SyncAddons(ctx context.Context, serverID string) (*ListResponse, error) {
	return m.listAddons(ctx, serverID, true, true)
}

func (m *Manager) listAddons(ctx context.Context, serverID string, forceRefresh, createDir bool) (*ListResponse, error) {
	srv, root, addonDir, err := m.resolveContext(serverID, createDir)
	if err != nil {
		return nil, err
	}

	scannedItems, dirMissing, err := scanAddonFiles(root, addonDir)
	if err != nil {
		return nil, err
	}
	gameVersions := m.listCurseForgeGameVersions(ctx)
	if dirMissing {
		return &ListResponse{
			AddonType:    AddonTypeMod,
			Items:        []Addon{},
			Sources:      []AddonSource{AddonSourceCurseForge},
			GameVersions: gameVersions,
		}, nil
	}

	provenance := readProvenanceBestEffort(addonDir)
	cacheKey := addonListCacheKey(serverID, srv, m.resolveCurseForgeAPIKey() != "", scannedItems, provenance)
	if !forceRefresh {
		if cached, ok := m.getCachedAddonList(serverID, cacheKey); ok {
			cached.GameVersions = gameVersions
			return cached, nil
		}
	}

	if len(scannedItems) == 0 {
		resp := &ListResponse{
			AddonType:    AddonTypeMod,
			Items:        []Addon{},
			Sources:      []AddonSource{AddonSourceCurseForge},
			GameVersions: gameVersions,
		}
		m.storeCachedAddonList(serverID, cacheKey, resp)
		return resp, nil
	}

	for i := range scannedItems {
		sha1Hash, sha512Hash, fp, hashErr := computeFileMetadata(scannedItems[i].fullPath)
		if hashErr != nil {
			continue
		}
		scannedItems[i].sha1 = sha1Hash
		scannedItems[i].sha512 = sha512Hash
		scannedItems[i].fingerprint = fp
	}

	matches, curseErr := m.curseForgeByFingerprints(ctx, scannedItems)
	if curseErr != nil {
		slog.Default().With("component", "hytale-addons").Warn("CurseForge fingerprint lookup failed", "err", curseErr)
	}
	if len(matches) > 0 {
		if enrichErr := m.enrichCurseForgeMatches(ctx, matches); enrichErr != nil {
			slog.Default().With("component", "hytale-addons").Warn("failed to load CurseForge mod metadata", "err", enrichErr)
		}
	}

	resolvedGameVer := m.resolveCurseGameVersion(ctx, srv.Version)
	addons := make([]Addon, 0, len(scannedItems))
	for _, item := range scannedItems {
		if item.sha1 == "" && item.fingerprint == 0 {
			continue
		}
		addon := Addon{
			ID:               item.fileName,
			Name:             trimAddonSuffix(item.fileName),
			FileName:         item.fileName,
			Path:             item.relPath,
			Source:           AddonSourceManual,
			Type:             AddonTypeMod,
			Status:           AddonStatusUnknownSource,
			HashSHA1:         item.sha1,
			HashSHA512:       item.sha512,
			CurseFingerprint: item.fingerprint,
			Size:             item.size,
			ModifiedAt:       item.modifiedAt.UTC().Format(time.RFC3339Nano),
			Disabled:         item.disabled,
		}
		provEntry, hasProv := provenance.entryForItem(item)
		match, hasMatch := matches[item.fingerprint]
		switch {
		case hasMatch && (!hasProv || provEntry.Source == AddonSourceCurseForge):
			modID := match.resolvedModID()
			addon.Source = AddonSourceCurseForge
			addon.Status = AddonStatusInstalled
			addon.ProjectID = strconv.FormatInt(modID, 10)
			addon.ProjectName = match.Mod.Name
			addon.ProjectSlug = match.Mod.Slug
			addon.ProjectURL = match.Mod.Links.WebsiteURL
			addon.IconURL = match.Mod.iconURL()
			addon.VersionID = strconv.FormatInt(match.File.ID, 10)
			addon.VersionName = match.File.DisplayName
			addon.VersionLabel = match.File.FileName
			addon.ReleaseType = mapCurseReleaseType(match.File.ReleaseType)

			if latest, deps := m.findLatestCurseFile(ctx, modID, resolvedGameVer); latest != nil {
				if latest.ID != match.File.ID && !item.disabled {
					addon.Status = AddonStatusUpdateAvailable
					mapped := mapCurseFile(*latest)
					addon.Latest = &mapped
				}
				addon.MissingDependencies = deps
			}
		case hasProv:
			addon.Source = provEntry.Source
			addon.Status = AddonStatusInstalled
			addon.ProjectID = provEntry.ProjectID
			addon.VersionID = provEntry.VersionID
			if provEntry.FileID > 0 {
				addon.VersionID = strconv.FormatInt(provEntry.FileID, 10)
			}
		}
		addons = append(addons, addon)
	}
	sortAddons(addons)

	resp := &ListResponse{
		AddonType:    AddonTypeMod,
		Items:        addons,
		Sources:      []AddonSource{AddonSourceCurseForge},
		GameVersions: gameVersions,
	}
	if curseErr == nil {
		m.storeCachedAddonList(serverID, cacheKey, resp)
	}
	return resp, nil
}

func (m *Manager) ListAddonCategories(ctx context.Context, serverID, source string) (*CategoriesResponse, error) {
	if _, _, _, err := m.resolveContext(serverID, false); err != nil {
		return nil, err
	}
	if err := validateCurseForgeSource(source); err != nil {
		return nil, err
	}
	cacheKey := "curseforge:hytale:" + strconv.Itoa(hytaleGameID)
	m.categoryCacheMu.Lock()
	if cached, ok := m.categoryCache[cacheKey]; ok && time.Now().Before(cached.expiresAt) {
		cats := append([]AddonCategory(nil), cached.categories...)
		m.categoryCacheMu.Unlock()
		return &CategoriesResponse{Source: AddonSourceCurseForge, Categories: cats}, nil
	}
	m.categoryCacheMu.Unlock()

	categories, err := m.listCurseForgeCategories(ctx)
	if err != nil {
		return nil, err
	}
	m.categoryCacheMu.Lock()
	m.categoryCache[cacheKey] = categoryCacheEntry{
		expiresAt:  time.Now().Add(addonMetadataCacheDuration),
		categories: append([]AddonCategory(nil), categories...),
	}
	m.categoryCacheMu.Unlock()
	return &CategoriesResponse{Source: AddonSourceCurseForge, Categories: categories}, nil
}

func (m *Manager) SearchAddonsWithOptions(ctx context.Context, serverID string, req SearchRequest) (*SearchResponse, error) {
	if _, _, _, err := m.resolveContext(serverID, false); err != nil {
		return nil, err
	}
	if err := validateCurseForgeSource(req.Source); err != nil {
		return nil, err
	}
	offset := max(req.Offset, 0)
	limit := req.Limit
	if limit <= 0 {
		limit = 20
	} else if limit > 50 {
		limit = 50
	}
	req.Offset = offset
	req.Limit = limit

	releaseTypes := normalizeReleaseTypes(req.ReleaseTypes)
	items, hasMore, err := m.searchCurseForge(ctx, req, releaseTypes)
	if err != nil {
		return nil, err
	}
	nextOffset := offset + limit
	if !hasMore {
		nextOffset = offset + len(items)
	}
	return &SearchResponse{Items: items, HasMore: hasMore, NextOffset: nextOffset}, nil
}

func (m *Manager) ListAddonVersions(ctx context.Context, serverID string, req VersionsRequest) (*VersionsResponse, error) {
	if _, _, _, err := m.resolveContext(serverID, false); err != nil {
		return nil, err
	}
	if err := validateCurseForgeSource(string(req.Source)); err != nil {
		return nil, err
	}
	if m.resolveCurseForgeAPIKey() == "" {
		return nil, errCurseForgeKeyMissing
	}
	if strings.TrimSpace(req.ProjectID) == "" {
		return nil, fmt.Errorf(errProjectIDRequired)
	}
	modID, err := strconv.ParseInt(req.ProjectID, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid curseforge project id")
	}
	gameVersion := m.resolveCurseGameVersion(ctx, req.GameVersion)
	files, err := m.listCurseFiles(ctx, modID, gameVersion)
	if err != nil {
		return nil, err
	}
	releaseTypes := normalizeReleaseTypes(req.ReleaseTypes)
	mapped := filterAddonVersionsByReleaseTypes(mapCurseFiles(listCompatibleCurseFiles(files, gameVersion)), releaseTypes)
	return &VersionsResponse{Versions: mapped}, nil
}

func (m *Manager) PreviewInstallAddon(ctx context.Context, serverID string, req InstallPreviewRequest) (*InstallPreviewResponse, error) {
	srv, _, _, err := m.resolveContext(serverID, false)
	if err != nil {
		return nil, err
	}
	if err := validateCurseForgeSource(string(req.Source)); err != nil {
		return nil, err
	}
	if m.resolveCurseForgeAPIKey() == "" {
		return nil, errCurseForgeKeyMissing
	}
	projectID := strings.TrimSpace(req.ProjectID)
	if projectID == "" {
		return nil, fmt.Errorf(errProjectIDRequired)
	}

	gameVersion := m.resolveCurseGameVersion(ctx, srv.Version)
	_, dependencies, err := m.resolveCurseForgeAddonGraph(ctx, projectID, req.FileID, gameVersion, true)
	if err != nil {
		return nil, err
	}
	if len(dependencies) > 0 {
		if err := m.enrichCurseForgeDependencyNames(ctx, dependencies); err != nil {
			return nil, err
		}
	}

	installed := make(map[string]struct{})
	if list, listErr := m.listAddons(ctx, serverID, false, false); listErr == nil {
		for _, item := range list.Items {
			if item.ProjectID != "" {
				installed[item.ProjectID] = struct{}{}
			}
		}
	}

	response := &InstallPreviewResponse{Dependencies: make([]InstallPreviewDependency, 0, len(dependencies))}
	seen := make(map[string]struct{})
	for _, dep := range dependencies {
		if _, ok := installed[dep.ProjectID]; ok {
			continue
		}
		if _, ok := seen[dep.ProjectID]; ok {
			continue
		}
		seen[dep.ProjectID] = struct{}{}
		name := strings.TrimSpace(dep.Name)
		if name == "" {
			name = dep.ProjectID
		}
		response.Dependencies = append(response.Dependencies, InstallPreviewDependency{
			Name:         name,
			Source:       AddonSourceCurseForge,
			ProjectID:    dep.ProjectID,
			IconURL:      dep.IconURL,
			VersionID:    dep.VersionID,
			FileID:       dep.FileID,
			VersionLabel: dep.VersionLabel,
			Filename:     dep.Filename,
		})
	}
	return response, nil
}

func (m *Manager) InstallAddon(ctx context.Context, serverID string, req InstallRequest) error {
	srv, _, addonDir, err := m.resolveContext(serverID, true)
	if err != nil {
		return err
	}
	if srv.Status != statusStopped {
		return fmt.Errorf(errServerMustBeStopped)
	}
	if err := validateCurseForgeSource(string(req.Source)); err != nil {
		return err
	}
	if m.resolveCurseForgeAPIKey() == "" {
		return errCurseForgeKeyMissing
	}
	if strings.TrimSpace(req.ProjectID) == "" {
		return fmt.Errorf(errProjectIDRequired)
	}
	defer m.invalidateAddonListCache(serverID)

	gameVersion := m.resolveCurseGameVersion(ctx, srv.Version)
	root, dependencies, err := m.resolveCurseForgeAddonGraph(ctx, req.ProjectID, req.FileID, gameVersion, req.IncludeDependencies)
	if err != nil {
		return err
	}
	if root.CurseForge == nil {
		return fmt.Errorf("resolved CurseForge file is missing catalog data")
	}
	if err := m.downloadCurseForgeFile(ctx, addonDir, *root.CurseForge); err != nil {
		return err
	}
	if !req.IncludeDependencies {
		return nil
	}
	for _, dep := range dependencies {
		if dep.CurseForge == nil {
			return fmt.Errorf("resolved CurseForge dependency %s is missing catalog data", dep.ProjectID)
		}
		if err := m.downloadCurseForgeFile(ctx, addonDir, *dep.CurseForge); err != nil {
			return fmt.Errorf("failed to download CurseForge dependency %s: %w", dep.ProjectID, err)
		}
	}
	return nil
}

func (m *Manager) downloadCurseForgeFile(ctx context.Context, addonDir string, file curseFile) error {
	if strings.TrimSpace(file.FileName) == "" {
		return fmt.Errorf("CurseForge file has no filename")
	}
	fileName, err := safeAddonFileName(file.FileName)
	if err != nil {
		return fmt.Errorf("unsafe CurseForge mod filename %q: %w", file.FileName, err)
	}
	downloadURL := strings.TrimSpace(file.DownloadURL)
	if downloadURL == "" {
		downloadURL, err = m.getCurseFileDownloadURL(ctx, file.ModID, file.ID)
		if err != nil {
			return err
		}
	}
	if strings.TrimSpace(downloadURL) == "" {
		return fmt.Errorf("CurseForge file has no download url")
	}
	if err := m.downloadToFile(ctx, downloadURL, filepath.Join(addonDir, fileName), m.curseForgeHeaders()); err != nil {
		return err
	}
	return m.recordAddonProvenance(addonDir, fileName, addonProvenanceEntry{
		Source:    AddonSourceCurseForge,
		ProjectID: strconv.FormatInt(file.ModID, 10),
		VersionID: strconv.FormatInt(file.ID, 10),
		FileID:    file.ID,
	})
}

func (m *Manager) DeleteAddon(serverID, addonID string) error {
	srv, _, addonDir, err := m.resolveContext(serverID, false)
	if err != nil {
		return err
	}
	if srv.Status != statusStopped {
		return fmt.Errorf(errServerMustBeStopped)
	}
	if strings.TrimSpace(addonID) == "" {
		return fmt.Errorf(errAddonIDRequired)
	}
	base, err := safeAddonFileName(addonID)
	if err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(addonDir, base)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("addon not found")
		}
		return err
	}
	_ = m.removeAddonProvenance(addonDir, base)
	m.invalidateAddonListCache(serverID)
	return nil
}

func (m *Manager) SetAddonDisabled(serverID, addonID string, disabled bool) error {
	srv, _, addonDir, err := m.resolveContext(serverID, false)
	if err != nil {
		return err
	}
	if srv.Status != statusStopped {
		return fmt.Errorf(errServerMustBeStopped)
	}
	if strings.TrimSpace(addonID) == "" {
		return fmt.Errorf(errAddonIDRequired)
	}
	base, err := safeAddonFileName(addonID)
	if err != nil {
		return err
	}
	currentDisabled := isDisabledAddonFile(base)
	if currentDisabled == disabled {
		return nil
	}
	targetName := base + ".disabled"
	if !disabled {
		targetName = strings.TrimSuffix(base, ".disabled")
	}
	source := filepath.Join(addonDir, base)
	target := filepath.Join(addonDir, targetName)
	if _, err := os.Stat(target); err == nil {
		return fmt.Errorf("target addon already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(source, target); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("addon not found")
		}
		return err
	}
	_ = m.renameAddonProvenance(addonDir, base, targetName)
	m.invalidateAddonListCache(serverID)
	return nil
}

func (m *Manager) UpdateAddon(ctx context.Context, serverID, addonID string, includeDependencies bool) error {
	list, err := m.ListAddons(ctx, serverID)
	if err != nil {
		return err
	}
	var addon *Addon
	for i := range list.Items {
		if list.Items[i].ID == addonID {
			addon = &list.Items[i]
			break
		}
	}
	if addon == nil {
		return fmt.Errorf("addon not found")
	}
	if addon.Status != AddonStatusUpdateAvailable || addon.Latest == nil {
		return fmt.Errorf("addon does not have an update available")
	}
	if addon.Source != AddonSourceCurseForge {
		return fmt.Errorf("unsupported addon source for update")
	}
	if err := m.InstallAddon(ctx, serverID, InstallRequest{
		Source:              AddonSourceCurseForge,
		ProjectID:           addon.ProjectID,
		FileID:              addon.Latest.FileID,
		IncludeDependencies: includeDependencies,
	}); err != nil {
		return err
	}
	if addon.Latest.Filename != "" && addon.FileName != "" && addon.Latest.Filename != addon.FileName {
		_ = m.DeleteAddon(serverID, addon.FileName)
	}
	return nil
}

func (m *Manager) UpdateAllAddons(ctx context.Context, serverID string, includeDependencies bool) (*UpdateAllResult, error) {
	list, err := m.ListAddons(ctx, serverID)
	if err != nil {
		return nil, err
	}
	result := &UpdateAllResult{Updated: []Addon{}}
	for _, addon := range list.Items {
		if addon.Status != AddonStatusUpdateAvailable {
			continue
		}
		if err := m.UpdateAddon(ctx, serverID, addon.ID, includeDependencies); err != nil {
			result.Failed = append(result.Failed, struct {
				ID    string `json:"id"`
				Error string `json:"error"`
			}{ID: addon.ID, Error: err.Error()})
			continue
		}
		result.Updated = append(result.Updated, addon)
	}
	return result, nil
}

func (m *Manager) UpdateAddonsForServerVersion(ctx context.Context, serverID string, includeDependencies bool) (*VersionAddonUpdateResult, error) {
	srv, _, _, err := m.resolveContext(serverID, false)
	if err != nil {
		return nil, err
	}
	if srv.Status != statusStopped {
		return nil, fmt.Errorf(errServerMustBeStopped)
	}
	result := &VersionAddonUpdateResult{
		Updated:  []Addon{},
		Disabled: []Addon{},
		Failed:   []AddonUpdateFailure{},
	}
	if m.resolveCurseForgeAPIKey() == "" {
		return result, nil
	}
	list, err := m.ListAddons(ctx, serverID)
	if err != nil {
		return nil, err
	}
	gameVersion := m.resolveCurseGameVersion(ctx, srv.Version)
	for _, addon := range list.Items {
		if addon.Disabled || addon.Source != AddonSourceCurseForge || addon.ProjectID == "" {
			continue
		}
		modID, parseErr := strconv.ParseInt(addon.ProjectID, 10, 64)
		if parseErr != nil {
			continue
		}
		files, listErr := m.listCurseFiles(ctx, modID, gameVersion)
		if listErr != nil {
			result.Failed = append(result.Failed, AddonUpdateFailure{ID: addon.ID, Name: addon.Name, Reason: listErr.Error()})
			continue
		}
		compatible := listCompatibleCurseFiles(files, gameVersion)
		if len(compatible) == 0 {
			continue
		}
		latest := compatible[0]
		currentFileID, _ := strconv.ParseInt(addon.VersionID, 10, 64)
		if latest.ID == currentFileID {
			continue
		}
		if err := m.InstallAddon(ctx, serverID, InstallRequest{
			Source:              AddonSourceCurseForge,
			ProjectID:           addon.ProjectID,
			FileID:              latest.ID,
			IncludeDependencies: includeDependencies,
		}); err != nil {
			result.Failed = append(result.Failed, AddonUpdateFailure{ID: addon.ID, Name: addon.Name, Reason: err.Error()})
			continue
		}
		if latest.FileName != "" && addon.FileName != "" && latest.FileName != addon.FileName {
			_ = m.DeleteAddon(serverID, addon.FileName)
		}
		result.Updated = append(result.Updated, addon)
	}
	return result, nil
}

func validateCurseForgeSource(raw string) error {
	normalized := strings.ToLower(strings.TrimSpace(raw))
	if normalized == "" || normalized == "all" || normalized == string(AddonSourceCurseForge) {
		return nil
	}
	return fmt.Errorf("unsupported source: %s", raw)
}

func scanAddonFiles(root, addonDir string) ([]scannedAddonFile, bool, error) {
	entries, err := os.ReadDir(addonDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, true, nil
		}
		return nil, false, fmt.Errorf("failed to read mods directory: %w", err)
	}
	items := make([]scannedAddonFile, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !isSupportedAddonFilename(entry.Name()) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		fullPath := filepath.Join(addonDir, entry.Name())
		relPath := strings.ReplaceAll(strings.TrimPrefix(fullPath, root), "\\", "/")
		if !strings.HasPrefix(relPath, "/") {
			relPath = "/" + relPath
		}
		items = append(items, scannedAddonFile{
			fileName:   entry.Name(),
			fullPath:   fullPath,
			relPath:    relPath,
			size:       info.Size(),
			modifiedAt: info.ModTime(),
			disabled:   isDisabledAddonFile(entry.Name()),
		})
	}
	return items, false, nil
}

func isSupportedAddonFilename(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	return strings.HasSuffix(lower, ".jar") ||
		strings.HasSuffix(lower, ".zip") ||
		strings.HasSuffix(lower, ".jar.disabled") ||
		strings.HasSuffix(lower, ".zip.disabled")
}

func isDisabledAddonFile(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	return strings.HasSuffix(lower, ".jar.disabled") || strings.HasSuffix(lower, ".zip.disabled")
}

func trimAddonSuffix(name string) string {
	trimmed := strings.TrimSuffix(name, ".disabled")
	lower := strings.ToLower(trimmed)
	if strings.HasSuffix(lower, ".jar") || strings.HasSuffix(lower, ".zip") {
		return trimmed[:len(trimmed)-4]
	}
	return trimmed
}

func safeAddonFileName(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "." || trimmed == ".." || strings.ContainsAny(trimmed, "/\\") {
		return "", fmt.Errorf("invalid addon filename %q", raw)
	}
	base := filepath.Base(trimmed)
	if base != trimmed || !isSupportedAddonFilename(base) {
		return "", fmt.Errorf("invalid addon filename %q", raw)
	}
	return base, nil
}

func computeFileMetadata(path string) (string, string, uint32, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return "", "", 0, err
	}
	h1 := sha1.Sum(content)
	h512 := sha512.Sum512(content)
	return hex.EncodeToString(h1[:]), hex.EncodeToString(h512[:]), curseForgeFingerprint(content), nil
}

func sortAddons(addons []Addon) {
	sort.Slice(addons, func(i, j int) bool {
		if addons[i].Status != addons[j].Status {
			return addons[i].Status < addons[j].Status
		}
		return strings.ToLower(addons[i].Name) < strings.ToLower(addons[j].Name)
	})
}

func addonProvenanceFilePath(addonDir string) string {
	return filepath.Join(addonDir, ".cache", "naviserver-addon-provenance.json")
}

func readProvenanceBestEffort(addonDir string) *addonProvenanceStore {
	content, err := os.ReadFile(addonProvenanceFilePath(addonDir))
	if err != nil {
		return nil
	}
	var store addonProvenanceStore
	if err := json.Unmarshal(content, &store); err != nil || store.SchemaVersion != addonProvenanceSchemaVersion {
		return nil
	}
	if store.Entries == nil {
		store.Entries = map[string]addonProvenanceEntry{}
	}
	return &store
}

func writeAddonProvenance(addonDir string, store *addonProvenanceStore) error {
	if store.Entries == nil {
		store.Entries = map[string]addonProvenanceEntry{}
	}
	store.SchemaVersion = addonProvenanceSchemaVersion
	store.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	target := addonProvenanceFilePath(addonDir)
	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		return err
	}
	payload, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return err
	}
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, payload, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, target)
}

func (store *addonProvenanceStore) entryForItem(item scannedAddonFile) (addonProvenanceEntry, bool) {
	if store == nil {
		return addonProvenanceEntry{}, false
	}
	entry, ok := store.Entries[item.fileName]
	if !ok || entry.Source != AddonSourceCurseForge {
		return addonProvenanceEntry{}, false
	}
	if entry.Size != item.size || entry.ModifiedAtUnix != item.modifiedAt.UnixNano() {
		return addonProvenanceEntry{}, false
	}
	return entry, true
}

func (m *Manager) recordAddonProvenance(addonDir, fileName string, entry addonProvenanceEntry) error {
	info, err := os.Stat(filepath.Join(addonDir, fileName))
	if err != nil {
		return err
	}
	entry.Size = info.Size()
	entry.ModifiedAtUnix = info.ModTime().UnixNano()

	m.provenanceMu.Lock()
	defer m.provenanceMu.Unlock()
	store := readProvenanceBestEffort(addonDir)
	if store == nil {
		store = &addonProvenanceStore{Entries: map[string]addonProvenanceEntry{}}
	}
	store.Entries[filepath.Base(fileName)] = entry
	return writeAddonProvenance(addonDir, store)
}

func (m *Manager) removeAddonProvenance(addonDir, fileName string) error {
	m.provenanceMu.Lock()
	defer m.provenanceMu.Unlock()
	store := readProvenanceBestEffort(addonDir)
	if store == nil {
		return nil
	}
	key := filepath.Base(fileName)
	if _, ok := store.Entries[key]; !ok {
		return nil
	}
	delete(store.Entries, key)
	return writeAddonProvenance(addonDir, store)
}

func (m *Manager) renameAddonProvenance(addonDir, oldFileName, newFileName string) error {
	m.provenanceMu.Lock()
	defer m.provenanceMu.Unlock()
	store := readProvenanceBestEffort(addonDir)
	if store == nil {
		return nil
	}
	oldKey := filepath.Base(oldFileName)
	entry, ok := store.Entries[oldKey]
	if !ok {
		return nil
	}
	newKey := filepath.Base(newFileName)
	if info, statErr := os.Stat(filepath.Join(addonDir, newKey)); statErr == nil {
		entry.Size = info.Size()
		entry.ModifiedAtUnix = info.ModTime().UnixNano()
	}
	delete(store.Entries, oldKey)
	store.Entries[newKey] = entry
	return writeAddonProvenance(addonDir, store)
}

func addonListCacheKey(serverID string, srv ServerContext, hasCurseKey bool, items []scannedAddonFile, prov *addonProvenanceStore) string {
	var b strings.Builder
	b.WriteString(serverID)
	b.WriteByte('|')
	b.WriteString(srv.Version)
	b.WriteByte('|')
	b.WriteString(strconv.FormatBool(hasCurseKey))
	if prov != nil {
		b.WriteByte('|')
		b.WriteString(prov.UpdatedAt)
	}
	for _, item := range items {
		b.WriteByte('|')
		b.WriteString(item.fileName)
		b.WriteByte(':')
		b.WriteString(strconv.FormatInt(item.size, 10))
		b.WriteByte(':')
		b.WriteString(strconv.FormatInt(item.modifiedAt.UnixNano(), 10))
	}
	return b.String()
}

func (m *Manager) getCachedAddonList(serverID, cacheKey string) (*ListResponse, bool) {
	m.addonCacheMu.Lock()
	defer m.addonCacheMu.Unlock()
	entry, ok := m.addonCache[serverID]
	if !ok || entry.key != cacheKey || !time.Now().Before(entry.expiresAt) || entry.response == nil {
		return nil, false
	}
	copied := *entry.response
	copied.Items = append([]Addon(nil), entry.response.Items...)
	copied.Sources = append([]AddonSource(nil), entry.response.Sources...)
	copied.GameVersions = append([]string(nil), entry.response.GameVersions...)
	return &copied, true
}

func (m *Manager) storeCachedAddonList(serverID, cacheKey string, resp *ListResponse) {
	m.addonCacheMu.Lock()
	defer m.addonCacheMu.Unlock()
	copied := *resp
	copied.Items = append([]Addon(nil), resp.Items...)
	copied.Sources = append([]AddonSource(nil), resp.Sources...)
	copied.GameVersions = append([]string(nil), resp.GameVersions...)
	m.addonCache[serverID] = addonCacheEntry{
		key:       cacheKey,
		expiresAt: time.Now().Add(addonListCacheDuration),
		response:  &copied,
	}
}

func (m *Manager) invalidateAddonListCache(serverID string) {
	m.addonCacheMu.Lock()
	delete(m.addonCache, serverID)
	m.addonCacheMu.Unlock()
}
