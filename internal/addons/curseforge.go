package addons

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

const curseForgeAPIKeyHeader = "x-api-key"

type curseLinks struct {
	WebsiteURL string `json:"websiteUrl"`
}

type curseMod struct {
	ID    int64      `json:"id"`
	Name  string     `json:"name"`
	Slug  string     `json:"slug"`
	Links curseLinks `json:"links"`
	Logo  struct {
		URL string `json:"url"`
	} `json:"logo"`
	LogoURL string `json:"logoUrl"`
}

func (mod curseMod) iconURL() string {
	if iconURL := strings.TrimSpace(mod.Logo.URL); iconURL != "" {
		return iconURL
	}
	return strings.TrimSpace(mod.LogoURL)
}

type curseFileDependency struct {
	ModID        int64 `json:"modId"`
	FileID       int64 `json:"fileId"`
	RelationType int   `json:"relationType"`
}

type curseFile struct {
	ID           int64                 `json:"id"`
	ModID        int64                 `json:"modId"`
	DisplayName  string                `json:"displayName"`
	FileName     string                `json:"fileName"`
	ReleaseType  int                   `json:"releaseType"`
	FileDate     string                `json:"fileDate"`
	DownloadURL  string                `json:"downloadUrl"`
	GameVersions []string              `json:"gameVersions"`
	Dependencies []curseFileDependency `json:"dependencies"`
	Fingerprint  uint32                `json:"fileFingerprint"`
}

type curseMatch struct {
	File curseFile `json:"file"`
	Mod  curseMod  `json:"mod"`
}

func (match curseMatch) resolvedModID() int64 {
	if match.File.ModID != 0 {
		return match.File.ModID
	}
	return match.Mod.ID
}

type cursePagination struct {
	Index       int `json:"index"`
	ResultCount int `json:"resultCount"`
	TotalCount  int `json:"totalCount"`
}

type curseFingerprintResponse struct {
	Data struct {
		ExactMatches []curseMatch `json:"exactMatches"`
		LatestFiles  []curseFile  `json:"latestFiles"`
	} `json:"data"`
	LatestFiles []curseFile `json:"latestFiles"`
}

type curseModsResponse struct {
	Data []curseMod `json:"data"`
}

type curseSearchItem struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	Slug          string `json:"slug"`
	Summary       string `json:"summary"`
	DownloadCount int64  `json:"downloadCount"`
	Categories    []struct {
		Name string `json:"name"`
		Slug string `json:"slug"`
	} `json:"categories"`
	Authors []struct {
		Name string `json:"name"`
	} `json:"authors"`
	Logo struct {
		URL string `json:"url"`
	} `json:"logo"`
	Links       curseLinks  `json:"links"`
	LatestFiles []curseFile `json:"latestFiles"`
}

type curseSearchResponse struct {
	Data       []curseSearchItem `json:"data"`
	Pagination cursePagination   `json:"pagination"`
}

type curseFilesResponse struct {
	Data       []curseFile     `json:"data"`
	Pagination cursePagination `json:"pagination"`
}

type curseCategoriesResponse struct {
	Data []struct {
		ID      int    `json:"id"`
		Name    string `json:"name"`
		Slug    string `json:"slug"`
		IsClass bool   `json:"isClass"`
	} `json:"data"`
}

type curseVersionsResponse struct {
	Data []struct {
		Type     int      `json:"type"`
		Name     string   `json:"name"`
		Slug     string   `json:"slug"`
		Versions []string `json:"versions"`
	} `json:"data"`
}

type resolvedAddonFile struct {
	Source       AddonSource
	ProjectID    string
	VersionID    string
	FileID       int64
	Name         string
	IconURL      string
	VersionLabel string
	Filename     string
	CurseForge   *curseFile
}

func (m *Manager) curseForgeBase() string {
	base := strings.TrimRight(strings.TrimSpace(m.CurseForgeBaseURL), "/")
	if base != "" {
		return base
	}
	return defaultCurseForgeBaseURL
}

func (m *Manager) curseForgeHeaders() map[string]string {
	return map[string]string{curseForgeAPIKeyHeader: m.resolveCurseForgeAPIKey()}
}

func (m *Manager) doJSON(ctx context.Context, method, endpoint string, body any, headers map[string]string, out any) error {
	var reader io.Reader
	if body != nil {
		payload, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", m.userAgent)
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("request failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(bodyBytes)))
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxAddonJSONBytes)).Decode(out)
}

func (m *Manager) downloadToFile(ctx context.Context, rawURL, targetPath string, extraHeaders map[string]string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", m.userAgent)
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("download failed (%d): %s", resp.StatusCode, string(body))
	}
	if resp.ContentLength > maxAddonDownloadBytes {
		return fmt.Errorf("download exceeds maximum allowed size")
	}
	if err := os.MkdirAll(filepath.Dir(targetPath), 0755); err != nil {
		return err
	}
	tmp := targetPath + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	defer f.Close()
	written, copyErr := io.Copy(f, io.LimitReader(resp.Body, maxAddonDownloadBytes+1))
	if copyErr != nil {
		_ = os.Remove(tmp)
		return copyErr
	}
	if written > maxAddonDownloadBytes {
		_ = os.Remove(tmp)
		return fmt.Errorf("download exceeds maximum allowed size")
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, targetPath)
}

func (m *Manager) resolveCurseForgeModsClassID(ctx context.Context) int {
	if m.resolveCurseForgeAPIKey() == "" {
		return 0
	}
	m.metaMu.Lock()
	if m.modsClassFetched && time.Now().Before(m.modsClassExpiresAt) {
		id := m.modsClassID
		m.metaMu.Unlock()
		return id
	}
	m.metaMu.Unlock()

	endpoint := fmt.Sprintf("%s/categories?gameId=%d&classesOnly=true", m.curseForgeBase(), hytaleGameID)
	var response curseCategoriesResponse
	if err := m.doJSON(ctx, http.MethodGet, endpoint, nil, m.curseForgeHeaders(), &response); err != nil {
		return 0
	}

	classID := 0
	for _, cat := range response.Data {
		if !cat.IsClass || cat.ID <= 0 {
			continue
		}
		slug := strings.ToLower(strings.TrimSpace(cat.Slug))
		name := strings.ToLower(strings.TrimSpace(cat.Name))
		if slug == "mods" || name == "mods" {
			classID = cat.ID
			break
		}
		if classID == 0 && strings.Contains(name, "mod") {
			classID = cat.ID
		}
	}

	m.metaMu.Lock()
	m.modsClassID = classID
	m.modsClassFetched = true
	m.modsClassExpiresAt = time.Now().Add(addonMetadataCacheDuration)
	m.metaMu.Unlock()
	return classID
}

func (m *Manager) listCurseForgeGameVersions(ctx context.Context) []string {
	if m.resolveCurseForgeAPIKey() == "" {
		return nil
	}
	m.metaMu.Lock()
	if m.gameVersionsFetched && time.Now().Before(m.gameVersionsExpiresAt) {
		versions := append([]string(nil), m.gameVersions...)
		m.metaMu.Unlock()
		return versions
	}
	m.metaMu.Unlock()

	endpoint := fmt.Sprintf("%s/games/%d/versions", m.curseForgeBase(), hytaleGameID)
	var response curseVersionsResponse
	if err := m.doJSON(ctx, http.MethodGet, endpoint, nil, m.curseForgeHeaders(), &response); err != nil {
		return nil
	}

	seen := make(map[string]struct{})
	versions := make([]string, 0)
	for _, group := range response.Data {
		for _, raw := range group.Versions {
			v := strings.TrimSpace(raw)
			if v == "" {
				continue
			}
			if _, ok := seen[v]; ok {
				continue
			}
			seen[v] = struct{}{}
			versions = append(versions, v)
		}
	}

	m.metaMu.Lock()
	m.gameVersions = append([]string(nil), versions...)
	m.gameVersionsFetched = true
	m.gameVersionsExpiresAt = time.Now().Add(addonMetadataCacheDuration)
	m.metaMu.Unlock()
	return versions
}

// resolveCurseGameVersion aligns NaviServer's hytale-downloader build string (e.g.
// "2026.12.10-b123456") with CurseForge's Hytale version catalog so an unmatched
// build identifier never hides all available mods.
func (m *Manager) resolveCurseGameVersion(ctx context.Context, requested string) string {
	trimmed := strings.TrimSpace(requested)
	if trimmed == "" {
		return ""
	}
	known := m.listCurseForgeGameVersions(ctx)
	if len(known) == 0 {
		return ""
	}
	for _, v := range known {
		if strings.EqualFold(v, trimmed) {
			return v
		}
	}
	prefix, _, hasDash := strings.Cut(trimmed, "-")
	if hasDash && prefix != "" {
		for _, v := range known {
			if strings.EqualFold(v, prefix) {
				return v
			}
		}
	}
	return ""
}

func mapCurseReleaseType(value int) ReleaseType {
	switch value {
	case 1:
		return ReleaseTypeRelease
	case 2:
		return ReleaseTypeBeta
	case 3:
		return ReleaseTypeAlpha
	default:
		return ReleaseTypeUnknown
	}
}

func mapCurseDependencies(raw []curseFileDependency) []Dependency {
	deps := make([]Dependency, 0, len(raw))
	for _, dep := range raw {
		deps = append(deps, Dependency{
			ProjectID: strconv.FormatInt(dep.ModID, 10),
			FileID:    dep.FileID,
			Required:  dep.RelationType == 3,
			Source:    string(AddonSourceCurseForge),
		})
	}
	return deps
}

func mapCurseFile(file curseFile) AddonVersion {
	return AddonVersion{
		VersionID:    strconv.FormatInt(file.ID, 10),
		VersionName:  file.DisplayName,
		VersionLabel: file.FileName,
		ReleaseType:  mapCurseReleaseType(file.ReleaseType),
		PublishedAt:  file.FileDate,
		DownloadURL:  file.DownloadURL,
		Filename:     file.FileName,
		Source:       AddonSourceCurseForge,
		FileID:       file.ID,
	}
}

func mapCurseFiles(files []curseFile) []AddonVersion {
	mapped := make([]AddonVersion, 0, len(files))
	for _, file := range files {
		mapped = append(mapped, mapCurseFile(file))
	}
	return mapped
}

func (m *Manager) curseForgeByFingerprints(ctx context.Context, items []scannedAddonFile) (map[uint32]curseMatch, error) {
	if m.resolveCurseForgeAPIKey() == "" || len(items) == 0 {
		return map[uint32]curseMatch{}, nil
	}
	fingerprints := make([]uint32, 0, len(items))
	for _, item := range items {
		fingerprints = append(fingerprints, item.fingerprint)
	}
	var response curseFingerprintResponse
	if err := m.doJSON(ctx, http.MethodPost, m.curseForgeBase()+"/fingerprints", map[string]any{
		"fingerprints": fingerprints,
	}, m.curseForgeHeaders(), &response); err != nil {
		return nil, err
	}
	matches := make(map[uint32]curseMatch, len(response.Data.ExactMatches)+len(response.LatestFiles)+len(response.Data.LatestFiles))
	for _, match := range response.Data.ExactMatches {
		matches[match.File.Fingerprint] = match
	}
	for _, file := range append(response.Data.LatestFiles, response.LatestFiles...) {
		if file.Fingerprint == 0 || file.ModID == 0 {
			continue
		}
		if _, exists := matches[file.Fingerprint]; !exists {
			matches[file.Fingerprint] = curseMatch{
				File: file,
				Mod:  curseMod{ID: file.ModID},
			}
		}
	}
	return matches, nil
}

func (m *Manager) enrichCurseForgeMatches(ctx context.Context, matches map[uint32]curseMatch) error {
	modIDs := make(map[int64]struct{})
	for fingerprint, match := range matches {
		modID := match.resolvedModID()
		if modID == 0 {
			continue
		}
		if strings.TrimSpace(match.Mod.Name) != "" && match.Mod.iconURL() != "" {
			continue
		}
		modIDs[modID] = struct{}{}
		if match.Mod.ID == 0 {
			match.Mod.ID = modID
			matches[fingerprint] = match
		}
	}
	if len(modIDs) == 0 {
		return nil
	}

	ids := make([]int64, 0, len(modIDs))
	for modID := range modIDs {
		ids = append(ids, modID)
	}
	slices.Sort(ids)

	mods, err := m.fetchCurseForgeMods(ctx, ids)
	if err != nil {
		return err
	}
	for fingerprint, match := range matches {
		modID := match.resolvedModID()
		mod, ok := mods[strconv.FormatInt(modID, 10)]
		if !ok {
			continue
		}
		matches[fingerprint] = curseMatch{
			File: match.File,
			Mod:  mergeCurseMod(mod, match.Mod),
		}
	}
	return nil
}

func mergeCurseMod(primary, fallback curseMod) curseMod {
	if strings.TrimSpace(primary.Name) == "" {
		primary.Name = fallback.Name
	}
	if strings.TrimSpace(primary.Slug) == "" {
		primary.Slug = fallback.Slug
	}
	if strings.TrimSpace(primary.Links.WebsiteURL) == "" {
		primary.Links = fallback.Links
	}
	if primary.iconURL() == "" {
		primary.Logo = fallback.Logo
		primary.LogoURL = fallback.LogoURL
	}
	return primary
}

func (m *Manager) fetchCurseForgeMods(ctx context.Context, ids []int64) (map[string]curseMod, error) {
	mods := make(map[string]curseMod)
	if len(ids) == 0 {
		return mods, nil
	}

	const batchSize = 50
	for start := 0; start < len(ids); start += batchSize {
		end := min(start+batchSize, len(ids))
		var response curseModsResponse
		if err := m.doJSON(ctx, http.MethodPost, m.curseForgeBase()+"/mods", map[string]any{
			"modIds": ids[start:end],
		}, m.curseForgeHeaders(), &response); err != nil {
			return nil, err
		}
		for _, mod := range response.Data {
			if mod.ID != 0 {
				mods[strconv.FormatInt(mod.ID, 10)] = mod
			}
		}
	}
	return mods, nil
}

func (m *Manager) listCurseForgeCategories(ctx context.Context) ([]AddonCategory, error) {
	if m.resolveCurseForgeAPIKey() == "" {
		return nil, errCurseForgeKeyMissing
	}
	values := url.Values{}
	values.Set("gameId", strconv.Itoa(hytaleGameID))
	if classID := m.resolveCurseForgeModsClassID(ctx); classID > 0 {
		values.Set("classId", strconv.Itoa(classID))
	}
	endpoint := fmt.Sprintf("%s/categories?%s", m.curseForgeBase(), values.Encode())
	var response curseCategoriesResponse
	if err := m.doJSON(ctx, http.MethodGet, endpoint, nil, m.curseForgeHeaders(), &response); err != nil {
		return nil, err
	}
	seen := make(map[int]struct{}, len(response.Data))
	categories := make([]AddonCategory, 0, len(response.Data))
	for _, cat := range response.Data {
		if cat.IsClass || cat.ID <= 0 || strings.TrimSpace(cat.Name) == "" {
			continue
		}
		if _, exists := seen[cat.ID]; exists {
			continue
		}
		seen[cat.ID] = struct{}{}
		categories = append(categories, AddonCategory{
			ID:   strconv.Itoa(cat.ID),
			Name: strings.TrimSpace(cat.Name),
			Slug: strings.TrimSpace(cat.Slug),
		})
	}
	sort.Slice(categories, func(i, j int) bool {
		return strings.ToLower(categories[i].Name) < strings.ToLower(categories[j].Name)
	})
	return categories, nil
}

func (m *Manager) searchCurseForge(ctx context.Context, req SearchRequest, releaseTypes map[ReleaseType]bool) ([]SearchResult, bool, error) {
	if m.resolveCurseForgeAPIKey() == "" {
		return nil, false, errCurseForgeKeyMissing
	}
	gameVersion := m.resolveCurseGameVersion(ctx, req.GameVersion)
	classID := m.resolveCurseForgeModsClassID(ctx)
	endpoint := m.curseForgeSearchEndpoint(req.Query, gameVersion, classID, req.Offset, req.Limit, req.Categories...)

	var response curseSearchResponse
	if err := m.doJSON(ctx, http.MethodGet, endpoint, nil, m.curseForgeHeaders(), &response); err != nil {
		return nil, false, err
	}

	sort.SliceStable(response.Data, func(i, j int) bool {
		leftScore := curseSearchRelevanceScore(req.Query, response.Data[i].Name, response.Data[i].Slug)
		rightScore := curseSearchRelevanceScore(req.Query, response.Data[j].Name, response.Data[j].Slug)
		if leftScore != rightScore {
			return leftScore > rightScore
		}
		return response.Data[i].DownloadCount > response.Data[j].DownloadCount
	})

	results := make([]SearchResult, 0, len(response.Data))
	for _, item := range response.Data {
		result, ok, err := m.buildCurseSearchResult(ctx, item, gameVersion, releaseTypes)
		if err != nil {
			return nil, false, err
		}
		if ok {
			results = append(results, result)
		}
	}

	hasMore := false
	if response.Pagination.TotalCount > 0 {
		hasMore = response.Pagination.Index+response.Pagination.ResultCount < response.Pagination.TotalCount
	} else {
		hasMore = len(response.Data) >= req.Limit
	}
	return results, hasMore, nil
}

func (m *Manager) curseForgeSearchEndpoint(query, gameVersion string, classID, offset, limit int, categories ...string) string {
	values := url.Values{}
	values.Set("gameId", strconv.Itoa(hytaleGameID))
	if classID > 0 {
		values.Set("classId", strconv.Itoa(classID))
	}
	if gameVersion != "" {
		values.Set("gameVersion", gameVersion)
	}
	values.Set("pageSize", strconv.Itoa(limit))
	values.Set("index", strconv.Itoa(offset))

	numericCategories := make([]string, 0, len(categories))
	for _, cat := range sanitizeCategories(categories) {
		if id, err := strconv.Atoi(cat); err == nil && id > 0 {
			numericCategories = append(numericCategories, strconv.Itoa(id))
		}
	}
	if len(numericCategories) == 1 {
		values.Set("categoryId", numericCategories[0])
	} else if len(numericCategories) > 1 {
		values.Set("categoryIds", "["+strings.Join(numericCategories, ",")+"]")
	}

	trimmed := strings.TrimSpace(query)
	if trimmed == "" {
		values.Set("sortField", "2")
		values.Set("sortOrder", "desc")
	} else {
		values.Set("searchFilter", trimmed)
	}
	return fmt.Sprintf("%s/mods/search?%s", m.curseForgeBase(), values.Encode())
}

func (m *Manager) buildCurseSearchResult(
	ctx context.Context,
	item curseSearchItem,
	gameVersion string,
	releaseTypes map[ReleaseType]bool,
) (SearchResult, bool, error) {
	compatible := listCompatibleCurseFiles(item.LatestFiles, gameVersion)
	if len(compatible) == 0 {
		files, err := m.listCurseFiles(ctx, item.ID, gameVersion)
		if err != nil {
			return SearchResult{}, false, fmt.Errorf("failed to load CurseForge files for mod %d: %w", item.ID, err)
		}
		compatible = listCompatibleCurseFiles(files, gameVersion)
	}
	compatible = filterCurseFilesByReleaseTypes(compatible, releaseTypes)
	if len(compatible) == 0 {
		return SearchResult{}, false, nil
	}

	latest := compatible[0]
	mappedLatest := mapCurseFile(latest)
	result := SearchResult{
		Source:      AddonSourceCurseForge,
		ProjectID:   strconv.FormatInt(item.ID, 10),
		ProjectSlug: item.Slug,
		ProjectName: item.Name,
		Description: item.Summary,
		ProjectURL:  item.Links.WebsiteURL,
		IconURL:     item.Logo.URL,
		Downloads:   item.DownloadCount,
		Latest:      &mappedLatest,
	}
	if len(item.Authors) > 0 {
		result.AuthorName = item.Authors[0].Name
	}
	for i, mapped := range mapCurseFiles(compatible) {
		result.Versions = append(result.Versions, mapped)
		if i >= 14 {
			break
		}
	}
	return result, true, nil
}

func (m *Manager) listCurseFiles(ctx context.Context, modID int64, gameVersion string) ([]curseFile, error) {
	const pageSize = 50
	files := make([]curseFile, 0)
	for index := 0; ; index += pageSize {
		values := url.Values{}
		if gameVersion != "" {
			values.Set("gameVersion", gameVersion)
		}
		values.Set("pageSize", strconv.Itoa(pageSize))
		values.Set("index", strconv.Itoa(index))
		endpoint := fmt.Sprintf("%s/mods/%d/files?%s", m.curseForgeBase(), modID, values.Encode())
		var response curseFilesResponse
		if err := m.doJSON(ctx, http.MethodGet, endpoint, nil, m.curseForgeHeaders(), &response); err != nil {
			return nil, err
		}
		files = append(files, response.Data...)
		if response.Pagination.TotalCount > 0 {
			if response.Pagination.Index+response.Pagination.ResultCount >= response.Pagination.TotalCount {
				break
			}
		} else if len(response.Data) < pageSize {
			break
		}
	}
	return files, nil
}

func listCompatibleCurseFiles(files []curseFile, gameVersion string) []curseFile {
	compatible := make([]curseFile, 0, len(files))
	for _, file := range files {
		if !isSupportedAddonFilename(file.FileName) {
			continue
		}
		if gameVersion != "" && !containsStringIgnoreCase(file.GameVersions, gameVersion) {
			continue
		}
		if isClientOnlyFile(file) {
			continue
		}
		compatible = append(compatible, file)
	}
	sort.Slice(compatible, func(i, j int) bool {
		if compatible[i].ReleaseType != compatible[j].ReleaseType {
			return compatible[i].ReleaseType < compatible[j].ReleaseType
		}
		return compatible[i].FileDate > compatible[j].FileDate
	})
	return compatible
}

func isClientOnlyFile(file curseFile) bool {
	hasClient := false
	hasServer := false
	for _, gv := range file.GameVersions {
		for _, part := range strings.FieldsFunc(strings.ToLower(strings.TrimSpace(gv)), func(r rune) bool {
			return r == '&' || r == '/' || r == ','
		}) {
			switch strings.TrimSpace(part) {
			case "client":
				hasClient = true
			case "server":
				hasServer = true
			}
		}
	}
	return hasClient && !hasServer
}

func filterCurseFilesByReleaseTypes(files []curseFile, releaseTypes map[ReleaseType]bool) []curseFile {
	if len(releaseTypes) == 0 {
		return files
	}
	filtered := make([]curseFile, 0, len(files))
	for _, f := range files {
		if matchesReleaseTypes(mapCurseReleaseType(f.ReleaseType), releaseTypes) {
			filtered = append(filtered, f)
		}
	}
	return filtered
}

func (m *Manager) findLatestCurseFile(ctx context.Context, modID int64, gameVersion string) (*curseFile, []Dependency) {
	files, err := m.listCurseFiles(ctx, modID, gameVersion)
	if err != nil {
		return nil, nil
	}
	compatible := listCompatibleCurseFiles(files, gameVersion)
	if len(compatible) == 0 {
		return nil, nil
	}
	return &compatible[0], mapCurseDependencies(compatible[0].Dependencies)
}

func (m *Manager) resolveCurseForgeFile(ctx context.Context, projectID string, fileID int64, gameVersion string) (*curseFile, []Dependency, error) {
	modID, err := strconv.ParseInt(projectID, 10, 64)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid curseforge project id")
	}
	files, err := m.listCurseFiles(ctx, modID, gameVersion)
	if err != nil {
		return nil, nil, err
	}
	compatible := listCompatibleCurseFiles(files, gameVersion)
	var selected *curseFile
	if fileID <= 0 {
		if len(compatible) > 0 {
			selected = &compatible[0]
		}
	} else {
		for i := range compatible {
			if compatible[i].ID == fileID {
				selected = &compatible[i]
				break
			}
		}
	}
	if selected == nil {
		return nil, nil, nil
	}
	if selected.ModID == 0 {
		selected.ModID = modID
	}
	return selected, mapCurseDependencies(selected.Dependencies), nil
}

func (m *Manager) getCurseFileDownloadURL(ctx context.Context, modID, fileID int64) (string, error) {
	var response struct {
		Data string `json:"data"`
	}
	endpoint := fmt.Sprintf("%s/mods/%d/files/%d/download-url", m.curseForgeBase(), modID, fileID)
	if err := m.doJSON(ctx, http.MethodGet, endpoint, nil, m.curseForgeHeaders(), &response); err != nil {
		return "", err
	}
	return response.Data, nil
}

func (m *Manager) resolveCurseForgeAddonGraph(
	ctx context.Context,
	projectID string,
	fileID int64,
	gameVersion string,
	includeDependencies bool,
) (resolvedAddonFile, []resolvedAddonFile, error) {
	file, dependencies, err := m.resolveCurseForgeFile(ctx, projectID, fileID, gameVersion)
	if err != nil {
		return resolvedAddonFile{}, nil, err
	}
	if file == nil {
		return resolvedAddonFile{}, nil, fmt.Errorf("no compatible CurseForge file found")
	}
	root := toResolvedCurseForgeFile(projectID, *file)
	if !includeDependencies {
		return root, nil, nil
	}
	visited := map[string]struct{}{root.ProjectID: {}}
	resolvedDeps, err := m.resolveCurseForgeDependencies(ctx, gameVersion, dependencies, visited)
	if err != nil {
		return resolvedAddonFile{}, nil, err
	}
	return root, resolvedDeps, nil
}

func (m *Manager) resolveCurseForgeDependencies(
	ctx context.Context,
	gameVersion string,
	dependencies []Dependency,
	visited map[string]struct{},
) ([]resolvedAddonFile, error) {
	resolved := make([]resolvedAddonFile, 0)
	for _, dep := range dependencies {
		if !dep.Required {
			continue
		}
		projectID := strings.TrimSpace(dep.ProjectID)
		if projectID == "" {
			return nil, fmt.Errorf("required CurseForge dependency has no project id")
		}
		if _, ok := visited[projectID]; ok {
			continue
		}
		visited[projectID] = struct{}{}

		file, nestedDeps, err := m.resolveCurseForgeFile(ctx, projectID, dep.FileID, gameVersion)
		if err != nil {
			return nil, fmt.Errorf("failed to resolve CurseForge dependency %s: %w", projectID, err)
		}
		if file == nil {
			return nil, fmt.Errorf("no compatible CurseForge dependency found for project %s", projectID)
		}
		nested, err := m.resolveCurseForgeDependencies(ctx, gameVersion, nestedDeps, visited)
		if err != nil {
			return nil, err
		}
		resolved = append(resolved, nested...)
		resolved = append(resolved, toResolvedCurseForgeFile(projectID, *file))
	}
	return resolved, nil
}

func (m *Manager) enrichCurseForgeDependencyNames(ctx context.Context, dependencies []resolvedAddonFile) error {
	ids := make([]int64, 0, len(dependencies))
	seen := make(map[int64]struct{})
	for _, dep := range dependencies {
		modID, err := strconv.ParseInt(dep.ProjectID, 10, 64)
		if err != nil || modID <= 0 {
			continue
		}
		if _, ok := seen[modID]; ok {
			continue
		}
		seen[modID] = struct{}{}
		ids = append(ids, modID)
	}
	mods, err := m.fetchCurseForgeMods(ctx, ids)
	if err != nil {
		return err
	}
	for i := range dependencies {
		if mod, ok := mods[dependencies[i].ProjectID]; ok {
			if name := strings.TrimSpace(mod.Name); name != "" {
				dependencies[i].Name = name
			}
			if dependencies[i].IconURL == "" {
				dependencies[i].IconURL = mod.iconURL()
			}
		}
		if strings.TrimSpace(dependencies[i].Name) == "" {
			dependencies[i].Name = dependencies[i].ProjectID
		}
	}
	return nil
}

func toResolvedCurseForgeFile(projectID string, file curseFile) resolvedAddonFile {
	pid := strings.TrimSpace(projectID)
	if file.ModID != 0 {
		pid = strconv.FormatInt(file.ModID, 10)
	}
	label := strings.TrimSpace(file.DisplayName)
	if label == "" {
		label = file.FileName
	}
	return resolvedAddonFile{
		Source:       AddonSourceCurseForge,
		ProjectID:    pid,
		VersionID:    strconv.FormatInt(file.ID, 10),
		FileID:       file.ID,
		Name:         pid,
		VersionLabel: label,
		Filename:     file.FileName,
		CurseForge:   &file,
	}
}

func curseSearchRelevanceScore(query, name, slug string) int {
	q := strings.ToLower(strings.TrimSpace(query))
	n := strings.ToLower(strings.TrimSpace(name))
	s := strings.ToLower(strings.TrimSpace(slug))
	if q == "" {
		return 0
	}
	switch {
	case n == q || s == q:
		return 500
	case strings.HasPrefix(n, q) || strings.HasPrefix(s, q):
		return 400
	case strings.Contains(n, q) || strings.Contains(s, q):
		return 300
	}
	score := 0
	for part := range strings.FieldsSeq(q) {
		if part == "" {
			continue
		}
		if strings.HasPrefix(n, part) || strings.HasPrefix(s, part) {
			score += 80
		} else if strings.Contains(n, part) || strings.Contains(s, part) {
			score += 30
		}
	}
	return score
}

func sanitizeCategories(categories []string) []string {
	if len(categories) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(categories))
	out := make([]string, 0, len(categories))
	for _, cat := range categories {
		trimmed := strings.TrimSpace(cat)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func normalizeReleaseTypes(types []string) map[ReleaseType]bool {
	if len(types) == 0 {
		return nil
	}
	allowed := make(map[ReleaseType]bool, len(types))
	for _, raw := range types {
		switch ReleaseType(strings.ToLower(strings.TrimSpace(raw))) {
		case ReleaseTypeRelease:
			allowed[ReleaseTypeRelease] = true
		case ReleaseTypeBeta:
			allowed[ReleaseTypeBeta] = true
		case ReleaseTypeAlpha:
			allowed[ReleaseTypeAlpha] = true
		case ReleaseTypeUnknown:
			allowed[ReleaseTypeUnknown] = true
		}
	}
	if len(allowed) == 0 || len(allowed) == 4 {
		return nil
	}
	return allowed
}

func matchesReleaseTypes(rt ReleaseType, allowed map[ReleaseType]bool) bool {
	if len(allowed) == 0 {
		return true
	}
	if rt == ReleaseTypeRelease || rt == ReleaseTypeBeta || rt == ReleaseTypeAlpha || rt == ReleaseTypeUnknown {
		return allowed[rt]
	}
	return allowed[ReleaseTypeUnknown]
}

func filterAddonVersionsByReleaseTypes(versions []AddonVersion, allowed map[ReleaseType]bool) []AddonVersion {
	if len(allowed) == 0 {
		return versions
	}
	filtered := make([]AddonVersion, 0, len(versions))
	for _, v := range versions {
		if matchesReleaseTypes(v.ReleaseType, allowed) {
			filtered = append(filtered, v)
		}
	}
	return filtered
}

func containsStringIgnoreCase(items []string, value string) bool {
	for _, item := range items {
		if strings.EqualFold(item, value) {
			return true
		}
	}
	return false
}
