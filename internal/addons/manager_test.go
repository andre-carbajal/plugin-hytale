package addons

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func newMockCurseForgeServer(t *testing.T, modJar, depZip []byte) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var searchCalls atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(curseForgeAPIKeyHeader) == "" {
			http.Error(w, "missing key", http.StatusForbidden)
			return
		}
		switch {
		case r.URL.Path == "/categories" && r.URL.Query().Get("classesOnly") == "true":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"id": 910, "name": "Mods", "slug": "mods", "isClass": true},
					{"id": 911, "name": "Prefabs", "slug": "prefabs", "isClass": true},
				},
			})
		case r.URL.Path == "/categories":
			if r.URL.Query().Get("classId") != "910" {
				http.Error(w, "expected classId=910", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"id": 5001, "name": "World Gen", "slug": "world-gen", "isClass": false},
					{"id": 5002, "name": "Utility", "slug": "utility", "isClass": false},
				},
			})
		case r.URL.Path == "/games/70216/versions":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"type": 1, "name": "Hytale", "slug": "hytale", "versions": []string{"Early Access", "2026.12.10"}},
				},
			})
		case r.URL.Path == "/mods/search":
			searchCalls.Add(1)
			if r.URL.Query().Get("gameId") != "70216" || r.URL.Query().Get("classId") != "910" {
				http.Error(w, "unexpected gameId/classId", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{
						"id":            101,
						"name":          "Hytale Magic",
						"slug":          "hytale-magic",
						"summary":       "Adds spells",
						"downloadCount": 1200,
						"authors":       []map[string]any{{"name": "ArcaneDev"}},
						"logo":          map[string]any{"url": "https://cdn.example/magic.png"},
						"links":         map[string]any{"websiteUrl": "https://www.curseforge.com/hytale/mods/hytale-magic"},
						"latestFiles": []map[string]any{
							{
								"id":           2001,
								"modId":        101,
								"displayName":  "v1.0.0",
								"fileName":     "hytale-magic-1.0.0.jar",
								"releaseType":  1,
								"fileDate":     "2026-12-11T00:00:00Z",
								"downloadUrl":  srv.URL + "/files/hytale-magic-1.0.0.jar",
								"gameVersions": []string{"Early Access", "2026.12.10"},
								"dependencies": []map[string]any{
									{"modId": 202, "fileId": 3001, "relationType": 3},
								},
								"fileFingerprint": curseForgeFingerprint(modJar),
							},
						},
					},
				},
				"pagination": map[string]any{"index": 0, "resultCount": 1, "totalCount": 1},
			})
		case r.URL.Path == "/mods/101/files":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{
						"id":              2002,
						"modId":           101,
						"displayName":     "v1.1.0",
						"fileName":        "hytale-magic-1.1.0.jar",
						"releaseType":     1,
						"fileDate":        "2026-12-15T00:00:00Z",
						"downloadUrl":     srv.URL + "/files/hytale-magic-1.1.0.jar",
						"gameVersions":    []string{"Early Access", "2026.12.10"},
						"dependencies":    []map[string]any{{"modId": 202, "fileId": 3001, "relationType": 3}},
						"fileFingerprint": 999999,
					},
					{
						"id":              2001,
						"modId":           101,
						"displayName":     "v1.0.0",
						"fileName":        "hytale-magic-1.0.0.jar",
						"releaseType":     1,
						"fileDate":        "2026-12-11T00:00:00Z",
						"downloadUrl":     srv.URL + "/files/hytale-magic-1.0.0.jar",
						"gameVersions":    []string{"Early Access", "2026.12.10"},
						"dependencies":    []map[string]any{{"modId": 202, "fileId": 3001, "relationType": 3}},
						"fileFingerprint": curseForgeFingerprint(modJar),
					},
				},
				"pagination": map[string]any{"index": 0, "resultCount": 2, "totalCount": 2},
			})
		case r.URL.Path == "/mods/202/files":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{
						"id":              3001,
						"modId":           202,
						"displayName":     "CoreLib 1.0",
						"fileName":        "corelib-1.0.zip",
						"releaseType":     1,
						"fileDate":        "2026-12-10T00:00:00Z",
						"downloadUrl":     srv.URL + "/files/corelib-1.0.zip",
						"gameVersions":    []string{"Early Access", "2026.12.10"},
						"fileFingerprint": curseForgeFingerprint(depZip),
					},
				},
				"pagination": map[string]any{"index": 0, "resultCount": 1, "totalCount": 1},
			})
		case r.URL.Path == "/mods" && r.Method == http.MethodPost:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"id": 101, "name": "Hytale Magic", "slug": "hytale-magic", "links": map[string]any{"websiteUrl": "https://www.curseforge.com/hytale/mods/hytale-magic"}, "logo": map[string]any{"url": "https://cdn.example/magic.png"}},
					{"id": 202, "name": "CoreLib", "slug": "corelib", "links": map[string]any{"websiteUrl": "https://www.curseforge.com/hytale/mods/corelib"}, "logo": map[string]any{"url": "https://cdn.example/core.png"}},
				},
			})
		case r.URL.Path == "/fingerprints" && r.Method == http.MethodPost:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"exactMatches": []map[string]any{
						{
							"file": map[string]any{
								"id":              2001,
								"modId":           101,
								"displayName":     "v1.0.0",
								"fileName":        "hytale-magic-1.0.0.jar",
								"releaseType":     1,
								"fileFingerprint": curseForgeFingerprint(modJar),
							},
							"mod": map[string]any{"id": 101, "name": "Hytale Magic", "slug": "hytale-magic"},
						},
						{
							"file": map[string]any{
								"id":              3001,
								"modId":           202,
								"displayName":     "CoreLib 1.0",
								"fileName":        "corelib-1.0.zip",
								"releaseType":     1,
								"fileFingerprint": curseForgeFingerprint(depZip),
							},
							"mod": map[string]any{"id": 202, "name": "CoreLib", "slug": "corelib"},
						},
					},
				},
			})
		case r.URL.Path == "/files/hytale-magic-1.0.0.jar":
			_, _ = w.Write(modJar)
		case r.URL.Path == "/files/hytale-magic-1.1.0.jar":
			_, _ = w.Write([]byte("jar-v1.1.0"))
		case r.URL.Path == "/files/corelib-1.0.zip":
			_, _ = w.Write(depZip)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &searchCalls
}

func TestCurseForgeKeyRequiredAndSourceValidation(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(&ServerContext{ID: "srv-1", Version: "2026.12.10-abc", Status: "STOPPED"}, dir, "", nil)
	ctx := context.Background()

	if _, err := mgr.SearchAddonsWithOptions(ctx, "srv-1", SearchRequest{Source: "curseforge"}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "curseforge api key is not configured") {
		t.Fatalf("expected missing curseforge api key error, got %v", err)
	}
	if _, err := mgr.SearchAddonsWithOptions(ctx, "srv-1", SearchRequest{Source: "modrinth"}); err == nil || !strings.Contains(err.Error(), "unsupported source") {
		t.Fatalf("expected unsupported source error, got %v", err)
	}
}

func TestHytaleCurseForgeLifecycle(t *testing.T) {
	modJar := []byte("fake-hytale-mod-jar")
	depZip := []byte("fake-hytale-corelib-zip")
	cfServer, searchCalls := newMockCurseForgeServer(t, modJar, depZip)

	dir := t.TempDir()
	srvCtx := &ServerContext{ID: "srv-1", Version: "2026.12.10-abc123", Status: "STOPPED"}
	mgr := NewManager(srvCtx, dir, "secret-cf-key", cfServer.Client())
	mgr.CurseForgeBaseURL = cfServer.URL
	ctx := context.Background()

	// Initial empty list exposes CurseForge source & versions.
	initial, err := mgr.ListAddons(ctx, "srv-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(initial.Sources) != 1 || initial.Sources[0] != AddonSourceCurseForge || len(initial.GameVersions) != 2 {
		t.Fatalf("unexpected initial list metadata: %+v", initial)
	}

	// Categories
	cats, err := mgr.ListAddonCategories(ctx, "srv-1", "curseforge")
	if err != nil || len(cats.Categories) != 2 || cats.Categories[0].Name != "Utility" {
		t.Fatalf("unexpected categories: %+v err=%v", cats, err)
	}

	// Search
	searchRes, err := mgr.SearchAddonsWithOptions(ctx, "srv-1", SearchRequest{
		Source:      "curseforge",
		Query:       "magic",
		GameVersion: "2026.12.10-abc123",
	})
	if err != nil || len(searchRes.Items) != 1 || searchRes.Items[0].ProjectID != "101" || searchCalls.Load() != 1 {
		t.Fatalf("unexpected search result: %+v err=%v", searchRes, err)
	}

	// Preview install resolves required .zip dependency
	preview, err := mgr.PreviewInstallAddon(ctx, "srv-1", InstallPreviewRequest{
		Source:    AddonSourceCurseForge,
		ProjectID: "101",
		FileID:    2001,
	})
	if err != nil || len(preview.Dependencies) != 1 || preview.Dependencies[0].Filename != "corelib-1.0.zip" || preview.Dependencies[0].Name != "CoreLib" {
		t.Fatalf("unexpected preview dependencies: %+v err=%v", preview, err)
	}

	// Install .jar mod + .zip dependency into mods/
	if err := mgr.InstallAddon(ctx, "srv-1", InstallRequest{
		Source:              AddonSourceCurseForge,
		ProjectID:           "101",
		FileID:              2001,
		IncludeDependencies: true,
	}); err != nil {
		t.Fatalf("install failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "mods", "hytale-magic-1.0.0.jar")); err != nil {
		t.Fatalf("expected installed jar: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "mods", "corelib-1.0.zip")); err != nil {
		t.Fatalf("expected installed dependency zip: %v", err)
	}

	// Sync detects update_available for 101 -> 2002
	listed, err := mgr.SyncAddons(ctx, "srv-1")
	if err != nil || len(listed.Items) != 2 {
		t.Fatalf("unexpected listed items: %+v err=%v", listed, err)
	}
	var magic *Addon
	for i := range listed.Items {
		if listed.Items[i].ProjectID == "101" {
			magic = &listed.Items[i]
		}
	}
	if magic == nil || magic.Status != AddonStatusUpdateAvailable || magic.Latest == nil || magic.Latest.FileID != 2002 {
		t.Fatalf("expected update_available to 2002, got %+v", magic)
	}

	// UpdateAll upgrades hytale-magic-1.0.0.jar -> hytale-magic-1.1.0.jar and removes old jar
	updated, err := mgr.UpdateAllAddons(ctx, "srv-1", true)
	if err != nil || len(updated.Updated) != 1 {
		t.Fatalf("update all failed: %+v err=%v", updated, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "mods", "hytale-magic-1.1.0.jar")); err != nil {
		t.Fatalf("expected updated jar: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "mods", "hytale-magic-1.0.0.jar")); !os.IsNotExist(err) {
		t.Fatalf("expected old jar removed, stat err=%v", err)
	}

	// Disable/enable .zip dependency
	if err := mgr.SetAddonDisabled("srv-1", "corelib-1.0.zip", true); err != nil {
		t.Fatalf("disable failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "mods", "corelib-1.0.zip.disabled")); err != nil {
		t.Fatalf("expected disabled zip: %v", err)
	}
	if err := mgr.SetAddonDisabled("srv-1", "corelib-1.0.zip.disabled", false); err != nil {
		t.Fatalf("enable failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "mods", "corelib-1.0.zip")); err != nil {
		t.Fatalf("expected re-enabled zip: %v", err)
	}

	// Delete while RUNNING must fail
	mgr.UpdateAdapterContext(&ServerContext{ID: "srv-1", Version: "2026.12.10-abc123", Status: "RUNNING"}, dir, "secret-cf-key")
	if err := mgr.DeleteAddon("srv-1", "corelib-1.0.zip"); err == nil || !strings.Contains(err.Error(), "must be stopped") {
		t.Fatalf("expected running rejection, got %v", err)
	}
	mgr.UpdateAdapterContext(srvCtx, dir, "secret-cf-key")
	if err := mgr.DeleteAddon("srv-1", "corelib-1.0.zip"); err != nil {
		t.Fatalf("delete failed: %v", err)
	}
}
