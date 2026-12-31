package jvm

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestResolveTemurinGitHubAssetURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/adoptium/temurin25-binaries/releases/latest" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"assets": []map[string]string{
				{
					"name":                 "OpenJDK25U-jdk_x64_linux_hotspot_25.0.1_8.tar.gz",
					"browser_download_url": "https://example.test/jdk.tar.gz",
				},
				{
					"name":                 "OpenJDK25U-jre_x64_linux_hotspot_25.0.1_8.tar.gz",
					"browser_download_url": "https://example.test/jre.tar.gz",
				},
			},
		})
	}))
	defer srv.Close()

	mgr := NewManager(t.TempDir())
	mgr.GitHubAPIBaseURL = srv.URL
	mgr.HTTPClient = srv.Client()

	got, err := mgr.resolveTemurinGitHubAssetURL(context.Background(), srv.Client(), 25, "linux", "x64", ".tar.gz")
	if err != nil {
		t.Fatalf("resolveTemurinGitHubAssetURL failed: %v", err)
	}
	if got != "https://example.test/jre.tar.gz" {
		t.Fatalf("expected JRE download URL, got %q", got)
	}
}

func TestParseJavaMajorVersionAndValidateJavaVersion(t *testing.T) {
	cases := []struct {
		output string
		major  int
		ok     bool
	}{
		{`openjdk version "21.0.3" 2024-04-16`, 21, true},
		{`openjdk version "25.0.1" 2025-10-21`, 25, true},
		{`java version "25"`, 25, true},
		{`no version here`, 0, false},
	}
	for _, tc := range cases {
		major, ok := parseJavaMajorVersion(tc.output)
		if ok != tc.ok || major != tc.major {
			t.Fatalf("parseJavaMajorVersion(%q) = (%d, %v), want (%d, %v)", tc.output, major, ok, tc.major, tc.ok)
		}
	}

	if runtime.GOOS == "windows" {
		return
	}
	dir := t.TempDir()
	javaBin := filepath.Join(dir, "java")
	if err := os.WriteFile(javaBin, []byte("#!/bin/sh\nprintf 'openjdk version \"25.0.1\"\\n' >&2\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if ok, _ := validateJavaVersion(context.Background(), javaBin, 25); !ok {
		t.Fatal("expected java 25 to validate >= 25")
	}
}

func TestUntarRejectsSymlinkEscape(t *testing.T) {
	tarPath := filepath.Join(t.TempDir(), "bad.tar.gz")
	f, err := os.Create(tarPath)
	if err != nil {
		t.Fatal(err)
	}
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	_ = tw.WriteHeader(&tar.Header{
		Name:     "jre/escape",
		Typeflag: tar.TypeSymlink,
		Linkname: "../../etc/passwd",
	})
	_ = tw.Close()
	_ = gw.Close()
	_ = f.Close()

	if err := Untar(tarPath, t.TempDir()); err == nil {
		t.Fatal("expected symlink escape error")
	}
}
