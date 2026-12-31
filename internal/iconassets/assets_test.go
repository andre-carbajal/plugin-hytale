package iconassets

import (
	"bytes"
	"image/png"
	"os"
	"path/filepath"
	"testing"
)

func TestEmbeddedHytaleIconExportsAsPNGAsset(t *testing.T) {
	dir := t.TempDir()
	if err := WriteHytale(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "assets", Hytale)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > 2*1024*1024 {
		t.Fatalf("%s exceeds 2 MiB: %d bytes", Hytale, len(data))
	}
	config, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("%s is not a PNG: %v", Hytale, err)
	}
	if config.Width > 1024 || config.Height > 1024 {
		t.Fatalf("%s exceeds 1024 px: %dx%d", Hytale, config.Width, config.Height)
	}
}
