package iconassets

import (
	"embed"
	"path/filepath"

	sdk "github.com/andre-carbajal/naviserver-plugin-sdk"
)

const Hytale = "hytale.png"

//go:embed hytale.png
var files embed.FS

func WriteHytale(directory string) error {
	return sdk.WriteEmbeddedFS(files, filepath.Join(directory, "assets"))
}
