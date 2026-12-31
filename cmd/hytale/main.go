package main

import (
	sdk "github.com/andre-carbajal/naviserver-plugin-sdk"
	adapter "github.com/andre-carbajal/plugin-hytale/internal/hytale"
	"github.com/andre-carbajal/plugin-hytale/internal/iconassets"
)

func main() {
	hytaleAdapter := adapter.New()
	sdk.RunCLI(sdk.CLIOptions{
		Manifest:    adapter.Manifest,
		Handle:      hytaleAdapter.Handle,
		WriteAssets: iconassets.WriteHytale,
		UIFiles: map[string][]byte{
			"create.html":  adapter.CreationHTML,
			"account.html": adapter.AccountHTML,
		},
	})
}
