# NaviServer Hytale Plugin

Official Hytale Dedicated Server plugin for [NaviServer](https://github.com/andre-carbajal/NaviServer), built with [`naviserver-plugin-sdk`](https://github.com/andre-carbajal/naviserver-plugin-sdk).

Uses a built-in Go OAuth2 device-authorization and asset downloader, automatically provisions Java 25 (Eclipse Temurin), and manages `HytaleServer.jar`, `Assets.zip`, and `config.json` over UDP/QUIC.

## Supported Platforms

- `linux/amd64`
- `linux/arm64`
- `darwin/amd64`
- `darwin/arm64`
- `windows/amd64`
- `windows/arm64`

## Development

### Test & Vet

```bash
go test -race -count=1 ./...
go vet ./...
```

### Build

```bash
go build -trimpath \
  -ldflags "-X github.com/andre-carbajal/plugin-hytale/internal/hytale.PluginVersion=1.0.0" \
  -o hytale ./cmd/hytale
```

### CLI Flags

- `--manifest` — prints the plugin JSON manifest to stdout
- `--write-ui <dir>` — exports `create.html` and `account.html` into `<dir>`
- `--write-assets <dir>` — exports plugin icon assets into `<dir>/assets/`
- *(no flags)* — runs the NaviServer stdio JSON-RPC plugin server

## Releases

Push a semantic version tag (for example `v1.0.0`) to trigger `.github/workflows/release.yml`:

```bash
git tag v1.0.0
git push origin v1.0.0
```

The release workflow runs tests and `go vet`, cross-compiles `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`, and `windows/arm64`, packages `hytale_<version>_<os>_<arch>.zip` and `.zip.sha256` checksum files, and uploads them to the GitHub Release.
