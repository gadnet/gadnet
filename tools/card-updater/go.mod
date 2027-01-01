module gadnet.lan/card-updater

go 1.27.1

// FAT directory chains can be larger than their live entries; see PATCHES.md.
replace github.com/diskfs/go-diskfs => ./third_party/go-diskfs

require (
	github.com/cloudflare/circl v1.6.5
	github.com/crgimenes/glaze v0.0.86
	github.com/diskfs/go-diskfs v1.9.4
	golang.org/x/sys v0.49.0
	golang.org/x/term v0.47.0
)

require (
	github.com/ebitengine/purego v0.11.3 // indirect
	github.com/elliotwutingfeng/asciiset v0.0.0-20260129054604-cfde2086bc57 // indirect
	github.com/google/uuid v1.6.0 // indirect
	golang.org/x/crypto v0.54.0 // indirect
)
