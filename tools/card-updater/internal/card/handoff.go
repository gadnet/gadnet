package card

import "time"

const (
	HandoffFile   = "gadnet-offline.json"
	OverlayFile   = "gadnet-offline-overlay.tgz"
	ExtrasFile    = "gadnet-offline-extras.tar"
	ReadyFile     = "gadnet-offline-ready.json"
	HandoffSchema = 1
)

type RouterInfo struct {
	Hostname string `json:"hostname"`
	Version  string `json:"version"`
	Overlay  string `json:"overlay"`
}

type ImageInfo struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
}

type Handoff struct {
	Schema      int               `json:"schema"`
	Written     time.Time         `json:"written"`
	ToolVersion string            `json:"tool_version"`
	Router      RouterInfo        `json:"router"`
	Image       ImageInfo         `json:"image"`
	Files       map[string]string `json:"files"`
}

type Ready struct {
	Schema        int       `json:"schema"`
	Written       time.Time `json:"written"`
	HandoffSHA256 string    `json:"handoff_sha256"`
}
