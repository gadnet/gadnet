package source

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"gadnet.lan/card-updater/internal/card"
)

var (
	BootExtras = []string{".gadnet-provisioned", "gadnet/apkovl-pubkey.slhdsa.pem"}
	RootExtras = []string{
		"etc/gadnet/ca/.keypass",
		"data/encrypted/backup-slhdsa-priv.pem",
		"data/encrypted/backup-slhdsa-pub.pem",
		"var/lib/dhcp/dhcpd.leases",
	}
	RootExtraDirs = []string{
		"data/encrypted/mlkem",
		"var/lib/gadnet/history",
	}
)

const (
	defaultManifestURL = "https://updates.gadnet.pl/v1/manifest.json"
	defaultDeviceCert  = "etc/gadnet/certs/device-identity.pem"
	defaultDeviceKey   = "etc/gadnet/certs/device-identity.key"
)

var ErrNoSettings = errors.New("no saved router settings on this card")

type Info struct {
	Hostname    string    `json:"hostname"`
	Version     string    `json:"version"`
	Overlay     string    `json:"overlay"`
	OverlayTime time.Time `json:"overlay_time"`
	OverlaySize int64     `json:"overlay_size"`
	ManifestURL string    `json:"manifest_url"`
	HasIdentity bool      `json:"has_identity"`
	Pending bool `json:"pending"`
}

type Settings struct {
	Info
	Dir         string
	OverlayPath string
	ExtrasPath  string
	Files       map[string]string
	DeviceCert  []byte
	DeviceKey   []byte
	Missing     []string
}

var overlayName = regexp.MustCompile(`(?i)^[a-z0-9][a-z0-9._-]*\.apkovl\.tar\.gz$`)

func newestOverlay(c *card.Card) (string, time.Time, int64, error) {
	entries, err := c.ReadDirInfo("/")
	if err != nil {
		return "", time.Time{}, 0, err
	}
	var cands []card.DirInfo
	for _, e := range entries {
		if !e.IsDir && overlayName.MatchString(e.Name) {
			cands = append(cands, e)
		}
	}
	if len(cands) == 0 {
		return "", time.Time{}, 0, ErrNoSettings
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].ModTime.After(cands[j].ModTime) })
	return cands[0].Name, cands[0].ModTime, cands[0].Size, nil
}

type ProgressFunc func(done, total int64)

type progressWriter struct {
	w          io.Writer
	done       int64
	total      int64
	onProgress ProgressFunc
	lastCall   time.Time
}

func (p *progressWriter) Write(b []byte) (int, error) {
	n, err := p.w.Write(b)
	p.done += int64(n)
	now := time.Now()
	if p.onProgress != nil && (p.lastCall.IsZero() || now.Sub(p.lastCall) >= 200*time.Millisecond || p.done >= p.total) {
		p.lastCall = now
		p.onProgress(p.done, p.total)
	}
	return n, err
}

func Inspect(c *card.Card) (*Info, error) {
	return InspectProgress(c, nil)
}

func InspectProgress(c *card.Card, progress ProgressFunc) (*Info, error) {
	name, mtime, size, err := newestOverlay(c)
	var pending *card.Handoff
	if errors.Is(err, ErrNoSettings) {
		if h, herr := readHandoff(c); herr == nil {
			pending, name, err = h, card.OverlayFile, nil
			if st, serr := c.Stat(name); serr == nil {
				mtime, size = st.ModTime, st.Size
			}
		}
	}
	if err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	go func() {
		var out io.Writer = pw
		if progress != nil && size > 0 {
			out = &progressWriter{w: pw, total: size, onProgress: progress}
		}
		_, err := c.CopyOut(name, out)
		pw.CloseWithError(err)
	}()
	facts, err := readOverlayFacts(pr)
	pr.CloseWithError(errors.New("done"))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	info := facts.info
	info.Overlay, info.OverlayTime, info.OverlaySize = name, mtime, size
	if pending != nil {
		info.Overlay, info.Pending = pending.Router.Overlay, true
	}
	return &info, nil
}

func readHandoff(c *card.Card) (*card.Handoff, error) {
	if !c.Exists(card.HandoffFile) || !c.Exists(card.OverlayFile) || !c.Exists(card.ExtrasFile) {
		return nil, ErrNoSettings
	}
	b, err := c.ReadFile(card.HandoffFile)
	if err != nil {
		return nil, err
	}
	var h card.Handoff
	if err := json.Unmarshal(b, &h); err != nil || !overlayName.MatchString(h.Router.Overlay) {
		return nil, fmt.Errorf("%w (damaged %s)", ErrNoSettings, card.HandoffFile)
	}
	return &h, nil
}

func Copy(c *card.Card, parent string) (*Settings, error) {
	name, mtime, size, err := newestOverlay(c)
	if errors.Is(err, ErrNoSettings) {
		if h, herr := readHandoff(c); herr == nil {
			return copyHandoff(c, h, parent)
		}
	}
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(parent, FolderPrefix+time.Now().Format("20060102-150405"))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Settings{Dir: dir, Files: map[string]string{}}

	s.OverlayPath = filepath.Join(dir, name)
	sum, err := copyHashed(s.OverlayPath, func(w io.Writer) error {
		_, err := c.CopyOut(name, w)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("copy %s: %w", name, err)
	}
	s.Files[card.OverlayFile] = sum
	f, err := os.Open(s.OverlayPath)
	if err != nil {
		return nil, err
	}
	facts, err := readOverlayFacts(bufio.NewReader(f))
	f.Close()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	s.Info = facts.info
	s.Info.Overlay, s.Info.OverlayTime, s.Info.OverlaySize = name, mtime, size
	s.DeviceCert, s.DeviceKey = facts.cert, facts.key

	s.ExtrasPath = filepath.Join(dir, card.ExtrasFile)
	sum, err = copyHashed(s.ExtrasPath, func(w io.Writer) error {
		tw := &tarWriter{Writer: tar.NewWriter(w), dirs: map[string]bool{}}
		for _, rel := range BootExtras {
			if !c.Exists(rel) {
				s.Missing = append(s.Missing, "boot/"+rel)
				continue
			}
			data, err := c.ReadFile(rel)
			if err != nil {
				return fmt.Errorf("read %s: %w", rel, err)
			}
			if err := tw.file("boot/"+rel, data, 0, 0, 0o600); err != nil {
				return err
			}
		}
		entries, missing, err := c.ReadRootTree(RootExtras, RootExtraDirs)
		if err != nil {
			return err
		}
		for _, m := range missing {
			s.Missing = append(s.Missing, "root/"+m)
		}
		for _, e := range entries {
			if e.Dir {
				err = tw.dir("root/"+e.Path, e.UID, e.GID, int64(e.Mode))
			} else {
				err = tw.file("root/"+e.Path, e.Data, e.UID, e.GID, int64(e.Mode))
			}
			if err != nil {
				return err
			}
		}
		return tw.Close()
	})
	if err != nil {
		return nil, fmt.Errorf("copy the settings from the card: %w", err)
	}
	s.Files[card.ExtrasFile] = sum
	return s, nil
}

func copyHandoff(c *card.Card, h *card.Handoff, parent string) (*Settings, error) {
	dir := filepath.Join(parent, FolderPrefix+time.Now().Format("20060102-150405"))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Settings{Dir: dir, Files: map[string]string{}}
	s.OverlayPath = filepath.Join(dir, h.Router.Overlay)
	s.ExtrasPath = filepath.Join(dir, card.ExtrasFile)
	for name, path := range map[string]string{card.OverlayFile: s.OverlayPath, card.ExtrasFile: s.ExtrasPath} {
		sum, err := copyHashed(path, func(w io.Writer) error {
			_, err := c.CopyOut(name, w)
			return err
		})
		if err != nil {
			return nil, fmt.Errorf("copy %s: %w", name, err)
		}
		if want := h.Files[name]; want != "" && want != sum {
			return nil, fmt.Errorf("%s on the card is damaged (checksum differs) - use the settings folder from the first run", name)
		}
		s.Files[name] = sum
	}
	f, err := os.Open(s.OverlayPath)
	if err != nil {
		return nil, err
	}
	facts, err := readOverlayFacts(bufio.NewReader(f))
	f.Close()
	if err != nil {
		return nil, err
	}
	s.Info = facts.info
	s.Info.Overlay, s.Info.Pending = h.Router.Overlay, true
	s.DeviceCert, s.DeviceKey = facts.cert, facts.key
	return s, nil
}

const FolderPrefix = "GADNET-settings-"

func LoadFolder(dir string) (*Settings, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var overlay string
	for _, e := range entries {
		if !e.IsDir() && overlayName.MatchString(e.Name()) {
			if overlay != "" {
				return nil, fmt.Errorf("%s holds more than one overlay", dir)
			}
			overlay = e.Name()
		}
	}
	extras := filepath.Join(dir, card.ExtrasFile)
	if overlay == "" {
		return nil, fmt.Errorf("%w (%s holds no overlay)", ErrNoSettings, dir)
	}
	if _, err := os.Stat(extras); err != nil {
		return nil, fmt.Errorf("%w (%s holds no %s)", ErrNoSettings, dir, card.ExtrasFile)
	}
	s := &Settings{Dir: dir, Files: map[string]string{}}
	s.OverlayPath = filepath.Join(dir, overlay)
	s.ExtrasPath = extras
	for name, path := range map[string]string{card.OverlayFile: s.OverlayPath, card.ExtrasFile: s.ExtrasPath} {
		sum, err := fileSum(path)
		if err != nil {
			return nil, err
		}
		s.Files[name] = sum
	}
	f, err := os.Open(s.OverlayPath)
	if err != nil {
		return nil, err
	}
	facts, err := readOverlayFacts(bufio.NewReader(f))
	f.Close()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", s.OverlayPath, err)
	}
	s.Info = facts.info
	s.Info.Overlay = overlay
	if st, err := os.Stat(s.OverlayPath); err == nil {
		s.Info.OverlayTime, s.Info.OverlaySize = st.ModTime(), st.Size()
	}
	s.DeviceCert, s.DeviceKey = facts.cert, facts.key
	return s, nil
}

func FindFolders(parent string) ([]*Settings, error) {
	entries, err := os.ReadDir(parent)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []*Settings
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), FolderPrefix) {
			continue
		}
		if s, err := LoadFolder(filepath.Join(parent, e.Name())); err == nil {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Dir > out[j].Dir })
	return out, nil
}

func fileSum(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

type tarWriter struct {
	*tar.Writer
	dirs map[string]bool
}

func (t *tarWriter) dir(name string, uid, gid int, mode int64) error {
	if t.dirs[name] {
		return nil
	}
	t.dirs[name] = true
	return t.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: name + "/", Mode: mode, Uid: uid, Gid: gid, ModTime: time.Now()})
}

func (t *tarWriter) file(name string, data []byte, uid, gid int, mode int64) error {
	parts := strings.Split(name, "/")
	for i := 1; i < len(parts); i++ {
		if err := t.dir(strings.Join(parts[:i], "/"), 0, 0, 0o755); err != nil {
			return err
		}
	}
	h := &tar.Header{Typeflag: tar.TypeReg, Name: name, Size: int64(len(data)), Mode: mode, Uid: uid, Gid: gid, ModTime: time.Now()}
	if err := t.WriteHeader(h); err != nil {
		return err
	}
	_, err := t.Write(data)
	return err
}

func copyHashed(path string, fill func(io.Writer) error) (string, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	if err := fill(io.MultiWriter(f, h)); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), f.Close()
}

type overlayFacts struct {
	info      Info
	cert, key []byte
}

var confLine = regexp.MustCompile(`^[ \t]*(?:export[ \t]+)?([A-Z][A-Z0-9_]*)=(.*)$`)

func confValue(conf, key string) string {
	for _, line := range strings.Split(conf, "\n") {
		m := confLine.FindStringSubmatch(line)
		if m == nil || m[1] != key {
			continue
		}
		v := strings.TrimSpace(m[2])
		if i := strings.Index(v, " #"); i >= 0 && !strings.HasPrefix(v, `"`) && !strings.HasPrefix(v, "'") {
			v = v[:i]
		}
		return strings.Trim(strings.TrimSpace(v), `"'`)
	}
	return ""
}

func readOverlayFacts(r io.Reader) (*overlayFacts, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("not a gzip overlay: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	files := map[string][]byte{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("damaged overlay: %w", err)
		}
		name := strings.TrimPrefix(strings.TrimPrefix(h.Name, "./"), "/")
		if h.Typeflag != tar.TypeReg || h.Size > 1<<20 {
			continue
		}
		if name == "etc/hostname" || name == "etc/gadnet/system.conf" || strings.HasPrefix(name, "etc/gadnet/certs/") {
			b, err := io.ReadAll(tr)
			if err != nil {
				return nil, err
			}
			files[name] = b
		}
	}
	conf, ok := files["etc/gadnet/system.conf"]
	if !ok {
		return nil, fmt.Errorf("%w (the overlay has no etc/gadnet/system.conf)", ErrNoSettings)
	}
	c := string(conf)
	facts := &overlayFacts{}
	facts.info.Version = confValue(c, "GADNET_VERSION")
	facts.info.Hostname = strings.TrimSpace(string(files["etc/hostname"]))
	facts.info.ManifestURL = confValue(c, "UPDATE_MANIFEST_URL")
	if facts.info.ManifestURL == "" {
		facts.info.ManifestURL = defaultManifestURL
	}
	certPath := strings.TrimPrefix(confValue(c, "UPDATE_DEVICE_CERT_PATH"), "/")
	keyPath := strings.TrimPrefix(confValue(c, "UPDATE_DEVICE_KEY_PATH"), "/")
	if certPath == "" {
		certPath = defaultDeviceCert
	}
	if keyPath == "" {
		keyPath = defaultDeviceKey
	}
	facts.cert, facts.key = files[certPath], files[keyPath]
	facts.info.HasIdentity = len(facts.cert) > 0 && len(facts.key) > 0
	return facts, nil
}
