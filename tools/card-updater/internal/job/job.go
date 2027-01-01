package job

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"gadnet.lan/card-updater/internal/card"
	"gadnet.lan/card-updater/internal/disk"
	"gadnet.lan/card-updater/internal/flash"
	"gadnet.lan/card-updater/internal/imagecheck"
	"gadnet.lan/card-updater/internal/pkg"
	"gadnet.lan/card-updater/internal/release"
	"gadnet.lan/card-updater/internal/source"
)

const (
	StepIdle         = "idle"
	StepCopy         = "copy"
	StepBackup       = "backup"
	StepBackupVerify = "backup_verify"
	StepCheck        = "check"
	StepDownload     = "download"
	StepWrite        = "write"
	StepVerify       = "verify"
	StepSettings     = "settings"
	StepDone         = "done"
	StepFailed       = "failed"
)

type Card struct {
	disk.Disk
	GADNET          bool         `json:"gadnet"`
	Settings        *source.Info `json:"settings,omitempty"`
	Problem         string       `json:"problem,omitempty"`
	Folder          string       `json:"folder,omitempty"`
	WipeFingerprint string       `json:"wipe_fingerprint,omitempty"`
}

const FolderID = "folder:"

type Status struct {
	Step         string    `json:"step"`
	Done         int64     `json:"done"`
	Total        int64     `json:"total"`
	Started      time.Time `json:"started"`
	Error        string    `json:"error,omitempty"`
	ErrorCode    string    `json:"error_code,omitempty"`
	Router       string    `json:"router,omitempty"`
	FromVersion  string    `json:"from_version,omitempty"`
	ToVersion    string    `json:"to_version,omitempty"`
	SettingsDir  string    `json:"settings_dir,omitempty"`
	Missing      []string  `json:"missing,omitempty"`
	Offline      bool      `json:"offline"`
	Clean        bool      `json:"clean"`
	DownloadOnly bool      `json:"download_only,omitempty"`
	FullBackup   bool      `json:"full_backup"`
	BackupPath   string    `json:"backup_path,omitempty"`
}

type ScanStatus struct {
	Active bool   `json:"active"`
	Step   string `json:"step"`
	Name   string `json:"name,omitempty"`
	Mounts string `json:"mounts,omitempty"`
	Done   int64  `json:"done,omitempty"`
	Total  int64  `json:"total,omitempty"`
}

var manifestOverride string

type Opener func(d disk.Disk, write bool) (disk.Handle, error)

type Runner struct {
	WorkDir     string
	ToolVersion string
	Open        Opener
	List        func() ([]disk.Disk, error)
	Package *pkg.Package

	mu      sync.Mutex
	status  Status
	cancel  context.CancelFunc
	lastLog time.Time
	logStep string

	scanMu sync.Mutex
	scan   ScanStatus
}

func (r *Runner) ScanStatus() ScanStatus {
	r.scanMu.Lock()
	defer r.scanMu.Unlock()
	return r.scan
}

func (r *Runner) setScan(s ScanStatus) {
	r.scanMu.Lock()
	r.scan = s
	r.scanMu.Unlock()
}

func (r *Runner) set(f func(*Status)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f(&r.status)
	r.logStatusLocked()
}

func (r *Runner) logStatusLocked() {
	now := time.Now()
	if r.WorkDir == "" || (r.logStep == r.status.Step && now.Sub(r.lastLog) < 10*time.Second) {
		return
	}
	if err := os.MkdirAll(r.WorkDir, 0o700); err != nil {
		return
	}
	f, err := os.OpenFile(filepath.Join(r.WorkDir, "card-updater.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	if json.NewEncoder(f).Encode(struct {
		Time time.Time `json:"time"`
		Status
	}{now, r.status}) == nil {
		r.lastLog, r.logStep = now, r.status.Step
	}
}

func (r *Runner) Status() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.status
	if s.Step == "" {
		s.Step = StepIdle
	}
	return s
}

func jobInProgress(step string) bool {
	return step != "" && step != StepIdle && step != StepDone && step != StepFailed
}

func (r *Runner) Busy() bool {
	return jobInProgress(r.Status().Step)
}

func (r *Runner) CurrentPackage() *pkg.Package {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.Package
}

func (r *Runner) PackageImageSize() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.Package == nil {
		return 0
	}
	_, m, err := packageImage(r.Package, "")
	if err != nil {
		return 0
	}
	return m.ImageSize
}

func (r *Runner) SetPackage(p *pkg.Package) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if jobInProgress(r.status.Step) {
		return false
	}
	if r.Package != nil {
		r.Package.Close()
	}
	r.Package = p
	return true
}

func (r *Runner) Scan() ([]Card, error) {
	r.setScan(ScanStatus{Active: true, Step: "listing"})
	defer r.setScan(ScanStatus{})

	disks, err := r.List()
	if err != nil {
		return nil, err
	}
	cards := make([]Card, 0, len(disks))
	for _, d := range disks {
		c := Card{Disk: d}
		mounts := strings.Join(d.Mounts, ", ")
		r.setScan(ScanStatus{Active: true, Step: "found", Name: d.Name, Mounts: mounts})

		h, err := r.Open(d, false)
		if err != nil {
			c.Problem = "unreadable"
			cards = append(cards, c)
			continue
		}
		if gc, err := card.Open(h, false); err == nil {
			c.GADNET = true
			c.WipeFingerprint, _ = wipeFingerprint(gc)
			r.setScan(ScanStatus{Active: true, Step: "reading", Name: d.Name, Mounts: mounts})
			if info, err := source.InspectProgress(gc, func(done, total int64) {
				r.setScan(ScanStatus{Active: true, Step: "reading", Name: d.Name, Mounts: mounts, Done: done, Total: total})
			}); err == nil {
				c.Settings = info
			} else if errors.Is(err, source.ErrNoSettings) {
				c.Problem = "no_settings"
			} else {
				c.Problem = "damaged"
			}
		} else {
			c.Problem = "not_gadnet"
		}
		h.Close()
		cards = append(cards, c)
	}
	r.setScan(ScanStatus{Active: true, Step: "folders"})
	folders, err := source.FindFolders(r.WorkDir)
	if err != nil {
		return nil, err
	}
	for _, s := range folders {
		info := s.Info
		name := filepath.Base(s.Dir)
		cards = append(cards, Card{
			Disk:     disk.Disk{ID: FolderID + name, Name: name},
			GADNET:   true,
			Settings: &info,
			Folder:   s.Dir,
		})
	}
	return cards, nil
}

func (r *Runner) settingsFrom(sourceID string) (*source.Settings, error) {
	if name, ok := strings.CutPrefix(sourceID, FolderID); ok {
		if name == "" || name != filepath.Base(name) || !strings.HasPrefix(name, source.FolderPrefix) {
			return nil, fmt.Errorf("not a settings folder: %q", name)
		}
		return source.LoadFolder(filepath.Join(r.WorkDir, name))
	}
	srcDisk, err := r.find(sourceID)
	if err != nil {
		return nil, err
	}
	h, err := r.Open(srcDisk, false)
	if err != nil {
		return nil, err
	}
	gc, err := card.Open(h, false)
	if err != nil {
		h.Close()
		return nil, err
	}
	settings, err := source.Copy(gc, r.WorkDir)
	h.Close()
	if err != nil {
		return nil, err
	}
	ownToUser(settings.Dir)
	return settings, nil
}

func (r *Runner) Start(sourceID, targetID string) error {
	return r.start(sourceID, targetID, false)
}

func (r *Runner) StartWithBackup(sourceID, targetID string) error {
	if strings.HasPrefix(sourceID, FolderID) {
		return errors.New("a full card backup requires the original card, not a settings folder")
	}
	return r.startOptions(sourceID, targetID, false, true, "")
}

func wipeFingerprint(c *card.Card) (string, error) {
	dev := card.Aligned{Dev: c.Dev}
	var data [2*card.SectorSize + 8]byte
	if _, err := dev.ReadAt(data[:card.SectorSize], 0); err != nil {
		return "", err
	}
	if _, err := dev.ReadAt(data[card.SectorSize:2*card.SectorSize], c.Parts[0].Start); err != nil {
		return "", err
	}
	binary.LittleEndian.PutUint64(data[2*card.SectorSize:], uint64(c.Dev.Size()))
	return hexSum(data[:]), nil
}

func (r *Runner) Reinstall(targetID, fingerprint string) error {
	if hash, err := hex.DecodeString(fingerprint); err != nil || len(hash) != sha256.Size {
		return errors.New("select and confirm an existing GADNET card before erasing it")
	}
	return r.startOptions("", targetID, true, false, fingerprint)
}

func (r *Runner) Install(targetID string) error {
	return r.start("", targetID, true)
}

func (r *Runner) start(sourceID, targetID string, clean bool) error {
	return r.startOptions(sourceID, targetID, clean, false, "")
}

func (r *Runner) startOptions(sourceID, targetID string, clean, fullBackup bool, reinstallFingerprint string) error {
	step := StepCopy
	if clean {
		step = StepCheck
	}
	if fullBackup {
		step = StepBackup
	}
	return r.startJob(Status{Step: step, Clean: clean, FullBackup: fullBackup}, func(ctx context.Context) error {
		return r.runOptions(ctx, sourceID, targetID, clean, fullBackup, reinstallFingerprint)
	})
}

func (r *Runner) DownloadOnline(sourceID string) error {
	if sourceID == "" || strings.HasPrefix(sourceID, FolderID) {
		return errors.New("select the original GADNET card to download online")
	}
	return r.startJob(Status{Step: StepCopy, DownloadOnly: true}, func(ctx context.Context) error {
		settings, err := r.settingsFrom(sourceID)
		if err != nil {
			return err
		}
		r.set(func(s *Status) {
			s.Router, s.FromVersion, s.SettingsDir = settings.Hostname, settings.Version, settings.Dir
		})
		if _, _, _, err = r.download(ctx, settings); err != nil {
			return err
		}
		r.set(func(s *Status) { s.Step = StepDone })
		return nil
	})
}

func (r *Runner) startJob(status Status, run func(context.Context) error) error {
	r.mu.Lock()
	if jobInProgress(r.status.Step) {
		r.mu.Unlock()
		return errors.New("an update is already running")
	}
	if status.Clean && r.Package == nil {
		r.mu.Unlock()
		return errors.New("clean installation requires a program containing the system image (*.gadnet-package)")
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	status.Started = time.Now()
	r.status = status
	r.logStep = ""
	r.logStatusLocked()
	r.mu.Unlock()
	go func() {
		defer cancel()
		defer func() {
			if failure := recover(); failure != nil {
				if r.WorkDir != "" {
					os.MkdirAll(r.WorkDir, 0o700)
					os.WriteFile(filepath.Join(r.WorkDir, "card-updater-crash.txt"), debug.Stack(), 0o600)
				}
				r.set(func(s *Status) {
					s.Step, s.ErrorCode, s.Error = StepFailed, "generic", fmt.Sprintf("unexpected updater failure: %v", failure)
				})
			}
		}()
		if err := run(ctx); err != nil {
			code := "generic"
			switch {
			case errors.Is(err, release.ErrIdentityRefused):
				code = "identity_refused"
			case errors.Is(err, release.ErrNothingNewer):
				code = "nothing_newer"
			case errors.Is(err, source.ErrNoSettings):
				code = "no_settings"
			case errors.Is(err, disk.ErrNotFound):
				code = "card_gone"
			}
			r.set(func(s *Status) { s.Step, s.Error, s.ErrorCode = StepFailed, err.Error(), code })
		}
	}()
	return nil
}

func (r *Runner) progress(step string) func(done, total int64) {
	return func(done, total int64) {
		r.set(func(s *Status) { s.Step, s.Done, s.Total = step, done, total })
	}
}

func (r *Runner) find(id string) (disk.Disk, error) {
	disks, err := r.List()
	if err != nil {
		return disk.Disk{}, err
	}
	for _, d := range disks {
		if d.ID == id {
			return d, nil
		}
	}
	return disk.Disk{}, fmt.Errorf("%w (%s)", disk.ErrNotFound, id)
}

func (r *Runner) runMode(ctx context.Context, sourceID, targetID string, clean bool) error {
	return r.runOptions(ctx, sourceID, targetID, clean, false, "")
}

func (r *Runner) runOptions(ctx context.Context, sourceID, targetID string, clean, fullBackup bool, reinstallFingerprint string) error {
	if fullBackup {
		if clean || strings.HasPrefix(sourceID, FolderID) {
			return errors.New("a full card backup requires the original GADNET card")
		}
		if err := r.backupCard(ctx, sourceID); err != nil {
			return fmt.Errorf("full card backup failed; installation was not started: %w", err)
		}
		r.progress(StepCopy)(0, 0)
	}
	var settings *source.Settings
	var err error
	if !clean {
		settings, err = r.settingsFrom(sourceID)
		if err != nil {
			return err
		}
		r.set(func(s *Status) {
			s.Router, s.FromVersion, s.SettingsDir, s.Missing = settings.Hostname, settings.Version, settings.Dir, settings.Missing
		})
	}
	var src flash.Source
	var m *flash.Map
	var img *release.Image
	if r.CurrentPackage() != nil {
		installed := ""
		if settings != nil {
			installed = settings.Version
		}
		var target disk.Disk
		target, err = r.find(targetID)
		if err == nil {
			img, src, m, err = r.fromPackage(installed, func(needed int64) error {
				return checkCapacity(target.Size, needed)
			})
		}
	} else {
		if clean {
			return errors.New("clean installation requires a signed offline package")
		}
		img, src, m, err = r.download(ctx, settings)
	}
	if err != nil {
		return err
	}
	r.set(func(s *Status) { s.Step, s.Done, s.Total = StepCheck, 0, 0 })
	if clean {
		m = flash.Whole(m.ImageSize)
	}

	tgt, err := r.find(targetID)
	if err != nil {
		return err
	}
	if err := checkCapacity(tgt.Size, m.ImageSize); err != nil {
		return err
	}
	if err := imagecheck.Compressed(ctx, src, m, r.WorkDir, func(_ string, done, total int64) { r.progress(StepCheck)(done, total) }); err != nil {
		return fmt.Errorf("verify source Stage 1/2 and system services before writing: %w", err)
	}
	tgt, err = r.find(targetID)
	if err != nil {
		return err
	}
	th, err := r.Open(tgt, true)
	if err != nil {
		return err
	}
	defer th.Close()
	if err := checkCapacity(th.Size(), m.ImageSize); err != nil {
		return err
	}
	if clean {
		existing, err := card.Open(th, false)
		switch {
		case reinstallFingerprint != "":
			if err != nil {
				return errors.New("the confirmed GADNET card is no longer attached; refresh the list and try again")
			}
			actual, err := wipeFingerprint(existing)
			if err != nil || actual != reinstallFingerprint {
				return errors.New("the selected card changed; refresh the list and confirm the target again")
			}
		case err == nil:
			return errors.New("GADNET is already on this card; use the update workflow to preserve its settings")
		}
	}
	if preparer, ok := th.(interface{ PrepareWrite() error }); ok {
		if err := preparer.PrepareWrite(); err != nil {
			return err
		}
	}
	progress := func(stage string, done, total int64) {
		step := StepWrite
		if stage == "verify" {
			step = StepVerify
		}
		r.progress(step)(done, total)
	}
	if err := flash.Write(src, m, th, progress); err != nil {
		return err
	}
	if err := flash.Verify(src, m, th, progress); err != nil {
		return err
	}
	written, err := card.Open(th, false)
	if err != nil {
		return fmt.Errorf("verify installed system: %w", err)
	}
	if err := written.ValidateFactoryRoot(); err != nil {
		return fmt.Errorf("verify Stage 1/2 and system services: %w", err)
	}
	if clean {
		r.set(func(s *Status) { s.Step = StepDone })
		return nil
	}

	r.set(func(s *Status) { s.Step, s.Done, s.Total = StepSettings, 0, 0 })
	if err := th.Quiesce(); err != nil {
		return err
	}
	if err := putSettingsProgress(th, settings, img, r.ToolVersion, r.progress(StepSettings)); err != nil {
		return err
	}
	r.set(func(s *Status) { s.Step = StepDone })
	return nil
}

func checkCapacity(actual, needed int64) error {
	if actual < needed {
		return fmt.Errorf("the target card holds %d bytes, the image needs %d bytes", actual, needed)
	}
	return nil
}

func packageImage(p *pkg.Package, installed string) (*release.Image, *flash.Map, error) {
	docs := release.Documents{}
	var err error
	if docs.Manifest, err = p.ReadAll(p.Info.Manifest); err != nil {
		return nil, nil, err
	}
	if docs.ManifestSig, err = p.ReadAll(p.Info.Manifest + ".slhdsa.sig"); err != nil {
		return nil, nil, err
	}
	if p.Info.Keyset != "" && p.Has(p.Info.Keyset) && p.Has(p.Info.Keyset+".slhdsa.sig") {
		docs.Keyset, _ = p.ReadAll(p.Info.Keyset)
		docs.KeysetSig, _ = p.ReadAll(p.Info.Keyset + ".slhdsa.sig")
	}
	img, err := release.Choose(docs, installed, p.Info.Version, time.Now())
	if err != nil {
		return nil, nil, err
	}
	bmapData, err := p.ReadAll(p.Info.Bmap)
	if err != nil {
		return nil, nil, err
	}
	if img.BmapSHA256 == "" || hexSum(bmapData) != img.BmapSHA256 {
		return nil, nil, fmt.Errorf("the block map in the package does not match the signed release list")
	}
	m, err := flash.ParseBmap(bmapData)
	if err != nil {
		return nil, nil, err
	}
	return img, m, nil
}

func (r *Runner) fromPackage(installed string, check func(int64) error) (*release.Image, flash.Source, *flash.Map, error) {
	p := r.CurrentPackage()
	r.set(func(s *Status) { s.Step, s.Offline = StepCheck, true })
	img, m, err := packageImage(p, installed)
	if err != nil {
		return nil, nil, nil, err
	}
	if check != nil {
		if err := check(m.ImageSize); err != nil {
			return nil, nil, nil, err
		}
	}
	r.set(func(s *Status) { s.ToVersion = img.Version })
	section, err := p.Section(p.Info.Image)
	if err != nil {
		return nil, nil, nil, err
	}
	if section.Size() != img.Size {
		return nil, nil, nil, fmt.Errorf("the image in the package is %d bytes, the signed release list says %d", section.Size(), img.Size)
	}
	h := sha256.New()
	buf := make([]byte, 4<<20)
	var done int64
	for done < img.Size {
		n, err := section.ReadAt(buf, done)
		if n > 0 {
			h.Write(buf[:n])
			done += int64(n)
			r.progress(StepCheck)(done, img.Size)
		}
		if err != nil {
			break
		}
	}
	if hex.EncodeToString(h.Sum(nil)) != img.SHA256 {
		return nil, nil, nil, fmt.Errorf("the image in the package is damaged (checksum differs) - download the program again")
	}
	return img, flash.FromSection(section), m, nil
}

func (r *Runner) download(ctx context.Context, settings *source.Settings) (*release.Image, flash.Source, *flash.Map, error) {
	if !settings.HasIdentity {
		return nil, nil, nil, fmt.Errorf("%w: the card holds no device identity", release.ErrIdentityRefused)
	}
	r.set(func(s *Status) { s.Step = StepCheck })
	manifestURL := settings.ManifestURL
	if manifestOverride != "" {
		manifestURL = manifestOverride
	}
	client, err := release.NewClient(manifestURL, settings.DeviceCert, settings.DeviceKey)
	if err != nil {
		return nil, nil, nil, err
	}
	img, err := client.Newest(ctx, settings.Version)
	if err != nil {
		return nil, nil, nil, err
	}
	if img.BmapPath == "" {
		return nil, nil, nil, fmt.Errorf("release %s publishes no block map - this tool needs one", img.Version)
	}
	r.set(func(s *Status) { s.ToVersion = img.Version })
	cache := filepath.Join(r.WorkDir, "cache")
	if err := os.MkdirAll(cache, 0o700); err != nil {
		return nil, nil, nil, err
	}
	ownToUser(cache)
	bmapPath := filepath.Join(cache, "gadnet-"+img.Version+".bmap")
	if err := client.Download(ctx, img.BmapPath, bmapPath, img.BmapSHA256, 1<<62, nil); err != nil {
		return nil, nil, nil, err
	}
	imgPath := filepath.Join(cache, "gadnet-"+img.Version+".img.gz")
	if err := client.Download(ctx, img.Path, imgPath, img.SHA256, img.Size, r.progress(StepDownload)); err != nil {
		return nil, nil, nil, err
	}
	bmapData, err := os.ReadFile(bmapPath)
	if err != nil {
		return nil, nil, nil, err
	}
	m, err := flash.ParseBmap(bmapData)
	if err != nil {
		return nil, nil, nil, err
	}
	return img, flash.FromFile(imgPath), m, nil
}

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func putSettings(th disk.Handle, s *source.Settings, img *release.Image, toolVersion string) error {
	return putSettingsProgress(th, s, img, toolVersion, nil)
}

func putSettingsProgress(th disk.Handle, s *source.Settings, img *release.Image, toolVersion string, progress func(int64, int64)) error {
	files := []struct{ name, path string }{{card.OverlayFile, s.OverlayPath}, {card.ExtrasFile, s.ExtrasPath}}
	var total, done int64
	for _, file := range files {
		st, err := os.Stat(file.path)
		if err != nil {
			return err
		}
		total += st.Size()
	}
	if progress != nil {
		progress(0, total)
	}
	nc, err := card.Open(th, true)
	if err != nil {
		return fmt.Errorf("the new card: %w", err)
	}
	for _, file := range files {
		name := file.name
		f, err := os.Open(file.path)
		if err != nil {
			return err
		}
		var copied int64
		err = nc.WriteFileProgress(name, f, func(n int64) {
			copied = n
			if progress != nil {
				progress(done+n, total)
			}
		})
		f.Close()
		if err != nil {
			return fmt.Errorf("put %s on the card: %w", name, err)
		}
		done += copied
	}
	h := card.Handoff{
		Schema:      card.HandoffSchema,
		Written:     time.Now().UTC(),
		ToolVersion: toolVersion,
		Router:      card.RouterInfo{Hostname: s.Hostname, Version: s.Version, Overlay: s.Overlay},
		Image:       card.ImageInfo{Version: img.Version, SHA256: img.SHA256, Size: img.Size},
		Files:       s.Files,
	}
	hb, _ := json.MarshalIndent(h, "", "  ")
	if err := nc.WriteFile(card.HandoffFile, bytes.NewReader(hb)); err != nil {
		return err
	}
	sum := sha256.Sum256(hb)
	rb, _ := json.MarshalIndent(card.Ready{Schema: card.HandoffSchema, Written: time.Now().UTC(), HandoffSHA256: hex.EncodeToString(sum[:])}, "", "  ")
	if err := nc.WriteFile(card.ReadyFile, bytes.NewReader(rb)); err != nil {
		return err
	}
	if err := nc.Close(); err != nil {
		return err
	}
	if err := th.DropCache(); err != nil {
		return err
	}
	vc, err := card.Open(th, false)
	if err != nil {
		return err
	}
	for name, want := range s.Files {
		hsh := sha256.New()
		if _, err := vc.CopyOut(name, hsh); err != nil {
			return fmt.Errorf("read %s back: %w", name, err)
		}
		if hex.EncodeToString(hsh.Sum(nil)) != want {
			return fmt.Errorf("%s on the card differs from the copy - the card or the reader is faulty", name)
		}
	}
	return nil
}
