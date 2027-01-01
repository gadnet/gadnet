package job

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	backendfile "github.com/diskfs/go-diskfs/backend/file"
	"github.com/diskfs/go-diskfs/filesystem/fat32"

	"gadnet.lan/card-updater/internal/card"
	"gadnet.lan/card-updater/internal/disk"
	"gadnet.lan/card-updater/internal/pkg"
)

type preparedHandle struct {
	fileHandle
	prepare func() error
}

func (h preparedHandle) PrepareWrite() error { return h.prepare() }

func installPackage(t *testing.T, image []byte, corrupt bool) *pkg.Package {
	t.Helper()
	doc, sig, gz, bmap := signedRelease(t, image)
	if corrupt {
		gz[len(gz)/2] ^= 0xff
	}
	info := pkg.Info{Schema: 1, Version: "0.1.51", Image: "system.img.gz", Bmap: "system.bmap", Manifest: "manifest.json"}
	raw, _ := json.Marshal(info)
	var data bytes.Buffer
	if err := pkg.Build(&data, nil, []pkg.File{
		{Name: "package.json", Data: raw},
		{Name: info.Manifest, Data: doc},
		{Name: info.Manifest + ".slhdsa.sig", Data: sig},
		{Name: info.Image, Data: gz},
		{Name: info.Bmap, Data: bmap},
	}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "system.gadnet-package")
	if err := os.WriteFile(path, data.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := pkg.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

func waitInstall(t *testing.T, r *Runner) Status {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for r.Busy() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if r.Busy() {
		t.Fatal("installation did not finish")
	}
	return r.Status()
}

func TestCleanInstallation(t *testing.T) {
	for _, kind := range []string{"complete", "incomplete-system", "corrupt", "too_small", "gone"} {
		t.Run(kind, func(t *testing.T) {
			image := make([]byte, 2<<20)
			copy(image[1<<20:], "stage1 stage2 OpenRC ownership modes symlinks")
			if kind != "incomplete-system" && kind != "corrupt" {
				fixture := os.Getenv("GADNET_CARD_FIXTURE")
				if fixture == "" {
					t.Skip("GADNET_CARD_FIXTURE not set (testdata/make-fixture.sh --fresh)")
				}
				var err error
				image, err = os.ReadFile(fixture)
				if err != nil {
					t.Fatal(err)
				}
			}
			p := installPackage(t, image, kind == "corrupt")
			size := len(image)
			if kind == "too_small" {
				size /= 2
			}
			before := bytes.Repeat([]byte{0x5a}, size)
			path := filepath.Join(t.TempDir(), "target.img")
			if err := os.WriteFile(path, before, 0o600); err != nil {
				t.Fatal(err)
			}
			d := disk.Disk{ID: "target", Path: path, Size: int64(size)}
			prepared := false
			r := &Runner{WorkDir: t.TempDir(), Package: p,
				List: func() ([]disk.Disk, error) {
					if kind == "gone" {
						return nil, nil
					}
					return []disk.Disk{d}, nil
				},
				Open: func(d disk.Disk, write bool) (disk.Handle, error) {
					f, err := card.OpenFile(d.Path, 0, write)
					if err != nil {
						return nil, err
					}
					return preparedHandle{fileHandle{f}, func() error { prepared = true; return nil }}, nil
				},
			}
			if err := r.Install(d.ID); err != nil {
				t.Fatal(err)
			}
			st := waitInstall(t, r)
			if kind == "incomplete-system" {
				if st.Step != StepFailed || prepared || !bytes.Equal(before, mustRead(t, path)) || !strings.Contains(st.Error, "verify source Stage 1/2") {
					t.Fatalf("incomplete system reported success: %+v", st)
				}
				return
			}
			if kind != "complete" {
				if st.Step != StepFailed || prepared || !bytes.Equal(before, mustRead(t, path)) {
					t.Fatalf("failure changed target: %+v", st)
				}
				return
			}
			if st.Step != StepDone || !st.Clean || !st.Offline || st.SettingsDir != "" || st.ToVersion != p.Info.Version {
				t.Fatalf("status: %+v", st)
			}
			if !prepared {
				t.Fatal("Windows disk preparation was skipped")
			}
			if !bytes.Equal(image, mustRead(t, path)) {
				t.Fatal("target is not the exact factory image, including zero blocks")
			}
			entries, _ := os.ReadDir(r.WorkDir)
			for _, e := range entries {
				if e.IsDir() {
					t.Fatal("clean installation created a settings backup")
				}
			}
		})
	}
}

func TestCleanInstallationRequiresPackage(t *testing.T) {
	r := &Runner{}
	if err := r.Install("target"); err == nil || !strings.Contains(err.Error(), "image") {
		t.Fatalf("missing package accepted: %v", err)
	}
	if r.Busy() {
		t.Fatal("missing package started a job")
	}
}

func TestReinstallRequiresMatchingGADNETOnLockedTarget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "existing.img")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	const bootSize = 64 << 20
	const start = 1 << 20
	const size = 512 << 20
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	if _, err := fat32.Create(backendfile.New(f, false), bootSize, start, 512, "BOOT", false); err != nil {
		t.Fatal(err)
	}
	mbr := make([]byte, 512)
	mbr[510], mbr[511] = 0x55, 0xaa
	mbr[450], mbr[466] = 0x0c, 0x83
	binary.LittleEndian.PutUint32(mbr[454:458], start/512)
	binary.LittleEndian.PutUint32(mbr[458:462], bootSize/512)
	binary.LittleEndian.PutUint32(mbr[470:474], (start+bootSize)/512)
	binary.LittleEndian.PutUint32(mbr[474:478], (size-start-bootSize)/512)
	if _, err := f.WriteAt(mbr, 0); err != nil {
		t.Fatal(err)
	}
	digest := func(limit int64) []byte {
		t.Helper()
		h := sha256.New()
		if _, err := io.Copy(h, io.NewSectionReader(f, 0, limit)); err != nil {
			t.Fatal(err)
		}
		return h.Sum(nil)
	}
	before := digest(size)
	d := disk.Disk{ID: "target", Path: path, Size: size}
	fixture := os.Getenv("GADNET_CARD_FIXTURE")
	if fixture == "" {
		t.Skip("GADNET_CARD_FIXTURE not set")
	}
	image, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	prepared := false
	r := &Runner{WorkDir: t.TempDir(), Package: installPackage(t, image, false),
		List: func() ([]disk.Disk, error) { return []disk.Disk{d}, nil },
		Open: func(d disk.Disk, write bool) (disk.Handle, error) {
			f, err := card.OpenFile(d.Path, 0, write)
			if err != nil {
				return nil, err
			}
			return preparedHandle{fileHandle{f}, func() error {
				prepared = true
				return nil
			}}, nil
		},
	}
	if err := r.Install(d.ID); err != nil {
		t.Fatal(err)
	}
	if st := waitInstall(t, r); st.Step != StepFailed || !strings.Contains(st.Error, "already on this card") {
		t.Fatalf("existing installation was not protected: %+v", st)
	}
	cards, err := r.Scan()
	if err != nil || len(cards) != 1 || cards[0].WipeFingerprint == "" {
		t.Fatalf("could not identify target: %+v, %v", cards, err)
	}
	if err := r.Reinstall(d.ID, strings.Repeat("f", 64)); err != nil {
		t.Fatal(err)
	}
	if st := waitInstall(t, r); st.Step != StepFailed || !strings.Contains(st.Error, "selected card changed") {
		t.Fatalf("substituted target was not refused: %+v", st)
	}
	if prepared || !bytes.Equal(before, digest(size)) {
		t.Fatal("GADNET target changed before matching confirmation")
	}
	if err := r.Reinstall(d.ID, cards[0].WipeFingerprint); err != nil {
		t.Fatal(err)
	}
	st := waitInstall(t, r)
	imageSum := sha256.Sum256(image)
	if st.Step != StepDone || !st.Clean || st.SettingsDir != "" || !prepared || !bytes.Equal(imageSum[:], digest(int64(len(image)))) {
		t.Fatalf("confirmed target did not receive the factory image: %+v", st)
	}
}
