package job

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"

	"gadnet.lan/card-updater/internal/card"
	"gadnet.lan/card-updater/internal/disk"
	"gadnet.lan/card-updater/internal/pkg"
	"gadnet.lan/card-updater/internal/release"
)

type fileHandle struct{ *card.File }

func (fileHandle) DropCache() error { return nil }
func (fileHandle) Quiesce() error   { return nil }

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	out.Close()
}

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func publish(t *testing.T, img []byte) {
	t.Helper()
	pub, priv, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := pub.MarshalBinary()
	der, _ := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}{pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20}}, asn1.BitString{Bytes: raw, BitLength: len(raw) * 8}})

	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	w.Write(img)
	w.Close()
	bmap := []byte(fmt.Sprintf(`<bmap version="2.0"><ImageSize>%d</ImageSize><BlockSize>4096</BlockSize><ChecksumType>sha256</ChecksumType><BlockMap><Range chksum="%s">0-%d</Range></BlockMap></bmap>`,
		len(img), sum(img), len(img)/4096-1))
	doc, _ := json.Marshal(map[string]any{"channel": "stable", "releases": []map[string]any{{
		"version": "0.1.51",
		"image": map[string]any{"path": "images/gadnet-0.1.51.img.gz", "sha256": sum(gz.Bytes()), "size": gz.Len(),
			"bmap_path": "images/gadnet-0.1.51.bmap", "bmap_sha256": sum(bmap)},
	}}})
	sigBytes, _ := slhdsa.SignDeterministic(&priv, slhdsa.NewMessage(doc), nil)
	files := map[string][]byte{
		"manifest.json": doc, "manifest.json.slhdsa.sig": sigBytes,
		"images/gadnet-0.1.51.img.gz": gz.Bytes(), "images/gadnet-0.1.51.bmap": bmap,
	}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[strings.TrimPrefix(r.URL.Path, "/v1/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		http.ServeContent(w, r, "f", time.Time{}, bytes.NewReader(b))
	}))
	t.Cleanup(ts.Close)
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	t.Cleanup(release.UseTestServer(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), roots))
	t.Setenv("GADNET_TEST_MANIFEST_URL", ts.URL+"/v1/manifest.json")
}

func TestDownloadOnlineDoesNotWriteToCard(t *testing.T) {
	fixture := os.Getenv("GADNET_OLD_CARD_FIXTURE")
	if fixture == "" {
		t.Skip("GADNET_OLD_CARD_FIXTURE not set")
	}
	image := bytes.Repeat([]byte{0x42}, 4096)
	publish(t, image)
	manifestOverride = os.Getenv("GADNET_TEST_MANIFEST_URL")
	t.Cleanup(func() { manifestOverride = "" })

	source := disk.Disk{ID: "original", Path: fixture}
	r := &Runner{
		WorkDir: t.TempDir(),
		List:    func() ([]disk.Disk, error) { return []disk.Disk{source}, nil },
		Open: func(d disk.Disk, write bool) (disk.Handle, error) {
			if write {
				return nil, errors.New("download attempted to write to the card")
			}
			f, err := card.OpenFile(d.Path, 0, false)
			if err != nil {
				return nil, err
			}
			return fileHandle{f}, nil
		},
	}
	if err := r.DownloadOnline(source.ID); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); r.Busy() && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if s := r.Status(); !s.DownloadOnly || s.Step != StepDone || s.ToVersion != "0.1.51" {
		t.Fatalf("download status: %+v", s)
	}
	f, err := os.Open(filepath.Join(r.WorkDir, "cache", "gadnet-0.1.51.img.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	data, err := io.ReadAll(gz)
	if err != nil || !bytes.Equal(data, image) {
		t.Fatal("downloaded image differs", err)
	}
}

func TestUpdateOntoASecondCard(t *testing.T) {
	oldFixture := os.Getenv("GADNET_OLD_CARD_FIXTURE")
	newFixture := os.Getenv("GADNET_CARD_FIXTURE")
	if oldFixture == "" || newFixture == "" {
		t.Skip("GADNET_OLD_CARD_FIXTURE and GADNET_CARD_FIXTURE not set")
	}
	dir := t.TempDir()
	srcPath, dstPath := filepath.Join(dir, "old.img"), filepath.Join(dir, "new.img")
	copyFile(t, oldFixture, srcPath)
	if err := os.WriteFile(dstPath, make([]byte, 512<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	img, err := os.ReadFile(newFixture)
	if err != nil {
		t.Fatal(err)
	}
	publish(t, img)
	manifestOverride = os.Getenv("GADNET_TEST_MANIFEST_URL")
	t.Cleanup(func() { manifestOverride = "" })

	disks := []disk.Disk{
		{ID: "file:source", Path: srcPath, Size: 400 << 20},
		{ID: "file:target", Path: dstPath, Size: 512 << 20},
	}
	r := &Runner{
		WorkDir:     filepath.Join(dir, "work"),
		ToolVersion: "test",
		List:        func() ([]disk.Disk, error) { return disks, nil },
		Open: func(d disk.Disk, write bool) (disk.Handle, error) {
			f, err := card.OpenFile(d.Path, 0, write)
			if err != nil {
				return nil, err
			}
			return fileHandle{f}, nil
		},
	}

	cards, err := r.Scan()
	if err != nil {
		t.Fatal(err)
	}
	if !cards[0].GADNET || cards[0].Settings == nil || cards[0].Settings.Hostname != "gadnet.lan" || cards[1].Problem != "not_gadnet" {
		t.Fatalf("scan: %+v", cards)
	}

	if err := r.Start("file:source", "file:target"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Minute)
	for r.Busy() && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	st := r.Status()
	if st.Step != StepDone {
		t.Fatalf("job ended in %s: %s (%s)", st.Step, st.Error, st.ErrorCode)
	}
	if st.FromVersion != "0.1.50" || st.ToVersion != "0.1.51" || st.Router != "gadnet.lan" {
		t.Fatalf("status %+v", st)
	}

	f, _ := card.OpenFile(dstPath, 0, false)
	defer f.Close()
	nc, err := card.Open(f, false)
	if err != nil {
		t.Fatal(err)
	}
	if !nc.Exists("cmdline.txt") {
		t.Fatal("the image was not written")
	}
	for _, name := range []string{card.HandoffFile, card.OverlayFile, card.ExtrasFile, card.ReadyFile} {
		if !nc.Exists(name) {
			t.Fatalf("%s missing on the new card", name)
		}
	}
	raw, _ := nc.ReadFile(card.HandoffFile)
	var h map[string]any
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatal(err)
	}
	router := h["router"].(map[string]any)
	files := h["files"].(map[string]any)
	if router["overlay"] != "gadnet.lan.apkovl.tar.gz" || h["image"].(map[string]any)["version"] != "0.1.51" {
		t.Fatalf("handoff %s", raw)
	}
	for _, name := range []string{card.OverlayFile, card.ExtrasFile} {
		var b bytes.Buffer
		nc.CopyOut(name, &b)
		if files[name] != sum(b.Bytes()) {
			t.Fatalf("%s digest on the card differs from the handoff", name)
		}
	}
	if before, _ := os.ReadFile(oldFixture); !bytes.Equal(before, mustRead(t, srcPath)) {
		t.Fatal("the source card was modified")
	}
	if out := os.Getenv("GADNET_JOB_OUT"); out != "" {
		copyFile(t, dstPath, out)
	}
}

func mustRead(t *testing.T, p string) []byte {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRunAgainOnAWrittenCard(t *testing.T) {
	out := os.Getenv("GADNET_JOB_OUT")
	newFixture := os.Getenv("GADNET_CARD_FIXTURE")
	if out == "" || newFixture == "" {
		t.Skip("needs GADNET_JOB_OUT from TestUpdateOntoASecondCard")
	}
	if _, err := os.Stat(out); err != nil {
		t.Skip("run TestUpdateOntoASecondCard first")
	}
	dir := t.TempDir()
	cardPath := filepath.Join(dir, "written.img")
	copyFile(t, out, cardPath)
	img, _ := os.ReadFile(newFixture)
	publish(t, img)
	manifestOverride = os.Getenv("GADNET_TEST_MANIFEST_URL")
	t.Cleanup(func() { manifestOverride = "" })
	disks := []disk.Disk{{ID: "file:card", Path: cardPath, Size: 512 << 20}}
	r := &Runner{
		WorkDir: filepath.Join(dir, "work"), ToolVersion: "test",
		List: func() ([]disk.Disk, error) { return disks, nil },
		Open: func(d disk.Disk, write bool) (disk.Handle, error) {
			f, err := card.OpenFile(d.Path, 0, write)
			if err != nil {
				return nil, err
			}
			return fileHandle{f}, nil
		},
	}
	cards, _ := r.Scan()
	if cards[0].Settings == nil || !cards[0].Settings.Pending || cards[0].Settings.Overlay != "gadnet.lan.apkovl.tar.gz" {
		t.Fatalf("scan: %+v / %+v", cards[0], cards[0].Settings)
	}
	before := map[string]string{}
	{
		f, _ := card.OpenFile(cardPath, 0, false)
		c, _ := card.Open(f, false)
		for _, n := range []string{card.OverlayFile, card.ExtrasFile} {
			var b bytes.Buffer
			c.CopyOut(n, &b)
			before[n] = sum(b.Bytes())
		}
		f.Close()
	}
	if err := r.Start("file:card", "file:card"); err != nil {
		t.Fatal(err)
	}
	for r.Busy() {
		time.Sleep(50 * time.Millisecond)
	}
	if st := r.Status(); st.Step != StepDone {
		t.Fatalf("second run: %s %s", st.Step, st.Error)
	}
	f, _ := card.OpenFile(cardPath, 0, false)
	defer f.Close()
	c, _ := card.Open(f, false)
	for n, want := range before {
		var b bytes.Buffer
		c.CopyOut(n, &b)
		if sum(b.Bytes()) != want {
			t.Fatalf("%s changed across the second run", n)
		}
	}
}

func signedRelease(t *testing.T, img []byte, versions ...string) (doc, sigBytes, gz, bmap []byte) {
	t.Helper()
	version := "0.1.51"
	if len(versions) > 0 {
		version = versions[0]
	}
	pub, priv, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := pub.MarshalBinary()
	der, _ := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}{pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20}}, asn1.BitString{Bytes: raw, BitLength: len(raw) * 8}})
	t.Cleanup(release.UseTestServer(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil))
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write(img)
	w.Close()
	gz = b.Bytes()
	bmap = []byte(fmt.Sprintf(`<bmap version="2.0"><ImageSize>%d</ImageSize><BlockSize>4096</BlockSize><ChecksumType>sha256</ChecksumType><BlockMap><Range chksum="%s">0-%d</Range></BlockMap></bmap>`,
		len(img), sum(img), len(img)/4096-1))
	doc, _ = json.Marshal(map[string]any{"channel": "stable", "releases": []map[string]any{{
		"version": version,
		"image": map[string]any{"path": "images/gadnet-" + version + ".img.gz", "sha256": sum(gz), "size": len(gz),
			"bmap_path": "images/gadnet-" + version + ".bmap", "bmap_sha256": sum(bmap)},
	}}})
	sigBytes, _ = slhdsa.SignDeterministic(&priv, slhdsa.NewMessage(doc), nil)
	return
}

func TestOfflinePackageUsesReleaseMetadataAcrossVersions(t *testing.T) {
	for _, versions := range [][2]string{{"0.1.99", "0.2.0"}, {"1.9.9", "2.0.0"}, {"2.3.4", "2.3.4.1"}, {"2.0.0-rc1", "2.0.0-rc2"}, {"2.0.0-rc2", "2.0.0"}} {
		t.Run(versions[1], func(t *testing.T) {
			image := bytes.Repeat([]byte("future image"), 4096)
			doc, signature, gz, bmap := signedRelease(t, image, versions[1])
			info := pkg.Info{Schema: 1, Version: versions[1], Image: "system-payload.gz", Bmap: "allocation.xml", Manifest: "signed-release.json"}
			rawInfo, _ := json.Marshal(info)
			var data bytes.Buffer
			if err := pkg.Build(&data, []byte("MZ updater"), []pkg.File{
				{Name: "package.json", Data: rawInfo},
				{Name: info.Manifest, Data: doc},
				{Name: info.Manifest + ".slhdsa.sig", Data: signature},
				{Name: info.Image, Data: gz},
				{Name: info.Bmap, Data: bmap},
			}); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "updater-"+versions[1]+".exe")
			if err := os.WriteFile(path, data.Bytes(), 0o600); err != nil {
				t.Fatal(err)
			}
			p, err := pkg.Find(path)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			r := &Runner{Package: p, ToolVersion: "7.8.9"}
			img, source, allocation, err := r.fromPackage(versions[0], nil)
			if err != nil {
				t.Fatal(err)
			}
			if img.Version != versions[1] || r.Status().ToVersion != versions[1] || allocation.ImageSize != int64(len(image)) {
				t.Fatalf("release metadata lost: image=%+v status=%+v", img, r.Status())
			}
			reader, err := source()
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			actual, err := io.ReadAll(reader)
			if err != nil || !bytes.Equal(actual, gz) {
				t.Fatalf("image differs: %v", err)
			}
		})
	}
}

func offlineRun(t *testing.T, corrupt bool) (Status, string) {
	oldFixture := os.Getenv("GADNET_OLD_CARD_FIXTURE")
	newFixture := os.Getenv("GADNET_CARD_FIXTURE")
	if oldFixture == "" || newFixture == "" {
		t.Skip("GADNET_OLD_CARD_FIXTURE and GADNET_CARD_FIXTURE not set")
	}
	dir := t.TempDir()
	cardPath := filepath.Join(dir, "card.img")
	copyFile(t, oldFixture, cardPath)
	if err := os.Truncate(cardPath, 512<<20); err != nil {
		t.Fatal(err)
	}
	img, _ := os.ReadFile(newFixture)
	doc, sigBytes, gz, bmap := signedRelease(t, img)
	if corrupt {
		gz = append([]byte(nil), gz...)
		gz[len(gz)/2] ^= 0xFF
	}
	pkgPath := filepath.Join(dir, "gadnet-card-updater.exe")
	var b bytes.Buffer
	if err := pkg.Build(&b, []byte("MZ program"), []pkg.File{
		{Name: "package.json", Data: []byte(`{"schema":1,"version":"0.1.51","image":"gadnet-0.1.51.img.gz","bmap":"gadnet-0.1.51.bmap","manifest":"manifest.json","keyset":""}`)},
		{Name: "manifest.json", Data: doc},
		{Name: "manifest.json.slhdsa.sig", Data: sigBytes},
		{Name: "gadnet-0.1.51.bmap", Data: bmap},
		{Name: "gadnet-0.1.51.img.gz", Data: gz},
	}); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(pkgPath, b.Bytes(), 0o755)
	p, err := pkg.Find(pkgPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	manifestOverride = "https://127.0.0.1:1/v1/manifest.json"
	t.Cleanup(func() { manifestOverride = "" })

	disks := []disk.Disk{{ID: "file:card", Path: cardPath, Size: 512 << 20}}
	r := &Runner{
		WorkDir: filepath.Join(dir, "work"), ToolVersion: "test", Package: p,
		List: func() ([]disk.Disk, error) { return disks, nil },
		Open: func(d disk.Disk, write bool) (disk.Handle, error) {
			f, err := card.OpenFile(d.Path, 0, write)
			if err != nil {
				return nil, err
			}
			return fileHandle{f}, nil
		},
	}
	if err := r.Start("file:card", "file:card"); err != nil {
		t.Fatal(err)
	}
	for r.Busy() {
		time.Sleep(50 * time.Millisecond)
	}
	return r.Status(), cardPath
}

func TestUpdateFromAnOfflinePackage(t *testing.T) {
	st, cardPath := offlineRun(t, false)
	if st.Step != StepDone || !st.Offline || st.ToVersion != "0.1.51" {
		t.Fatalf("job: %+v", st)
	}
	f, _ := card.OpenFile(cardPath, 0, false)
	defer f.Close()
	c, err := card.Open(f, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{card.HandoffFile, card.OverlayFile, card.ExtrasFile, card.ReadyFile} {
		if !c.Exists(name) {
			t.Fatalf("%s missing", name)
		}
	}
}

func TestADamagedPackageIsRefusedBeforeWriting(t *testing.T) {
	st, cardPath := offlineRun(t, true)
	if st.Step != StepFailed || !strings.Contains(st.Error, "damaged") {
		t.Fatalf("job: %+v", st)
	}
	f, _ := card.OpenFile(cardPath, 0, false)
	defer f.Close()
	c, err := card.Open(f, false)
	if err != nil || !c.Exists("gadnet.lan.apkovl.tar.gz") {
		t.Fatalf("the card was changed: %v", err)
	}
}

func TestFinishFromASavedFolder(t *testing.T) {
	oldFixture := os.Getenv("GADNET_OLD_CARD_FIXTURE")
	newFixture := os.Getenv("GADNET_CARD_FIXTURE")
	if oldFixture == "" || newFixture == "" {
		t.Skip("GADNET_OLD_CARD_FIXTURE and GADNET_CARD_FIXTURE not set")
	}
	dir := t.TempDir()
	cardPath := filepath.Join(dir, "card.img")
	copyFile(t, oldFixture, cardPath)
	img, err := os.ReadFile(newFixture)
	if err != nil {
		t.Fatal(err)
	}
	publish(t, img)
	manifestOverride = os.Getenv("GADNET_TEST_MANIFEST_URL")
	t.Cleanup(func() { manifestOverride = "" })
	disks := []disk.Disk{{ID: "file:card", Path: cardPath, Size: 512 << 20}}
	r := &Runner{
		WorkDir: filepath.Join(dir, "work"), ToolVersion: "test",
		List: func() ([]disk.Disk, error) { return disks, nil },
		Open: func(d disk.Disk, write bool) (disk.Handle, error) {
			f, err := card.OpenFile(d.Path, 0, write)
			if err != nil {
				return nil, err
			}
			return fileHandle{f}, nil
		},
	}
	saved, err := r.settingsFrom("file:card")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cardPath, make([]byte, 512<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	cards, err := r.Scan()
	if err != nil {
		t.Fatal(err)
	}
	var folder *Card
	for i := range cards {
		if cards[i].Folder != "" {
			folder = &cards[i]
		}
	}
	if len(cards) != 2 || cards[0].Problem != "not_gadnet" || folder == nil || folder.Settings.Hostname != "gadnet.lan" {
		t.Fatalf("scan: %+v", cards)
	}
	if err := r.Start(folder.ID, "file:card"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Minute)
	for r.Busy() && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if st := r.Status(); st.Step != StepDone || st.SettingsDir != saved.Dir {
		t.Fatalf("job ended in %s: %s (%s), folder %s", st.Step, st.Error, st.ErrorCode, st.SettingsDir)
	}
	f, _ := card.OpenFile(cardPath, 0, false)
	defer f.Close()
	nc, err := card.Open(f, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{card.OverlayFile, card.ExtrasFile} {
		var b bytes.Buffer
		if _, err := nc.CopyOut(name, &b); err != nil {
			t.Fatal(err)
		}
		if sum(b.Bytes()) != saved.Files[name] {
			t.Fatalf("%s on the card differs from the saved folder", name)
		}
	}
	for _, bad := range []string{FolderID, FolderID + "../x", FolderID + "other"} {
		if _, err := r.settingsFrom(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func TestNonFactoryPackageIsRefusedBeforeOpeningTarget(t *testing.T) {
	image := make([]byte, 4096)
	doc, sig, gz, bmap := signedRelease(t, image)
	var data bytes.Buffer
	err := pkg.Build(&data, []byte("MZ updater"), []pkg.File{
		{Name: "package.json", Data: []byte(`{"schema":1,"version":"0.1.51","image":"system.gz","bmap":"system.bmap","manifest":"manifest.json"}`)},
		{Name: "manifest.json", Data: doc},
		{Name: "manifest.json.slhdsa.sig", Data: sig},
		{Name: "system.gz", Data: gz},
		{Name: "system.bmap", Data: bmap},
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	name := filepath.Join(dir, "package.exe")
	if err := os.WriteFile(name, data.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := pkg.Find(name)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	r := &Runner{WorkDir: dir, Package: p,
		List: func() ([]disk.Disk, error) { return []disk.Disk{{ID: "target", Size: int64(len(image))}}, nil },
		Open: func(d disk.Disk, write bool) (disk.Handle, error) {
			t.Fatal("target opened before source validation")
			return nil, nil
		},
	}
	err = r.runMode(context.Background(), "", "target", true)
	if err == nil || !strings.Contains(err.Error(), "verify source Stage 1/2") {
		t.Fatalf("error: %v", err)
	}
	left, err := filepath.Glob(filepath.Join(dir, "gadnet-factory-check-*"))
	if err != nil || len(left) != 0 {
		t.Fatalf("temporary image not removed: %v %v", left, err)
	}
}
