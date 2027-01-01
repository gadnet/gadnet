package pkg

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func files(image []byte) []File {
	return []File{
		{"package.json", []byte(`{"schema":1,"version":"0.1.51","image":"gadnet-0.1.51.img.gz","bmap":"gadnet-0.1.51.bmap","manifest":"manifest.json","keyset":""}`)},
		{"manifest.json", []byte(`{}`)},
		{"manifest.json.slhdsa.sig", []byte("sig")},
		{"gadnet-0.1.51.bmap", []byte("<bmap/>")},
		{"gadnet-0.1.51.img.gz", image},
	}
}

func TestAppendedToAProgram(t *testing.T) {
	image := bytes.Repeat([]byte("I"), 3<<20+7)
	path := filepath.Join(t.TempDir(), "gadnet-card-updater.exe")
	var b bytes.Buffer
	if err := Build(&b, []byte("MZ...the program..."), files(image)); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, b.Bytes(), 0o755)
	p, err := Find(path)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if p.Info.Version != "0.1.51" || p.Info.Image != "gadnet-0.1.51.img.gz" {
		t.Fatalf("%+v", p.Info)
	}
	s, _ := p.Section("gadnet-0.1.51.img.gz")
	got, _ := io.ReadAll(s)
	if !bytes.Equal(got, image) {
		t.Fatal("image section differs")
	}
	if m, _ := p.ReadAll("gadnet-0.1.51.bmap"); string(m) != "<bmap/>" {
		t.Fatalf("bmap %q", m)
	}
}

func TestStandAloneFileNextToTheProgram(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "gadnet-card-updater-macos-arm64")
	os.WriteFile(exe, []byte("\xcf\xfa plain program"), 0o755)
	var b bytes.Buffer
	Build(&b, nil, files([]byte("IMG")))
	os.WriteFile(filepath.Join(dir, "gadnet-0.1.51"+Ext), b.Bytes(), 0o644)
	p, err := Find(exe, dir)
	if err != nil {
		t.Fatal(err)
	}
	p.Close()
	if _, err := Find(exe); err != ErrNone {
		t.Fatalf("a plain program has no package: %v", err)
	}
}

func TestFindPrefersPackageBesideExecutable(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "GADNET [0.1.76]")
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	downloads := t.TempDir()
	var b bytes.Buffer
	if err := Build(&b, nil, files([]byte("IMG"))); err != nil {
		t.Fatal(err)
	}
	local := filepath.Join(folder, "system.GADNET-PACKAGE")
	for _, path := range []string{local, filepath.Join(downloads, "downloads"+Ext)} {
		if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Unix(1, 0)
	if err := os.Chtimes(local, old, old); err != nil {
		t.Fatal(err)
	}
	p, err := Find(filepath.Join(folder, "updater.exe"), folder, downloads)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if p.Path != local {
		t.Fatalf("loaded %q instead of %q", p.Path, local)
	}
	candidates := ListCandidates(folder, folder, downloads)
	if len(candidates) != 2 || candidates[0].Path != local {
		t.Fatalf("unexpected candidates: %+v", candidates)
	}
}

func TestDamagedTrailer(t *testing.T) {
	var b bytes.Buffer
	Build(&b, []byte("prog"), files([]byte("IMG")))
	raw := b.Bytes()
	path := filepath.Join(t.TempDir(), "x")
	os.WriteFile(path, raw[:len(raw)-30], 0o644)
	if _, err := Open(path); err != ErrNone {
		t.Fatalf("got %v", err)
	}
	raw2 := append([]byte("extra"), raw...)
	os.WriteFile(path, raw2, 0o644)
	if _, err := Open(path); err == nil {
		t.Fatal("a package whose offsets do not match must be refused")
	}
}

func TestReadsTheRoutersPackage(t *testing.T) {
	path := os.Getenv("GADNET_PY_PACKAGE")
	if path == "" {
		t.Skip("GADNET_PY_PACKAGE not set")
	}
	p, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if p.Info.Version != "0.1.51" || p.Info.Keyset != "keyset.json" {
		t.Fatalf("%+v", p.Info)
	}
	s, err := p.Section(p.Info.Image)
	if err != nil || s.Size() < 70000 {
		t.Fatalf("image section %v %v", s, err)
	}
	head := make([]byte, 2)
	s.ReadAt(head, 0)
	if head[0] != 0x1f || head[1] != 0x8b {
		t.Fatalf("image section starts with %x", head)
	}
	if b, _ := p.ReadAll(p.Info.Bmap); string(b) != "<bmap/>" {
		t.Fatalf("bmap %q", b)
	}
}
