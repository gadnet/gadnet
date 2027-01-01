package card

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/diskfs/go-diskfs/filesystem/fat32"
)

type countedDevice struct {
	*File
	tableWrites int
}

func TestWriteSettingsWithOverallocatedRootDirectory(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "root-chain.img"))
	if err != nil {
		t.Fatal(err)
	}
	const size = 128 << 20
	if err := f.Truncate(size); err != nil {
		f.Close()
		t.Fatal(err)
	}
	d := &File{F: f, size: size}
	defer d.Close()
	st := &storage{a: Aligned{d}, writable: true}
	fs, err := fat32.Create(st, size, 0, SectorSize, "BOOT", false)
	if err != nil {
		t.Fatal(err)
	}
	bpb := make([]byte, SectorSize)
	if _, err := d.ReadAt(bpb, 0); err != nil {
		t.Fatal(err)
	}
	reserved := int64(binary.LittleEndian.Uint16(bpb[14:16])) * SectorSize
	tableSize := int64(binary.LittleEndian.Uint32(bpb[36:40])) * SectorSize
	root := binary.LittleEndian.Uint32(bpb[44:48])
	if root != 2 {
		t.Fatalf("unexpected fresh root: %d", root)
	}
	links := make([]byte, 8)
	binary.LittleEndian.PutUint32(links[:4], 3)
	binary.LittleEndian.PutUint32(links[4:], 0x0fffffff)
	for i := int64(0); i < int64(bpb[16]); i++ {
		if _, err := d.WriteAt(links, reserved+i*tableSize+int64(root)*4); err != nil {
			t.Fatal(err)
		}
	}
	fs, err = fat32.Read(st, size, 0, SectorSize)
	if err != nil {
		t.Fatal(err)
	}
	c := &Card{Dev: d, fs: fs, Parts: []Partition{{Size: size}}}
	payload := bytes.Repeat([]byte("preserved-settings"), 4096)
	if err := c.WriteFileProgress(OverlayFile, bytes.NewReader(payload), nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	c.fs, err = fat32.Read(st, size, 0, SectorSize)
	if err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if _, err := c.CopyOut(OverlayFile, &got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes(), payload) {
		t.Fatal("settings differ after directory update")
	}
	actual := make([]byte, 4)
	if _, err := d.ReadAt(actual, reserved+int64(root)*4); err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint32(actual) != 3 {
		t.Fatal("existing root chain was changed")
	}
}

func (d *countedDevice) WriteAt(p []byte, off int64) (int, error) {
	if len(p) >= 64<<10 {
		d.tableWrites++
	}
	return d.File.WriteAt(p, off)
}

func TestSettingsWriteBatchesFATUpdatesAndReportsProgress(t *testing.T) {
	image := filepath.Join(t.TempDir(), "fat.img")
	f, err := os.Create(image)
	if err != nil {
		t.Fatal(err)
	}
	const size = 128 << 20
	if err := f.Truncate(size); err != nil {
		f.Close()
		t.Fatal(err)
	}
	d := &countedDevice{File: &File{F: f, size: size}}
	defer d.Close()
	fs, err := fat32.Create(&storage{a: Aligned{d}, writable: true}, size, 0, SectorSize, "BOOT", false)
	if err != nil {
		t.Fatal(err)
	}
	c := &Card{Dev: d, fs: fs, Parts: []Partition{{Size: size}}}
	d.tableWrites = 0
	payload := make([]byte, 8<<20+123)
	rand.Read(payload)
	source := filepath.Join(t.TempDir(), "settings.tgz")
	if err := os.WriteFile(source, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(source)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	var reports []int64
	if err := c.WriteFileProgress(OverlayFile, in, func(n int64) { reports = append(reports, n) }); err != nil {
		t.Fatal(err)
	}
	if len(reports) < 2 || reports[len(reports)-1] != int64(len(payload)) {
		t.Fatalf("missing streaming progress: %v", reports)
	}
	for i := 1; i < len(reports); i++ {
		if reports[i] <= reports[i-1] {
			t.Fatalf("non-increasing progress: %v", reports)
		}
	}
	if d.tableWrites > 10 {
		t.Fatalf("settings caused %d allocation-table writes", d.tableWrites)
	}
	t.Logf("8 MiB archive: %d allocation-table writes, %d progress reports", d.tableWrites, len(reports))
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	st := &storage{a: Aligned{d}, writable: false}
	c.fs, err = fat32.Read(st, size, 0, SectorSize)
	if err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if _, err := c.CopyOut(OverlayFile, &got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes(), payload) {
		t.Fatal("settings readback differs")
	}
}

func fixture(t *testing.T) string {
	t.Helper()
	src := os.Getenv("GADNET_CARD_FIXTURE")
	if src == "" {
		t.Skip("GADNET_CARD_FIXTURE not set")
	}
	dst := filepath.Join(t.TempDir(), "card.img")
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
	return dst
}

func TestWriteAndReadBack(t *testing.T) {
	img := fixture(t)
	dev, err := OpenFile(img, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Open(dev, true)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Exists("cmdline.txt") {
		t.Fatal("cmdline.txt not found on the fixture")
	}
	payload := make([]byte, 3<<20+123)
	rand.Read(payload)
	if err := c.WriteFile(ExtrasFile, bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	if err := c.WriteFile(HandoffFile, bytes.NewReader([]byte(`{"schema":1,"x":2}`))); err != nil {
		t.Fatal(err)
	}
	if err := c.WriteFile(HandoffFile, bytes.NewReader([]byte(`{}`))); err == nil {
		t.Fatal("replacing a file must be refused")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	dev.Close()

	if out := os.Getenv("GADNET_CARD_FIXTURE_OUT"); out != "" {
		b, _ := os.ReadFile(img)
		os.WriteFile(out, b, 0o644)
	}

	dev, _ = OpenFile(img, 0, false)
	defer dev.Close()
	c, err = Open(dev, false)
	if err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if _, err := c.CopyOut(ExtrasFile, &got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes(), payload) {
		t.Fatal("harvest read back differs")
	}
	h, _ := c.ReadFile(HandoffFile)
	if string(h) != `{"schema":1,"x":2}` {
		t.Fatalf("handoff %q", h)
	}
}

func TestAlignedPartialSector(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d.img")
	os.WriteFile(path, make([]byte, 4096), 0o644)
	dev, _ := OpenFile(path, 0, true)
	defer dev.Close()
	a := Aligned{dev}
	if _, err := a.WriteAt([]byte("hello"), 510); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 5)
	if _, err := a.ReadAt(b, 510); err != nil || string(b) != "hello" {
		t.Fatalf("%q %v", b, err)
	}
}

func TestNotGADNET(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blank.img")
	os.WriteFile(path, make([]byte, 1<<20), 0o644)
	dev, _ := OpenFile(path, 0, false)
	defer dev.Close()
	if _, err := Open(dev, false); err == nil {
		t.Fatal("blank image opened as a GADNET card")
	}
}
