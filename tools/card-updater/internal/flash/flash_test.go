package flash

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type memTarget struct {
	data   []byte
	writes []int64
	fail   bool
}

func (m *memTarget) ReadAt(p []byte, off int64) (int, error) { return copy(p, m.data[off:]), nil }
func (m *memTarget) WriteAt(p []byte, off int64) (int, error) {
	m.writes = append(m.writes, off)
	if m.fail && off > 3<<20 {
		p = bytes.Repeat([]byte{0xEE}, len(p))
	}
	return copy(m.data[off:], p), nil
}
func (m *memTarget) Size() int64      { return int64(len(m.data)) }
func (m *memTarget) Sync() error      { return nil }
func (m *memTarget) DropCache() error { return nil }

const bs = 4096

func fixture(t *testing.T) (string, []byte, *Map) {
	img := make([]byte, 8<<20)
	ranges := [][2]int64{{0, 63}, {100, 120}, {600, 700}, {1900, 2047}}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("<?xml version=\"1.0\"?>\n<bmap version=\"2.0\"><ImageSize> %d </ImageSize><BlockSize> %d </BlockSize><ChecksumType> sha256 </ChecksumType><BlockMap>", len(img), bs))
	for _, r := range ranges {
		part := img[r[0]*bs : (r[1]+1)*bs]
		rand.Read(part)
		s := sha256.Sum256(part)
		sb.WriteString(fmt.Sprintf("<Range chksum=\"%s\"> %d-%d </Range>", hex.EncodeToString(s[:]), r[0], r[1]))
	}
	sb.WriteString("</BlockMap></bmap>")
	m, err := ParseBmap([]byte(sb.String()))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "img.gz")
	f, _ := os.Create(path)
	gz := gzip.NewWriter(f)
	gz.Write(img)
	gz.Close()
	f.Close()
	return path, img, m
}

func TestWriteFollowsTheMapAndWritesTheHeadLast(t *testing.T) {
	path, img, m := fixture(t)
	if m.Mapped() != int64((64+21+101+148)*bs) {
		t.Fatalf("mapped %d", m.Mapped())
	}
	card := &memTarget{data: bytes.Repeat([]byte{0x55}, 16<<20)}
	if err := Write(FromFile(path), m, card, nil); err != nil {
		t.Fatal(err)
	}
	for _, r := range m.Ranges {
		if !bytes.Equal(card.data[r.Start:r.End], img[r.Start:r.End]) {
			t.Fatalf("range %d-%d differs", r.Start, r.End)
		}
	}
	if card.data[64*bs] != 0x55 {
		t.Fatal("an unmapped block was written")
	}
	if card.writes[0] < headSize || card.writes[len(card.writes)-1] >= headSize {
		t.Fatalf("partition table not written last: %v", card.writes)
	}
	if err := Verify(FromFile(path), m, card, nil); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyCatchesASilentlyBadCard(t *testing.T) {
	path, _, m := fixture(t)
	card := &memTarget{data: make([]byte, 16<<20), fail: true}
	if err := Write(FromFile(path), m, card, nil); err != nil {
		t.Fatal(err)
	}
	if err := Verify(FromFile(path), m, card, nil); err == nil || !strings.Contains(err.Error(), "faulty") {
		t.Fatalf("got %v", err)
	}
}

func TestWriteRefusesAnImageThatDoesNotMatchItsMap(t *testing.T) {
	path, _, m := fixture(t)
	m.Ranges[2].SHA256 = strings.Repeat("0", 64)
	if err := Write(FromFile(path), m, &memTarget{data: make([]byte, 16<<20)}, nil); err == nil {
		t.Fatal("a wrong range checksum must stop the write")
	}
}

func TestWriteRefusesASmallCard(t *testing.T) {
	path, _, m := fixture(t)
	if err := Write(FromFile(path), m, &memTarget{data: make([]byte, 4<<20)}, nil); err == nil {
		t.Fatal("an image larger than the card must be refused")
	}
}

func TestWholeImageWithoutMap(t *testing.T) {
	path, img, _ := fixture(t)
	card := &memTarget{data: make([]byte, 8<<20)}
	m := Whole(int64(len(img)))
	if err := Write(FromFile(path), m, card, nil); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(card.data, img) {
		t.Fatal("whole image differs")
	}
	if err := Verify(FromFile(path), m, card, nil); err != nil {
		t.Fatal(err)
	}
}
