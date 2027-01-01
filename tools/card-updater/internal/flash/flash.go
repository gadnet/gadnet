package flash

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

type Target interface {
	io.ReaderAt
	io.WriterAt
	Size() int64
	Sync() error
	DropCache() error
}

const (
	chunk    = 4 << 20
	headSize = 1 << 20
)

type Range struct {
	Start, End int64
	SHA256     string
}

type Map struct {
	ImageSize int64
	Ranges    []Range
}

func (m *Map) Mapped() int64 {
	var n int64
	for _, r := range m.Ranges {
		n += r.End - r.Start
	}
	return n
}

type bmapXML struct {
	ImageSize    string `xml:"ImageSize"`
	BlockSize    string `xml:"BlockSize"`
	ChecksumType string `xml:"ChecksumType"`
	Ranges       []struct {
		Chksum string `xml:"chksum,attr"`
		Text   string `xml:",chardata"`
	} `xml:"BlockMap>Range"`
}

func ParseBmap(data []byte) (*Map, error) {
	var b bmapXML
	if err := xml.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("block map: %w", err)
	}
	size, err1 := strconv.ParseInt(strings.TrimSpace(b.ImageSize), 10, 64)
	bs, err2 := strconv.ParseInt(strings.TrimSpace(b.BlockSize), 10, 64)
	if err1 != nil || err2 != nil || size <= 0 || bs <= 0 || bs%512 != 0 {
		return nil, errors.New("block map: bad ImageSize or BlockSize")
	}
	sha := strings.EqualFold(strings.TrimSpace(b.ChecksumType), "sha256")
	m := &Map{ImageSize: size}
	var prev int64
	for _, r := range b.Ranges {
		t := strings.TrimSpace(r.Text)
		first, last := t, t
		if i := strings.IndexByte(t, '-'); i >= 0 {
			first, last = t[:i], t[i+1:]
		}
		f, err1 := strconv.ParseInt(strings.TrimSpace(first), 10, 64)
		l, err2 := strconv.ParseInt(strings.TrimSpace(last), 10, 64)
		if err1 != nil || err2 != nil || l < f || f*bs < prev {
			return nil, fmt.Errorf("block map: bad range %q", t)
		}
		start, end := f*bs, (l+1)*bs
		if end > size {
			end = size
		}
		rg := Range{Start: start, End: end}
		if sha {
			rg.SHA256 = strings.ToLower(strings.TrimSpace(r.Chksum))
		}
		m.Ranges = append(m.Ranges, rg)
		prev = end
	}
	return m, nil
}

func Whole(size int64) *Map { return &Map{ImageSize: size, Ranges: []Range{{0, size, ""}}} }

type Source func() (io.ReadCloser, error)

func FromFile(path string) Source {
	return func() (io.ReadCloser, error) { return os.Open(path) }
}

func FromSection(s *io.SectionReader) Source {
	return func() (io.ReadCloser, error) {
		return io.NopCloser(io.NewSectionReader(s, 0, s.Size())), nil
	}
}

type Progress func(stage string, done, total int64)

func Write(src Source, m *Map, t Target, progress Progress) error {
	if m.ImageSize > t.Size() {
		return fmt.Errorf("the card holds %d MB, the image needs %d MB", t.Size()>>20, m.ImageSize>>20)
	}
	f, err := src()
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("image: %w", err)
	}
	defer gz.Close()

	total := m.Mapped()
	var done, pos int64
	head := make([]byte, headSize)
	var headRanges []Range
	buf := make([]byte, chunk)
	for _, r := range m.Ranges {
		if _, err := io.CopyN(io.Discard, gz, r.Start-pos); err != nil {
			return fmt.Errorf("image ends before %d: %w", r.Start, err)
		}
		pos = r.Start
		h := sha256.New()
		for pos < r.End {
			n := int64(len(buf))
			if r.End-pos < n {
				n = r.End - pos
			}
			if _, err := io.ReadFull(gz, buf[:n]); err != nil {
				return fmt.Errorf("image ends at %d: %w", pos, err)
			}
			h.Write(buf[:n])
			if pos < headSize {
				k := n
				if pos+k > headSize {
					k = headSize - pos
				}
				copy(head[pos:], buf[:k])
				if k < n {
					if _, err := t.WriteAt(buf[k:n], pos+k); err != nil {
						return fmt.Errorf("write at %d MB: %w", (pos+k)>>20, err)
					}
				}
			} else if _, err := t.WriteAt(buf[:n], pos); err != nil {
				return fmt.Errorf("write at %d MB: %w", pos>>20, err)
			}
			pos += n
			done += n
			if progress != nil {
				progress("write", done, total)
			}
		}
		if r.SHA256 != "" && hex.EncodeToString(h.Sum(nil)) != r.SHA256 {
			return fmt.Errorf("the image does not match its block map at %d MB - download it again", r.Start>>20)
		}
		if r.Start < headSize {
			headRanges = append(headRanges, r)
		}
	}
	if err := t.Sync(); err != nil {
		return err
	}
	for _, r := range headRanges {
		end := r.End
		if end > headSize {
			end = headSize
		}
		if _, err := t.WriteAt(head[r.Start:end], r.Start); err != nil {
			return fmt.Errorf("write the partition table: %w", err)
		}
	}
	return t.Sync()
}

func Verify(src Source, m *Map, t Target, progress Progress) error {
	if err := t.DropCache(); err != nil {
		return err
	}
	f, err := src()
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	total := m.Mapped()
	var done, pos int64
	want := make([]byte, chunk)
	got := make([]byte, chunk)
	for _, r := range m.Ranges {
		if _, err := io.CopyN(io.Discard, gz, r.Start-pos); err != nil {
			return err
		}
		pos = r.Start
		for pos < r.End {
			n := int64(len(want))
			if r.End-pos < n {
				n = r.End - pos
			}
			if _, err := io.ReadFull(gz, want[:n]); err != nil {
				return err
			}
			if _, err := t.ReadAt(got[:n], pos); err != nil && !errors.Is(err, io.EOF) {
				return fmt.Errorf("read back at %d MB: %w", pos>>20, err)
			}
			if !bytes.Equal(want[:n], got[:n]) {
				return fmt.Errorf("the card does not hold what was written at %d MB - the card or the reader is faulty", pos>>20)
			}
			pos += n
			done += n
			if progress != nil {
				progress("verify", done, total)
			}
		}
	}
	return nil
}
