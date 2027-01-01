package card

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"time"

	"github.com/diskfs/go-diskfs/backend"
)

const SectorSize = 512

type Device interface {
	io.ReaderAt
	io.WriterAt
	Size() int64
	Sync() error
	Close() error
}

type File struct {
	F    *os.File
	size int64
}

func OpenFile(path string, size int64, writable bool) (*File, error) {
	flag := os.O_RDONLY
	if writable {
		flag = os.O_RDWR
	}
	f, err := os.OpenFile(path, flag, 0)
	if err != nil {
		return nil, err
	}
	if size <= 0 {
		st, err := f.Stat()
		if err != nil {
			f.Close()
			return nil, err
		}
		size = st.Size()
	}
	return &File{F: f, size: size}, nil
}

func (d *File) ReadAt(p []byte, off int64) (int, error)  { return d.F.ReadAt(p, off) }
func (d *File) WriteAt(p []byte, off int64) (int, error) { return d.F.WriteAt(p, off) }
func (d *File) Size() int64                              { return d.size }
func (d *File) Sync() error                              { return d.F.Sync() }
func (d *File) Close() error                             { return d.F.Close() }

type Aligned struct {
	Dev Device
}

func (a Aligned) span(off int64, n int) (start, end int64) {
	start = off / SectorSize * SectorSize
	end = (off + int64(n) + SectorSize - 1) / SectorSize * SectorSize
	return
}

func (a Aligned) ReadAt(p []byte, off int64) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if off%SectorSize == 0 && len(p)%SectorSize == 0 {
		return a.Dev.ReadAt(p, off)
	}
	start, end := a.span(off, len(p))
	if end > a.Dev.Size() {
		end = a.Dev.Size()
	}
	buf := make([]byte, end-start)
	n, err := a.Dev.ReadAt(buf, start)
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, err
	}
	got := copy(p, buf[min(int(off-start), n):n])
	if got < len(p) {
		return got, io.EOF
	}
	return got, nil
}

func (a Aligned) WriteAt(p []byte, off int64) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if off%SectorSize == 0 && len(p)%SectorSize == 0 {
		return a.Dev.WriteAt(p, off)
	}
	start, end := a.span(off, len(p))
	buf := make([]byte, end-start)
	if _, err := a.Dev.ReadAt(buf, start); err != nil && !errors.Is(err, io.EOF) {
		return 0, err
	}
	copy(buf[off-start:], p)
	if _, err := a.Dev.WriteAt(buf, start); err != nil {
		return 0, err
	}
	return len(p), nil
}

type storage struct {
	a        Aligned
	pos      int64
	writable bool
}

var _ backend.Storage = (*storage)(nil)

type devInfo struct{ size int64 }

func (i devInfo) Name() string       { return "card" }
func (i devInfo) Size() int64        { return i.size }
func (i devInfo) Mode() fs.FileMode  { return 0o600 }
func (i devInfo) ModTime() time.Time { return time.Time{} }
func (i devInfo) IsDir() bool        { return false }
func (i devInfo) Sys() any           { return nil }

func (s *storage) Stat() (fs.FileInfo, error) { return devInfo{s.a.Dev.Size()}, nil }
func (s *storage) Read(p []byte) (int, error) {
	n, err := s.a.ReadAt(p, s.pos)
	s.pos += int64(n)
	return n, err
}
func (s *storage) Close() error                             { return nil }
func (s *storage) ReadAt(p []byte, off int64) (int, error)  { return s.a.ReadAt(p, off) }
func (s *storage) WriteAt(p []byte, off int64) (int, error) { return s.a.WriteAt(p, off) }
func (s *storage) Sys() (*os.File, error)                   { return nil, backend.ErrNotSuitable }
func (s *storage) Path() string                             { return "" }
func (s *storage) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekStart:
		s.pos = offset
	case io.SeekCurrent:
		s.pos += offset
	case io.SeekEnd:
		s.pos = s.a.Dev.Size() + offset
	default:
		return 0, fmt.Errorf("seek: bad whence %d", whence)
	}
	return s.pos, nil
}
func (s *storage) Writable() (backend.WritableFile, error) {
	if !s.writable {
		return nil, backend.ErrIncorrectOpenMode
	}
	return s, nil
}
