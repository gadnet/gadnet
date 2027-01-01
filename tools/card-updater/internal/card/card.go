package card

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"github.com/diskfs/go-diskfs/filesystem"
	"github.com/diskfs/go-diskfs/filesystem/fat32"
)

type Partition struct {
	Type  byte
	Start int64
	Size  int64
}

func ReadMBR(dev io.ReaderAt) ([]Partition, error) {
	mbr := make([]byte, SectorSize)
	if _, err := dev.ReadAt(mbr, 0); err != nil {
		return nil, fmt.Errorf("read partition table: %w", err)
	}
	if mbr[510] != 0x55 || mbr[511] != 0xAA {
		return nil, errors.New("no DOS partition table")
	}
	var parts []Partition
	for i := 0; i < 4; i++ {
		e := mbr[446+16*i : 446+16*(i+1)]
		typ := e[4]
		lba := binary.LittleEndian.Uint32(e[8:12])
		n := binary.LittleEndian.Uint32(e[12:16])
		if typ == 0 || n == 0 {
			continue
		}
		parts = append(parts, Partition{Type: typ, Start: int64(lba) * SectorSize, Size: int64(n) * SectorSize})
	}
	return parts, nil
}

func isFAT32(t byte) bool { return t == 0x0b || t == 0x0c }

type Card struct {
	Dev   Device
	Parts []Partition
	fs    *fat32.FileSystem
	dirty bool
}

var ErrNotGADNET = errors.New("not a GADNET card")

func Open(dev Device, writable bool) (*Card, error) {
	parts, err := ReadMBR(Aligned{dev})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotGADNET, err)
	}
	if len(parts) < 2 || !isFAT32(parts[0].Type) || parts[1].Type != 0x83 {
		return nil, fmt.Errorf("%w: partitions do not match the GADNET layout", ErrNotGADNET)
	}
	st := &storage{a: Aligned{dev}, writable: writable}
	fs, err := fat32.Read(st, parts[0].Size, parts[0].Start, SectorSize)
	if err != nil {
		return nil, fmt.Errorf("%w: boot partition: %v", ErrNotGADNET, err)
	}
	if !strings.EqualFold(strings.TrimSpace(fs.Label()), "BOOT") {
		return nil, fmt.Errorf("%w: boot partition label is %q", ErrNotGADNET, fs.Label())
	}
	return &Card{Dev: dev, Parts: parts, fs: fs}, nil
}

func abs(p string) string { return "/" + strings.TrimPrefix(path.Clean("/"+p), "/") }

func rel(p string) string {
	r := strings.TrimPrefix(path.Clean("/"+p), "/")
	if r == "" {
		return "."
	}
	return r
}

func (c *Card) Exists(p string) bool {
	_, err := c.fs.Stat(rel(p))
	return err == nil
}

func (c *Card) ReadFile(p string) ([]byte, error) {
	if info, err := c.fs.Stat(rel(p)); err == nil && info.Size() == 0 {
		return []byte{}, nil
	}
	return c.fs.ReadFile(abs(p))
}

func (c *Card) CopyOut(p string, w io.Writer) (int64, error) {
	f, err := c.fs.OpenFile(abs(p), os.O_RDONLY)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return io.Copy(w, f)
}

var ErrExists = errors.New("file already exists on the card")

func (c *Card) WriteFile(p string, r io.Reader) error {
	return c.WriteFileProgress(p, r, nil)
}

func (c *Card) WriteFileProgress(p string, r io.Reader, progress func(int64)) error {
	p = abs(p)
	if path.Dir(p) != "/" {
		return fmt.Errorf("%s: only files in the root of the boot partition are written", p)
	}
	if c.Exists(p) {
		return fmt.Errorf("%s: %w", p, ErrExists)
	}
	c.dirty = true
	f, err := c.fs.OpenFile(p, os.O_CREATE|os.O_RDWR)
	if err != nil {
		return fmt.Errorf("create %s: %w", p, err)
	}
	defer f.Close()
	buf := make([]byte, 4<<20)
	var done int64
	for {
		n, readErr := io.ReadFull(r, buf)
		if n > 0 {
			written, err := f.Write(buf[:n])
			done += int64(written)
			if progress != nil {
				progress(done)
			}
			if err == nil && written != n {
				err = io.ErrShortWrite
			}
			if err != nil {
				return fmt.Errorf("write %s: %w", p, err)
			}
		}
		if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
			break
		}
		if readErr != nil {
			return fmt.Errorf("read %s: %w", p, readErr)
		}
	}
	return f.Close()
}

type DirInfo struct {
	Name    string
	IsDir   bool
	Size    int64
	ModTime time.Time
}

func (c *Card) Stat(p string) (DirInfo, error) {
	info, err := c.fs.Stat(rel(p))
	if err != nil {
		return DirInfo{}, err
	}
	return DirInfo{Name: info.Name(), IsDir: info.IsDir(), Size: info.Size(), ModTime: info.ModTime()}, nil
}

func (c *Card) ReadDirInfo(p string) ([]DirInfo, error) {
	entries, err := c.fs.ReadDir(rel(p))
	if err != nil {
		return nil, err
	}
	var out []DirInfo
	for _, e := range entries {
		d := DirInfo{Name: e.Name(), IsDir: e.IsDir()}
		if info, err := e.Info(); err == nil {
			d.Size, d.ModTime = info.Size(), info.ModTime()
		}
		out = append(out, d)
	}
	return out, nil
}

func (c *Card) Close() error {
	if !c.dirty {
		return nil
	}
	a := Aligned{c.Dev}
	start := c.Parts[0].Start
	bs := make([]byte, SectorSize)
	if _, err := a.ReadAt(bs, start); err != nil {
		return err
	}
	fsinfo := int64(binary.LittleEndian.Uint16(bs[48:50]))
	backup := int64(binary.LittleEndian.Uint16(bs[50:52]))
	for _, sec := range []int64{fsinfo, backup + fsinfo} {
		if sec == 0 || sec == 0xFFFF || sec >= 0xFFFF {
			continue
		}
		off := start + sec*SectorSize
		s := make([]byte, SectorSize)
		if _, err := a.ReadAt(s, off); err != nil {
			return err
		}
		if binary.LittleEndian.Uint32(s[0:4]) != 0x41615252 || binary.LittleEndian.Uint32(s[484:488]) != 0x61417272 {
			continue
		}
		binary.LittleEndian.PutUint32(s[488:492], 0xFFFFFFFF)
		binary.LittleEndian.PutUint32(s[492:496], 0xFFFFFFFF)
		if _, err := a.WriteAt(s, off); err != nil {
			return err
		}
	}
	c.dirty = false
	return c.Dev.Sync()
}

var _ filesystem.FileSystem = (*fat32.FileSystem)(nil)
