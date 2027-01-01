package pkg

import (
	"archive/tar"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const Magic = "GADNETPK"

const trailerSize = 24

const Ext = ".gadnet-package"

type Info struct {
	Schema   int    `json:"schema"`
	Version  string `json:"version"`
	Image    string `json:"image"`
	Bmap     string `json:"bmap"`
	Manifest string `json:"manifest"`
	Keyset   string `json:"keyset"`
	Created  string `json:"created"`
}

type member struct{ off, size int64 }

type Package struct {
	Path    string
	Info    Info
	f       *os.File
	members map[string]member
}

var ErrNone = errors.New("no offline package")

func Open(path string) (*Package, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	p, err := open(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	p.Path = path
	return p, nil
}

type countingReader struct {
	r *io.SectionReader
	n int64
}

func (c *countingReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.n += int64(n)
	return n, err
}

func (c *countingReader) Seek(off int64, whence int) (int64, error) {
	n, err := c.r.Seek(off, whence)
	if err == nil {
		c.n = n
	}
	return n, err
}

func open(f *os.File) (*Package, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() < trailerSize {
		return nil, ErrNone
	}
	tr := make([]byte, trailerSize)
	if _, err := f.ReadAt(tr, st.Size()-trailerSize); err != nil {
		return nil, err
	}
	if string(tr[16:]) != Magic {
		return nil, ErrNone
	}
	off := int64(binary.LittleEndian.Uint64(tr[0:8]))
	size := int64(binary.LittleEndian.Uint64(tr[8:16]))
	if off < 0 || size <= 0 || off+size+trailerSize != st.Size() {
		return nil, fmt.Errorf("damaged offline package (trailer does not match the file size)")
	}
	cr := &countingReader{r: io.NewSectionReader(f, off, size)}
	t := tar.NewReader(cr)
	p := &Package{f: f, members: map[string]member{}}
	for {
		h, err := t.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("damaged offline package: %w", err)
		}
		if h.Typeflag != tar.TypeReg || strings.Contains(h.Name, "/") || strings.Contains(h.Name, `\`) {
			continue
		}
		p.members[h.Name] = member{off: off + cr.n, size: h.Size}
	}
	raw, err := p.ReadAll("package.json")
	if err != nil {
		return nil, fmt.Errorf("offline package without package.json: %w", err)
	}
	if err := json.Unmarshal(raw, &p.Info); err != nil || p.Info.Schema != 1 || p.Info.Version == "" {
		return nil, fmt.Errorf("offline package: unsupported package.json")
	}
	for _, name := range []string{p.Info.Image, p.Info.Bmap, p.Info.Manifest, p.Info.Manifest + ".slhdsa.sig"} {
		if _, ok := p.members[name]; !ok || name == "" {
			return nil, fmt.Errorf("offline package lacks %q", name)
		}
	}
	return p, nil
}

func (p *Package) Close() error { return p.f.Close() }

func (p *Package) Has(name string) bool { _, ok := p.members[name]; return ok }

func (p *Package) Section(name string) (*io.SectionReader, error) {
	m, ok := p.members[name]
	if !ok {
		return nil, fmt.Errorf("offline package lacks %q", name)
	}
	return io.NewSectionReader(p.f, m.off, m.size), nil
}

func (p *Package) ReadAll(name string) ([]byte, error) {
	s, err := p.Section(name)
	if err != nil {
		return nil, err
	}
	if s.Size() > 16<<20 {
		return nil, fmt.Errorf("%s is too large to read whole", name)
	}
	var b bytes.Buffer
	_, err = io.Copy(&b, s)
	return b.Bytes(), err
}

type Candidate struct {
	Path    string `json:"path"`
	Version string `json:"version"`
	Size    int64  `json:"size"`
	Name    string `json:"name"`
}

type packageFile struct {
	path string
	info os.FileInfo
}

func packageFiles(dirs []string) []packageFile {
	var files []packageFile
	seen := map[string]bool{}
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		dir = filepath.Clean(dir)
		if seen[dir] {
			continue
		}
		seen[dir] = true
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		var found []packageFile
		for _, entry := range entries {
			if !strings.EqualFold(filepath.Ext(entry.Name()), Ext) {
				continue
			}
			path := filepath.Join(dir, entry.Name())
			if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
				found = append(found, packageFile{path, info})
			}
		}
		sort.SliceStable(found, func(i, j int) bool {
			return found[i].info.ModTime().After(found[j].info.ModTime())
		})
		files = append(files, found...)
	}
	return files
}

func ListCandidates(dirs ...string) []Candidate {
	var out []Candidate
	for _, file := range packageFiles(dirs) {
		p, err := Open(file.path)
		if err != nil {
			continue
		}
		out = append(out, Candidate{
			Path:    file.path,
			Version: p.Info.Version,
			Size:    file.info.Size(),
			Name:    file.info.Name(),
		})
		p.Close()
	}
	return out
}

func Find(exe string, dirs ...string) (*Package, error) {
	appendedErr := ErrNone
	if exe != "" {
		if p, err := Open(exe); err == nil {
			return p, nil
		} else {
			appendedErr = err
		}
	}
	for _, file := range packageFiles(dirs) {
		if p, err := Open(file.path); err == nil {
			return p, nil
		}
	}
	return nil, appendedErr
}
