package card

import (
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/diskfs/go-diskfs/filesystem/ext4"
)

type RootFile struct {
	Path string
	Data []byte
	UID  int
	GID  int
	Mode fs.FileMode
	Dir  bool
}

func cleanRel(p string) string { return strings.TrimPrefix(path.Clean("/"+p), "/") }

func (c *Card) rootFS() (*ext4.FileSystem, error) {
	if len(c.Parts) < 2 {
		return nil, fmt.Errorf("%w: no root partition", ErrNotGADNET)
	}
	p := c.Parts[1]
	st := &storage{a: Aligned{c.Dev}}
	rootfs, err := ext4.Read(st, p.Size, p.Start, SectorSize)
	if err != nil {
		return nil, fmt.Errorf("root partition (ext4): %w", err)
	}
	return rootfs, nil
}

func rootEntry(rel string, info fs.FileInfo) RootFile {
	f := RootFile{Path: rel, Mode: info.Mode().Perm(), Dir: info.IsDir()}
	if sys, ok := info.Sys().(*ext4.StatT); ok && sys != nil {
		f.UID, f.GID = int(sys.UID), int(sys.GID)
	}
	return f
}

func (c *Card) ReadRootFiles(paths ...string) ([]RootFile, []string, error) {
	all, missing, err := c.ReadRootTree(paths, nil)
	if err != nil {
		return nil, nil, err
	}
	var files []RootFile
	for _, f := range all {
		if !f.Dir {
			files = append(files, f)
		}
	}
	return files, missing, nil
}

func (c *Card) ReadRootTree(files, dirs []string) ([]RootFile, []string, error) {
	rootfs, err := c.rootFS()
	if err != nil {
		return nil, nil, err
	}
	var out []RootFile
	var missing []string
	seen := map[string]bool{}
	add := func(f RootFile) {
		if !seen[f.Path] {
			seen[f.Path] = true
			out = append(out, f)
		}
	}
	parents := func(rel string) {
		parts := strings.Split(rel, "/")
		for i := 1; i < len(parts); i++ {
			dir := strings.Join(parts[:i], "/")
			if seen[dir] {
				continue
			}
			if info, err := rootfs.Stat(dir); err == nil && info.IsDir() {
				add(rootEntry(dir, info))
			}
		}
	}
	readFile := func(rel string, info fs.FileInfo) error {
		data, err := rootfs.ReadFile(rel)
		if err != nil {
			return fmt.Errorf("read %s from the root partition: %w", rel, err)
		}
		f := rootEntry(rel, info)
		f.Data = data
		add(f)
		return nil
	}
	for _, rel := range files {
		rel = cleanRel(rel)
		info, err := rootfs.Stat(rel)
		if err != nil || !info.Mode().IsRegular() {
			missing = append(missing, rel)
			continue
		}
		parents(rel)
		if err := readFile(rel, info); err != nil {
			return nil, nil, err
		}
	}
	var walk func(rel string, info fs.FileInfo) error
	walk = func(rel string, info fs.FileInfo) error {
		add(rootEntry(rel, info))
		entries, err := rootfs.ReadDir(rel)
		if err != nil {
			return fmt.Errorf("list %s on the root partition: %w", rel, err)
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		sort.Strings(names)
		for _, name := range names {
			child := rel + "/" + name
			ci, err := rootfs.Stat(child)
			if err != nil {
				return fmt.Errorf("stat %s on the root partition: %w", child, err)
			}
			switch {
			case ci.IsDir():
				if err := walk(child, ci); err != nil {
					return err
				}
			case ci.Mode().IsRegular():
				if err := readFile(child, ci); err != nil {
					return err
				}
			}
		}
		return nil
	}
	for _, rel := range dirs {
		rel = cleanRel(rel)
		info, err := rootfs.Stat(rel)
		if err != nil || !info.IsDir() {
			missing = append(missing, rel+"/")
			continue
		}
		parents(rel)
		if err := walk(rel, info); err != nil {
			return nil, nil, err
		}
	}
	return out, missing, nil
}
