//go:build darwin

package disk

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

func diskutilPlist(args ...string) (plistValue, error) {
	out, err := exec.Command("diskutil", append(args, "-plist")...).Output()
	if err != nil {
		return nil, fmt.Errorf("diskutil %s: %w", strings.Join(args, " "), err)
	}
	return parsePlist(out)
}

func List() ([]Disk, error) {
	root, err := diskutilPlist("list", "external", "physical")
	if err != nil {
		return nil, err
	}
	var disks []Disk
	for _, v := range root.array("WholeDisks") {
		id, _ := v.(string)
		if id == "" {
			continue
		}
		info, err := diskutilPlist("info", id)
		if err != nil {
			continue
		}
		if info.bool("Internal") && !info.bool("Removable") && !info.bool("RemovableMedia") {
			continue
		}
		if info.str("VirtualOrPhysical") == "Virtual" || info.bool("SystemImage") {
			continue
		}
		var mounts []string
		for _, p := range root.array("AllDisksAndPartitions") {
			pd, ok := p.(plistDict)
			if !ok || pd.str("DeviceIdentifier") != id {
				continue
			}
			for _, part := range pd.array("Partitions") {
				if pp, ok := part.(plistDict); ok && pp.str("MountPoint") != "" {
					mounts = append(mounts, pp.str("MountPoint"))
				}
			}
		}
		disks = append(disks, Disk{
			ID:     id,
			Path:   "/dev/r" + id,
			Name:   info.str("MediaName"),
			Size:   info.int("TotalSize"),
			Bus:    strings.ToLower(info.str("BusProtocol")),
			Mounts: mounts,
		})
	}
	return disks, nil
}

type darwinHandle struct {
	d     Disk
	f     *os.File
	write bool
}

func Open(d Disk, write bool) (Handle, error) {
	h := &darwinHandle{d: d, write: write}
	if write {
		if err := h.Quiesce(); err != nil {
			return nil, err
		}
	}
	flag := os.O_RDONLY
	if write {
		flag = os.O_RDWR
	}
	f, err := os.OpenFile(d.Path, flag, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s (run the program with sudo): %w", d.Path, err)
	}
	h.f = f
	return h, nil
}

func (h *darwinHandle) Quiesce() error {
	if out, err := exec.Command("diskutil", "unmountDisk", "force", "/dev/"+h.d.ID).CombinedOutput(); err != nil {
		return fmt.Errorf("unmount %s: %s", h.d.ID, strings.TrimSpace(string(out)))
	}
	time.Sleep(300 * time.Millisecond)
	return nil
}

func (h *darwinHandle) ReadAt(p []byte, off int64) (int, error)  { return h.f.ReadAt(p, off) }
func (h *darwinHandle) WriteAt(p []byte, off int64) (int, error) { return h.f.WriteAt(p, off) }
func (h *darwinHandle) Size() int64                              { return h.d.Size }
func (h *darwinHandle) Sync() error                              { return h.f.Sync() }
func (h *darwinHandle) DropCache() error                         { return nil }

func (h *darwinHandle) Close() error {
	err := h.f.Close()
	if h.write {
		exec.Command("diskutil", "eject", "/dev/"+h.d.ID).Run()
	}
	return err
}
