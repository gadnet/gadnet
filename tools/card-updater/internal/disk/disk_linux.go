//go:build linux

package disk

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

type lsblkDev struct {
	Name        string     `json:"name"`
	Path        string     `json:"path"`
	Size        int64      `json:"size"`
	Rm          any        `json:"rm"`
	Hotplug     any        `json:"hotplug"`
	Tran        string     `json:"tran"`
	Model       string     `json:"model"`
	Type        string     `json:"type"`
	Mountpoints []string   `json:"mountpoints"`
	Children    []lsblkDev `json:"children"`
}

func truthy(v any) bool {
	switch b := v.(type) {
	case bool:
		return b
	case string:
		return b == "1" || b == "true"
	case float64:
		return b != 0
	}
	return false
}

func systemMount(m string) bool {
	switch m {
	case "/", "/boot", "/boot/efi", "/usr", "/var", "/home", "[SWAP]":
		return true
	}
	return false
}

func mountsOf(d lsblkDev) (mounts []string, system bool) {
	var walk func(lsblkDev)
	walk = func(x lsblkDev) {
		for _, m := range x.Mountpoints {
			if m == "" {
				continue
			}
			mounts = append(mounts, m)
			if systemMount(m) {
				system = true
			}
		}
		for _, c := range x.Children {
			walk(c)
		}
	}
	walk(d)
	return
}

func List() ([]Disk, error) {
	out, err := exec.Command("lsblk", "-J", "-b", "-o", "NAME,PATH,SIZE,RM,HOTPLUG,TRAN,MODEL,TYPE,MOUNTPOINTS").Output()
	if err != nil {
		return nil, fmt.Errorf("lsblk: %w", err)
	}
	var doc struct {
		Blockdevices []lsblkDev `json:"blockdevices"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("lsblk: %w", err)
	}
	var disks []Disk
	for _, d := range doc.Blockdevices {
		if d.Type != "disk" || d.Size <= 0 {
			continue
		}
		removable := truthy(d.Rm) || truthy(d.Hotplug) || d.Tran == "usb" || d.Tran == "mmc" || strings.HasPrefix(d.Name, "mmcblk")
		mounts, system := mountsOf(d)
		if !removable || system {
			continue
		}
		bus := d.Tran
		if bus == "" && strings.HasPrefix(d.Name, "mmcblk") {
			bus = "mmc"
		}
		disks = append(disks, Disk{ID: d.Path, Path: d.Path, Name: strings.TrimSpace(d.Model), Size: d.Size, Bus: bus, Mounts: mounts})
	}
	return disks, nil
}

type linuxHandle struct {
	d     Disk
	f     *os.File
	size  int64
	write bool
}

func Open(d Disk, write bool) (Handle, error) {
	h := &linuxHandle{d: d, write: write}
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
	var size uint64
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(), unix.BLKGETSIZE64, uintptr(unsafe.Pointer(&size))); errno != 0 {
		f.Close()
		return nil, fmt.Errorf("read the size of %s: %w", d.Path, errno)
	}
	h.f, h.size = f, int64(size)
	return h, nil
}

func (h *linuxHandle) Quiesce() error {
	disks, err := List()
	if err != nil {
		return err
	}
	for _, d := range disks {
		if d.ID != h.d.ID {
			continue
		}
		for _, m := range d.Mounts {
			if err := exec.Command("umount", m).Run(); err != nil {
				if err2 := exec.Command("umount", "-l", m).Run(); err2 != nil {
					return fmt.Errorf("%s is in use and cannot be unmounted (close the windows that show the card): %w", m, err)
				}
			}
		}
	}
	time.Sleep(300 * time.Millisecond)
	return nil
}

func (h *linuxHandle) ReadAt(p []byte, off int64) (int, error)  { return h.f.ReadAt(p, off) }
func (h *linuxHandle) WriteAt(p []byte, off int64) (int, error) { return h.f.WriteAt(p, off) }
func (h *linuxHandle) Size() int64                              { return h.size }
func (h *linuxHandle) Sync() error                              { return h.f.Sync() }

func (h *linuxHandle) DropCache() error {
	if err := h.f.Sync(); err != nil {
		return err
	}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, h.f.Fd(), unix.BLKFLSBUF, 0)
	if errno != 0 {
		return fmt.Errorf("flush the read cache of %s: %w", h.d.Path, errno)
	}
	return nil
}

func (h *linuxHandle) Close() error {
	if h.write {
		h.f.Sync()
		unix.Syscall(unix.SYS_IOCTL, h.f.Fd(), unix.BLKRRPART, 0)
	}
	return h.f.Close()
}
