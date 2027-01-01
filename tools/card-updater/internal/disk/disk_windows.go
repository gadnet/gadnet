//go:build windows

package disk

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

const (
	ioctlDiskGetLengthInfo  = 0x0007405C
	ioctlDiskUpdateProps    = 0x00070140
	fsctlLockVolume         = 0x00090018
	fsctlDismountVolume     = 0x00090020
	fsctlAllowExtendedDasd  = 0x00090083
	createNoWindow          = 0x08000000
	writeRetries            = 6
	powershellTimeoutMillis = 60_000
)

func powershell(script string) ([]byte, error) {
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	out, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return out, fmt.Errorf("%v: %s", err, strings.TrimSpace(string(ee.Stderr)))
		}
	}
	return out, err
}

type psDisk struct {
	Number       int    `json:"Number"`
	FriendlyName string `json:"FriendlyName"`
	Size         int64  `json:"Size"`
	BusType      any    `json:"BusType"`
	IsSystem     bool   `json:"IsSystem"`
	IsBoot       bool   `json:"IsBoot"`
	Letters      string `json:"Letters"`
}

func busName(v any) string {
	switch b := v.(type) {
	case string:
		return strings.ToLower(b)
	case float64:
		switch int(b) {
		case 7:
			return "usb"
		case 12:
			return "sd"
		case 13:
			return "mmc"
		}
		return strconv.Itoa(int(b))
	}
	return ""
}

func List() ([]Disk, error) {
	out, err := powershell(`@(Get-Disk | ForEach-Object {
  $l = (Get-Partition -DiskNumber $_.Number -ErrorAction SilentlyContinue | Where-Object DriveLetter | ForEach-Object { "$($_.DriveLetter):" }) -join ','
  [pscustomobject]@{Number=$_.Number; FriendlyName=$_.FriendlyName; Size=$_.Size; BusType=$_.BusType; IsSystem=$_.IsSystem; IsBoot=$_.IsBoot; Letters=$l}
}) | ConvertTo-Json -Compress`)
	if err != nil {
		return nil, fmt.Errorf("list disks: %w", err)
	}
	var raw []psDisk
	text := strings.TrimSpace(string(out))
	if text == "" {
		return nil, nil
	}
	if !strings.HasPrefix(text, "[") {
		text = "[" + text + "]"
	}
	if err := json.Unmarshal([]byte(text), &raw); err != nil {
		return nil, fmt.Errorf("list disks: %w", err)
	}
	var disks []Disk
	for _, d := range raw {
		bus := busName(d.BusType)
		if d.IsSystem || d.IsBoot || d.Size <= 0 || (bus != "usb" && bus != "sd" && bus != "mmc") {
			continue
		}
		var mounts []string
		if d.Letters != "" {
			mounts = strings.Split(d.Letters, ",")
		}
		disks = append(disks, Disk{
			ID:     strconv.Itoa(d.Number),
			Path:   `\\.\PhysicalDrive` + strconv.Itoa(d.Number),
			Name:   strings.TrimSpace(d.FriendlyName),
			Size:   d.Size,
			Bus:    bus,
			Mounts: mounts,
		})
	}
	return disks, nil
}

type winHandle struct {
	d         Disk
	f         *os.File
	size      int64
	write     bool
	locks     []windows.Handle
	automount bool
}

func ioctl(h windows.Handle, code uint32, out []byte) error {
	var n uint32
	var p *byte
	if len(out) > 0 {
		p = &out[0]
	}
	return windows.DeviceIoControl(h, code, nil, 0, p, uint32(len(out)), &n, nil)
}

func Open(d Disk, write bool) (Handle, error) {
	h := &winHandle{d: d, write: write}
	if write {
		if err := h.prepare(); err != nil {
			return nil, err
		}
	}
	if err := h.open(); err != nil {
		h.restore()
		return nil, err
	}
	return h, nil
}

func (h *winHandle) open() error {
	flag := os.O_RDONLY
	if h.write {
		flag = os.O_RDWR
	}
	f, err := os.OpenFile(h.d.Path, flag, 0)
	if err != nil {
		return fmt.Errorf("open %s (is the program running as administrator?): %w", h.d.Path, err)
	}
	buf := make([]byte, 8)
	if err := ioctl(windows.Handle(f.Fd()), ioctlDiskGetLengthInfo, buf); err != nil {
		f.Close()
		return fmt.Errorf("read the size of %s: %w", h.d.Path, err)
	}
	h.f, h.size = f, int64(binary.LittleEndian.Uint64(buf))
	return nil
}

func (h *winHandle) prepare() error {
	out, _ := powershell(`'automount' | diskpart`)
	if strings.Contains(string(out), "nabled") {
		h.automount = true
		powershell(`'automount disable' | diskpart`)
	}
	return h.Quiesce()
}

func (h *winHandle) PrepareWrite() error {
	h.unlock()
	n := h.d.ID
	powershell(`Clear-Disk -Number ` + n + ` -RemoveData -RemoveOEM -Confirm:$false -ErrorAction SilentlyContinue; Get-Partition -DiskNumber ` + n + ` -ErrorAction SilentlyContinue | Remove-Partition -Confirm:$false -ErrorAction SilentlyContinue`)
	time.Sleep(time.Second)
	return h.Quiesce()
}

func (h *winHandle) Quiesce() error {
	out, err := powershell(`@(Get-Partition -DiskNumber ` + h.d.ID + ` -ErrorAction SilentlyContinue | ForEach-Object { $_.AccessPaths }) -join "` + "`n" + `"`)
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(out), "\n") {
		p := strings.TrimRight(strings.TrimSpace(line), `\`)
		var dev string
		switch {
		case len(p) == 2 && p[1] == ':':
			dev = `\\.\` + p
		case strings.HasPrefix(p, `\\?\Volume{`):
			dev = `\\.\` + p[4:]
		default:
			continue
		}
		name, _ := windows.UTF16PtrFromString(dev)
		vh, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			continue
		}
		ioctl(vh, fsctlAllowExtendedDasd, nil)
		for i := 0; i < 20; i++ {
			if ioctl(vh, fsctlLockVolume, nil) == nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		ioctl(vh, fsctlDismountVolume, nil)
		h.locks = append(h.locks, vh)
	}
	return nil
}

func (h *winHandle) ReadAt(p []byte, off int64) (int, error) { return h.f.ReadAt(p, off) }

func (h *winHandle) WriteAt(p []byte, off int64) (int, error) {
	var last error
	for attempt := 0; attempt <= writeRetries; attempt++ {
		n, err := h.f.WriteAt(p, off)
		if err == nil {
			return n, nil
		}
		last = err
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) && !errors.Is(err, windows.ERROR_LOCK_VIOLATION) &&
			!errors.Is(err, windows.ERROR_SHARING_VIOLATION) && !errors.Is(err, windows.ERROR_WRITE_PROTECT) {
			return n, err
		}
		if errors.Is(err, windows.ERROR_WRITE_PROTECT) {
			return n, fmt.Errorf("the card is write-protected (slide the lock switch on the SD adapter up): %w", err)
		}
		h.unlock()
		h.Quiesce()
		time.Sleep(time.Duration(1<<attempt) * 250 * time.Millisecond)
		h.f.Close()
		if err := h.open(); err != nil {
			return 0, err
		}
	}
	return 0, last
}

func (h *winHandle) Size() int64      { return h.size }
func (h *winHandle) Sync() error      { return h.f.Sync() }
func (h *winHandle) DropCache() error { return nil }

func (h *winHandle) unlock() {
	for _, l := range h.locks {
		windows.CloseHandle(l)
	}
	h.locks = nil
}

func (h *winHandle) restore() {
	h.unlock()
	if h.automount {
		powershell(`'automount enable' | diskpart`)
		h.automount = false
	}
}

func (h *winHandle) Close() error {
	var err error
	if h.f != nil {
		if h.write {
			ioctl(windows.Handle(h.f.Fd()), ioctlDiskUpdateProps, nil)
		}
		err = h.f.Close()
	}
	h.restore()
	if h.write {
		powershell(`Update-Disk -Number ` + h.d.ID + ` -ErrorAction SilentlyContinue`)
	}
	return err
}
