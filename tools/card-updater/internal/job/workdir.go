package job

import (
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
)

func WorkDir() string {
	home, _ := os.UserHomeDir()
	if runtime.GOOS != "windows" {
		if name := os.Getenv("SUDO_USER"); name != "" {
			if u, err := user.Lookup(name); err == nil {
				home = u.HomeDir
			}
		}
	}
	return filepath.Join(home, "GADNET-card-updater")
}

func ownToUser(path string) {
	if runtime.GOOS == "windows" {
		return
	}
	uid, err1 := strconv.Atoi(os.Getenv("SUDO_UID"))
	gid, err2 := strconv.Atoi(os.Getenv("SUDO_GID"))
	if err1 != nil || err2 != nil {
		return
	}
	for p := path; p != filepath.Dir(p); p = filepath.Dir(p) {
		os.Chown(p, uid, gid)
		if filepath.Base(p) == "GADNET-card-updater" {
			break
		}
	}
	filepath.Walk(path, func(p string, _ os.FileInfo, err error) error {
		if err == nil {
			os.Chown(p, uid, gid)
		}
		return nil
	})
}
