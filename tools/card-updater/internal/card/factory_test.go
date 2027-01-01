package card

import (
	"io/fs"
	"path"
	"testing"
	"testing/fstest"

	"github.com/diskfs/go-diskfs/filesystem/ext4"
)

type ownedInfo struct {
	fs.FileInfo
	uid uint32
}

func (i ownedInfo) Sys() any { return &ext4.StatT{UID: i.uid} }

func TestFactoryBootContract(t *testing.T) {
	for _, defect := range []string{"none", "missing-stage2-service", "missing-stage2", "not-executable", "writable", "owner", "symlink", "missing-link", "wrong-link", "writable-parent"} {
		t.Run(defect, func(t *testing.T) {
			files := fstest.MapFS{}
			for _, name := range factoryFiles() {
				files[name] = &fstest.MapFile{Mode: 0o755, Data: []byte("script")}
				for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
					files[parent] = &fstest.MapFile{Mode: fs.ModeDir | 0o755}
				}
			}
			stage := "opt/gadnet/scripts/deployment/first-boot/first-boot-stage2.sh"
			switch defect {
			case "missing-stage2-service":
				delete(files, "etc/init.d/first-boot-stage2")
			case "missing-stage2":
				delete(files, stage)
			case "not-executable":
				files[stage].Mode = 0o644
			case "writable":
				files[stage].Mode = 0o777
			case "symlink":
				files[stage].Mode = fs.ModeSymlink | 0o755
			case "writable-parent":
				files["opt/gadnet/scripts"].Mode = fs.ModeDir | 0o777
			}
			stat := func(name string) (fs.FileInfo, error) {
				info, err := files.Stat(name)
				if err != nil {
					return nil, err
				}
				uid := uint32(0)
				if defect == "owner" && name == stage {
					uid = 100
				}
				return ownedInfo{info, uid}, nil
			}
			link := func(name string) (string, error) {
				if path.Base(name) == "first-boot" {
					if defect == "missing-link" {
						return "", fs.ErrNotExist
					}
					if defect == "wrong-link" {
						return "/tmp/first-boot", nil
					}
				}
				return "/etc/init.d/" + path.Base(name), nil
			}
			err := checkFactory(stat, link)
			if (err == nil) != (defect == "none") {
				t.Fatalf("defect=%s error=%v", defect, err)
			}
		})
	}
}
