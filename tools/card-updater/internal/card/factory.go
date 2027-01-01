package card

import (
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/diskfs/go-diskfs/filesystem/ext4"
)

var factoryScripts = []string{
	"etc/init.d/first-boot", "etc/init.d/first-boot-stage2",
	"etc/init.d/root", "etc/init.d/localmount", "etc/init.d/overlay-check",
	"etc/init.d/mount-boot-media", "etc/init.d/gadnet-initd-sync",
	"etc/init.d/gadnet-update-recover", "etc/init.d/gadnet",
	"etc/init.d/bridge-interfaces", "etc/init.d/iptables-base", "etc/init.d/iptables-zones",
	"etc/init.d/redis", "etc/init.d/unbound", "etc/init.d/unbound-resolver",
	"etc/init.d/gadnet-worker", "etc/init.d/gadnet-enforcer", "etc/init.d/gadnet-browser-gateway",
	"opt/gadnet/scripts/deployment/first-boot/first-boot-stage1.sh",
	"opt/gadnet/scripts/deployment/first-boot/first-boot-stage2.sh",
	"opt/gadnet/scripts/deployment/first-boot/lib/system/partition-expand.sh",
	"opt/gadnet/scripts/lib/offline-restore.sh",
	"opt/gadnet/scripts/lib/card-restore.sh",
	"opt/gadnet/scripts/lib/runtime-permissions.sh",
	"opt/gadnet/scripts/lib/privileged-tree.sh",
}

var firstBootLibraries = "core/console.sh,stages/stage1-loader.sh"

func factoryFiles() []string {
	files := append([]string{"opt/gadnet/scripts/lib/apkovl_migrate.py", "opt/gadnet/scripts/lib/release-default-migrations.conf"}, factoryScripts...)
	for _, library := range strings.Split(firstBootLibraries, ",") {
		files = append(files, "opt/gadnet/scripts/deployment/first-boot/lib/"+library)
	}
	return files
}

var factoryBootServices = []string{
	"first-boot", "root", "localmount", "overlay-check",
	"mount-boot-media", "gadnet-initd-sync", "gadnet-update-recover",
}

func checkFactory(stat func(string) (fs.FileInfo, error), readlink func(string) (string, error)) error {
	checked := map[string]bool{}
	check := func(name string, directory, executable bool) error {
		info, err := stat(name)
		if err != nil {
			return fmt.Errorf("factory image is incomplete: %s: %w", name, err)
		}
		owner, ok := info.Sys().(*ext4.StatT)
		if !ok || owner == nil || owner.UID != 0 || info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("factory image has unsafe ownership or permissions: %s", name)
		}
		if directory && !info.IsDir() || !directory && !info.Mode().IsRegular() || executable && info.Mode().Perm()&0o100 == 0 {
			return fmt.Errorf("factory image has the wrong type or missing execute permission: %s", name)
		}
		return nil
	}
	files := factoryFiles()
	for _, name := range files {
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			if !checked[parent] {
				if err := check(parent, true, true); err != nil {
					return err
				}
				checked[parent] = true
			}
		}
		executable := strings.HasPrefix(name, "etc/init.d/") || strings.HasSuffix(name, ".sh")
		if err := check(name, false, executable); err != nil {
			return err
		}
	}
	for _, name := range factoryBootServices {
		link := "etc/runlevels/boot/" + name
		target, err := readlink(link)
		if !strings.HasPrefix(target, "/") {
			target = path.Join("/etc/runlevels/boot", target)
		}
		if err != nil || path.Clean(target) != "/etc/init.d/"+name {
			return fmt.Errorf("factory image has a missing or invalid boot service link: %s", link)
		}
	}
	return nil
}

func (c *Card) ValidateFactoryRoot() error {
	root, err := c.rootFS()
	if err != nil {
		return err
	}
	return checkFactory(root.Stat, root.ReadLink)
}
