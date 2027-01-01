package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"gadnet.lan/card-updater/internal/card"
	"gadnet.lan/card-updater/internal/disk"
	"gadnet.lan/card-updater/internal/job"
	"gadnet.lan/card-updater/internal/pkg"
	"gadnet.lan/card-updater/internal/server"
)

func packageSearchPaths() (string, []string) {
	exe, _ := os.Executable()
	var dirs []string
	if exe != "" {
		dirs = append(dirs, filepath.Dir(exe))
		if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != exe {
			exe = resolved
			dirs = append(dirs, filepath.Dir(exe))
		}
	}
	if cwd, err := os.Getwd(); err == nil {
		dirs = append(dirs, cwd)
	}
	home, _ := os.UserHomeDir()
	if name := os.Getenv("SUDO_USER"); name != "" && runtime.GOOS != "windows" {
		if u, err := user.Lookup(name); err == nil {
			home = u.HomeDir
		}
	}
	if home != "" {
		dirs = append(dirs, filepath.Join(home, "Downloads"), filepath.Join(home, "Pobrane"))
	}
	return exe, dirs
}

var version = "dev"

var fileDisks []disk.Disk

type fileHandle struct{ *card.File }

func (fileHandle) DropCache() error { return nil }
func (fileHandle) Quiesce() error   { return nil }

func listDisks() ([]disk.Disk, error) {
	if len(fileDisks) > 0 {
		return fileDisks, nil
	}
	return disk.List()
}

func openDisk(d disk.Disk, write bool) (disk.Handle, error) {
	if strings.HasPrefix(d.ID, "file:") {
		f, err := card.OpenFile(d.Path, 0, write)
		if err != nil {
			return nil, err
		}
		return fileHandle{f}, nil
	}
	return disk.Open(d, write)
}

func addFile(id, path, name string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	fileDisks = append(fileDisks, disk.Disk{ID: id, Path: path, Name: name, Size: st.Size(), Bus: "file"})
	return nil
}

func main() {
	src := flag.String("source-file", "", "use an image file as the router card (testing)")
	dst := flag.String("target-file", "", "use an image file as a second card (testing)")
	noBrowser := flag.Bool("no-browser", false, "print the address instead of opening the browser")
	showVersion := flag.Bool("version", false, "print the version and exit")
	pkgPath := flag.String("package", "", "use this offline package (*.gadnet-package)")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}

	if *src != "" {
		if err := addFile("file:source", *src, "source image"); err != nil {
			fatal(err)
		}
	}
	if *dst != "" {
		if err := addFile("file:target", *dst, "target image"); err != nil {
			fatal(err)
		}
	}
	if len(fileDisks) == 0 {
		if relaunched, err := ensureElevated(); relaunched || err != nil {
			if err != nil {
				fatal(err)
			}
			return
		}
	}

	runner := &job.Runner{WorkDir: job.WorkDir(), ToolVersion: version, Open: openDisk, List: listDisks}
	exe, dirs := packageSearchPaths()
	var packageErr error
	if *pkgPath != "" {
		runner.Package, packageErr = pkg.Open(*pkgPath)
		if packageErr != nil {
			fatal(packageErr)
			return
		}
	} else {
		runner.Package, _ = pkg.Find(exe, dirs...)
	}
	srv := &server.Server{Runner: runner, Version: version, PackageDirs: dirs, PickPackage: packagePicker}
	ln, url, err := srv.Listen()
	if err != nil {
		fatal(err)
	}
	fmt.Println("GADNET Card Updater " + version)
	if runner.Package != nil {
		fmt.Println("  Offline package: GADNET " + runner.Package.Info.Version + " (" + runner.Package.Path + ") - no internet needed")
	} else {
		fmt.Println("  No offline package found - the new system will be downloaded")
	}
	fmt.Println()
	fmt.Println("  Local updater URL: " + url)
	fmt.Println()
	fmt.Println("  Keep this window open until the program says the card is ready.")
	if !*noBrowser {
		window, err := openWindow(url)
		if err != nil {
			ln.Close()
			fatal(err)
			return
		}
		if window != nil {
			defer window.Stop()
			go func() {
				select {
				case <-window.Closed:
				case <-srv.Quit:
					return
				}
				for runner.Busy() {
					time.Sleep(time.Second)
				}
				srv.Stop()
			}()
		}
	}
	go func() {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, os.Interrupt)
		<-ch
		if runner.Busy() {
			fmt.Println("\n  The card is being written - stopping now would leave it unusable. Wait until it is done.")
			<-ch
		}
		os.Exit(130)
	}()
	if err := srv.Serve(ln); err != nil {
		fatal(err)
	}
}

type appWindow struct {
	Closed <-chan struct{}
	Stop   func()
}

func fatal(err error) {
	reportFatal(err)
	os.Exit(1)
}
