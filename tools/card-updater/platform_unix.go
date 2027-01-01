//go:build !windows

package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"

	"golang.org/x/term"
)

var packagePicker func(string) (string, error)

func ensureElevated() (bool, error) {
	if os.Geteuid() == 0 {
		return false, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return false, err
	}
	args := append([]string{exe}, os.Args[1:]...)
	if term.IsTerminal(int(os.Stdin.Fd())) {
		if sudo, err := exec.LookPath("sudo"); err == nil {
			fmt.Println("The program needs administrator rights to write the card. Type your password (nothing appears while you type) and press Enter.")
			return true, syscall.Exec(sudo, append([]string{"sudo"}, args...), os.Environ())
		}
	}
	switch runtime.GOOS {
	case "linux":
		if pkexec, err := exec.LookPath("pkexec"); err == nil {
			cmd := exec.Command(pkexec, append([]string{"env", "DISPLAY=" + os.Getenv("DISPLAY"), "SUDO_USER=" + os.Getenv("USER"),
				fmt.Sprintf("SUDO_UID=%d", os.Getuid()), fmt.Sprintf("SUDO_GID=%d", os.Getgid())}, args...)...)
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			return true, cmd.Run()
		}
	case "darwin":
		quoted := make([]string, len(args))
		for i, a := range args {
			quoted[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		script := fmt.Sprintf(`do shell script "SUDO_USER=%s SUDO_UID=%d SUDO_GID=%d %s > /dev/null 2>&1 &" with administrator privileges`,
			os.Getenv("USER"), os.Getuid(), os.Getgid(), strings.ReplaceAll(strings.Join(quoted, " "), `"`, `\"`))
		return true, exec.Command("osascript", "-e", script).Run()
	}
	return false, fmt.Errorf("the program needs administrator rights to write the card: run it as  sudo %s", exe)
}

func openWindow(url string) (*appWindow, error) {
	opener := "xdg-open"
	if runtime.GOOS == "darwin" {
		opener = "open"
	}
	var cmd *exec.Cmd
	if user := os.Getenv("SUDO_USER"); user != "" && os.Geteuid() == 0 {
		if runtime.GOOS == "darwin" {
			cmd = exec.Command("sudo", "-u", user, opener, url)
		} else {
			uid := os.Getenv("SUDO_UID")
			cmd = exec.Command("sudo", "-u", user, "env",
				"DISPLAY="+envOr("DISPLAY", ":0"),
				"WAYLAND_DISPLAY="+os.Getenv("WAYLAND_DISPLAY"),
				"XDG_RUNTIME_DIR=/run/user/"+uid,
				"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/"+uid+"/bus",
				opener, url)
		}
	} else {
		cmd = exec.Command(opener, url)
	}
	return nil, cmd.Start()
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func reportFatal(err error) {
	fmt.Fprintln(os.Stderr, "GADNET Card Updater:", err)
	waitForKey()
}

func waitForKey() {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return
	}
	fmt.Fprintln(os.Stderr, "\nPress Enter to close.")
	bufio.NewReader(os.Stdin).ReadString('\n')
}
