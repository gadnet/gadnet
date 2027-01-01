//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	webview "github.com/crgimenes/glaze/core"
	"golang.org/x/sys/windows"
)

func ensureElevated() (bool, error) {
	if windows.GetCurrentProcessToken().IsElevated() {
		return false, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return false, err
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	var quoted []string
	for _, arg := range os.Args[1:] {
		quoted = append(quoted, syscall.EscapeArg(arg))
	}
	args, _ := windows.UTF16PtrFromString(strings.Join(quoted, " "))
	cwd, _ := os.Getwd()
	dir, _ := windows.UTF16PtrFromString(cwd)
	if err := windows.ShellExecute(0, verb, file, args, dir, windows.SW_NORMAL); err != nil {
		return false, fmt.Errorf("the program needs administrator rights to write the card (%v) - start it again and choose Yes", err)
	}
	return true, nil
}

func openWindow(url string) (*appWindow, error) {
	type result struct {
		window *appWindow
		err    error
	}
	ready := make(chan result)
	go func() {
		w, err := webview.NewWithOptions(webview.Options{NoBridge: true})
		if err != nil {
			ready <- result{err: fmt.Errorf("open the Card Updater window (WebView2): %w", err)}
			return
		}
		w.SetTitle("GADNET Card Updater")
		w.SetSize(1120, 800, webview.HintNone)
		styleMainWindow(w.Window())
		w.Navigate(url)

		closed := make(chan struct{})
		var windowMu sync.Mutex
		ready <- result{window: &appWindow{
			Closed: closed,
			Stop: func() {
				windowMu.Lock()
				select {
				case <-closed:
				default:
					w.Terminate()
				}
				windowMu.Unlock()
				<-closed
			},
		}}
		w.Run()
		windowMu.Lock()
		w.Destroy()
		close(closed)
		windowMu.Unlock()
	}()
	window := <-ready
	return window.window, window.err
}

func styleMainWindow(hwnd unsafe.Pointer) {
	const (
		dwmUseImmersiveDarkMode = 20
		dwmCaptionColor         = 35
		dwmTextColor            = 36
	)
	setAttribute := windows.NewLazySystemDLL("dwmapi.dll").NewProc("DwmSetWindowAttribute")
	if setAttribute.Find() == nil {
		for _, setting := range []struct {
			attribute uintptr
			value     uint32
		}{
			{dwmUseImmersiveDarkMode, 1},
			{dwmCaptionColor, 0x2a170f},
			{dwmTextColor, 0xf6f1ed},
		} {
			setAttribute.Call(uintptr(hwnd), setting.attribute,
				uintptr(unsafe.Pointer(&setting.value)), unsafe.Sizeof(setting.value))
		}
	}
	showWindow := windows.NewLazySystemDLL("user32.dll").NewProc("ShowWindow")
	showWindow.Call(uintptr(hwnd), windows.SW_MAXIMIZE)
}

func reportFatal(err error) {
	fmt.Fprintln(os.Stderr, "GADNET Card Updater:", err)
	message, _ := windows.UTF16PtrFromString(err.Error())
	title, _ := windows.UTF16PtrFromString("GADNET Card Updater")
	box := windows.NewLazySystemDLL("user32.dll").NewProc("MessageBoxW")
	box.Call(0, uintptr(unsafe.Pointer(message)), uintptr(unsafe.Pointer(title)), 0x10)
}

func packagePicker(initialDir string) (string, error) {
	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		return "", err
	}
	powershell := filepath.Join(systemDir, "WindowsPowerShell", "v1.0", "powershell.exe")
	const dialog = `
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$owner = [Windows.Forms.Form]::new()
$owner.ShowInTaskbar = $false
$owner.Opacity = 0
$owner.TopMost = $true
$picker = [Windows.Forms.OpenFileDialog]::new()
$picker.Filter = 'GADNET (*.gadnet-package)|*.gadnet-package'
$picker.CheckFileExists = $true
$picker.InitialDirectory = $env:GADNET_PACKAGE_DIALOG_DIR
try {
    $owner.Show()
    if ($picker.ShowDialog($owner) -eq [Windows.Forms.DialogResult]::OK) {
        [Console]::Write($picker.FileName)
    }
} finally {
    $picker.Dispose()
    $owner.Dispose()
}
`
	cmd := exec.Command(powershell, "-NoLogo", "-NoProfile", "-NonInteractive", "-STA", "-Command", dialog)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	cmd.Env = append(os.Environ(), "GADNET_PACKAGE_DIALOG_DIR="+initialDir)
	path, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("Windows file picker failed: %w", err)
	}
	return string(path), nil
}
