package main

import (
	"fmt"
	"gadnet.lan/card-updater/internal/imagecheck"
	"os"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: check-factory <raw-image-file>")
		os.Exit(2)
	}
	info, err := os.Stat(os.Args[1])
	if err != nil || !info.Mode().IsRegular() {
		fmt.Fprintln(os.Stderr, "a regular raw image file is required")
		os.Exit(2)
	}
	if err := imagecheck.Raw(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("Factory image: Stage 1/2, services, ownership, modes and boot links verified")
}
