package imagecheck

import (
	"context"
	"fmt"
	"io"
	"os"

	"gadnet.lan/card-updater/internal/card"
	"gadnet.lan/card-updater/internal/flash"
)

func Raw(path string) error {
	f, err := card.OpenFile(path, 0, false)
	if err != nil {
		return err
	}
	defer f.Close()
	c, err := card.Open(f, false)
	if err != nil {
		return err
	}
	return c.ValidateFactoryRoot()
}

type temporaryTarget struct{ *card.File }

func (temporaryTarget) DropCache() error { return nil }

type cancellable struct {
	io.ReadCloser
	ctx context.Context
}

func (r cancellable) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.ReadCloser.Read(p)
}

func Compressed(ctx context.Context, src flash.Source, m *flash.Map, dir string, progress flash.Progress) error {
	if m == nil || m.ImageSize <= 0 {
		return fmt.Errorf("invalid factory image size")
	}
	f, err := os.CreateTemp(dir, "gadnet-factory-check-*.img")
	if err != nil {
		return fmt.Errorf("create factory-check workspace: %w", err)
	}
	name := f.Name()
	defer os.Remove(name)
	if err := f.Truncate(m.ImageSize); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	dev, err := card.OpenFile(name, m.ImageSize, true)
	if err != nil {
		return err
	}
	defer dev.Close()
	source := func() (io.ReadCloser, error) {
		r, err := src()
		if err != nil {
			return nil, err
		}
		return cancellable{r, ctx}, nil
	}
	if err := flash.Write(source, m, temporaryTarget{dev}, progress); err != nil {
		return fmt.Errorf("read source image into temporary workspace: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	c, err := card.Open(dev, false)
	if err != nil {
		return err
	}
	return c.ValidateFactoryRoot()
}
