package imagecheck

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"gadnet.lan/card-updater/internal/flash"
)

func TestCompressedRejectsAndCleansTemporaryImage(t *testing.T) {
	for _, kind := range []string{"bad-gzip", "not-factory", "cancelled", "bad-size"} {
		t.Run(kind, func(t *testing.T) {
			var b bytes.Buffer
			w := gzip.NewWriter(&b)
			if _, err := w.Write(make([]byte, 4096)); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			data := b.Bytes()
			if kind == "bad-gzip" {
				data = []byte("broken")
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if kind == "cancelled" {
				cancel()
			}
			m := flash.Whole(4096)
			if kind == "bad-size" {
				m = nil
			}
			src := func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }
			dir := t.TempDir()
			err := Compressed(ctx, src, m, dir, nil)
			if err == nil {
				t.Fatal("invalid source accepted")
			}
			if kind == "cancelled" && !errors.Is(err, context.Canceled) {
				t.Fatalf("cancellation: %v", err)
			}
			files, err := os.ReadDir(dir)
			if err != nil || len(files) != 0 {
				t.Fatalf("temporary image left behind: %v %v", files, err)
			}
		})
	}
}

func TestActualFactoryFixture(t *testing.T) {
	path := os.Getenv("GADNET_CARD_FIXTURE")
	if path == "" {
		t.Skip("GADNET_CARD_FIXTURE not set")
	}
	if err := Raw(path); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	compressed := filepath.Join(dir, "image.gz")
	out, err := os.Create(compressed)
	if err != nil {
		t.Fatal(err)
	}
	w := gzip.NewWriter(out)
	n, err := io.Copy(w, f)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	if err := Compressed(context.Background(), flash.FromFile(compressed), flash.Whole(n), dir, nil); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 || files[0].Name() != "image.gz" {
		t.Fatalf("temporary image left: %v %v", files, err)
	}
}
