package pkg

import (
	"archive/tar"
	"encoding/binary"
	"io"
	"time"
)

type File struct {
	Name string
	Data []byte
}

func Build(w io.Writer, prefix []byte, files []File) error {
	if _, err := w.Write(prefix); err != nil {
		return err
	}
	cw := &countingWriter{w: w}
	tw := tar.NewWriter(cw)
	for _, f := range files {
		h := &tar.Header{Typeflag: tar.TypeReg, Name: f.Name, Mode: 0o644, Size: int64(len(f.Data)), ModTime: time.Unix(0, 0), Format: tar.FormatUSTAR}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if _, err := tw.Write(f.Data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	tr := make([]byte, trailerSize)
	binary.LittleEndian.PutUint64(tr[0:8], uint64(len(prefix)))
	binary.LittleEndian.PutUint64(tr[8:16], uint64(cw.n))
	copy(tr[16:], Magic)
	_, err := w.Write(tr)
	return err
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(b []byte) (int, error) {
	n, err := c.w.Write(b)
	c.n += int64(n)
	return n, err
}
