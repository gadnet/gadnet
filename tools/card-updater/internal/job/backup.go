package job

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

func (r *Runner) backupCard(ctx context.Context, sourceID string) error {
	d, err := r.find(sourceID)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(r.WorkDir, 0o700); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(r.WorkDir, "GADNET-full-card-")
	if err != nil {
		return err
	}
	ownToUser(dir)
	h, err := r.Open(d, true)
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			h.Close()
		}
	}()
	if err := h.Quiesce(); err != nil {
		return err
	}
	size := h.Size()
	if size <= 0 || (d.Size > 0 && d.Size != size) {
		return fmt.Errorf("source card size changed or is invalid")
	}
	partial := filepath.Join(dir, "card.img.partial")
	f, err := os.OpenFile(partial, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	complete := false
	defer func() {
		if !complete {
			f.Close()
			os.Remove(partial)
		}
	}()
	hash := sha256.New()
	if err := backupCopy(ctx, io.MultiWriter(f, hash), io.NewSectionReader(h, 0, size), size, r.progress(StepBackup)); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := h.Close(); err != nil {
		closed = true
		return err
	}
	closed = true
	check := sha256.New()
	if err := backupCopy(ctx, check, io.NewSectionReader(f, 0, size), size, r.progress(StepBackupVerify)); err != nil {
		return err
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	if digest != hex.EncodeToString(check.Sum(nil)) {
		return fmt.Errorf("full card backup checksum differs on read-back")
	}
	if err := f.Close(); err != nil {
		return err
	}
	path := filepath.Join(dir, "card.img")
	if err := os.Rename(partial, path); err != nil {
		return err
	}
	complete = true
	ownToUser(path)
	r.set(func(s *Status) { s.BackupPath = path })
	checksum := path + ".sha256"
	if err := os.WriteFile(checksum, []byte(digest+"  card.img\n"), 0o600); err != nil {
		return err
	}
	ownToUser(checksum)
	return nil
}

func backupCopy(ctx context.Context, dst io.Writer, src io.Reader, size int64, progress func(int64, int64)) error {
	buf := make([]byte, 4<<20)
	var done int64
	progress(0, size)
	for done < size {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := io.ReadFull(src, buf[:min(int64(len(buf)), size-done)])
		if err != nil {
			return err
		}
		written, err := dst.Write(buf[:n])
		if err != nil {
			return err
		}
		if written != n {
			return io.ErrShortWrite
		}
		done += int64(n)
		progress(done, size)
	}
	return ctx.Err()
}
