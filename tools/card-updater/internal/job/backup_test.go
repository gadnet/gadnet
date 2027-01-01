package job

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gadnet.lan/card-updater/internal/disk"
)

type backupHandle struct {
	*bytes.Reader
	size       int64
	quiesceErr error
	closed     bool
}

func (h *backupHandle) Size() int64 { return h.size }
func (h *backupHandle) WriteAt([]byte, int64) (int, error) {
	panic("backup must never write to the card")
}
func (h *backupHandle) PrepareWrite() error { panic("backup must never erase the card") }
func (h *backupHandle) Sync() error         { return nil }
func (h *backupHandle) DropCache() error    { return nil }
func (h *backupHandle) Quiesce() error      { return h.quiesceErr }
func (h *backupHandle) Close() error        { h.closed = true; return nil }

func backupRunner(t *testing.T, h *backupHandle) *Runner {
	t.Helper()
	return &Runner{
		WorkDir: t.TempDir(),
		List:    func() ([]disk.Disk, error) { return []disk.Disk{{ID: "old", Size: h.size}}, nil },
		Open: func(d disk.Disk, write bool) (disk.Handle, error) {
			if d.ID != "old" || !write {
				t.Fatalf("unexpected disk open: %s, lock=%v", d.ID, write)
			}
			return h, nil
		},
	}
}

func TestFullCardBackupIncludesUnusedSpaceAndChecksum(t *testing.T) {
	data := bytes.Repeat([]byte{0, 1, 2, 0xff}, (5<<20)/4)
	h := &backupHandle{Reader: bytes.NewReader(data), size: int64(len(data))}
	r := backupRunner(t, h)
	if err := r.backupCard(context.Background(), "old"); err != nil {
		t.Fatal(err)
	}
	path := r.Status().BackupPath
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("backup differs: %v", err)
	}
	checksum, err := os.ReadFile(path + ".sha256")
	if err != nil || string(checksum) != sum(data)+"  card.img\n" {
		t.Fatalf("checksum: %s, %v", checksum, err)
	}
	if !h.closed || r.Status().Step != StepBackupVerify {
		t.Fatalf("backup not verified or source not closed")
	}
}

func TestFullCardBackupFailureBlocksInstallation(t *testing.T) {
	for _, kind := range []string{"short_read", "locked", "cancelled", "no_disk_space"} {
		t.Run(kind, func(t *testing.T) {
			h := &backupHandle{Reader: bytes.NewReader([]byte("old")), size: 4096}
			r := backupRunner(t, h)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch kind {
			case "locked":
				h.quiesceErr = errors.New("cannot lock")
			case "cancelled":
				cancel()
			case "no_disk_space":
				r.WorkDir = filepath.Join(r.WorkDir, "not-a-directory")
				if err := os.WriteFile(r.WorkDir, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			err := r.runOptions(ctx, "old", "target-must-not-open", false, true, "")
			if err == nil || !strings.Contains(err.Error(), "installation was not started") {
				t.Fatalf("got %v", err)
			}
			if r.Status().BackupPath != "" {
				t.Fatal("incomplete backup reported as usable")
			}
			files, _ := filepath.Glob(filepath.Join(r.WorkDir, "GADNET-full-card-*", "card.img*"))
			if len(files) != 0 {
				t.Fatalf("incomplete image retained: %v", files)
			}
		})
	}
}

type shortBackupWriter struct{}

func (shortBackupWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestBackupCopyRejectsShortWrites(t *testing.T) {
	err := backupCopy(context.Background(), shortBackupWriter{}, strings.NewReader("data"), 4, func(int64, int64) {})
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("got %v", err)
	}
}

func TestFullBackupRejectsSettingsFolder(t *testing.T) {
	r := &Runner{}
	if err := r.StartWithBackup(FolderID+"saved", "target"); err == nil {
		t.Fatal("folder accepted as a full card")
	}
}
