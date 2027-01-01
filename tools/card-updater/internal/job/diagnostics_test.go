package job

import (
	"bufio"
	"encoding/json"
	"gadnet.lan/card-updater/internal/disk"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDiagnosticLogPreservesFailureAndThrottlesProgress(t *testing.T) {
	r := &Runner{WorkDir: t.TempDir()}
	r.set(func(s *Status) { s.Step = StepSettings; s.Total = 100 })
	for i := int64(1); i <= 100; i++ {
		r.progress(StepSettings)(i, 100)
	}
	r.set(func(s *Status) { s.Step = StepFailed; s.Error = "reader disconnected" })
	f, err := os.Open(filepath.Join(r.WorkDir, "card-updater.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var records []Status
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		var s Status
		if err := json.Unmarshal(scanner.Bytes(), &s); err != nil {
			t.Fatal(err)
		}
		records = append(records, s)
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 || records[1].Step != StepFailed || records[1].Error != "reader disconnected" || records[1].Done != 100 {
		t.Fatalf("diagnostics lost the failure or logged every progress update: %+v", records)
	}
}

func TestFilesystemPanicBecomesVisibleFailure(t *testing.T) {
	r := &Runner{WorkDir: t.TempDir(), List: func() ([]disk.Disk, error) { panic("filesystem panic probe") }}
	if err := r.Start("card", "card"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for r.Busy() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	s := r.Status()
	if s.Step != StepFailed || !strings.Contains(s.Error, "filesystem panic probe") {
		t.Fatalf("panic did not become a UI failure: %+v", s)
	}
	if b, err := os.ReadFile(filepath.Join(r.WorkDir, "card-updater-crash.txt")); err != nil || !strings.Contains(string(b), "TestFilesystemPanic") {
		t.Fatalf("missing crash trace: %s, %v", b, err)
	}
}
