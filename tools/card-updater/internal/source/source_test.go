package source

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"strings"
	"testing"

	"gadnet.lan/card-updater/internal/card"
)

func oldCard(t *testing.T) *card.Card {
	t.Helper()
	src := os.Getenv("GADNET_OLD_CARD_FIXTURE")
	if src == "" {
		t.Skip("GADNET_OLD_CARD_FIXTURE not set (testdata/make-fixture.sh)")
	}
	dev, err := card.OpenFile(src, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dev.Close() })
	c, err := card.Open(dev, false)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestInspect(t *testing.T) {
	info, err := Inspect(oldCard(t))
	if err != nil {
		t.Fatal(err)
	}
	if info.Hostname != "gadnet.lan" || info.Version != "0.1.50" || info.Overlay != "gadnet.lan.apkovl.tar.gz" {
		t.Fatalf("%+v", info)
	}
	if info.ManifestURL != "https://updates.example.invalid/v1/manifest.json" || !info.HasIdentity {
		t.Fatalf("%+v", info)
	}
}

func sha(t *testing.T, path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestCopy(t *testing.T) {
	s, err := Copy(oldCard(t), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Missing) != 0 {
		t.Fatalf("missing %v", s.Missing)
	}
	if !strings.Contains(string(s.DeviceCert), "BEGIN CERTIFICATE") || !strings.Contains(string(s.DeviceKey), "PRIVATE KEY") {
		t.Fatal("device identity not read from the overlay")
	}
	if s.Files[card.OverlayFile] != sha(t, s.OverlayPath) || s.Files[card.ExtrasFile] != sha(t, s.ExtrasPath) {
		t.Fatal("recorded digests do not match the files")
	}
	f, _ := os.Open(s.ExtrasPath)
	defer f.Close()
	tr := tar.NewReader(f)
	got := map[string]*tar.Header{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got[h.Name] = h
	}
	for _, want := range []string{
		"boot/.gadnet-provisioned",
		"boot/gadnet/apkovl-pubkey.slhdsa.pem",
		"root/etc/gadnet/ca/.keypass",
		"root/data/encrypted/backup-slhdsa-priv.pem",
		"root/data/encrypted/backup-slhdsa-pub.pem",
	} {
		if got[want] == nil {
			t.Fatalf("%s missing from the extras (%v)", want, got)
		}
	}
	if got["root/etc/gadnet/ca/.keypass"].Mode != 0o600 {
		t.Fatalf("keypass mode %o", got["root/etc/gadnet/ca/.keypass"].Mode)
	}
	for name, want := range map[string]struct {
		uid, gid int
		mode     int64
		dir      bool
	}{
		"root/data/encrypted/":                                  {100, 101, 0o700, true},
		"root/data/encrypted/mlkem/":                            {100, 101, 0o700, true},
		"root/data/encrypted/mlkem/x3dh-identity.key":           {0, 101, 0o640, false},
		"root/var/lib/gadnet/history/":                          {100, 101, 0o750, true},
		"root/var/lib/gadnet/history/ai-usage/":                 {100, 101, 0o750, true},
		"root/var/lib/gadnet/history/ai-usage/2026-10-18.jsonl": {100, 101, 0o644, false},
		"root/var/lib/dhcp/dhcpd.leases":                        {0, 102, 0o660, false},
	} {
		h := got[name]
		if h == nil {
			t.Fatalf("%s missing from the extras", name)
		}
		if h.Uid != want.uid || h.Gid != want.gid || h.Mode != want.mode || (h.Typeflag == tar.TypeDir) != want.dir {
			t.Fatalf("%s: %d:%d %o dir=%v, want %+v", name, h.Uid, h.Gid, h.Mode, h.Typeflag == tar.TypeDir, want)
		}
	}
}

func TestLoadFolder(t *testing.T) {
	parent := t.TempDir()
	s, err := Copy(oldCard(t), parent)
	if err != nil {
		t.Fatal(err)
	}
	folders, err := FindFolders(parent)
	if err != nil || len(folders) != 1 {
		t.Fatalf("FindFolders: %v %v", folders, err)
	}
	f := folders[0]
	if f.Dir != s.Dir || f.Hostname != "gadnet.lan" || f.Version != "0.1.50" || !f.HasIdentity {
		t.Fatalf("%+v", f.Info)
	}
	if f.Files[card.OverlayFile] != s.Files[card.OverlayFile] || f.Files[card.ExtrasFile] != s.Files[card.ExtrasFile] {
		t.Fatal("digests differ from the copy")
	}
}

func TestFindFoldersSkipsIncompleteFolders(t *testing.T) {
	parent := t.TempDir()
	os.MkdirAll(parent+"/"+FolderPrefix+"20261019-010101", 0o700)
	os.MkdirAll(parent+"/other", 0o700)
	folders, err := FindFolders(parent)
	if err != nil || len(folders) != 0 {
		t.Fatalf("%v %v", folders, err)
	}
	if f, err := FindFolders(parent + "/missing"); err != nil || f != nil {
		t.Fatalf("missing parent: %v %v", f, err)
	}
}

func TestConfValue(t *testing.T) {
	conf := "export A=\"x y\"\nB=plain # note\nexport C='q'\n"
	if confValue(conf, "A") != "x y" || confValue(conf, "B") != "plain" || confValue(conf, "C") != "q" || confValue(conf, "D") != "" {
		t.Fatal("confValue")
	}
}
