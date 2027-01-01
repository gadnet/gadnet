package card

import (
	"os"
	"testing"
)

func oldCard(t *testing.T) *Card {
	t.Helper()
	src := os.Getenv("GADNET_OLD_CARD_FIXTURE")
	if src == "" {
		t.Skip("GADNET_OLD_CARD_FIXTURE not set (testdata/make-fixture.sh)")
	}
	dev, err := OpenFile(src, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dev.Close() })
	c, err := Open(dev, false)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestReadRootFiles(t *testing.T) {
	c := oldCard(t)
	files, missing, err := c.ReadRootFiles(
		"etc/gadnet/ca/.keypass",
		"data/encrypted/backup-slhdsa-priv.pem",
		"data/encrypted/nope.pem",
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || len(missing) != 1 || missing[0] != "data/encrypted/nope.pem" {
		t.Fatalf("files=%v missing=%v", files, missing)
	}
	if string(files[0].Data) != "secret-passphrase" || files[0].Mode != 0o600 {
		t.Fatalf("keypass %q mode %o", files[0].Data, files[0].Mode)
	}
	if files[1].Mode != 0o640 {
		t.Fatalf("priv mode %o", files[1].Mode)
	}
}
