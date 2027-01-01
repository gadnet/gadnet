package sig

import (
	"os"
	"testing"
	"time"
)

func read(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func anchor(t *testing.T) Key {
	t.Helper()
	k, err := ParsePEM(read(t, "release-public-key-slhdsa.pem"))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

var now = time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC)

func TestAnchorIDMatchesKeyset(t *testing.T) {
	want := "sha256:52db3adcd469d1afce925d73793f58c650af5ee043e32c9d3396fbd3f80a99ea"
	if got := anchor(t).ID; got != want {
		t.Fatalf("id %s, want %s", got, want)
	}
}

func TestVerifiesOpenSSLSignature(t *testing.T) {
	s := NewStore(anchor(t))
	if _, err := s.VerifyAny(read(t, "manifest.json"), read(t, "manifest.json.slhdsa.sig"), now); err != nil {
		t.Fatal(err)
	}
}

func TestRejectsTamperedPayload(t *testing.T) {
	s := NewStore(anchor(t))
	m := read(t, "manifest.json")
	m[len(m)/2] ^= 1
	if _, err := s.VerifyAny(m, read(t, "manifest.json.slhdsa.sig"), now); err == nil {
		t.Fatal("tampered manifest verified")
	}
}

func TestKeysetExtendsStore(t *testing.T) {
	s := NewStore(anchor(t))
	if err := s.AddKeyset(read(t, "keyset.json"), read(t, "keyset.json.slhdsa.sig"), now); err != nil {
		t.Fatal(err)
	}
	for _, k := range s.Keys() {
		if k.ID == "sha256:66b274b0ca6b3153c6dd1496ad2951145925b13cc5b414ad857f24cbb3c41431" {
			t.Fatal("retired key added to the store")
		}
	}
}

func TestKeysetSignedByUntrustedKeyRefused(t *testing.T) {
	s := NewStore()
	if err := s.AddKeyset(read(t, "keyset.json"), read(t, "keyset.json.slhdsa.sig"), now); err == nil {
		t.Fatal("keyset accepted without a trusted key")
	}
}
