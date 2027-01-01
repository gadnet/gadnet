package release

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"
)

type testKey struct {
	priv slhdsa.PrivateKey
	pem  []byte
}

func newKey(t *testing.T) testKey {
	t.Helper()
	pub, priv, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := pub.MarshalBinary()
	der, err := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}{pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20}}, asn1.BitString{Bytes: raw, BitLength: len(raw) * 8}})
	if err != nil {
		t.Fatal(err)
	}
	return testKey{priv: priv, pem: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})}
}

func (k testKey) sign(t *testing.T, b []byte) []byte {
	s, err := slhdsa.SignDeterministic(&k.priv, slhdsa.NewMessage(b), nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func hexsum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

type server struct {
	files    map[string][]byte
	redirect bool
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.redirect {
		http.Redirect(w, r, "/?device-required=1", http.StatusFound)
		return
	}
	b, ok := s.files[strings.TrimPrefix(r.URL.Path, "/v1/")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	http.ServeContent(w, r, "f", time.Time{}, strings.NewReader(string(b)))
}

func setup(t *testing.T, tamper bool) (*Client, *server, []byte) {
	t.Helper()
	k := newKey(t)
	old := anchorPEM
	anchorPEM = k.pem
	t.Cleanup(func() { anchorPEM = old })

	image := []byte(strings.Repeat("IMAGE", 100000))
	m := map[string]any{"channel": "stable", "releases": []map[string]any{
		{"version": "0.1.51", "image": map[string]any{"path": "images/gadnet-0.1.51.img.gz", "sha256": hexsum(image), "size": len(image)}},
		{"version": "0.1.49", "image": map[string]any{"path": "images/gadnet-0.1.49.img.gz", "sha256": hexsum(image), "size": len(image)}},
		{"version": "0.1.52"},
		{"version": "0.1.53", "image": map[string]any{"path": "../escape.img.gz", "sha256": hexsum(image), "size": len(image)}},
	}}
	doc, _ := json.Marshal(m)
	sigBytes := k.sign(t, doc)
	if tamper {
		doc = append(doc, ' ')
	}
	srv := &server{files: map[string][]byte{
		"manifest.json":               doc,
		"manifest.json.slhdsa.sig":    sigBytes,
		"images/gadnet-0.1.51.img.gz": image,
	}}
	ts := httptest.NewTLSServer(srv)
	t.Cleanup(ts.Close)
	c, err := NewClient(ts.URL+"/v1/manifest.json", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.http.Transport = ts.Client().Transport
	return c, srv, image
}

func TestNewestVerifiedImage(t *testing.T) {
	c, _, image := setup(t, false)
	img, err := c.Newest(context.Background(), "0.1.50")
	if err != nil {
		t.Fatal(err)
	}
	if img.Version != "0.1.51" || img.Size != int64(len(image)) {
		t.Fatalf("%+v", img)
	}
	if _, err := c.Newest(context.Background(), "0.1.51"); !errors.Is(err, ErrNothingNewer) {
		t.Fatalf("got %v", err)
	}
}

func TestTamperedManifestRefused(t *testing.T) {
	c, _, _ := setup(t, true)
	if _, err := c.Newest(context.Background(), "0.1.50"); err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Fatalf("got %v", err)
	}
}

func TestIdentityRefused(t *testing.T) {
	c, srv, _ := setup(t, false)
	srv.redirect = true
	if _, err := c.Newest(context.Background(), "0.1.50"); !errors.Is(err, ErrIdentityRefused) {
		t.Fatalf("got %v", err)
	}
}

func TestDownloadResumesAndChecks(t *testing.T) {
	c, _, image := setup(t, false)
	dest := filepath.Join(t.TempDir(), "img.gz")
	os.WriteFile(dest+".part", image[:1000], 0o600)
	var last int64
	if err := c.Download(context.Background(), "images/gadnet-0.1.51.img.gz", dest, hexsum(image), int64(len(image)), func(d, _ int64) { last = d }); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dest); string(b) != string(image) || last != int64(len(image)) {
		t.Fatal("resumed download differs")
	}
	if err := c.Download(context.Background(), "images/gadnet-0.1.51.img.gz", dest, strings.Repeat("0", 64), int64(len(image)), nil); err == nil {
		t.Fatal("a wrong digest must fail")
	}
}

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"0.1.51", "0.1.50", 1}, {"0.1.9", "0.1.10", -1},
		{"1.0", "1.0.0", 0}, {"0.2.0", "0.1.99", 1},
		{"2.0.0", "1.99.99", 1}, {"2.3.4.1", "2.3.4", 1},
		{"2.0.0-rc2", "2.0.0-rc1", 1}, {"2.0.0-rc.10", "2.0.0-rc.2", 1},
		{"2.0.0", "2.0.0-rc2", 1}, {"2.0.0-rc1", "2.0.0", -1},
		{"99999999999999999999.0", "99999999999999999998.0", 1},
	} {
		if got := Compare(c.a, c.b); got != c.want {
			t.Fatalf("%s vs %s: %d", c.a, c.b, got)
		}
	}
}
