package release

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"gadnet.lan/card-updater/internal/sig"
)

//go:embed anchor.pem
var anchorPEM []byte

const (
	maxDocumentBytes  = 8 << 20
	maxSignatureBytes = 64 << 10
)

type Image struct {
	Version    string `json:"-"`
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	BmapPath   string `json:"bmap_path"`
	BmapSHA256 string `json:"bmap_sha256"`
}

type manifest struct {
	Channel  string `json:"channel"`
	Releases []struct {
		Version string `json:"version"`
		Image   *Image `json:"image"`
	} `json:"releases"`
}

var ErrIdentityRefused = errors.New("the update server did not accept this router's identity")

var ErrNothingNewer = errors.New("no newer router image is published")

type Client struct {
	manifestURL *url.URL
	http        *http.Client
	now         func() time.Time
}

func NewClient(manifestURL string, certPEM, keyPEM []byte) (*Client, error) {
	u, err := url.Parse(manifestURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("the router's update address %q is not an https URL", manifestURL)
	}
	if _, err := sig.ParsePEM(anchorPEM); err != nil {
		return nil, fmt.Errorf("built-in release key: %w", err)
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(certPEM) > 0 && len(keyPEM) > 0 {
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, fmt.Errorf("the router's device identity: %w", err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	transport := &http.Transport{
		TLSClientConfig:     cfg,
		Proxy:               http.ProxyFromEnvironment,
		TLSHandshakeTimeout: 30 * time.Second,
	}
	applyTestRoots(transport)
	return &Client{
		manifestURL: u,
		now:         time.Now,
		http: &http.Client{
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (c *Client) resolve(rel string) string {
	return c.manifestURL.ResolveReference(&url.URL{Path: rel}).String()
}

func (c *Client) get(ctx context.Context, rawURL string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := status(resp); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", rawURL, limit)
	}
	return b, nil
}

func status(resp *http.Response) error {
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return ErrIdentityRefused
	case resp.StatusCode == http.StatusRequestedRangeNotSatisfiable, resp.StatusCode/100 == 2:
		return nil
	default:
		return fmt.Errorf("%s: HTTP %d", resp.Request.URL, resp.StatusCode)
	}
}

func (c *Client) signed(ctx context.Context, rel string) ([]byte, []byte, error) {
	doc, err := c.get(ctx, c.resolve(rel), maxDocumentBytes)
	if err != nil {
		return nil, nil, err
	}
	s, err := c.get(ctx, c.resolve(rel+".slhdsa.sig"), maxSignatureBytes)
	if err != nil {
		return nil, nil, err
	}
	return doc, s, nil
}

func (c *Client) Newest(ctx context.Context, installed string) (*Image, error) {
	ks, kss, err := c.signed(ctx, "keyset.json")
	if errors.Is(err, ErrIdentityRefused) {
		return nil, err
	}
	doc, s, err := c.signed(ctx, path(c.manifestURL.Path))
	if err != nil {
		return nil, err
	}
	return Choose(Documents{Manifest: doc, ManifestSig: s, Keyset: ks, KeysetSig: kss}, installed, "", c.now())
}

type Documents struct {
	Manifest, ManifestSig []byte
	Keyset, KeysetSig     []byte
}

func Choose(d Documents, installed, want string, now time.Time) (*Image, error) {
	anchor, err := sig.ParsePEM(anchorPEM)
	if err != nil {
		return nil, fmt.Errorf("built-in release key: %w", err)
	}
	store := sig.NewStore(anchor)
	if len(d.Keyset) > 0 && len(d.KeysetSig) > 0 {
		_ = store.AddKeyset(d.Keyset, d.KeysetSig, now)
	}
	if _, err := store.VerifyAny(d.Manifest, d.ManifestSig, now); err != nil {
		return nil, fmt.Errorf("the release list is not signed by GADNET: %w", err)
	}
	var m manifest
	if err := json.Unmarshal(d.Manifest, &m); err != nil {
		return nil, fmt.Errorf("release list: %w", err)
	}
	var best *Image
	for _, r := range m.Releases {
		if r.Image == nil || !validPath(r.Image.Path) || len(r.Image.SHA256) != 64 || r.Image.Size <= 0 {
			continue
		}
		if want != "" && r.Version != want {
			continue
		}
		if r.Image.BmapPath != "" && !validPath(r.Image.BmapPath) {
			r.Image.BmapPath = ""
		}
		comparison := Compare(r.Version, installed)
		if comparison < 0 || (comparison == 0 && want == "") {
			continue
		}
		if best == nil || Compare(r.Version, best.Version) > 0 {
			img := *r.Image
			img.Version = r.Version
			best = &img
		}
	}
	if best == nil {
		return nil, ErrNothingNewer
	}
	return best, nil
}

func path(p string) string { return p[strings.LastIndex(p, "/")+1:] }

func validPath(p string) bool {
	if p == "" || strings.Contains(p, "://") || strings.HasPrefix(p, "/") || strings.Contains(p, `\`) {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func Compare(a, b string) int {
	pa, pb := versionFields(a), versionFields(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		if i >= len(pa) {
			return -1
		}
		if i >= len(pb) {
			return 1
		}
		x, y := pa[i], pb[i]
		if len(x) != len(y) {
			if len(x) < len(y) {
				return -1
			}
			return 1
		}
		if x < y {
			return -1
		}
		if x > y {
			return 1
		}
	}
	return 0
}

func versionFields(value string) []string {
	head, pre, _ := strings.Cut(strings.TrimSpace(value), "-")
	parts := strings.Split(head, ".")
	fields := []string{"0", "0", "0", "0"}
	for i := 0; i < len(parts) && i < 4; i++ {
		fields[i] = versionDigits(parts[i], true)
	}
	if pre == "" {
		return append(fields, "1")
	}
	fields = append(fields, "0")
	for _, part := range strings.Split(pre, ".") {
		fields = append(fields, versionDigits(part, false))
	}
	return fields
}

func versionDigits(value string, leading bool) string {
	var digits strings.Builder
	for _, c := range value {
		if c >= '0' && c <= '9' {
			digits.WriteRune(c)
		} else if leading {
			break
		}
	}
	result := strings.TrimLeft(digits.String(), "0")
	if result == "" {
		return "0"
	}
	return result
}

type Progress func(done, total int64)

func (c *Client) Download(ctx context.Context, rel, dest, sha string, size int64, progress Progress) error {
	if ok, _ := fileHasDigest(dest, sha); ok {
		if progress != nil {
			progress(size, size)
		}
		return nil
	}
	part := dest + ".part"
	var have int64
	if st, err := os.Stat(part); err == nil && st.Size() < size {
		have = st.Size()
	} else {
		os.Remove(part)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.resolve(rel), nil)
	if err != nil {
		return err
	}
	if have > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", have))
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if err := status(resp); err != nil {
		return err
	}
	flag := os.O_CREATE | os.O_WRONLY
	if have > 0 && resp.StatusCode == http.StatusPartialContent {
		flag |= os.O_APPEND
	} else {
		have = 0
		flag |= os.O_TRUNC
	}
	f, err := os.OpenFile(part, flag, 0o600)
	if err != nil {
		return err
	}
	buf := make([]byte, 1<<20)
	done := have
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, err := f.Write(buf[:n]); err != nil {
				f.Close()
				return err
			}
			done += int64(n)
			if done > size {
				f.Close()
				os.Remove(part)
				return fmt.Errorf("%s is larger than the release list says", rel)
			}
			if progress != nil {
				progress(done, size)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			f.Close()
			return fmt.Errorf("download interrupted (it resumes when you try again): %w", rerr)
		}
	}
	if err := f.Close(); err != nil {
		return err
	}
	if ok, err := fileHasDigest(part, sha); err != nil || !ok {
		os.Remove(part)
		return fmt.Errorf("%s does not match its signed checksum - downloaded again on the next try", rel)
	}
	return os.Rename(part, dest)
}

func fileHasDigest(path, want string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false, err
	}
	return hex.EncodeToString(h.Sum(nil)) == strings.ToLower(want), nil
}
