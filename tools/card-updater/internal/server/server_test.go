package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gadnet.lan/card-updater/internal/disk"
	"gadnet.lan/card-updater/internal/job"
	"gadnet.lan/card-updater/internal/pkg"
)

func TestStatusSeparatesUpdaterAndSystemVersions(t *testing.T) {
	s, url := newServer(t)
	s.Version = "7.8.9"
	s.Runner.Package = &pkg.Package{Info: pkg.Info{Version: "2.0.0"}, Path: "gadnet-update-2.0.0-windows-arm64.exe"}
	req := httptest.NewRequest("GET", url+"api/status", nil)
	req.Host = s.addr
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	var response struct {
		Version string `json:"version"`
		Package struct {
			Version string `json:"version"`
			File    string `json:"file"`
		} `json:"package"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Version != "7.8.9" || response.Package.Version != "2.0.0" || response.Package.File != s.Runner.Package.Path {
		t.Fatalf("build and target versions were confused: %+v", response)
	}
}

func TestPickPackageLoadsLocalFileAndHandlesCancel(t *testing.T) {
	s, url := newServer(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "polski pakiet ę.gadnet-package")
	var buf bytes.Buffer
	if err := pkg.Build(&buf, nil, []pkg.File{
		{Name: "package.json", Data: []byte(`{"schema":1,"version":"0.1.76","image":"image","bmap":"bmap","manifest":"manifest"}`)},
		{Name: "manifest"}, {Name: "manifest.slhdsa.sig"}, {Name: "image"}, {Name: "bmap"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	s.PackageDirs = []string{dir}
	selection := path
	s.PickPackage = func(initialDir string) (string, error) {
		if initialDir != dir {
			t.Fatalf("picker starts in %q, want %q", initialDir, dir)
		}
		return selection, nil
	}
	request := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", url+"api/package/pick", strings.NewReader("{}"))
		req.Header.Set("Origin", "http://"+s.addr)
		req.Header.Set("X-GADNET", "1")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, req)
		return w
	}
	if response := request(); response.Code != http.StatusOK || s.Runner.CurrentPackage() == nil {
		t.Fatalf("failed to select package: %d %s", response.Code, response.Body)
	}
	p := s.Runner.CurrentPackage()
	defer p.Close()
	selection = ""
	if response := request(); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "cancelled") || s.Runner.CurrentPackage() != p {
		t.Fatalf("cancel changed package: %d %s", response.Code, response.Body)
	}
}

func TestFullBackupRequiresOriginalUpdateCard(t *testing.T) {
	s, url := newServer(t)
	for _, tc := range []struct {
		body string
		want int
	}{
		{`{"mode":"install","source":"","target":"usb","confirm_erase":true,"full_backup":true}`, 400},
		{`{"mode":"update","source":"folder:GADNET-settings-saved","target":"usb","full_backup":true}`, 409},
	} {
		req := httptest.NewRequest("POST", url+"api/start", strings.NewReader(tc.body))
		req.Host = s.addr
		req.Header.Set("Origin", "http://"+s.addr)
		req.Header.Set("X-GADNET", "1")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, req)
		if w.Code != tc.want {
			t.Fatalf("got %d, want %d: %s", w.Code, tc.want, w.Body.String())
		}
		if s.Runner.Busy() {
			t.Fatal("invalid backup request started installation")
		}
	}
}

func newServer(t *testing.T) (*Server, string) {
	t.Helper()
	s := &Server{
		Runner:  &job.Runner{List: func() ([]disk.Disk, error) { return nil, nil }},
		Version: "test",
	}
	ln, url, err := s.Listen()
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	return s, url
}

func do(s *Server, method, url, host string, hdr map[string]string) int {
	req := httptest.NewRequest(method, url, strings.NewReader("{}"))
	req.Host = host
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	return w.Code
}

func TestGuards(t *testing.T) {
	s, url := newServer(t)
	host := s.addr
	origin := map[string]string{"Origin": "http://" + host, "X-GADNET": "1"}
	cases := []struct {
		name, method, url, host string
		hdr                     map[string]string
		want                    int
	}{
		{"page", "GET", url, host, nil, 200},
		{"status", "GET", url + "api/status", host, nil, 200},
		{"scan", "POST", url + "api/cards", host, origin, 200},
		{"wrong token", "GET", "http://" + host + "/" + strings.Repeat("0", 32) + "/api/status", host, nil, 404},
		{"no token", "GET", "http://" + host + "/", host, nil, 404},
		{"dns rebinding", "GET", url + "api/status", "evil.example", nil, 403},
		{"post without origin", "POST", url + "api/cards", host, map[string]string{"X-GADNET": "1"}, 403},
		{"post from another page", "POST", url + "api/cards", host, map[string]string{"Origin": "http://evil.example", "X-GADNET": "1"}, 403},
		{"simple form post", "POST", url + "api/start", host, map[string]string{"Origin": "http://" + host}, 403},
		{"start without cards", "POST", url + "api/start", host, origin, 400},
	}
	for _, c := range cases {
		if got := do(s, c.method, c.url, c.host, c.hdr); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

func TestSecurityHeaders(t *testing.T) {
	s, url := newServer(t)
	req := httptest.NewRequest("GET", url, nil)
	req.Host = s.addr
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	h := w.Result().Header
	if !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'self'") || h.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("headers %v", h)
	}
	if !strings.Contains(w.Body.String(), "GADNET Card Updater") {
		t.Fatal("page not served")
	}
	_ = http.StatusOK
}

func TestInstallRequestRequiresExplicitErasure(t *testing.T) {
	s, url := newServer(t)
	for _, body := range []string{
		`{"mode":"install","target":"disk"}`,
		`{"mode":"install","target":"disk","confirm_erase":false}`,
		`{"mode":"reinstall","target":"disk","target_fingerprint":"present"}`,
		`{"mode":"reinstall","target":"disk","confirm_erase":true}`,
		`{"mode":"reinstall","target":"disk","confirm_erase":true,"full_backup":true,"target_fingerprint":"present"}`,
		`{"mode":"install","source":"old","target":"disk","confirm_erase":true}`,
		`{"mode":"unknown","source":"old","target":"disk"}`,
		`{"mode":"install","target":"disk","confirm_erase":true}`,
	} {
		req := httptest.NewRequest("POST", url+"api/start", strings.NewReader(body))
		req.Host = s.addr
		req.Header.Set("Origin", "http://"+s.addr)
		req.Header.Set("X-GADNET", "1")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, req)
		want := 400
		if body == `{"mode":"install","target":"disk","confirm_erase":true}` {
			want = 409
		}
		if w.Code != want {
			t.Errorf("%s: HTTP %d, want %d", body, w.Code, want)
		}
		if s.Runner.Busy() {
			t.Fatal("invalid request started a job")
		}
	}
}
