package server

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"gadnet.lan/card-updater/internal/job"
	"gadnet.lan/card-updater/internal/pkg"
)

//go:embed ui
var uiFiles embed.FS

type Server struct {
	Runner      *job.Runner
	Version     string
	Quit        chan struct{}
	PackageDirs []string
	PickPackage func(initialDir string) (string, error)

	token    string
	addr     string
	pickerMu sync.Mutex
	stopOnce sync.Once
}

func (s *Server) Listen() (net.Listener, string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, "", err
	}
	s.token = hex.EncodeToString(b)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", err
	}
	s.addr = ln.Addr().String()
	if s.Quit == nil {
		s.Quit = make(chan struct{})
	}
	return ln, fmt.Sprintf("http://%s/%s/", s.addr, s.token), nil
}

func (s *Server) Serve(ln net.Listener) error {
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-s.Quit
		srv.Close()
	}()
	err := srv.Serve(ln)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

func (s *Server) Stop() {
	s.stopOnce.Do(func() { close(s.Quit) })
}

func (s *Server) Handler() http.Handler {
	sub, _ := fs.Sub(uiFiles, "ui")
	static := http.FileServer(http.FS(sub))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		if r.Host != s.addr {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		prefix := "/" + s.token + "/"
		if len(r.URL.Path) < len(prefix) || subtle.ConstantTimeCompare([]byte(r.URL.Path[:len(prefix)]), []byte(prefix)) != 1 {
			http.NotFound(w, r)
			return
		}
		rest := r.URL.Path[len(prefix):]
		if strings.HasPrefix(rest, "api/") {
			if r.Method != http.MethodGet {
				if r.Header.Get("Origin") != "http://"+s.addr || r.Header.Get("X-GADNET") != "1" {
					http.Error(w, "forbidden", http.StatusForbidden)
					return
				}
			}
			s.api(w, r, strings.TrimPrefix(rest, "api/"))
			return
		}
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/" + rest
		static.ServeHTTP(w, r2)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func packageInfo(p *pkg.Package) map[string]string {
	if p == nil {
		return nil
	}
	return map[string]string{"version": p.Info.Version, "file": p.Path}
}

func (s *Server) loadPackage(w http.ResponseWriter, path string) {
	p, err := pkg.Open(path)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	if !s.Runner.SetPackage(p) {
		p.Close()
		writeJSON(w, 409, map[string]string{"error": "busy"})
		return
	}
	writeJSON(w, 200, map[string]any{"status": "ok", "package": packageInfo(p)})
}

func (s *Server) api(w http.ResponseWriter, r *http.Request, name string) {
	switch {
	case name == "status" && r.Method == http.MethodGet:
		writeJSON(w, 200, map[string]any{
			"version": s.Version, "job": s.Runner.Status(), "scan": s.Runner.ScanStatus(),
			"work_dir": s.Runner.WorkDir, "package": packageInfo(s.Runner.CurrentPackage()),
			"can_pick_package": s.PickPackage != nil,
		})
	case name == "packages" && r.Method == http.MethodGet:
		writeJSON(w, 200, map[string]any{"packages": pkg.ListCandidates(s.PackageDirs...)})
	case name == "package" && r.Method == http.MethodPost:
		var req struct {
			Path string `json:"path"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10)).Decode(&req); err != nil || req.Path == "" {
			writeJSON(w, 400, map[string]string{"error": "path is required"})
			return
		}
		s.loadPackage(w, req.Path)
	case name == "package/pick" && r.Method == http.MethodPost && s.PickPackage != nil:
		if s.Runner.Busy() || !s.pickerMu.TryLock() {
			writeJSON(w, 409, map[string]string{"error": "busy"})
			return
		}
		defer s.pickerMu.Unlock()
		var dir string
		if len(s.PackageDirs) > 0 {
			dir = s.PackageDirs[0]
		}
		path, err := s.PickPackage(dir)
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		if path == "" {
			writeJSON(w, 200, map[string]string{"status": "cancelled"})
			return
		}
		s.loadPackage(w, path)
	case name == "cards" && r.Method == http.MethodPost:
		if s.Runner.Busy() {
			writeJSON(w, 409, map[string]string{"error": "busy"})
			return
		}
		cards, err := s.Runner.Scan()
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"cards": cards, "image_size": s.Runner.PackageImageSize()})
	case name == "download" && r.Method == http.MethodPost:
		var req struct {
			Source string `json:"source"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || req.Source == "" {
			writeJSON(w, 400, map[string]string{"error": "source card is required"})
			return
		}
		if err := s.Runner.DownloadOnline(req.Source); err != nil {
			writeJSON(w, 409, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 202, map[string]string{"status": "started"})
	case name == "start" && r.Method == http.MethodPost:
		var req struct {
			Source       string `json:"source"`
			Target       string `json:"target"`
			Mode         string `json:"mode"`
			ConfirmErase bool   `json:"confirm_erase"`
			FullBackup   bool   `json:"full_backup"`
			Fingerprint  string `json:"target_fingerprint"`
		}
		err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)
		clean := req.Mode == "install" || req.Mode == "reinstall"
		if err != nil || req.Target == "" ||
			(!clean && req.Mode != "" && req.Mode != "update") ||
			(!clean && req.Source == "") ||
			(clean && (!req.ConfirmErase || req.Source != "" || req.FullBackup)) ||
			((req.Mode == "reinstall") != (req.Fingerprint != "")) {
			writeJSON(w, 400, map[string]string{"error": "source and target are required"})
			return
		}
		if req.Mode == "reinstall" {
			err = s.Runner.Reinstall(req.Target, req.Fingerprint)
		} else if req.Mode == "install" {
			err = s.Runner.Install(req.Target)
		} else if req.FullBackup {
			err = s.Runner.StartWithBackup(req.Source, req.Target)
		} else {
			err = s.Runner.Start(req.Source, req.Target)
		}
		if err != nil {
			writeJSON(w, 409, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 202, map[string]string{"status": "started"})
	case name == "quit" && r.Method == http.MethodPost:
		if s.Runner.Busy() {
			writeJSON(w, 409, map[string]string{"error": "busy"})
			return
		}
		writeJSON(w, 200, map[string]string{"status": "bye"})
		go func() {
			time.Sleep(200 * time.Millisecond)
			s.Stop()
		}()
	default:
		writeJSON(w, 404, map[string]string{"error": "not found"})
	}
}
