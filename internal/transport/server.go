package transport

import (
	"archive/zip"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"ircollect/internal/model"
)

// ServerConfig configures the case server.
type ServerConfig struct {
	Listen   string
	Store    string
	Token    string
	Hosts    []string // names/IPs to put in the self-signed certificate
	MaxBytes int64
	Logger   *log.Logger
	// RequireHostTokens refuses uploads made with the case token: every host
	// must enrol and upload with its own token.
	RequireHostTokens bool
	HostTokenTTL      time.Duration
	PlanFile          string // fleet collection plan (YAML or JSON)
	ExpectFile        string // expected hosts, one per line: hostname[,ip]
}

// Server receives packages over HTTPS and files them per case and source.
type Server struct {
	cfg    ServerConfig
	ledger *Ledger
	mu     sync.Mutex
	secret []byte
	fleet  *fleetState
}

var safeName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,200}\.zip(\.age)?$`)
var safeID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)

// Serve runs until the listener fails. It returns the certificate pin first
// via the callback so the operator can hand it to collectors.
func Serve(cfg ServerConfig, onReady func(pin string)) error {
	if cfg.Token == "" || len(cfg.Token) < 16 {
		return errors.New("--token must be at least 16 characters")
	}
	if err := os.MkdirAll(cfg.Store, 0o700); err != nil {
		return err
	}
	if cfg.Logger == nil {
		cfg.Logger = log.New(os.Stdout, "", log.LstdFlags|log.LUTC)
	}
	cert, pin, err := LoadOrCreateCert(cfg.Store, cfg.Hosts)
	if err != nil {
		return err
	}
	led, err := OpenLedger(filepath.Join(cfg.Store, "ledger.jsonl"))
	if err != nil {
		return err
	}
	secret, err := loadSecret(cfg.Store)
	if err != nil {
		return err
	}
	if cfg.HostTokenTTL <= 0 {
		cfg.HostTokenTTL = 30 * 24 * time.Hour
	}
	s := &Server{cfg: cfg, ledger: led, secret: secret}
	if s.fleet, err = loadFleet(cfg); err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/upload", s.auth(s.upload, false))
	mux.HandleFunc("/api/packages", s.auth(s.packages, true))
	mux.HandleFunc("/api/enroll", s.auth(s.enroll, true))
	mux.HandleFunc("/api/plan", s.auth(s.plan, false))
	mux.HandleFunc("/api/checkin", s.auth(s.checkin, false))
	mux.HandleFunc("/api/fleet", s.auth(s.fleetJSON, true))
	mux.HandleFunc("/api/last", s.auth(s.last, false))
	mux.HandleFunc("/dashboard", s.dashboard)
	mux.HandleFunc("/api/ping", s.auth(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"status": "ok", "server_time": time.Now().UTC().Format(time.RFC3339Nano)})
	}, false))
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           mux,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 30 * time.Second,
		ErrorLog:          cfg.Logger,
	}
	if onReady != nil {
		onReady(pin)
	}
	return srv.ListenAndServeTLS("", "")
}

// auth accepts the case token, or (unless caseOnly) a valid host token.
// The token kind and, for host tokens, the bound source ID are passed to the
// handler in request headers set by the server itself.
func (s *Server) auth(h http.HandlerFunc, caseOnly bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del("X-Auth-Kind")
		r.Header.Del("X-Auth-Source")
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(tok), []byte(s.cfg.Token)) == 1 {
			r.Header.Set("X-Auth-Kind", "case")
			h(w, r)
			return
		}
		if !caseOnly {
			if src, err := s.checkHostToken(tok); err == nil {
				r.Header.Set("X-Auth-Kind", "host")
				r.Header.Set("X-Auth-Source", src)
				h(w, r)
				return
			} else if strings.HasPrefix(tok, hostTokenPrefix) {
				s.cfg.Logger.Printf("rejected host token from %s: %v", r.RemoteAddr, err)
				http.Error(w, "host token rejected: "+err.Error(), http.StatusUnauthorized)
				return
			}
		}
		s.cfg.Logger.Printf("rejected request from %s: bad token", r.RemoteAddr)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}
}

type uploadReply struct {
	Status     string `json:"status"`
	StoredAs   string `json:"stored_as"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	Seq        int64  `json:"seq"`
	ServerTime string `json:"server_time"`
	Message    string `json:"message,omitempty"`
}

func (s *Server) upload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		http.Error(w, "use PUT", http.StatusMethodNotAllowed)
		return
	}
	name := r.Header.Get("X-Package")
	caseID := r.Header.Get("X-Case")
	srcID := r.Header.Get("X-Source-ID")
	host := r.Header.Get("X-Hostname")
	want := strings.ToLower(r.Header.Get("X-SHA256"))
	if !safeName.MatchString(name) || !safeID.MatchString(caseID) || !safeID.MatchString(srcID) || len(want) != 64 {
		http.Error(w, "missing or invalid X-Package, X-Case, X-Source-ID or X-SHA256", http.StatusBadRequest)
		return
	}
	kind := r.Header.Get("X-Auth-Kind")
	if kind == "host" && r.Header.Get("X-Auth-Source") != srcID {
		http.Error(w, "this host token belongs to a different source", http.StatusForbidden)
		return
	}
	if kind == "case" && s.cfg.RequireHostTokens {
		http.Error(w, "this server requires per-host tokens: enrol first", http.StatusForbidden)
		return
	}
	sealed := strings.HasSuffix(name, ".age")
	hostSafe := regexp.MustCompile(`[^A-Za-z0-9._-]+`).ReplaceAllString(host, "-")
	if hostSafe == "" {
		hostSafe = "unknown"
	}
	dir := filepath.Join(s.cfg.Store, caseID, srcID+"_"+hostSafe)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	final := filepath.Join(dir, name)
	if fi, err := os.Stat(final); err == nil {
		sum, _ := fileSHA(final)
		if sum == want {
			s.reply(w, http.StatusOK, uploadReply{Status: "duplicate", StoredAs: rel(s.cfg.Store, final), SHA256: sum, Size: fi.Size(), Message: "already received"})
			return
		}
		ext := ".zip"
		if sealed {
			ext = ".zip.age"
		}
		final = strings.TrimSuffix(final, ext) + "_" + time.Now().UTC().Format("150405") + ext
	}
	tmp, err := os.CreateTemp(dir, ".upload-*")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	body := io.Reader(r.Body)
	if s.cfg.MaxBytes > 0 {
		body = http.MaxBytesReader(w, r.Body, s.cfg.MaxBytes)
	}
	n, err := io.Copy(io.MultiWriter(tmp, h), body)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		s.cfg.Logger.Printf("upload of %s from %s failed after %d bytes: %v", name, r.RemoteAddr, n, err)
		http.Error(w, "upload interrupted: "+err.Error(), http.StatusBadRequest)
		return
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != want {
		s.cfg.Logger.Printf("HASH MISMATCH for %s from %s: sent %s, received %s", name, r.RemoteAddr, want, got)
		http.Error(w, "sha256 mismatch: received "+got, http.StatusUnprocessableEntity)
		return
	}
	if err := os.Rename(tmp.Name(), final); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	os.Chmod(final, 0o400)
	os.WriteFile(final+".sha256", []byte(got+"  "+filepath.Base(final)+"\n"), 0o400)

	entry := model.LedgerEntry{
		ReceivedAt: time.Now().UTC(), RemoteAddr: r.RemoteAddr, Case: caseID, SourceID: srcID,
		Hostname: host, Package: name, StoredAs: rel(s.cfg.Store, final), Size: n, SHA256: got,
		ClientTime: r.Header.Get("X-Client-Time"), Sealed: sealed, TokenKind: kind, Collected: r.Header.Get("X-Collected"),
		Platform: r.Header.Get("X-Platform"),
	}
	if ct, err := time.Parse(time.RFC3339Nano, entry.ClientTime); err == nil {
		entry.ClockSkew = entry.ReceivedAt.Sub(ct).Round(time.Second).String()
	}
	// Cross-check the manifest inside the package against the headers.
	// Sealed packages cannot be opened here: that is the point of sealing.
	if sealed {
		entry.Warnings = append(entry.Warnings, "sealed: contents not checked on the server (verified in the lab)")
	} else if m, err := readManifest(final); err != nil {
		entry.Warnings = append(entry.Warnings, "manifest unreadable: "+err.Error())
	} else {
		os.WriteFile(strings.TrimSuffix(final, ".zip")+".manifest.json", mustJSON(m), 0o400)
		if m.Source == nil || m.Source.SourceID != srcID {
			entry.Warnings = append(entry.Warnings, "manifest source_id does not match upload header")
		} else {
			entry.Platform = m.Source.Platform
		}
		if m.Case != caseID {
			entry.Warnings = append(entry.Warnings, "manifest case does not match upload header")
		}
	}
	seq, err := s.ledger.Append(&entry)
	if err != nil {
		http.Error(w, "stored but ledger write failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	s.cfg.Logger.Printf("received #%d %s (%s, %s) from %s [%s token]: %d bytes sha256 %s skew %s %v",
		seq, name, host, srcID, r.RemoteAddr, kind, n, got, entry.ClockSkew, entry.Warnings)
	s.fleet.received(srcID, host, entry)
	s.reply(w, http.StatusCreated, uploadReply{Status: "stored", StoredAs: entry.StoredAs, SHA256: got, Size: n, Seq: seq})
}

func (s *Server) reply(w http.ResponseWriter, code int, u uploadReply) {
	u.ServerTime = time.Now().UTC().Format(time.RFC3339Nano)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(u)
}

func (s *Server) packages(w http.ResponseWriter, r *http.Request) {
	entries, err := ReadLedger(filepath.Join(s.cfg.Store, "ledger.jsonl"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(entries)
}

func rel(base, p string) string {
	r, err := filepath.Rel(base, p)
	if err != nil {
		return p
	}
	return filepath.ToSlash(r)
}

func fileSHA(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func readManifest(zipPath string) (*model.Manifest, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	for _, f := range zr.File {
		parts := strings.Split(f.Name, "/")
		if len(parts) == 2 && parts[1] == "manifest.json" {
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			defer rc.Close()
			var m model.Manifest
			if err := json.NewDecoder(rc).Decode(&m); err != nil {
				return nil, err
			}
			return &m, nil
		}
	}
	return nil, fmt.Errorf("no manifest.json at package top level")
}

func mustJSON(v any) []byte {
	b, _ := json.MarshalIndent(v, "", "  ")
	return b
}
