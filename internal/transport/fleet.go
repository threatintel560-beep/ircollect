package transport

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"ircollect/internal/model"
)

// ---------- per-host tokens ----------

const hostTokenPrefix = "irh1."

func loadSecret(store string) ([]byte, error) {
	p := filepath.Join(store, "server.secret")
	if b, err := os.ReadFile(p); err == nil && len(b) >= 32 {
		return b, nil
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, os.WriteFile(p, b, 0o600)
}

func (s *Server) sign(payload string) string {
	m := hmac.New(sha256.New, s.secret)
	m.Write([]byte(payload))
	return hex.EncodeToString(m.Sum(nil))
}

// issueHostToken binds a token to one source ID until expiry.
func (s *Server) issueHostToken(src string, exp time.Time) string {
	payload := src + "." + strconv.FormatInt(exp.Unix(), 10)
	return hostTokenPrefix + payload + "." + s.sign(payload)
}

func (s *Server) checkHostToken(tok string) (string, error) {
	if !strings.HasPrefix(tok, hostTokenPrefix) {
		return "", errors.New("not a host token")
	}
	rest := strings.TrimPrefix(tok, hostTokenPrefix)
	i := strings.LastIndex(rest, ".")
	if i < 0 {
		return "", errors.New("malformed")
	}
	payload, mac := rest[:i], rest[i+1:]
	if subtle.ConstantTimeCompare([]byte(mac), []byte(s.sign(payload))) != 1 {
		return "", errors.New("bad signature")
	}
	j := strings.LastIndex(payload, ".")
	if j < 0 {
		return "", errors.New("malformed")
	}
	src := payload[:j]
	exp, err := strconv.ParseInt(payload[j+1:], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return "", errors.New("expired")
	}
	if revoked(s.cfg.Store, src) {
		return "", errors.New("revoked")
	}
	return src, nil
}

func revoked(store, src string) bool {
	f, err := os.Open(filepath.Join(store, "revoked.txt"))
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.TrimSpace(strings.SplitN(sc.Text(), " ", 2)[0]) == src {
			return true
		}
	}
	return false
}

// Revoke blocks every host token of a source (run on the case server).
func Revoke(store, src, reason string) error {
	f, err := os.OpenFile(filepath.Join(store, "revoked.txt"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = fmt.Fprintf(f, "%s %s %s\n", src, time.Now().UTC().Format(time.RFC3339), reason)
	return err
}

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	var in struct {
		SourceID string `json:"source_id"`
		Hostname string `json:"hostname"`
	}
	if r.Method != http.MethodPost || json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in) != nil || !safeID.MatchString(in.SourceID) {
		http.Error(w, "POST {source_id, hostname}", http.StatusBadRequest)
		return
	}
	if revoked(s.cfg.Store, in.SourceID) {
		http.Error(w, "this source is revoked", http.StatusForbidden)
		return
	}
	exp := time.Now().Add(s.cfg.HostTokenTTL)
	tok := s.issueHostToken(in.SourceID, exp)
	s.fleet.touch(in.SourceID, in.Hostname, "", nil, "enrolled", "")
	s.cfg.Logger.Printf("enrolled %s (%s) from %s, token valid until %s", in.SourceID, in.Hostname, r.RemoteAddr, exp.UTC().Format(time.RFC3339))
	json.NewEncoder(w).Encode(map[string]string{"token": tok, "expires": exp.UTC().Format(time.RFC3339)})
}

// ---------- fleet plan, check-ins, dashboard ----------

// Plan tells collectors run with --fleet what to collect.
type Plan struct {
	Days int      `json:"days,omitempty" yaml:"days"`
	Only []string `json:"only,omitempty" yaml:"only"` // exact categories (replaces defaults)
	Add  []string `json:"add,omitempty" yaml:"add"`   // categories on top of the defaults
	Skip []string `json:"skip,omitempty" yaml:"skip"` // categories to leave out
	Note string   `json:"note,omitempty" yaml:"note"`
}

// FleetHost is one machine's status.
type FleetHost struct {
	SourceID    string    `json:"source_id"`
	Hostname    string    `json:"hostname"`
	Platform    string    `json:"platform,omitempty"`
	IPs         []string  `json:"ips,omitempty"`
	State       string    `json:"state"` // enrolled started collecting uploading received done failed
	Message     string    `json:"message,omitempty"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	Packages    int       `json:"packages"`
	LastPackage string    `json:"last_package,omitempty"`
	Sealed      bool      `json:"sealed,omitempty"`
	Collected   string    `json:"last_collected,omitempty"`
}

type expected struct {
	Name string `json:"name"`
	IP   string `json:"ip,omitempty"`
}

type fleetState struct {
	mu       sync.Mutex
	path     string
	plan     Plan
	Hosts    map[string]*FleetHost `json:"hosts"`
	Expected []expected            `json:"expected"`
}

func loadFleet(cfg ServerConfig) (*fleetState, error) {
	f := &fleetState{path: filepath.Join(cfg.Store, "fleet.json"), Hosts: map[string]*FleetHost{}}
	if b, err := os.ReadFile(f.path); err == nil {
		json.Unmarshal(b, f)
		if f.Hosts == nil {
			f.Hosts = map[string]*FleetHost{}
		}
	}
	if cfg.PlanFile != "" {
		b, err := os.ReadFile(cfg.PlanFile)
		if err != nil {
			return nil, err
		}
		if err := yaml.Unmarshal(b, &f.plan); err != nil {
			return nil, fmt.Errorf("plan %s: %w", cfg.PlanFile, err)
		}
	}
	if cfg.ExpectFile != "" {
		b, err := os.ReadFile(cfg.ExpectFile)
		if err != nil {
			return nil, err
		}
		f.Expected = nil
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			name, ip, _ := strings.Cut(line, ",")
			f.Expected = append(f.Expected, expected{Name: strings.TrimSpace(name), IP: strings.TrimSpace(ip)})
		}
	}
	return f, f.save()
}

func (f *fleetState) save() error {
	b, _ := json.MarshalIndent(f, "", "  ")
	tmp := f.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, f.path)
}

func (f *fleetState) touch(src, host, platform string, ips []string, state, msg string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	h := f.Hosts[src]
	now := time.Now().UTC()
	if h == nil {
		h = &FleetHost{SourceID: src, FirstSeen: now}
		f.Hosts[src] = h
	}
	if host != "" {
		h.Hostname = host
	}
	if platform != "" {
		h.Platform = platform
	}
	if len(ips) > 0 {
		h.IPs = ips
	}
	if state != "" {
		h.State = state
	}
	h.Message = msg
	h.LastSeen = now
	f.save()
}

func (f *fleetState) received(src, host string, e model.LedgerEntry) {
	f.touch(src, host, e.Platform, nil, "received", "package stored and verified by hash")
	f.mu.Lock()
	defer f.mu.Unlock()
	h := f.Hosts[src]
	h.Packages++
	h.LastPackage, h.Sealed, h.Collected = e.StoredAs, e.Sealed, e.Collected
	f.save()
}

func (s *Server) plan(w http.ResponseWriter, r *http.Request) {
	s.fleet.mu.Lock()
	p := s.fleet.plan
	s.fleet.mu.Unlock()
	json.NewEncoder(w).Encode(p)
}

func (s *Server) checkin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		SourceID string   `json:"source_id"`
		Hostname string   `json:"hostname"`
		Platform string   `json:"platform"`
		IPs      []string `json:"ips"`
		State    string   `json:"state"`
		Message  string   `json:"message"`
	}
	if r.Method != http.MethodPost || json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in) != nil || !safeID.MatchString(in.SourceID) {
		http.Error(w, "POST {source_id, hostname, state}", http.StatusBadRequest)
		return
	}
	if r.Header.Get("X-Auth-Kind") == "host" && r.Header.Get("X-Auth-Source") != in.SourceID {
		http.Error(w, "this host token belongs to a different source", http.StatusForbidden)
		return
	}
	if len(in.Message) > 500 {
		in.Message = in.Message[:500]
	}
	s.fleet.touch(in.SourceID, in.Hostname, in.Platform, in.IPs, in.State, in.Message)
	json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

// last returns when this source's newest package was collected (for --since last).
func (s *Server) last(w http.ResponseWriter, r *http.Request) {
	src := r.URL.Query().Get("source_id")
	entries, _ := ReadLedger(filepath.Join(s.cfg.Store, "ledger.jsonl"))
	var latest string
	for _, e := range entries {
		if e.SourceID == src && e.Collected > latest {
			latest = e.Collected
		}
	}
	json.NewEncoder(w).Encode(map[string]string{"source_id": src, "last_collected": latest})
}

// FleetRow is one line of the fleet view.
type FleetRow struct {
	Expected string     `json:"expected,omitempty"`
	Host     *FleetHost `json:"host,omitempty"`
}

func (f *fleetState) rows() []FleetRow {
	f.mu.Lock()
	defer f.mu.Unlock()
	used := map[string]bool{}
	var rows []FleetRow
	match := func(e expected) *FleetHost {
		for _, h := range f.Hosts {
			short := strings.ToLower(strings.SplitN(h.Hostname, ".", 2)[0])
			if strings.EqualFold(h.Hostname, e.Name) || short == strings.ToLower(e.Name) {
				return h
			}
			for _, ip := range h.IPs {
				if e.IP != "" && ip == e.IP {
					return h
				}
			}
		}
		return nil
	}
	for _, e := range f.Expected {
		h := match(e)
		if h != nil {
			used[h.SourceID] = true
		}
		label := e.Name
		if e.IP != "" {
			label += " (" + e.IP + ")"
		}
		rows = append(rows, FleetRow{Expected: label, Host: h})
	}
	var extra []*FleetHost
	for _, h := range f.Hosts {
		if !used[h.SourceID] {
			extra = append(extra, h)
		}
	}
	sort.Slice(extra, func(i, j int) bool { return extra[i].Hostname < extra[j].Hostname })
	for _, h := range extra {
		rows = append(rows, FleetRow{Host: h})
	}
	return rows
}

func (s *Server) fleetJSON(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(s.fleet.rows())
}

// dashboard is an auto-refreshing status page. Log in with any user name and
// the case token as the password (HTTP Basic auth over the pinned TLS link).
func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	_, pass, ok := r.BasicAuth()
	if !ok || subtle.ConstantTimeCompare([]byte(pass), []byte(s.cfg.Token)) != 1 {
		w.Header().Set("WWW-Authenticate", `Basic realm="ircollect case server (password: case token)"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	rows := s.fleet.rows()
	counts := map[string]int{}
	for _, row := range rows {
		switch {
		case row.Host == nil:
			counts["missing"]++
		case row.Host.State == "received" || row.Host.State == "done":
			counts["done"]++
		case row.Host.State == "failed":
			counts["failed"]++
		default:
			counts["in progress"]++
		}
	}
	var b strings.Builder
	b.WriteString(`<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="refresh" content="15"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ircollect fleet</title>
<style>body{font:14px system-ui,sans-serif;margin:24px;color:#16212c;background:#f3f5f7}table{border-collapse:collapse;width:100%;background:#fff}th,td{text-align:left;padding:6px 10px;border-bottom:1px solid #dde3e8;font-size:13px}th{background:#e9edf1}
.s{display:inline-block;padding:1px 8px;border-radius:99px;font-size:12px}.done{background:#e7f3e8;color:#2f7a3b}.failed{background:#fbe9e7;color:#b3362b}.missing{background:#fbf0df;color:#a5620a}.prog{background:#e6eef7;color:#2d5b86}.mono{font-family:ui-monospace,Menlo,monospace;font-size:12px}</style></head><body>`)
	fmt.Fprintf(&b, "<h1>Fleet status</h1><p>%d done · %d in progress · %d failed · %d expected but not seen · refreshed %s UTC</p>",
		counts["done"], counts["in progress"], counts["failed"], counts["missing"], time.Now().UTC().Format("15:04:05"))
	b.WriteString("<table><tr><th>Expected</th><th>Host</th><th>Platform</th><th>State</th><th>Last seen (UTC)</th><th>Packages</th><th>Detail</th></tr>")
	for _, row := range rows {
		if row.Host == nil {
			fmt.Fprintf(&b, `<tr><td>%s</td><td colspan="2">—</td><td><span class="s missing">not seen</span></td><td></td><td></td><td></td></tr>`, html.EscapeString(row.Expected))
			continue
		}
		h := row.Host
		cls := "prog"
		switch h.State {
		case "received", "done":
			cls = "done"
		case "failed":
			cls = "failed"
		}
		exp := html.EscapeString(row.Expected)
		if exp == "" {
			exp = "<i>not on the list</i>"
		}
		fmt.Fprintf(&b, `<tr><td>%s</td><td>%s<div class="mono">%s</div></td><td>%s</td><td><span class="s %s">%s</span></td><td>%s</td><td>%d%s</td><td class="mono">%s</td></tr>`,
			exp, html.EscapeString(h.Hostname), html.EscapeString(h.SourceID), html.EscapeString(h.Platform), cls, html.EscapeString(h.State),
			h.LastSeen.Format("2006-01-02 15:04:05"), h.Packages, map[bool]string{true: " (sealed)", false: ""}[h.Sealed], html.EscapeString(h.Message))
	}
	b.WriteString("</table></body></html>")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	w.Write([]byte(b.String()))
}
