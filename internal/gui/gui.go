// Package gui is the collector's point-and-click interface: a small web app
// served by the collector itself on 127.0.0.1 and opened in the local
// browser. Nothing is installed and nothing listens on the network: the
// listener is loopback-only, every API call needs a random per-run token, and
// the Host header is checked to stop DNS-rebinding attacks.
package gui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"ircollect/internal/acquire"
	"ircollect/internal/clock"
	"ircollect/internal/collect"
	"ircollect/internal/fingerprint"
	"ircollect/internal/model"
	"ircollect/internal/profile"
	"ircollect/internal/scan"
	"ircollect/internal/transport"
	"ircollect/internal/userfiles"
)

//go:embed web/index.html
var webFS embed.FS

// Options come from ircollect.json and the command line.
type Options struct {
	Case, Operator     string
	Server, Token, Pin string
	Insecure           bool
	Out, Tools, Rules  string
	ProfilesDir        string
	ConfigPath         string
	Days               int
	Listen             string // default 127.0.0.1:0
	UIToken            string // default random
	NoBrowser          bool
	Exclude            []string
	EncryptTo          []string // lab age public keys
}

// App is the GUI state for one collection.
type App struct {
	mu   sync.Mutex
	opt  Options
	fp   *model.Fingerprint
	cats []profile.Selected

	catOn   map[string]bool
	itemOff map[string]bool

	iocs      *scan.IOCs
	yaraBin   string
	yaraRules []string

	userEntries []userfiles.Entry
	userSel     map[string]bool
	userDone    bool

	scanRes *scan.Result
	scanSel map[string]bool

	estimates map[string]estimate

	clock    []model.ClockCheck
	disks    []acquire.Disk
	disksErr string
	acqs     []acqView

	job     jobState
	logs    []string
	result  *collect.Result
	push    *transport.PushResult
	pushErr string

	srv       *http.Server
	url       string
	hostToken string
}

type estimate struct {
	Files int   `json:"files"`
	Bytes int64 `json:"bytes"`
	Cmds  int   `json:"commands"`
}

type jobState struct {
	Name    string    `json:"name"`
	Running bool      `json:"running"`
	Err     string    `json:"error,omitempty"`
	Started time.Time `json:"started"`
	Ended   time.Time `json:"ended"`
	cancel  context.CancelFunc
}

// Run starts the GUI and blocks until the operator finishes.
func Run(opt Options) error {
	if opt.Days <= 0 {
		opt.Days = 30
	}
	if opt.Listen == "" {
		opt.Listen = "127.0.0.1:0"
	}
	if opt.UIToken == "" {
		b := make([]byte, 16)
		rand.Read(b)
		opt.UIToken = hex.EncodeToString(b)
	}
	host, _, err := net.SplitHostPort(opt.Listen)
	if err != nil || (host != "127.0.0.1" && host != "localhost" && host != "::1") {
		return errors.New("the GUI only listens on the loopback address")
	}
	a := &App{opt: opt, catOn: map[string]bool{}, itemOff: map[string]bool{}, userSel: map[string]bool{}, scanSel: map[string]bool{}, estimates: map[string]estimate{}}
	a.logf("identifying this machine ...")
	a.fp = fingerprint.Local()
	profiles, err := profile.Load(opt.ProfilesDir)
	if err != nil {
		return err
	}
	a.cats = profile.Applicable(profiles, a.fp, model.KindHost, nil)
	for _, c := range a.cats {
		a.catOn[c.Key()] = c.Category.Default
	}
	a.loadKit()
	go a.refreshDisks()

	ln, err := net.Listen("tcp", opt.Listen)
	if err != nil {
		return err
	}
	a.url = fmt.Sprintf("http://%s/?t=%s", ln.Addr().String(), opt.UIToken)
	mux := http.NewServeMux()
	mux.HandleFunc("/", a.index)
	mux.HandleFunc("/ping.gif", a.pingGIF)
	api := func(path string, h func(http.ResponseWriter, *http.Request) (any, error)) {
		mux.HandleFunc(path, a.guard(h))
	}
	api("/api/state", a.apiState)
	api("/api/config", a.apiConfig)
	api("/api/test-server", a.apiTestServer)
	api("/api/selection", a.apiSelection)
	api("/api/estimate", a.apiEstimate)
	api("/api/userfiles", a.apiUserFiles)
	api("/api/userfiles/find", a.apiUserFind)
	api("/api/userfiles/select", a.apiUserSelect)
	api("/api/scan", a.apiScan)
	api("/api/scan/select", a.apiScanSelect)
	api("/api/collect", a.apiCollect)
	api("/api/cancel", a.apiCancel)
	api("/api/push", a.apiPush)
	api("/api/log", a.apiLog)
	api("/api/elevate", a.apiElevate)
	api("/api/acquire/disk", a.apiAcquireDisk)
	api("/api/acquire/memory", a.apiAcquireMemory)
	api("/api/acquire/pcap", a.apiAcquirePcap)
	api("/api/acquire/refresh", a.apiAcquireRefresh)
	api("/api/clock", a.apiClock)
	api("/api/quit", a.apiQuit)
	a.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}

	fmt.Printf("\nircollect GUI is running at:\n\n  %s\n\nKeep this window open while you work. Close it (or press Ctrl-C) to stop.\n\n", a.url)
	if !opt.NoBrowser {
		if err := OpenBrowser(a.url); err != nil {
			fmt.Println("Could not open a browser automatically; open the address above.")
		}
	}
	err = a.srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func exeDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	return filepath.Dir(exe)
}

func (a *App) loadKit() {
	a.yaraBin = scan.FindYara(a.opt.Tools)
	a.yaraRules = scan.FindRules(a.opt.Rules)
	if i, err := scan.LoadIOCs(filepath.Join(a.opt.Rules, "iocs")); err == nil {
		if h, f, c := i.Count(); h+f+c > 0 {
			a.iocs = i
		}
	}
	h, f, c := a.iocs.Count()
	a.logf("kit: YARA engine %s, %d rule files, IOCs: %d hashes, %d filename patterns, %d C2", orNone(a.yaraBin), len(a.yaraRules), h, f, c)
}

func orNone(s string) string {
	if s == "" {
		return "not found"
	}
	return s
}

func (a *App) logf(format string, args ...any) {
	line := time.Now().Format("15:04:05") + "  " + fmt.Sprintf(format, args...)
	a.mu.Lock()
	a.logs = append(a.logs, line)
	if len(a.logs) > 20000 {
		a.logs = a.logs[len(a.logs)-20000:]
	}
	a.mu.Unlock()
}

// logWriter turns collector console output into log lines.
type logWriter struct{ a *App }

func (w logWriter) Write(p []byte) (int, error) {
	for _, l := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		if strings.TrimSpace(l) != "" {
			w.a.logf("%s", strings.TrimRight(l, " "))
		}
	}
	return len(p), nil
}

// --- security -------------------------------------------------------------

func (a *App) hostOK(r *http.Request) bool {
	h, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		h = r.Host
	}
	return h == "127.0.0.1" || h == "localhost" || h == "::1" || h == "[::1]"
}

func (a *App) guard(h func(http.ResponseWriter, *http.Request) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.hostOK(r) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-IR-Token")), []byte(a.opt.UIToken)) != 1 {
			http.Error(w, "missing or wrong token", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		v, err := h(w, r)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		json.NewEncoder(w).Encode(v)
	}
}

func (a *App) index(w http.ResponseWriter, r *http.Request) {
	if !a.hostOK(r) || r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	// The page holds no data; every API call needs the token, which the page
	// takes from the address printed by ircollect and keeps for the tab.
	b, _ := webFS.ReadFile("web/index.html")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' http://127.0.0.1:* data:; connect-src 'self'; frame-ancestors 'none'")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Write(b)
}

// pingGIF lets a page on one port check that a restarted (elevated) copy is
// up on another port without needing CORS.
func (a *App) pingGIF(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/gif")
	w.Header().Set("Cache-Control", "no-store")
	w.Write([]byte("GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"))
}

func decode(r *http.Request, v any) error {
	if r.Method != http.MethodPost {
		return errors.New("use POST")
	}
	return json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(v)
}

// --- jobs -----------------------------------------------------------------

func (a *App) startJob(name string, fn func(ctx context.Context) error) error {
	a.mu.Lock()
	if a.job.Running {
		a.mu.Unlock()
		return fmt.Errorf("%s is still running", a.job.Name)
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.job = jobState{Name: name, Running: true, Started: time.Now(), cancel: cancel}
	a.mu.Unlock()
	go func() {
		err := fn(ctx)
		a.mu.Lock()
		a.job.Running = false
		a.job.Ended = time.Now()
		if err != nil {
			a.job.Err = err.Error()
		}
		a.mu.Unlock()
		if err != nil {
			a.logf("%s stopped: %v", name, err)
		}
	}()
	return nil
}

func (a *App) apiCancel(w http.ResponseWriter, r *http.Request) (any, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.job.Running && a.job.cancel != nil {
		a.job.cancel()
	}
	return map[string]bool{"ok": true}, nil
}

// --- state ----------------------------------------------------------------

type itemView struct {
	Key  string `json:"key"`
	Name string `json:"name"`
	Type string `json:"type"`
	What string `json:"what"`
	On   bool   `json:"on"`
}

type catView struct {
	Key           string     `json:"key"`
	Profile       string     `json:"profile"`
	ProfileName   string     `json:"profile_name"`
	Name          string     `json:"name"`
	Description   string     `json:"description"`
	Default       bool       `json:"default"`
	On            bool       `json:"on"`
	RequiresAdmin bool       `json:"requires_admin"`
	Warning       string     `json:"warning,omitempty"`
	Items         []itemView `json:"items"`
	Estimate      *estimate  `json:"estimate,omitempty"`
}

func (a *App) apiState(w http.ResponseWriter, r *http.Request) (any, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var cats []catView
	for _, c := range a.cats {
		cv := catView{Key: c.Key(), Profile: c.Profile.ID, ProfileName: c.Profile.Name, Name: c.Category.Name,
			Description: c.Category.Description, Default: c.Category.Default, On: a.catOn[c.Key()],
			RequiresAdmin: c.Category.RequiresAdmin, Warning: c.Category.Warning}
		if e, ok := a.estimates[c.Key()]; ok {
			e := e
			cv.Estimate = &e
		}
		for i := range c.Category.Items {
			it := &c.Category.Items[i]
			if !profile.TagsOK(it.RequiresTags, a.fp) {
				continue
			}
			k := profile.ItemKey(c.Profile, c.Category, it)
			what := it.Cmd
			switch it.Type {
			case "files":
				what = strings.Join(it.Paths, ", ")
			case "tool":
				what = strings.Join(it.Tool, " | ")
			case "userfiles":
				what = "inventory of user folders; copies risky recent files"
			case "scan":
				what = "YARA and IOC scan"
			}
			cv.Items = append(cv.Items, itemView{Key: k, Name: it.Name, Type: it.Type, What: what, On: !a.itemOff[k]})
		}
		cats = append(cats, cv)
	}
	h, f, c := a.iocs.Count()
	suggested, selected := 0, 0
	for _, e := range a.userEntries {
		if e.Suggest {
			suggested++
		}
		if a.userSel[e.Path] {
			selected++
		}
	}
	var res any
	if a.result != nil {
		m := a.result.Manifest
		res = map[string]any{"zip": a.result.ZipPath, "sha256": a.result.SHA256, "size": a.result.Size,
			"failed": a.result.Failed, "steps": len(m.Actions), "artifacts": len(m.Artifacts), "findings": m.Findings,
			"failures": failures(m.Actions)}
	}
	scanSel := 0
	for _, v := range a.scanSel {
		if v {
			scanSel++
		}
	}
	var scanInfo any
	if a.scanRes != nil {
		type rc struct {
			Rule  string `json:"rule"`
			Count int    `json:"count"`
		}
		var top []rc
		for k, v := range a.scanRes.RuleCounts {
			top = append(top, rc{k, v})
		}
		sort.Slice(top, func(i, j int) bool { return top[i].Count > top[j].Count })
		if len(top) > 8 {
			top = top[:8]
		}
		scanInfo = map[string]any{"files": a.scanRes.Files, "findings": len(a.scanRes.Findings), "selected": scanSel,
			"yara_used": a.scanRes.YaraUsed, "yara_error": a.scanRes.YaraError, "list": a.scanFindingsView(),
			"suppressed": a.scanRes.Suppressed, "top_rules": top, "skipped_size": a.scanRes.SkippedSize}
	}
	return map[string]any{
		"version": model.Version, "os": runtime.GOOS,
		"config": map[string]any{"case": a.opt.Case, "operator": a.opt.Operator, "server": a.opt.Server, "has_token": a.opt.Token != "",
			"pin": a.opt.Pin, "insecure": a.opt.Insecure, "days": a.opt.Days, "out": a.opt.Out},
		"fingerprint": a.fp, "can_elevate": !a.fp.IsAdmin && canElevate(),
		"kit": map[string]any{"yara": a.yaraBin != "", "yara_path": a.yaraBin, "rule_files": len(a.yaraRules),
			"ioc_hashes": h, "ioc_filenames": f, "ioc_c2": c, "thor": a.thorPresent(), "default_roots": scan.DefaultRoots(),
			"user_roots": userfiles.DefaultRoots()},
		"categories": cats,
		"userfiles":  map[string]any{"done": a.userDone, "count": len(a.userEntries), "suggested": suggested, "selected": selected},
		"scan":       scanInfo,
		"job":        a.job,
		"result":     res,
		"push":       a.push,
		"acquire":    a.acquireState(),
		"clock":      a.clock,
		"push_error": a.pushErr,
		"log_lines":  len(a.logs),
	}, nil
}

func failures(acts []model.Action) []string {
	var out []string
	for _, a := range acts {
		if a.Error != "" {
			out = append(out, a.Name+": "+a.Error)
		}
	}
	return out
}

func (a *App) thorPresent() bool {
	m, _ := filepath.Glob(filepath.Join(a.opt.Tools, "thor-lite", "thor*"))
	return len(m) > 0
}

type findingView struct {
	scan.Finding
	Level    string `json:"level"`
	Selected bool   `json:"selected"`
}

func (a *App) scanFindingsView() []findingView {
	var out []findingView
	for _, f := range a.scanRes.Findings {
		out = append(out, findingView{Finding: f, Level: f.Level(), Selected: a.scanSel[f.Path]})
	}
	return out
}

// --- configuration and selection -------------------------------------------

func (a *App) apiConfig(w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Case, Operator, Server, Token, Pin string
		Insecure                           bool
		Days                               int
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	in.Case = strings.TrimSpace(in.Case)
	if in.Case == "" || collect.Safe(in.Case) != in.Case {
		return nil, errors.New("case ID may only contain letters, digits, '.', '_' and '-'")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.opt.Case, a.opt.Operator, a.opt.Server, a.opt.Pin, a.opt.Insecure = in.Case, strings.TrimSpace(in.Operator), strings.TrimSpace(in.Server), strings.TrimSpace(in.Pin), in.Insecure
	if in.Token != "" {
		a.opt.Token = in.Token
	}
	if in.Days > 0 && in.Days <= 3650 {
		a.opt.Days = in.Days
	}
	return map[string]bool{"ok": true}, nil
}

func (a *App) pushOpts() transport.PushOptions {
	tok := a.opt.Token
	if a.hostToken != "" {
		tok = a.hostToken
	}
	return transport.PushOptions{Server: a.opt.Server, Token: tok, Pin: a.opt.Pin, Insecure: a.opt.Insecure,
		Log: func(f string, x ...any) { a.logf(f, x...) }}
}

func (a *App) apiTestServer(w http.ResponseWriter, r *http.Request) (any, error) {
	a.mu.Lock()
	o := a.pushOpts()
	a.mu.Unlock()
	if o.Server == "" {
		return nil, errors.New("no case server set")
	}
	off, rtt, err := transport.PingClock(o)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.clock = append(a.clock, clock.Check("case-server", o.Server, off, rtt))
	a.mu.Unlock()
	msg := "Case server reachable, certificate pin and token accepted."
	if tok, err := transport.Enroll(o, a.fp.SourceID, a.fp.Hostname); err == nil {
		a.mu.Lock()
		a.hostToken = tok
		a.mu.Unlock()
		msg += " Enrolled: uploads use a token bound to this machine."
	}
	if len(a.opt.EncryptTo) > 0 {
		msg += fmt.Sprintf(" Packages are encrypted to %d lab key(s).", len(a.opt.EncryptTo))
	}
	return map[string]any{"ok": true, "message": msg}, nil
}

func (a *App) apiSelection(w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Categories map[string]bool `json:"categories"`
		Items      map[string]bool `json:"items"` // key -> on
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, v := range in.Categories {
		if _, ok := a.catOn[k]; ok {
			a.catOn[k] = v
		}
	}
	for k, v := range in.Items {
		a.itemOff[k] = !v
	}
	return map[string]bool{"ok": true}, nil
}

// apiEstimate lists the files each selected category would copy, without
// copying anything, so the operator sees sizes before deciding.
func (a *App) apiEstimate(w http.ResponseWriter, r *http.Request) (any, error) {
	a.mu.Lock()
	var sel []profile.Selected
	for _, c := range a.cats {
		if a.catOn[c.Key()] {
			sel = append(sel, c)
		}
	}
	itemOff := map[string]bool{}
	for k, v := range a.itemOff {
		itemOff[k] = v
	}
	days := a.opt.Days
	a.mu.Unlock()
	return map[string]bool{"started": true}, a.startJob("size estimate", func(ctx context.Context) error {
		lr := &collect.LocalRunner{NoShadow: true}
		for _, c := range sel {
			var e estimate
			for i := range c.Category.Items {
				it := &c.Category.Items[i]
				if itemOff[profile.ItemKey(c.Profile, c.Category, it)] || !profile.TagsOK(it.RequiresTags, a.fp) {
					continue
				}
				switch it.Type {
				case "files":
					var pats []string
					for _, p := range it.Paths {
						p = strings.ReplaceAll(p, "{days}", fmt.Sprint(days))
						if !strings.Contains(p, "{") {
							pats = append(pats, p)
						}
					}
					refs, _ := lr.List(ctx, pats, it.Recursive)
					for _, f := range refs {
						sz := f.Size
						if it.MaxSizeMB > 0 && sz > it.MaxSizeMB<<20 {
							sz = it.MaxSizeMB << 20
						}
						e.Files++
						e.Bytes += sz
					}
				default:
					e.Cmds++
				}
			}
			a.mu.Lock()
			a.estimates[c.Key()] = e
			a.mu.Unlock()
			if ctx.Err() != nil {
				return ctx.Err()
			}
		}
		a.logf("size estimate done for %d categories", len(sel))
		return nil
	})
}

// --- user files -----------------------------------------------------------

func (a *App) apiUserFind(w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Days      int      `json:"days"`
		MaxSizeMB int64    `json:"max_size_mb"`
		Roots     []string `json:"roots"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	return map[string]bool{"started": true}, a.startJob("finding user files", func(ctx context.Context) error {
		entries, err := userfiles.Inventory(ctx, userfiles.Options{Roots: in.Roots, Days: in.Days, MaxSizeMB: in.MaxSizeMB, UseMFT: a.fp.IsAdmin,
			Exclude: a.excludes(), Progress: func(m string) { a.logf("user files: %s", m) }})
		a.mu.Lock()
		a.userEntries = entries
		a.userSel = map[string]bool{}
		for _, e := range entries {
			if e.Suggest && e.Ext != "app" {
				a.userSel[e.Path] = true
			}
		}
		a.userDone = true
		n := len(a.userSel)
		a.mu.Unlock()
		a.logf("user files: %d found, %d suggested", len(entries), n)
		return err
	})
}

func (a *App) apiUserFiles(w http.ResponseWriter, r *http.Request) (any, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	type view struct {
		userfiles.Entry
		Selected bool `json:"selected"`
	}
	out := make([]view, 0, len(a.userEntries))
	for _, e := range a.userEntries {
		out = append(out, view{e, a.userSel[e.Path]})
	}
	return out, nil
}

func (a *App) apiUserSelect(w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Paths map[string]bool `json:"paths"`
		Mode  string          `json:"mode"` // "", "suggested", "none", "all-risky"
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	known := map[string]userfiles.Entry{}
	for _, e := range a.userEntries {
		known[e.Path] = e
	}
	switch in.Mode {
	case "none":
		a.userSel = map[string]bool{}
	case "suggested", "all-risky":
		a.userSel = map[string]bool{}
		for _, e := range a.userEntries {
			if e.Ext != "app" && (e.Suggest || (in.Mode == "all-risky" && e.Risky)) {
				a.userSel[e.Path] = true
			}
		}
	}
	for p, v := range in.Paths {
		if _, ok := known[p]; ok { // only paths the inventory found
			a.userSel[p] = v
		}
	}
	return map[string]bool{"ok": true}, nil
}

// --- threat scan ------------------------------------------------------------

func (a *App) excludes() []string {
	ex := append([]string{exeDir()}, a.opt.Exclude...)
	if abs, err := filepath.Abs(a.opt.Out); err == nil {
		ex = append(ex, abs)
	}
	return ex
}

func (a *App) apiScan(w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Roots     []string `json:"roots"`
		MaxSizeMB int64    `json:"max_size_mb"`
		MinScore  int      `json:"min_score"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if a.yaraBin == "" && a.iocs == nil {
		return nil, errors.New("this kit has no YARA engine or IOC files (expected tools/yara-x and rules/)")
	}
	if len(in.Roots) == 0 {
		in.Roots = scan.DefaultRoots()
	}
	if in.MinScore <= 0 {
		in.MinScore = 60
	}
	return map[string]bool{"started": true}, a.startJob("threat scan", func(ctx context.Context) error {
		res, err := scan.Run(ctx, scan.Options{Roots: in.Roots, Exclude: a.excludes(), MaxSizeMB: in.MaxSizeMB,
			YaraBin: a.yaraBin, YaraRules: a.yaraRules, IOCs: a.iocs, Progress: func(m string) { a.logf("scan: %s", m) }})
		a.mu.Lock()
		a.scanRes = res
		a.scanSel = map[string]bool{}
		if res != nil {
			for _, f := range res.Findings {
				if f.Score >= in.MinScore {
					a.scanSel[f.Path] = true
				}
			}
		}
		a.mu.Unlock()
		return err
	})
}

func (a *App) apiScanSelect(w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Paths map[string]bool `json:"paths"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.scanRes == nil {
		return nil, errors.New("no scan results")
	}
	known := map[string]bool{}
	for _, f := range a.scanRes.Findings {
		known[f.Path] = true
	}
	for p, v := range in.Paths {
		if known[p] {
			a.scanSel[p] = v
		}
	}
	return map[string]bool{"ok": true}, nil
}

// --- collect and send -------------------------------------------------------

func (a *App) apiCollect(w http.ResponseWriter, r *http.Request) (any, error) {
	a.mu.Lock()
	if a.opt.Case == "" {
		a.mu.Unlock()
		return nil, errors.New("set a case ID first (step 1)")
	}
	var sel []profile.Selected
	for _, c := range a.cats {
		if a.catOn[c.Key()] {
			sel = append(sel, c)
		}
	}
	off := map[string]bool{}
	for k, v := range a.itemOff {
		off[k] = v
	}
	// If the operator already reviewed user files or ran a scan in the GUI,
	// their choices replace the automatic versions of those items.
	for _, c := range a.cats {
		for i := range c.Category.Items {
			it := &c.Category.Items[i]
			if (it.Type == "userfiles" && a.userDone) || (it.Type == "scan" && a.scanRes != nil) {
				off[profile.ItemKey(c.Profile, c.Category, it)] = true
			}
		}
	}
	var extra []collect.ChosenFile
	var paths []string
	for p, v := range a.userSel {
		if v {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	byPath := map[string]userfiles.Entry{}
	for _, e := range a.userEntries {
		byPath[e.Path] = e
	}
	for _, p := range paths {
		reason := "chosen by operator from user files"
		if o := byPath[p].Origin; o.URL != "" {
			reason += "; downloaded from " + o.URL
		}
		extra = append(extra, collect.ChosenFile{Path: p, Group: "user-files", Reason: reason})
	}
	if a.scanRes != nil {
		seen := map[string]bool{}
		for _, f := range a.scanRes.Findings {
			if a.scanSel[f.Path] && !seen[f.Path] {
				seen[f.Path] = true
				extra = append(extra, collect.ChosenFile{Path: f.Path, Group: "scan-hits", Reason: f.Type + ": " + f.Rule})
			}
		}
	}
	if len(sel) == 0 && len(extra) == 0 {
		a.mu.Unlock()
		return nil, errors.New("nothing selected")
	}
	s := &collect.Session{Source: a.fp, Selected: sel, Mode: "local", Case: a.opt.Case, Operator: a.opt.Operator,
		OutRoot: a.opt.Out, ToolsDir: a.opt.Tools, Days: a.opt.Days, ExtraFiles: extra, PreScan: a.scanRes,
		UserInventory: a.userEntries, Clock: a.clock, EncryptTo: a.opt.EncryptTo, IOCs: a.iocs, YaraBin: a.yaraBin, YaraRules: a.yaraRules, Exclude: a.excludes(),
		ItemFilter: func(k string) bool { return !off[k] }, Console: logWriter{a},
		Notes: []string{"collected with the ircollect GUI; categories, items and files chosen by the operator"}}
	a.result, a.push, a.pushErr = nil, nil, ""
	a.mu.Unlock()
	if err := os.MkdirAll(a.opt.Out, 0o700); err != nil {
		return nil, err
	}
	return map[string]bool{"started": true}, a.startJob("collection", func(ctx context.Context) error {
		lr := &collect.LocalRunner{Log: s.Logf}
		s.Runner = lr
		res, err := s.Run(ctx)
		a.mu.Lock()
		a.result = res
		a.mu.Unlock()
		if res != nil {
			a.logf("package ready: %s (%d bytes, sha256 %s)", res.ZipPath, res.Size, res.SHA256)
		}
		return err
	})
}

func (a *App) apiPush(w http.ResponseWriter, r *http.Request) (any, error) {
	a.mu.Lock()
	res := a.result
	o := a.pushOpts()
	src := a.fp
	caseID := a.opt.Case
	a.mu.Unlock()
	if res == nil {
		return nil, errors.New("no package yet")
	}
	if o.Server == "" {
		return nil, errors.New("no case server configured (step 1)")
	}
	return map[string]bool{"started": true}, a.startJob("upload", func(ctx context.Context) error {
		a.logf("uploading %s to %s ...", filepath.Base(res.ZipPath), o.Server)
		pr, err := transport.Push(res.ZipPath, transport.PushMeta{Case: caseID, SourceID: src.SourceID, Hostname: src.Hostname,
			Platform: src.Platform, SHA256: res.SHA256, Collected: res.Manifest.Started}, o)
		a.mu.Lock()
		a.push = pr
		if err != nil {
			a.pushErr = err.Error()
		} else {
			a.pushErr = ""
		}
		a.mu.Unlock()
		if err == nil {
			a.logf("stored on the case server as %s (receipt #%d, hash verified by the server)", pr.StoredAs, pr.Seq)
		}
		return err
	})
}

func (a *App) apiLog(w http.ResponseWriter, r *http.Request) (any, error) {
	since := 0
	fmt.Sscan(r.URL.Query().Get("since"), &since)
	a.mu.Lock()
	defer a.mu.Unlock()
	if since < 0 || since > len(a.logs) {
		since = 0
	}
	return map[string]any{"next": len(a.logs), "lines": a.logs[since:]}, nil
}

func (a *App) apiQuit(w http.ResponseWriter, r *http.Request) (any, error) {
	go func() {
		time.Sleep(300 * time.Millisecond)
		a.mu.Lock()
		if a.job.cancel != nil {
			a.job.cancel()
		}
		a.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		a.srv.Shutdown(ctx)
	}()
	return map[string]bool{"ok": true}, nil
}

// OpenBrowser opens url in the desktop's default browser.
func OpenBrowser(url string) error {
	switch runtime.GOOS {
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "darwin":
		return exec.Command("open", url).Start()
	default:
		return exec.Command("xdg-open", url).Start()
	}
}

// HasDesktop reports whether a browser can be shown.
func HasDesktop() bool {
	switch runtime.GOOS {
	case "windows", "darwin":
		return true
	default:
		return os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""
	}
}

// apiClock measures the clock against the case server or an NTP server, or
// records a reference time the operator read from a trusted clock.
func (a *App) apiClock(w http.ResponseWriter, r *http.Request) (any, error) {
	var in struct {
		Method      string `json:"method"` // server | ntp | manual
		NTP         string `json:"ntp"`
		TrustedTime string `json:"trusted_time"` // "2006-01-02T15:04" in this machine's time zone, or RFC 3339
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	readAt := time.Now()
	var ck model.ClockCheck
	switch in.Method {
	case "server":
		a.mu.Lock()
		o := a.pushOpts()
		a.mu.Unlock()
		if o.Server == "" {
			return nil, errors.New("no case server set (step 1)")
		}
		off, rtt, err := transport.PingClock(o)
		if err != nil {
			return nil, err
		}
		ck = clock.Check("case-server", o.Server, off, rtt)
	case "ntp":
		host := strings.TrimSpace(in.NTP)
		if host == "" || strings.ContainsAny(host, " /\\") {
			return nil, errors.New("enter an NTP server name or address")
		}
		off, rtt, err := clock.SNTP(host, 5*time.Second)
		if err != nil {
			return nil, fmt.Errorf("NTP %s: %v", host, err)
		}
		ck = clock.Check("ntp", host, off, rtt)
	case "manual":
		t, err := time.Parse(time.RFC3339, in.TrustedTime)
		if err != nil {
			t, err = time.ParseInLocation("2006-01-02T15:04:05", in.TrustedTime, time.Local)
		}
		if err != nil {
			t, err = time.ParseInLocation("2006-01-02T15:04", in.TrustedTime, time.Local)
		}
		if err != nil {
			return nil, errors.New("enter the date and time shown on a trusted clock")
		}
		ck = clock.Manual(t, readAt, "operator-entered trusted time")
	default:
		return nil, errors.New("unknown method")
	}
	a.mu.Lock()
	a.clock = append(a.clock, ck)
	a.mu.Unlock()
	a.logf("clock check (%s %s): offset %+.3f s %s", ck.Method, ck.Reference, ck.OffsetSeconds, ck.Warning)
	return ck, nil
}
