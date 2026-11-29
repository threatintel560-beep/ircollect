// Package collect runs the selected profile items against a source and
// packages the results with a manifest tying every file to the source ID.
package collect

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"ircollect/internal/model"
	"ircollect/internal/profile"
	"ircollect/internal/scan"
	"ircollect/internal/seal"
	"ircollect/internal/userfiles"
)

// Session is one collection run against one source.
type Session struct {
	Source   *model.Fingerprint
	Selected []profile.Selected
	Runner   Runner
	Mode     string // local | remote | cloud
	Case     string
	Operator string
	OutRoot  string
	ToolsDir string
	Days     int
	Keep     bool
	Vars     map[string]string
	// Regions lists cloud regions for per_region items.
	Regions func(ctx context.Context) ([]string, error)
	// PwshPreamble is prepended to batched pwsh items (cloud sign-in).
	PwshPreamble string
	Notes        []string

	// ItemFilter, when set, decides per item ("profile/category/item")
	// whether it runs. Used by the GUI for item-level choices.
	ItemFilter func(key string) bool
	// ExtraFiles are individual files the operator chose (user files, scan
	// hits). They are stored neutralised so antivirus leaves the package alone.
	ExtraFiles []ChosenFile
	// PreScan is a threat scan run before collection (GUI); it is saved in
	// the package as artifacts/_scan/findings.jsonl.
	PreScan *scan.Result
	// IOCs and YARA settings for scan items and the C2 sweep.
	IOCs      *scan.IOCs
	YaraBin   string
	YaraRules []string
	// Exclude keeps the kit and the output folder out of scans and inventories.
	Exclude []string
	// Since, when set, makes items marked incremental skip files not modified
	// after it, and fills {since_iso} in commands (event-log queries etc.).
	Since        *time.Time
	sinceSkipped int
	// EncryptTo lists the lab's age public keys; when set, the package is
	// encrypted and the plaintext removed.
	EncryptTo []string
	// Clock holds clock-offset measurements made before collection.
	Clock []model.ClockCheck
	// UserInventory is a user-files inventory made before collection (GUI);
	// it is saved as artifacts/_userfiles/inventory.{jsonl,csv}.
	UserInventory []userfiles.Entry

	findings model.FindingSummary

	pkgName string
	pkgDir  string
	artDir  string
	logF    *os.File
	logMu   sync.Mutex
	actions []model.Action
	copied  map[string]copyInfo // keyed by artifact path relative to pkgDir
	rawRead map[string]bool     // destination paths read from the raw NTFS volume
	started time.Time
	Console io.Writer
}

type copyInfo struct {
	orig       string
	mtime      *time.Time
	size       int64
	viaShadow  bool
	truncated  bool
	encoding   string
	origSHA256 string
	reason     string
	rawNTFS    bool
}

// Result describes the finished package.
type Result struct {
	Sealed       bool   // encrypted to the lab's key; ZipPath ends in .zip.age
	PlainSHA256  string // hash of the zip before encryption
	ZipPath      string
	SHA256       string
	Size         int64
	ManifestPath string
	Manifest     *model.Manifest
	Failed       int
}

var unsafeChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// Safe makes s usable in a file name.
func Safe(s string) string {
	s = strings.Trim(unsafeChars.ReplaceAllString(s, "-"), "-")
	if s == "" {
		return "unknown"
	}
	if len(s) > 60 {
		s = s[:60]
	}
	return s
}

// PackageName is <case>_<hostname>_<source-id>_<UTC time>.
func PackageName(caseID string, f *model.Fingerprint, t time.Time) string {
	return fmt.Sprintf("%s_%s_%s_%s", Safe(caseID), Safe(f.Hostname), f.SourceID, t.UTC().Format("20060102T150405Z"))
}

func (s *Session) logf(format string, args ...any) {
	line := time.Now().UTC().Format(time.RFC3339) + " " + fmt.Sprintf(format, args...)
	s.logMu.Lock()
	defer s.logMu.Unlock()
	if s.logF != nil {
		fmt.Fprintln(s.logF, line)
	}
	if s.Console != nil {
		fmt.Fprintln(s.Console, "  "+fmt.Sprintf(format, args...))
	}
}

// Logf exposes the session log to runners.
func (s *Session) Logf(format string, args ...any) { s.logf(format, args...) }

// Run collects everything selected and builds the package.
func (s *Session) Run(ctx context.Context) (*Result, error) {
	if s.Console == nil {
		s.Console = os.Stdout
	}
	s.started = time.Now().UTC()
	s.copied = map[string]copyInfo{}
	s.rawRead = map[string]bool{}
	s.pkgName = PackageName(s.Case, s.Source, s.started)
	s.pkgDir = filepath.Join(s.OutRoot, s.pkgName)
	s.artDir = filepath.Join(s.pkgDir, "artifacts")
	if err := os.MkdirAll(s.artDir, 0o700); err != nil {
		return nil, err
	}
	lf, err := os.Create(filepath.Join(s.pkgDir, "collection.log"))
	if err != nil {
		return nil, err
	}
	s.logF = lf
	s.logf("ircollect %s starting: case=%s operator=%s mode=%s source=%s host=%s platform=%s",
		model.Version, s.Case, s.Operator, s.Mode, s.Source.SourceID, s.Source.Hostname, s.Source.Platform)
	if err := writeJSON(filepath.Join(s.pkgDir, "fingerprint.json"), s.Source); err != nil {
		return nil, err
	}

	var pwshBatch []batched
	for _, sel := range s.Selected {
		s.logf("== %s: %s", sel.Key(), sel.Category.Name)
		for i := range sel.Category.Items {
			it := &sel.Category.Items[i]
			if ctx.Err() != nil {
				break
			}
			if s.ItemFilter != nil && !s.ItemFilter(profile.ItemKey(sel.Profile, sel.Category, it)) {
				continue
			}
			if it.Type == "pwsh" && sel.Profile.Runner == "pwsh" {
				pwshBatch = append(pwshBatch, batched{sel, it})
				continue
			}
			s.actions = append(s.actions, s.runItem(ctx, sel, it))
		}
	}
	if len(pwshBatch) > 0 {
		s.actions = append(s.actions, s.runPwshBatch(ctx, pwshBatch)...)
	}
	if len(s.ExtraFiles) > 0 && ctx.Err() == nil {
		s.logf("== operator-selected files (%d)", len(s.ExtraFiles))
		s.actions = append(s.actions, s.copyChosen(ctx)...)
	}
	if s.PreScan != nil {
		s.savePreScan()
	}
	if len(s.UserInventory) > 0 {
		dir := filepath.Join(s.artDir, "_userfiles")
		os.MkdirAll(dir, 0o700)
		if err := writeInventory(dir, s.UserInventory); err != nil {
			s.logf("saving user-files inventory: %v", err)
		}
	}
	if err := s.Runner.Close(); err != nil {
		s.logf("runner close: %v", err)
	}
	if ctx.Err() != nil {
		s.Notes = append(s.Notes, "collection interrupted: "+ctx.Err().Error())
	}
	return s.finish()
}

type batched struct {
	sel profile.Selected
	it  *profile.Item
}

func (s *Session) itemDir(sel profile.Selected, it *profile.Item) (string, error) {
	d := filepath.Join(s.artDir, Safe(sel.Profile.ID), Safe(sel.Category.ID), Safe(it.ID))
	return d, os.MkdirAll(d, 0o700)
}

// expand fills {placeholders} in commands and arguments.
func (s *Session) expand(str, out, region string) (string, []string) {
	var missing []string
	now := time.Now().UTC()
	days := s.Days
	if days <= 0 {
		days = 90
	}
	repl := map[string]string{
		"{out}":         out,
		"{tools}":       s.ToolsDir,
		"{days}":        fmt.Sprint(days),
		"{start}":       now.AddDate(0, 0, -days).Format("2006-01-02"),
		"{end}":         now.AddDate(0, 0, 1).Format("2006-01-02"),
		"{hostname}":    s.Source.Hostname,
		"{region}":      region,
		"{since_iso}":   "",
		"{since_epoch}": "",
		"{start_iso}":   now.AddDate(0, 0, -days).Format("2006-01-02T15:04:05.000Z"),
	}
	if s.Since != nil {
		repl["{start_iso}"] = s.Since.UTC().Format("2006-01-02T15:04:05.000Z")
		repl["{since_iso}"] = s.Since.UTC().Format("2006-01-02T15:04:05.000Z")
		repl["{since_epoch}"] = strconv.FormatInt(s.Since.Unix(), 10)
	}
	for k, v := range repl {
		str = strings.ReplaceAll(str, k, v)
	}
	str = varRe.ReplaceAllStringFunc(str, func(m string) string {
		name := varRe.FindStringSubmatch(m)[1]
		if v, ok := s.Source.Vars[name]; ok {
			return v
		}
		if v, ok := s.Vars[name]; ok {
			return v
		}
		missing = append(missing, name)
		return m
	})
	return str, missing
}

var varRe = regexp.MustCompile(`\{var:([A-Za-z0-9_]+)\}`)

func (s *Session) runItem(ctx context.Context, sel profile.Selected, it *profile.Item) model.Action {
	a := model.Action{Category: sel.Key(), Item: it.ID, Name: it.Name, Type: it.Type, Started: time.Now().UTC()}
	defer func() {
		a.Ended = time.Now().UTC()
		switch {
		case a.Skipped:
			s.logf("   - %s: skipped (%s)", it.Name, a.SkipReason)
		case a.Error != "":
			s.logf("   x %s: %s", it.Name, a.Error)
		default:
			s.logf("   + %s (%s)", it.Name, a.Ended.Sub(a.Started).Round(time.Second))
		}
	}()
	if !profile.TagsOK(it.RequiresTags, s.Source) {
		a.Skipped, a.SkipReason = true, "not applicable to this source"
		return a
	}
	if it.LocalOnly && !s.Runner.Local() {
		a.Skipped, a.SkipReason = true, "only possible when running on the machine itself"
		return a
	}
	for _, v := range it.RequiresVars {
		if s.Source.Vars[v] == "" && s.Vars[v] == "" {
			a.Skipped, a.SkipReason = true, "fingerprint did not find "+v
			return a
		}
	}
	dir, err := s.itemDir(sel, it)
	if err != nil {
		a.Error = err.Error()
		return a
	}
	switch it.Type {
	case "command", "pwsh":
		s.doCommand(ctx, it, dir, &a)
	case "files":
		s.doFiles(ctx, it, dir, &a)
	case "tool":
		s.doTool(ctx, it, dir, &a)
	case "userfiles":
		s.doUserFiles(ctx, it, dir, &a)
	case "scan":
		s.doScan(ctx, it, dir, &a)
	case "ntfs":
		s.doNTFS(ctx, it, dir, &a)
	case "http":
		s.doHTTP(ctx, it, dir, &a)
	}
	removeIfEmpty(dir)
	return a
}

func timeout(it *profile.Item, def time.Duration) time.Duration {
	if it.TimeoutSec > 0 {
		return time.Duration(it.TimeoutSec) * time.Second
	}
	return def
}

func (s *Session) doCommand(ctx context.Context, it *profile.Item, dir string, a *model.Action) {
	shell := it.Shell
	if shell == "" {
		shell = s.Runner.DefaultShell()
		if it.Type == "pwsh" {
			shell = "pwsh"
		}
	}
	regions := []string{""}
	if it.PerRegion {
		if s.Regions == nil {
			a.Skipped, a.SkipReason = true, "no region list available"
			return
		}
		rs, err := s.Regions(ctx)
		if err != nil || len(rs) == 0 {
			a.Error = fmt.Sprintf("listing regions: %v", err)
			return
		}
		regions = rs
	}
	var errs []string
	for _, region := range regions {
		cmd, missing := s.expand(it.Cmd, dir, region)
		if len(missing) > 0 {
			a.Skipped, a.SkipReason = true, "missing value for "+strings.Join(missing, ", ")
			return
		}
		a.Command = cmd
		name := it.Out
		if name == "" {
			name = it.ID + ".txt"
		}
		if region != "" {
			ext := filepath.Ext(name)
			name = strings.TrimSuffix(name, ext) + "_" + region + ext
		}
		outPath := filepath.Join(dir, name)
		of, err := os.Create(outPath)
		if err != nil {
			a.Error = err.Error()
			return
		}
		var stderr bytes.Buffer
		cctx, cancel := context.WithTimeout(ctx, timeout(it, 15*time.Minute))
		code, err := s.Runner.Run(cctx, cmd, shell, "", of, &limitedBuffer{b: &stderr, max: 4 << 20})
		cancel()
		of.Close()
		a.ExitCode = code
		if stderr.Len() > 0 {
			_ = os.WriteFile(strings.TrimSuffix(outPath, filepath.Ext(outPath))+".stderr.txt", stderr.Bytes(), 0o600)
		}
		if fi, _ := os.Stat(outPath); fi != nil && fi.Size() == 0 {
			os.Remove(outPath)
		}
		if err != nil {
			if errors.Is(cctx.Err(), context.DeadlineExceeded) {
				err = fmt.Errorf("timed out after %s", timeout(it, 15*time.Minute))
			}
			errs = append(errs, strings.TrimSpace(region+" "+err.Error()))
		}
	}
	if len(regions) > 1 {
		a.Command = it.Cmd + "  (per region: " + strings.Join(regions, ",") + ")"
	}
	a.Error = strings.Join(errs, "; ")
}

func (s *Session) doFiles(ctx context.Context, it *profile.Item, dir string, a *model.Action) {
	pats := make([]string, 0, len(it.Paths))
	for _, p := range it.Paths {
		e, missing := s.expand(p, dir, "")
		if len(missing) > 0 {
			continue
		}
		pats = append(pats, e)
	}
	a.Command = strings.Join(pats, " ")
	refs, lerrs := s.Runner.List(ctx, pats, it.Recursive)
	maxSize := it.MaxSizeMB << 20
	var errs []string
	for _, e := range lerrs {
		if !errors.Is(e, fs.ErrNotExist) {
			errs = append(errs, e.Error())
		}
	}
	copied := 0
	for _, r := range refs {
		if ctx.Err() != nil {
			break
		}
		if s.Since != nil && it.Incremental && r.ModTime != nil && r.ModTime.Before(*s.Since) {
			s.sinceSkipped++
			continue
		}
		dst := filepath.Join(dir, "files", destPath(r.Path))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			errs = append(errs, err.Error())
			continue
		}
		n, viaShadow, truncated, err := s.copyOne(ctx, r, dst, maxSize)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", r.Path, err))
			os.Remove(dst)
			continue
		}
		copied++
		if r.ModTime != nil {
			_ = os.Chtimes(dst, *r.ModTime, *r.ModTime)
		}
		rel, _ := filepath.Rel(s.pkgDir, dst)
		size := r.Size
		if size == 0 {
			size = n
		}
		s.copied[filepath.ToSlash(rel)] = copyInfo{orig: r.Path, mtime: r.ModTime, size: size, viaShadow: viaShadow, truncated: truncated, rawNTFS: s.rawRead[dst]}
	}
	if len(refs) == 0 && len(errs) == 0 {
		a.Skipped, a.SkipReason = true, "no matching files"
		return
	}
	if len(errs) > 0 {
		if len(errs) > 20 {
			errs = append(errs[:20], fmt.Sprintf("... and %d more", len(errs)-20))
		}
		a.Error = fmt.Sprintf("copied %d of %d files; errors: %s", copied, len(refs), strings.Join(errs, "; "))
	}
}

func (s *Session) copyOne(ctx context.Context, r FileRef, dst string, maxSize int64) (int64, bool, bool, error) {
	rc, viaShadow, err := s.Runner.Open(ctx, r.Path)
	if err != nil {
		return 0, false, false, err
	}
	defer rc.Close()
	out, err := os.Create(dst)
	if err != nil {
		return 0, viaShadow, false, err
	}
	defer out.Close()
	var src io.Reader = rc
	if maxSize > 0 {
		src = io.LimitReader(rc, maxSize+1)
	}
	if _, ok := rc.(rawReader); ok {
		s.rawRead[dst] = true
	}
	n, err := io.Copy(out, src)
	truncated := false
	if maxSize > 0 && n > maxSize {
		truncated = true
		n = maxSize
		if terr := out.Truncate(maxSize); terr != nil {
			return n, viaShadow, truncated, terr
		}
	}
	return n, viaShadow, truncated, err
}

// destPath turns C:\Windows\x or /var/log/x into a relative path that keeps
// the original location visible.
func destPath(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	p = strings.TrimPrefix(p, "//?/")
	if len(p) >= 2 && p[1] == ':' {
		p = p[:1] + "/" + strings.TrimLeft(p[2:], "/")
	}
	parts := strings.Split(strings.TrimLeft(p, "/"), "/")
	for i, x := range parts {
		if x == ".." || x == "." || x == "" {
			parts[i] = "_"
		}
	}
	return filepath.Join(parts...)
}

func (s *Session) findTool(it *profile.Item) string {
	for _, cand := range it.Tool {
		matches, _ := filepath.Glob(filepath.Join(s.ToolsDir, filepath.FromSlash(cand)))
		sort.Strings(matches)
		for _, m := range matches {
			if fi, err := os.Stat(m); err == nil && fi.Mode().IsRegular() {
				return m
			}
		}
	}
	return ""
}

func (s *Session) doTool(ctx context.Context, it *profile.Item, dir string, a *model.Action) {
	if !s.Runner.Local() {
		a.Skipped, a.SkipReason = true, "bundled tools run only on the machine itself"
		return
	}
	bin := s.findTool(it)
	if bin == "" {
		a.Skipped, a.SkipReason = true, fmt.Sprintf("tool not found in %s (looked for %s)", s.ToolsDir, strings.Join(it.Tool, ", "))
		return
	}
	args, missing := s.expand(it.Args, dir, "")
	if len(missing) > 0 {
		a.Skipped, a.SkipReason = true, "missing value for "+strings.Join(missing, ", ")
		return
	}
	argv := append([]string{bin}, SplitArgs(args)...)
	a.Command = strings.Join(argv, " ")
	workdir := ""
	if it.InToolDir {
		workdir = filepath.Dir(bin)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(bin, 0o755)
	}
	logPath := filepath.Join(dir, it.ID+".console.txt")
	lf, err := os.Create(logPath)
	if err != nil {
		a.Error = err.Error()
		return
	}
	defer lf.Close()
	cctx, cancel := context.WithTimeout(ctx, timeout(it, 4*time.Hour))
	defer cancel()
	code, err := s.Runner.Run(cctx, quoteArgv(argv), "none", workdir, lf, lf)
	a.ExitCode = code
	if err != nil {
		a.Error = err.Error()
	}
}

func quoteArgv(argv []string) string {
	q := make([]string, len(argv))
	for i, a := range argv {
		if strings.ContainsAny(a, " \t\"") {
			q[i] = `"` + strings.ReplaceAll(a, `"`, "") + `"`
		} else {
			q[i] = a
		}
	}
	return strings.Join(q, " ")
}

// runPwshBatch runs all selected pwsh items in one PowerShell session so the
// operator signs in to the cloud tenant once.
func (s *Session) runPwshBatch(ctx context.Context, batch []batched) []model.Action {
	var sb strings.Builder
	sb.WriteString(s.PwshPreamble)
	sb.WriteString("\n")
	actions := make([]model.Action, len(batch))
	for i, b := range batch {
		actions[i] = model.Action{Category: b.sel.Key(), Item: b.it.ID, Name: b.it.Name, Type: "pwsh", Started: time.Now().UTC()}
		dir, err := s.itemDir(b.sel, b.it)
		if err != nil {
			actions[i].Error = err.Error()
			continue
		}
		body, missing := s.expand(b.it.Cmd, dir, "")
		if len(missing) > 0 {
			actions[i].Skipped, actions[i].SkipReason = true, "missing value for "+strings.Join(missing, ", ")
			continue
		}
		actions[i].Command = body
		fmt.Fprintf(&sb, "Write-Output '[ircollect] BEGIN %s'\ntry {\n%s\n} catch { Write-Output (\"[ircollect] ERROR %s: \" + $_) }\nWrite-Output '[ircollect] END %s'\n", b.it.ID, body, b.it.ID, b.it.ID)
	}
	logDir := filepath.Join(s.artDir, "_session")
	_ = os.MkdirAll(logDir, 0o700)
	_ = os.WriteFile(filepath.Join(logDir, "pwsh-script.ps1"), []byte(sb.String()), 0o600)
	transcript := filepath.Join(logDir, "pwsh-output.txt")
	tf, err := os.Create(transcript)
	if err != nil {
		for i := range actions {
			actions[i].Error = err.Error()
		}
		return actions
	}
	s.logf("   running %d PowerShell items in one session (sign-in prompts may appear)", len(batch))
	// Mirror output to the console so the operator sees device-code prompts.
	w := io.MultiWriter(tf, s.Console)
	shell := "pwsh"
	cctx, cancel := context.WithTimeout(ctx, 24*time.Hour)
	defer cancel()
	code, runErr := s.Runner.Run(cctx, sb.String(), shell, "", w, w)
	tf.Close()
	out, _ := os.ReadFile(transcript)
	for i := range actions {
		a := &actions[i]
		if a.Skipped || a.Error != "" {
			a.Ended = time.Now().UTC()
			continue
		}
		a.ExitCode = code
		id := batch[i].it.ID
		if m := regexp.MustCompile(`\[ircollect\] ERROR ` + regexp.QuoteMeta(id) + `: (.*)`).FindSubmatch(out); m != nil {
			a.Error = string(m[1])
		} else if !bytes.Contains(out, []byte("[ircollect] END "+id)) {
			a.Error = "did not finish"
			if runErr != nil {
				a.Error += ": " + runErr.Error()
			}
		}
		a.Ended = time.Now().UTC()
		if a.Error != "" {
			s.logf("   x %s: %s", a.Name, a.Error)
		} else {
			s.logf("   + %s", a.Name)
		}
	}
	return actions
}

func (s *Session) finish() (*Result, error) {
	s.c2Sweep()
	if s.Since != nil {
		s.Notes = append(s.Notes, fmt.Sprintf("incremental collection since %s: %d unchanged log files skipped", s.Since.UTC().Format(time.RFC3339), s.sinceSkipped))
	}
	ended := time.Now().UTC()
	var arts []model.Artifact
	err := filepath.WalkDir(s.artDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(s.pkgDir, p)
		rel = filepath.ToSlash(rel)
		sum, size, err := hashFile(p)
		if err != nil {
			s.logf("hash %s: %v", rel, err)
			return nil
		}
		art := model.Artifact{Path: rel, SourceID: s.Source.SourceID, Size: size, SHA256: sum}
		parts := strings.Split(rel, "/") // artifacts/<profile>/<category>/<item>/...
		if len(parts) >= 4 {
			art.Category = parts[1] + "/" + parts[2]
			art.Item = parts[3]
		} else if len(parts) == 3 { // artifacts/_scan/findings.jsonl, artifacts/_userfiles/...
			art.Category = parts[1]
			art.Item = strings.TrimSuffix(parts[2], filepath.Ext(parts[2]))
		}
		if ci, ok := s.copied[rel]; ok {
			art.OrigPath, art.OrigModTime, art.OrigSize, art.ViaShadow, art.Truncated = ci.orig, ci.mtime, ci.size, ci.viaShadow, ci.truncated
			art.Encoding, art.OrigSHA256, art.Reason, art.ViaRawNTFS = ci.encoding, ci.origSHA256, ci.reason, ci.rawNTFS
		}
		arts = append(arts, art)
		return nil
	})
	if err != nil {
		return nil, err
	}
	failed := 0
	for _, a := range s.actions {
		if a.Error != "" {
			failed++
		}
	}
	var profiles, cats []string
	seenP := map[string]bool{}
	for _, sel := range s.Selected {
		if !seenP[sel.Profile.ID] {
			seenP[sel.Profile.ID] = true
			profiles = append(profiles, sel.Profile.ID)
		}
		cats = append(cats, sel.Key())
	}
	tz, _ := time.Now().Zone()
	m := &model.Manifest{
		Schema: model.ManifestSchema, ToolVersion: model.Version, ToolSHA256: selfHash(),
		Case: s.Case, Operator: s.Operator, Mode: s.Mode, Package: s.pkgName,
		Source: s.Source, Profiles: profiles, Categories: cats,
		Started: s.started, Ended: ended, CollectorTZ: tz,
		Actions: s.actions, Artifacts: arts, Notes: s.Notes, Clock: s.Clock,
	}
	if s.findings != (model.FindingSummary{}) {
		fs := s.findings
		m.Findings = &fs
	}
	s.logf("collection finished: %d artifacts, %d steps failed", len(arts), failed)
	s.logMu.Lock()
	s.logF.Close()
	s.logF = nil
	s.logMu.Unlock()
	if err := writeJSON(filepath.Join(s.pkgDir, "manifest.json"), m); err != nil {
		return nil, err
	}
	zipPath := filepath.Join(s.OutRoot, s.pkgName+".zip")
	if err := zipDir(s.pkgDir, s.pkgName, zipPath); err != nil {
		return nil, fmt.Errorf("packaging: %w", err)
	}
	sum, size, err := hashFile(zipPath)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(zipPath+".sha256", []byte(sum+"  "+filepath.Base(zipPath)+"\n"), 0o600); err != nil {
		return nil, err
	}
	manPath := filepath.Join(s.OutRoot, s.pkgName+".manifest.json")
	if err := writeJSON(manPath, m); err != nil {
		return nil, err
	}
	if !s.Keep {
		os.RemoveAll(s.pkgDir)
	}
	res := &Result{ZipPath: zipPath, SHA256: sum, Size: size, ManifestPath: manPath, Manifest: m, Failed: failed, PlainSHA256: sum}
	if len(s.EncryptTo) > 0 {
		if err := s.sealResult(res); err != nil {
			return nil, fmt.Errorf("encrypting the package: %w", err)
		}
	}
	return res, nil
}

// sealResult encrypts the package to the lab's public keys and removes the
// plaintext zip and manifest (unless Keep). Only the ciphertext, its hash and
// a minimal sidecar (case, source, hashes) remain.
func (s *Session) sealResult(res *Result) error {
	recips, err := seal.ParseRecipients(s.EncryptTo)
	if err != nil {
		return err
	}
	sealed := res.ZipPath + seal.Suffix
	csum, err := seal.SealFile(res.ZipPath, sealed, recips)
	if err != nil {
		return err
	}
	fi, _ := os.Stat(sealed)
	meta := seal.Meta{Package: filepath.Base(sealed), Case: s.Case, SourceID: s.Source.SourceID, Hostname: s.Source.Hostname,
		Platform: s.Source.Platform, Created: time.Now().UTC(), PlainSHA256: res.SHA256, CipherSHA256: csum, Recipients: s.EncryptTo}
	if err := seal.WriteMeta(sealed, meta); err != nil {
		return err
	}
	os.WriteFile(sealed+".sha256", []byte(csum+"  "+filepath.Base(sealed)+"\n"), 0o600)
	if !s.Keep {
		os.Remove(res.ZipPath)
		os.Remove(res.ZipPath + ".sha256")
		os.Remove(res.ManifestPath)
		res.ManifestPath = ""
	}
	s.logf("package encrypted to %d lab key(s): %s", len(recips), filepath.Base(sealed))
	res.ZipPath, res.SHA256, res.Size, res.Sealed = sealed, csum, fi.Size(), true
	return nil
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// HashFile returns the SHA-256 and size of a file.
func HashFile(p string) (string, int64, error) { return hashFile(p) }

func hashFile(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

func selfHash() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	sum, _, _ := hashFile(exe)
	return sum
}

func removeIfEmpty(dir string) {
	for d := dir; ; d = filepath.Dir(d) {
		entries, err := os.ReadDir(d)
		if err != nil || len(entries) > 0 || filepath.Base(d) == "artifacts" {
			return
		}
		os.Remove(d)
	}
}

var storeExt = map[string]bool{".zip": true, ".gz": true, ".tgz": true, ".7z": true, ".bz2": true, ".xz": true, ".jpg": true, ".png": true, ".lime": false}

// zipDir writes every file under dir into zipPath with prefix as the top folder.
func zipDir(dir, prefix, zipPath string) error {
	zf, err := os.Create(zipPath)
	if err != nil {
		return err
	}
	zw := zip.NewWriter(zf)
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		hdr, err := zip.FileInfoHeader(info)
		if err != nil {
			return err
		}
		hdr.Name = prefix + "/" + filepath.ToSlash(rel)
		hdr.Method = zip.Deflate
		if storeExt[strings.ToLower(filepath.Ext(p))] || info.Size() > 1<<30 {
			hdr.Method = zip.Store
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		_, err = io.Copy(w, f)
		f.Close()
		return err
	})
	if cerr := zw.Close(); err == nil {
		err = cerr
	}
	if cerr := zf.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(zipPath)
	}
	return err
}

type limitedBuffer struct {
	b   *bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.max - l.b.Len(); room > 0 {
		if len(p) > room {
			l.b.Write(p[:room])
		} else {
			l.b.Write(p)
		}
	}
	return len(p), nil
}
