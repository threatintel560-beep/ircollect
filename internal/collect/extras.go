package collect

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ircollect/internal/model"
	"ircollect/internal/profile"
	"ircollect/internal/scan"
	"ircollect/internal/userfiles"
)

// ChosenFile is a single file the operator picked for the package.
type ChosenFile struct {
	Path   string `json:"path"`
	Group  string `json:"group"`  // user-files | scan-hits
	Reason string `json:"reason"` // shown in the manifest
}

// NeutralKey is XORed over possibly-malicious files so that antivirus on the
// collector, the case server or the lab does not quarantine the package.
// The manifest records both hashes; 'ircollect decode' restores the original.
var NeutralKey = []byte("ircollect-neutralised")

// NeutralSuffix is appended to neutralised files so they cannot be opened by
// double-clicking.
const NeutralSuffix = ".ircq"

// XORStream applies the neutralising key; it is its own inverse.
type XORStream struct {
	R   io.Reader
	off int
}

func (x *XORStream) Read(p []byte) (int, error) {
	n, err := x.R.Read(p)
	for i := 0; i < n; i++ {
		p[i] ^= NeutralKey[(x.off+i)%len(NeutralKey)]
	}
	x.off += n
	return n, err
}

// storeNeutralised copies src to dst+NeutralSuffix through the XOR stream and
// records it in the manifest bookkeeping.
func (s *Session) storeNeutralised(ctx context.Context, src, dst, reason string, maxSize int64) error {
	rc, viaShadow, err := s.Runner.Open(ctx, src)
	if err != nil {
		return err
	}
	defer rc.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	out, err := os.Create(dst + NeutralSuffix)
	if err != nil {
		return err
	}
	h := sha256.New()
	var r io.Reader = io.TeeReader(rc, h)
	if maxSize > 0 {
		r = io.LimitReader(r, maxSize)
	}
	n, err := io.Copy(out, &XORStream{R: r})
	cerr := out.Close()
	if err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(dst + NeutralSuffix)
		return err
	}
	var mt *time.Time
	if fi, err := os.Stat(src); err == nil {
		t := fi.ModTime().UTC()
		mt = &t
		_ = os.Chtimes(dst+NeutralSuffix, t, t)
	}
	rel, _ := filepath.Rel(s.pkgDir, dst+NeutralSuffix)
	s.copied[filepath.ToSlash(rel)] = copyInfo{orig: src, mtime: mt, size: n, viaShadow: viaShadow,
		encoding: "xor:" + string(NeutralKey), origSHA256: hex.EncodeToString(h.Sum(nil)), reason: reason,
		truncated: maxSize > 0 && n >= maxSize}
	return nil
}

func (s *Session) copyChosen(ctx context.Context) []model.Action {
	groups := map[string][]ChosenFile{}
	var order []string
	for _, f := range s.ExtraFiles {
		g := f.Group
		if g == "" {
			g = "selected"
		}
		if _, ok := groups[g]; !ok {
			order = append(order, g)
		}
		groups[g] = append(groups[g], f)
	}
	var actions []model.Action
	for _, g := range order {
		a := model.Action{Category: "_selected/" + g, Item: g, Name: "Operator-selected files: " + g, Type: "files", Started: time.Now().UTC()}
		base := filepath.Join(s.artDir, "_selected", Safe(g), "files")
		var errs []string
		ok := 0
		for _, f := range groups[g] {
			if ctx.Err() != nil {
				break
			}
			if err := s.storeNeutralised(ctx, f.Path, filepath.Join(base, destPath(f.Path)), f.Reason, 0); err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", f.Path, err))
				continue
			}
			ok++
		}
		a.Command = fmt.Sprintf("%d files chosen by the operator", len(groups[g]))
		if len(errs) > 0 {
			a.Error = fmt.Sprintf("copied %d of %d; %s", ok, len(groups[g]), strings.Join(errs, "; "))
			s.logf("   x %s: %s", a.Name, a.Error)
		} else {
			s.logf("   + %s: %d files (stored neutralised)", a.Name, ok)
		}
		a.Ended = time.Now().UTC()
		actions = append(actions, a)
	}
	return actions
}

func (s *Session) roots(it *profile.Item, defaults []string, dir string) []string {
	if len(it.Paths) == 0 {
		return defaults
	}
	var out []string
	for _, p := range it.Paths {
		e, missing := s.expand(p, dir, "")
		if len(missing) == 0 {
			out = append(out, ExpandEnv(e))
		}
	}
	return out
}

func (s *Session) excludes() []string {
	ex := append([]string{}, s.Exclude...)
	if abs, err := filepath.Abs(s.OutRoot); err == nil {
		ex = append(ex, abs)
	}
	return ex
}

func (s *Session) doUserFiles(ctx context.Context, it *profile.Item, dir string, a *model.Action) {
	maxMB := it.MaxSizeMB
	if maxMB <= 0 {
		maxMB = 50
	}
	days := s.Days
	if days <= 0 || days > 90 {
		days = 30
	}
	roots := s.roots(it, userfiles.DefaultRoots(), dir)
	a.Command = "inventory of " + strings.Join(roots, ", ")
	entries, err := userfiles.Inventory(ctx, userfiles.Options{Roots: roots, Days: days, MaxSizeMB: maxMB, Exclude: s.excludes(), UseMFT: s.Source.IsAdmin,
		Progress: func(m string) { s.logf("     %s", m) }})
	if err != nil && len(entries) == 0 {
		a.Error = err.Error()
		return
	}
	if err := writeInventory(dir, entries); err != nil {
		a.Error = err.Error()
		return
	}
	var errs []string
	copied := 0
	for _, e := range entries {
		if !e.Suggest || e.Ext == "app" {
			continue
		}
		reason := fmt.Sprintf("risky type .%s, modified within %d days", e.Ext, days)
		if e.Origin.URL != "" {
			reason += ", downloaded from " + e.Origin.URL
		}
		if err := s.storeNeutralised(ctx, e.Path, filepath.Join(dir, "files", destPath(e.Path)), reason, maxMB<<20); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", e.Path, err))
			continue
		}
		copied++
	}
	s.logf("     %d files listed, %d risky recent files copied (neutralised)", len(entries), copied)
	if len(errs) > 0 {
		a.Error = strings.Join(errs, "; ")
	}
}

func writeInventory(dir string, entries []userfiles.Entry) error {
	jf, err := os.Create(filepath.Join(dir, "inventory.jsonl"))
	if err != nil {
		return err
	}
	enc := json.NewEncoder(jf)
	for _, e := range entries {
		enc.Encode(e)
	}
	jf.Close()
	cf, err := os.Create(filepath.Join(dir, "inventory.csv"))
	if err != nil {
		return err
	}
	w := csv.NewWriter(cf)
	w.Write([]string{"path", "size", "modified_utc", "ext", "risky", "recent", "suggested", "sha256", "origin_url", "referrer", "zone", "download_agent"})
	for _, e := range entries {
		w.Write([]string{e.Path, fmt.Sprint(e.Size), e.ModTime.Format(time.RFC3339), e.Ext, fmt.Sprint(e.Risky), fmt.Sprint(e.Recent),
			fmt.Sprint(e.Suggest), e.SHA256, e.Origin.URL, e.Origin.Referrer, e.Origin.Zone, e.Origin.Agent})
	}
	w.Flush()
	return cf.Close()
}

func (s *Session) doScan(ctx context.Context, it *profile.Item, dir string, a *model.Action) {
	if s.YaraBin == "" && s.IOCs == nil {
		a.Skipped, a.SkipReason = true, "no YARA engine or IOC files found in the kit (rules/ and tools/yara-x/)"
		return
	}
	roots := s.roots(it, scan.DefaultRoots(), dir)
	maxMB := it.MaxSizeMB
	a.Command = "threat scan of " + strings.Join(roots, ", ")
	res, err := scan.Run(ctx, scan.Options{Roots: roots, Exclude: s.excludes(), MaxSizeMB: maxMB, YaraBin: s.YaraBin,
		YaraRules: s.YaraRules, IOCs: s.IOCs, Progress: func(m string) { s.logf("     %s", m) }})
	if res == nil {
		a.Error = fmt.Sprint(err)
		return
	}
	if err := writeFindings(filepath.Join(dir, "findings.jsonl"), res.Findings); err != nil {
		a.Error = err.Error()
		return
	}
	b, _ := json.MarshalIndent(struct {
		*scan.Result
		Findings int `json:"findings"`
	}{res, len(res.Findings)}, "", "  ")
	os.WriteFile(filepath.Join(dir, "scan-summary.json"), b, 0o600)
	s.countFindings(res.Findings)
	min := it.MinScore
	if min <= 0 {
		min = 60
	}
	seen := map[string]bool{}
	copied := 0
	for _, f := range res.Findings {
		if f.Score < min || seen[f.Path] {
			continue
		}
		seen[f.Path] = true
		if err := s.storeNeutralised(ctx, f.Path, filepath.Join(dir, "files", destPath(f.Path)), f.Type+": "+f.Rule, 0); err == nil {
			copied++
		}
	}
	s.logf("     %d findings, %d matching files copied (neutralised)", len(res.Findings), copied)
	if err != nil {
		a.Error = err.Error()
	} else if res.YaraError != "" {
		a.Error = "YARA: " + res.YaraError
	}
}

func writeFindings(path string, fs []scan.Finding) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	for _, x := range fs {
		enc.Encode(x)
	}
	return f.Close()
}

func (s *Session) countFindings(fs []scan.Finding) {
	for _, f := range fs {
		switch f.Level() {
		case "alert":
			s.findings.Alerts++
		case "warning":
			s.findings.Warnings++
		default:
			s.findings.Notices++
		}
	}
}

func (s *Session) savePreScan() {
	dir := filepath.Join(s.artDir, "_scan")
	os.MkdirAll(dir, 0o700)
	if err := writeFindings(filepath.Join(dir, "findings.jsonl"), s.PreScan.Findings); err != nil {
		s.logf("saving scan findings: %v", err)
	}
	b, _ := json.MarshalIndent(s.PreScan, "", "  ")
	os.WriteFile(filepath.Join(dir, "scan-result.json"), b, 0o600)
	s.countFindings(s.PreScan.Findings)
}

// c2Sweep searches every collected artifact for known C2 domains and IPs:
// connection tables, DNS caches, browser history, logs.
func (s *Session) c2Sweep() {
	if s.IOCs == nil || len(s.IOCs.C2) == 0 {
		return
	}
	type hitRec struct {
		Artifact string `json:"artifact"`
		scan.C2Hit
	}
	var all []hitRec
	_ = filepath.WalkDir(s.artDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasSuffix(p, NeutralSuffix) {
			return nil
		}
		rel, _ := filepath.Rel(s.pkgDir, p)
		if strings.HasPrefix(filepath.ToSlash(rel), "artifacts/_scan/") {
			return nil
		}
		hits, _ := s.IOCs.SearchC2(p, 256<<20)
		for _, h := range hits {
			all = append(all, hitRec{filepath.ToSlash(rel), h})
		}
		return nil
	})
	s.findings.C2Hits = len(all)
	if len(all) == 0 {
		s.logf("C2 sweep: no known C2 indicators in the collected evidence")
		return
	}
	dir := filepath.Join(s.artDir, "_scan")
	os.MkdirAll(dir, 0o700)
	f, err := os.Create(filepath.Join(dir, "c2-hits.jsonl"))
	if err != nil {
		return
	}
	w := bufio.NewWriter(f)
	enc := json.NewEncoder(w)
	for _, h := range all {
		enc.Encode(h)
	}
	w.Flush()
	f.Close()
	s.logf("C2 sweep: %d known C2 indicators found in collected evidence (see artifacts/_scan/c2-hits.jsonl)", len(all))
}

// Decode restores a neutralised file.
func Decode(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, &XORStream{R: in}); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
