// Package mulderprep turns verified ircollect evidence (packages and
// acquisitions) into an evidence folder for Mulder, the autonomous
// investigation agent, without losing the chain of custody:
//
//   - every exported file is listed in ircollect-index.json with its source ID,
//     package, original path and hashes, so a Mulder finding can be traced
//     back to the manifest that was verified on arrival;
//   - files are laid out the way Mulder's catalog expects (one folder per
//     system; evtx, disk images, memory dumps and pcaps where it looks for them);
//   - MULDER.md, the investigator briefing Mulder reads, is generated from the
//     fingerprints, scan findings and C2 hits.
package mulderprep

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"ircollect/internal/acquire"
	"ircollect/internal/collect"
	"ircollect/internal/model"
	"ircollect/internal/transport"
)

// Options controls an export.
type Options struct {
	Inputs    []string // store folders, package zips, acquisition folders, or folders containing them
	Out       string
	Decode    bool   // restore neutralised files into quarantine/ (lab only)
	Copy      bool   // copy large acquisitions instead of hard-linking them
	Force     bool   // export even if verification finds problems
	Briefing  string // operator-written background, prepended to MULDER.md
	Questions string // investigation questions, one per line
	Progress  func(string)
}

// Index is written to <out>/ircollect-index.json.
type Index struct {
	Schema    string         `json:"schema"`
	Created   time.Time      `json:"created"`
	Tool      string         `json:"tool_version"`
	Integrity []string       `json:"integrity_problems,omitempty"`
	Sources   []*SourceEntry `json:"sources"`
	Files     []FileEntry    `json:"files"`
}

// SourceEntry describes one machine, device or tenant.
type SourceEntry struct {
	SourceID     string                `json:"source_id"`
	Folder       string                `json:"folder"`
	Fingerprint  *model.Fingerprint    `json:"fingerprint"`
	Cases        []string              `json:"cases"`
	Packages     []PackageRef          `json:"packages,omitempty"`
	Acquisitions []AcqRef              `json:"acquisitions,omitempty"`
	Findings     *model.FindingSummary `json:"findings,omitempty"`
	Clock        []model.ClockCheck    `json:"clock,omitempty"`
	// ClockOffsetSeconds: add to this source's own timestamps to get
	// reference time. ClockBasis explains how it was derived.
	ClockOffsetSeconds float64 `json:"clock_offset_seconds"`
	ClockBasis         string  `json:"clock_basis,omitempty"`
}

// PackageRef is a verified package.
type PackageRef struct {
	Name      string    `json:"name"`
	SHA256    string    `json:"sha256"`
	Mode      string    `json:"mode"`
	Collected time.Time `json:"collected"`
	Operator  string    `json:"operator"`
}

// AcqRef is a verified acquisition.
type AcqRef struct {
	Folder   string `json:"folder"`
	Type     string `json:"type"`
	Target   string `json:"target"`
	SHA256   string `json:"sha256"`
	Complete bool   `json:"complete"`
}

// FileEntry maps an exported file back to the evidence it came from.
type FileEntry struct {
	Path       string `json:"path"` // relative to the evidence folder
	SourceID   string `json:"source_id"`
	Kind       string `json:"kind"` // evtx hive text browser quarantine file meta disk memory pcap
	Package    string `json:"package,omitempty"`
	Artifact   string `json:"artifact,omitempty"`
	Category   string `json:"category,omitempty"`
	Item       string `json:"item,omitempty"`
	SHA256     string `json:"sha256"`
	OrigPath   string `json:"orig_path,omitempty"`
	OrigSHA256 string `json:"orig_sha256,omitempty"`
}

const IndexSchema = "ircollect/mulder-index/v1"

type exporter struct {
	o       Options
	idx     Index
	sources map[string]*SourceEntry
	used    map[string]bool
	facts   map[string][]string // source -> notable facts for the briefing
}

// Run performs the export and returns the index.
func Run(o Options) (*Index, error) {
	if o.Progress == nil {
		o.Progress = func(string) {}
	}
	if entries, err := os.ReadDir(o.Out); err == nil && len(entries) > 0 {
		return nil, fmt.Errorf("%s is not empty: choose a new folder", o.Out)
	}
	if err := os.MkdirAll(o.Out, 0o700); err != nil {
		return nil, err
	}
	e := &exporter{o: o, sources: map[string]*SourceEntry{}, used: map[string]bool{}, facts: map[string][]string{}}
	e.idx = Index{Schema: IndexSchema, Created: time.Now().UTC(), Tool: model.Version}
	pkgs, acqs, err := discover(o.Inputs)
	if err != nil {
		return nil, err
	}
	if len(pkgs) == 0 && len(acqs) == 0 {
		return nil, errors.New("no ircollect packages or acquisitions found in the inputs")
	}
	o.Progress(fmt.Sprintf("found %d package(s) and %d acquisition(s); verifying ...", len(pkgs), len(acqs)))
	var r transport.VerifyReport
	for _, p := range pkgs {
		transport.VerifyPackage(p, "", &r)
	}
	e.idx.Integrity = append(e.idx.Integrity, r.Problems...)
	for _, a := range acqs {
		if _, probs, err := acquire.Verify(a); err != nil {
			e.idx.Integrity = append(e.idx.Integrity, a+": "+err.Error())
		} else {
			for _, p := range probs {
				e.idx.Integrity = append(e.idx.Integrity, filepath.Base(a)+": "+p)
			}
		}
	}
	if len(e.idx.Integrity) > 0 && !o.Force {
		return nil, fmt.Errorf("verification found %d problem(s), first: %s (use --force to export anyway; problems are then listed in MULDER.md)", len(e.idx.Integrity), e.idx.Integrity[0])
	}
	for _, p := range pkgs {
		if err := e.exportPackage(p); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(p), err)
		}
	}
	for _, a := range acqs {
		if err := e.exportAcquisition(a); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(a), err)
		}
	}
	corrections := map[string]any{}
	for _, s := range e.sources {
		s.ClockOffsetSeconds, s.ClockBasis = EffectiveOffset(s.Clock)
		e.idx.Sources = append(e.idx.Sources, s)
		corrections[s.SourceID] = map[string]any{"folder": s.Folder, "offset_seconds": s.ClockOffsetSeconds, "basis": s.ClockBasis}
	}
	cb, _ := json.MarshalIndent(corrections, "", "  ")
	os.WriteFile(filepath.Join(o.Out, "clock-corrections.json"), cb, 0o600)
	sort.Slice(e.idx.Sources, func(i, j int) bool { return e.idx.Sources[i].Folder < e.idx.Sources[j].Folder })
	b, _ := json.MarshalIndent(e.idx, "", "  ")
	if err := os.WriteFile(filepath.Join(o.Out, "ircollect-index.json"), b, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(o.Out, "MULDER.md"), []byte(e.briefing()), 0o600); err != nil {
		return nil, err
	}
	o.Progress(fmt.Sprintf("exported %d files for %d source(s)", len(e.idx.Files), len(e.idx.Sources)))
	return &e.idx, nil
}

// discover expands inputs into package zips and acquisition folders.
func discover(inputs []string) (pkgs, acqs []string, err error) {
	seen := map[string]bool{}
	add := func(list *[]string, p string) {
		if abs, err := filepath.Abs(p); err == nil && !seen[abs] {
			seen[abs] = true
			*list = append(*list, abs)
		}
	}
	for _, in := range inputs {
		fi, err := os.Stat(in)
		if err != nil {
			return nil, nil, err
		}
		if !fi.IsDir() {
			if strings.HasSuffix(in, ".zip") {
				add(&pkgs, in)
			}
			continue
		}
		filepath.WalkDir(in, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() && acquire.IsAcquisitionDir(p) {
				add(&acqs, p)
				return filepath.SkipDir
			}
			if !d.IsDir() && strings.HasSuffix(p, ".zip") && hasManifest(p) {
				add(&pkgs, p)
			}
			return nil
		})
	}
	sort.Strings(pkgs)
	sort.Strings(acqs)
	return pkgs, acqs, nil
}

func hasManifest(zipPath string) bool {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return false
	}
	defer zr.Close()
	for _, f := range zr.File {
		if parts := strings.Split(f.Name, "/"); len(parts) == 2 && parts[1] == "manifest.json" {
			return true
		}
	}
	return false
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func clean(s string) string {
	s = strings.Trim(unsafeName.ReplaceAllString(s, "-"), "-")
	if s == "" {
		return "unknown"
	}
	return s
}

func (e *exporter) source(fp *model.Fingerprint, caseID string) *SourceEntry {
	s := e.sources[fp.SourceID]
	if s == nil {
		s = &SourceEntry{SourceID: fp.SourceID, Folder: clean(fp.Hostname) + "__" + fp.SourceID, Fingerprint: fp}
		e.sources[fp.SourceID] = s
	}
	found := false
	for _, c := range s.Cases {
		found = found || c == caseID
	}
	if !found {
		s.Cases = append(s.Cases, caseID)
	}
	return s
}

// place returns a free relative path, adding a numeric suffix on collisions.
func (e *exporter) place(rel string) string {
	rel = filepath.ToSlash(rel)
	if !e.used[rel] {
		e.used[rel] = true
		return rel
	}
	ext := filepath.Ext(rel)
	base := strings.TrimSuffix(rel, ext)
	for i := 2; ; i++ {
		c := fmt.Sprintf("%s_%d%s", base, i, ext)
		if !e.used[c] {
			e.used[c] = true
			return c
		}
	}
}

var textExt = map[string]bool{".txt": true, ".log": true, ".csv": true, ".tsv": true, ".json": true, ".jsonl": true, ".xml": true, ".psv": true, ".ps1": true, ".conf": true, ".cfg": true}

var hiveNames = map[string]bool{"system": true, "software": true, "sam": true, "security": true, "default": true}

// route decides where an artifact goes inside the source folder.
func route(a model.Artifact) (rel, kind string) {
	p := strings.TrimPrefix(a.Path, "artifacts/")
	base := filepath.Base(p)
	lower := strings.ToLower(base)
	ext := strings.ToLower(filepath.Ext(base))
	inFiles := strings.Contains(p, "/files/")
	tail := p
	if i := strings.Index(p, "/files/"); i >= 0 {
		tail = p[i+len("/files/"):]
	}
	switch {
	case strings.HasSuffix(lower, collect.NeutralSuffix):
		return "quarantine/" + strings.TrimSuffix(tail, collect.NeutralSuffix), "quarantine"
	case ext == ".evtx":
		return "evtx/" + base, "evtx"
	case strings.HasPrefix(p, "windows/registry/system_hives/") && hiveNames[lower]:
		return "registry/" + strings.ToUpper(base), "hive"
	case lower == "ntuser.dat" || lower == "usrclass.dat" || strings.HasPrefix(lower, "ntuser.dat.log") || strings.HasPrefix(lower, "usrclass.dat.log"):
		if user := userFromPath(a.OrigPath); user != "" {
			return "registry/users/" + clean(user) + "/" + base, "hive"
		}
		return "registry/users/unknown/" + base, "hive"
	case strings.HasPrefix(lower, "amcache.hve"):
		return "registry/" + base, "hive"
	case lower == "history" || lower == "history.db" || lower == "places.sqlite":
		name := base
		if lower == "history" {
			name = "History.sqlite" // Mulder's catalog recognises SQLite by extension
		}
		return "browser/" + clean(userFromPath(a.OrigPath)) + "/" + browserOf(a.OrigPath) + "/" + name, "browser"
	case strings.HasPrefix(p, "_scan/") || strings.HasPrefix(p, "_userfiles/"):
		return "ircollect/" + p, "meta"
	case inFiles:
		return "fs/" + tail, "file"
	default:
		// command output and other generated files: output/<profile>/<category>/<item>/<file>
		if textExt[ext] {
			return "output/" + p, "text"
		}
		return "output/" + p, "file"
	}
}

var userRe = regexp.MustCompile(`(?i)(?:[\\/]Users[\\/]|[\\/]home[\\/])([^\\/]+)`)

func userFromPath(p string) string {
	if m := userRe.FindStringSubmatch(p); m != nil {
		return m[1]
	}
	if strings.HasPrefix(p, "/root/") {
		return "root"
	}
	return ""
}

func browserOf(p string) string {
	l := strings.ToLower(p)
	for _, b := range []string{"edge", "brave", "chromium", "chrome", "firefox", "safari"} {
		if strings.Contains(l, b) {
			return b
		}
	}
	return "browser"
}

func (e *exporter) exportPackage(zipPath string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()
	byName := map[string]*zip.File{}
	var top string
	for _, f := range zr.File {
		parts := strings.SplitN(f.Name, "/", 2)
		if len(parts) == 2 {
			top = parts[0]
			byName[parts[1]] = f
		}
	}
	var m model.Manifest
	mf, ok := byName["manifest.json"]
	if !ok {
		return errors.New("no manifest")
	}
	rc, _ := mf.Open()
	err = json.NewDecoder(rc).Decode(&m)
	rc.Close()
	if err != nil || m.Source == nil {
		return fmt.Errorf("manifest unreadable: %v", err)
	}
	src := e.source(m.Source, m.Case)
	src.Clock = append(src.Clock, m.Clock...)
	pkgSum, _, _ := collect.HashFile(zipPath)
	src.Packages = append(src.Packages, PackageRef{Name: filepath.Base(zipPath), SHA256: pkgSum, Mode: m.Mode, Collected: m.Started, Operator: m.Operator})
	if m.Findings != nil {
		if src.Findings == nil {
			src.Findings = &model.FindingSummary{}
		}
		src.Findings.Alerts += m.Findings.Alerts
		src.Findings.Warnings += m.Findings.Warnings
		src.Findings.Notices += m.Findings.Notices
		src.Findings.C2Hits += m.Findings.C2Hits
	}
	e.o.Progress("exporting " + filepath.Base(zipPath))
	// Package metadata
	for _, meta := range []string{"manifest.json", "fingerprint.json", "collection.log"} {
		if f := byName[meta]; f != nil {
			rel := e.place(src.Folder + "/ircollect/packages/" + top + "/" + meta)
			sum, err := e.writeEntry(f, rel, false)
			if err != nil {
				return err
			}
			e.idx.Files = append(e.idx.Files, FileEntry{Path: rel, SourceID: src.SourceID, Kind: "meta", Package: top, SHA256: sum})
		}
	}
	for _, a := range m.Artifacts {
		f := byName[a.Path]
		if f == nil {
			continue
		}
		r, kind := route(a)
		decode := false
		if kind == "quarantine" {
			if e.o.Decode {
				decode = true
			} else {
				r = "quarantine-encoded/" + strings.TrimPrefix(r, "quarantine/") + collect.NeutralSuffix
			}
		}
		rel := e.place(src.Folder + "/" + r)
		sum, err := e.writeEntry(f, rel, decode)
		if err != nil {
			return fmt.Errorf("%s: %w", a.Path, err)
		}
		fe := FileEntry{Path: rel, SourceID: src.SourceID, Kind: kind, Package: top, Artifact: a.Path, Category: a.Category,
			Item: a.Item, SHA256: sum, OrigPath: a.OrigPath, OrigSHA256: a.OrigSHA256}
		if decode && a.OrigSHA256 != "" && sum != a.OrigSHA256 {
			return fmt.Errorf("decoded %s hashes to %s, manifest says %s", a.Path, sum, a.OrigSHA256)
		}
		e.idx.Files = append(e.idx.Files, fe)
	}
	e.collectFacts(src, byName)
	return nil
}

// writeEntry extracts one zip entry (optionally removing the neutralising
// encoding) and returns the SHA-256 of what was written.
func (e *exporter) writeEntry(f *zip.File, rel string, decode bool) (string, error) {
	dst := filepath.Join(e.o.Out, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return "", err
	}
	rc, err := f.Open()
	if err != nil {
		return "", err
	}
	defer rc.Close()
	var r io.Reader = rc
	if decode {
		r = &collect.XORStream{R: rc}
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o400)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, h), r)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if !f.Modified.IsZero() {
		os.Chtimes(dst, f.Modified, f.Modified)
	}
	return hex.EncodeToString(h.Sum(nil)), err
}

func (e *exporter) exportAcquisition(dir string) error {
	b, err := os.ReadFile(filepath.Join(dir, "acquisition.json"))
	if err != nil {
		return err
	}
	var rec model.Acquisition
	if err := json.Unmarshal(b, &rec); err != nil || rec.Source == nil {
		return fmt.Errorf("acquisition.json unreadable: %v", err)
	}
	src := e.source(rec.Source, rec.Case)
	src.Clock = append(src.Clock, rec.Clock...)
	e.o.Progress("adding acquisition " + filepath.Base(dir))
	metaRel := e.place(src.Folder + "/ircollect/acquisitions/" + filepath.Base(dir) + "/acquisition.json")
	if err := e.copyFile(filepath.Join(dir, "acquisition.json"), metaRel, true); err != nil {
		return err
	}
	for _, it := range rec.Items {
		src.Acquisitions = append(src.Acquisitions, AcqRef{Folder: filepath.Base(dir), Type: it.Type, Target: it.Target, SHA256: it.SHA256, Complete: it.Complete})
		for _, f := range it.Files {
			var rel string
			switch it.Type {
			case "disk":
				rel = "disk/" + f.Name
			case "memory":
				name := f.Name
				if strings.HasSuffix(name, ".lime") {
					name = strings.TrimSuffix(name, ".lime") + ".mem" // Volatility reads LiME by header; Mulder catalogs .mem
				}
				if strings.HasSuffix(name, ".txt") {
					rel = "ircollect/acquisitions/" + filepath.Base(dir) + "/" + name
				} else {
					rel = "memory/" + clean(rec.Source.Hostname) + "-" + name
				}
			case "pcap":
				if strings.HasSuffix(f.Name, ".txt") {
					rel = "ircollect/acquisitions/" + filepath.Base(dir) + "/" + f.Name
				} else {
					rel = "network/" + clean(rec.Source.Hostname) + "-" + f.Name
				}
			default:
				rel = "acquisitions/" + f.Name
			}
			rel = e.place(src.Folder + "/" + rel)
			if err := e.copyFile(filepath.Join(dir, f.Name), rel, e.o.Copy); err != nil {
				return err
			}
			e.idx.Files = append(e.idx.Files, FileEntry{Path: rel, SourceID: src.SourceID, Kind: it.Type, Artifact: filepath.Base(dir) + "/" + f.Name,
				SHA256: f.SHA256, OrigPath: it.Target})
		}
	}
	return nil
}

// copyFile hard-links (fast, no extra space for 500 GB images) or copies.
func (e *exporter) copyFile(src, rel string, forceCopy bool) error {
	dst := filepath.Join(e.o.Out, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	if !forceCopy {
		if err := os.Link(src, dst); err == nil {
			return nil
		}
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o400)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}

// EffectiveOffset turns a source's clock checks into one correction (seconds
// to add to the source's timestamps). An NTP check is preferred, then an
// operator-entered trusted time, then the case server's clock. For devices
// collected over SSH, the device-vs-collector offset is added to the
// collector's own correction.
func EffectiveOffset(checks []model.ClockCheck) (float64, string) {
	pick := func(method string) *model.ClockCheck {
		for i := len(checks) - 1; i >= 0; i-- {
			if checks[i].Method == method {
				return &checks[i]
			}
		}
		return nil
	}
	var ref *model.ClockCheck
	for _, m := range []string{"ntp", "manual", "case-server"} {
		if ref = pick(m); ref != nil {
			break
		}
	}
	dev := pick("device")
	switch {
	case dev != nil && ref != nil:
		return dev.OffsetSeconds + ref.OffsetSeconds, fmt.Sprintf("device vs collector %+.3f s, collector vs %s (%s) %+.3f s", dev.OffsetSeconds, ref.Method, ref.Reference, ref.OffsetSeconds)
	case dev != nil:
		return dev.OffsetSeconds, fmt.Sprintf("device vs collector %+.3f s (collector clock not checked against a reference)", dev.OffsetSeconds)
	case ref != nil:
		return ref.OffsetSeconds, fmt.Sprintf("vs %s (%s)", ref.Method, ref.Reference)
	}
	return 0, "not measured"
}
