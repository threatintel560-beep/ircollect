package scan

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ircollect/internal/fileorigin"
)

// Finding is one hit. Score follows THOR conventions: 40-59 notice,
// 60-79 warning, 80+ alert.
type Finding struct {
	Type        string             `json:"type"` // yara | hash | filename | c2
	Path        string             `json:"path"`
	Rule        string             `json:"rule"`
	Description string             `json:"description,omitempty"`
	Author      string             `json:"author,omitempty"`
	Reference   string             `json:"reference,omitempty"`
	Score       int                `json:"score"`
	Size        int64              `json:"size,omitempty"`
	ModTime     *time.Time         `json:"mtime,omitempty"`
	SHA256      string             `json:"sha256,omitempty"`
	MD5         string             `json:"md5,omitempty"`
	Origin      *fileorigin.Origin `json:"origin,omitempty"`
	Context     string             `json:"context,omitempty"`
}

// Level names the severity band.
func (f Finding) Level() string {
	switch {
	case f.Score >= 80:
		return "alert"
	case f.Score >= 60:
		return "warning"
	default:
		return "notice"
	}
}

// Options configures a scan.
type Options struct {
	Roots     []string // globs allowed
	Exclude   []string // paths never scanned (the kit itself, the output folder)
	MaxSizeMB int64    // larger files are skipped
	MaxFiles  int
	YaraBin   string // path to yr; empty = IOC checks only
	YaraRules []string
	IOCs      *IOCs
	Threads   int
	Progress  func(string)
}

// Result is a completed scan.
type Result struct {
	Started     time.Time `json:"started"`
	Ended       time.Time `json:"ended"`
	Roots       []string  `json:"roots"`
	Files       int       `json:"files_scanned"`
	SkippedSize int       `json:"files_skipped_size"`
	YaraUsed    bool      `json:"yara_used"`
	YaraRules   []string  `json:"yara_rules,omitempty"`
	YaraError   string    `json:"yara_error,omitempty"`
	Findings    []Finding `json:"findings"`
	// RuleCounts is the total number of matches per rule, including
	// suppressed notices; Suppressed is how many notices were not listed.
	RuleCounts map[string]int `json:"rule_counts,omitempty"`
	Suppressed int            `json:"suppressed_notices,omitempty"`
}

const noticeCap = 50

type fileInfo struct {
	path  string
	size  int64
	mtime time.Time
}

// Run scans the roots.
func Run(ctx context.Context, o Options) (*Result, error) {
	if o.Progress == nil {
		o.Progress = func(string) {}
	}
	if o.MaxSizeMB <= 0 {
		o.MaxSizeMB = 64
	}
	if o.MaxFiles <= 0 {
		o.MaxFiles = 500000
	}
	res := &Result{Started: time.Now().UTC(), Roots: o.Roots}
	maxSize := o.MaxSizeMB << 20

	// 1. Enumerate.
	var files []fileInfo
	seen := map[string]bool{}
	for _, pat := range o.Roots {
		roots, _ := filepath.Glob(pat)
		for _, root := range roots {
			o.Progress("listing " + root)
			_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					return nil
				}
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if d.IsDir() {
					if isExcluded(p, o.Exclude) || pseudoDir(p) {
						return filepath.SkipDir
					}
					return nil
				}
				if !d.Type().IsRegular() || seen[p] {
					return nil
				}
				if len(files) >= o.MaxFiles {
					return filepath.SkipAll
				}
				info, err := d.Info()
				if err != nil {
					return nil
				}
				seen[p] = true
				if info.Size() > maxSize {
					res.SkippedSize++
					// Filename indicators still apply to big files.
					if fi, ok := o.IOCs.MatchFilename(p); ok {
						res.Findings = append(res.Findings, filenameFinding(p, info.Size(), info.ModTime(), fi))
					}
					return nil
				}
				files = append(files, fileInfo{p, info.Size(), info.ModTime().UTC()})
				return nil
			})
		}
	}
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	res.Files = len(files)
	o.Progress(fmt.Sprintf("%d files to check (%d skipped as larger than %d MB)", len(files), res.SkippedSize, o.MaxSizeMB))

	// 2. Filename and hash indicators. Hashing is the slow part, so it runs
	// on half the cores (the machine stays usable) and reports every 5s.
	byPath := map[string]int{}
	for k := range files {
		f := &files[k]
		byPath[f.path] = k
		if fi, ok := o.IOCs.MatchFilename(f.path); ok {
			res.Findings = append(res.Findings, filenameFinding(f.path, f.size, f.mtime, fi))
		}
	}
	hashes := make([][3]string, len(files))
	if o.IOCs != nil && len(o.IOCs.Hashes) > 0 {
		workers := o.Threads
		if workers <= 0 {
			workers = halfCPU()
		}
		var next, done atomic.Int64
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					k := int(next.Add(1) - 1)
					if k >= len(files) || ctx.Err() != nil {
						return
					}
					m, s1, s2 := hashAll(files[k].path)
					hashes[k] = [3]string{m, s1, s2}
					done.Add(1)
				}
			}()
		}
		stop := make(chan struct{})
		go func() {
			t := time.NewTicker(5 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-stop:
					return
				case <-t.C:
					o.Progress(fmt.Sprintf("hashed %d of %d files", done.Load(), len(files)))
				}
			}
		}()
		wg.Wait()
		close(stop)
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		for k := range files {
			h := hashes[k]
			for _, x := range h {
				if desc, ok := o.IOCs.Hashes[x]; ok && x != "" {
					mt := files[k].mtime
					res.Findings = append(res.Findings, Finding{Type: "hash", Path: files[k].path, Rule: "Hash IOC", Description: desc,
						Score: 100, Size: files[k].size, ModTime: &mt, SHA256: h[2], MD5: h[0]})
					break
				}
			}
		}
	}

	// 3. YARA content scan.
	if o.YaraBin != "" && len(o.YaraRules) > 0 && len(files) > 0 {
		res.YaraUsed = true
		res.YaraRules = o.YaraRules
		o.Progress(fmt.Sprintf("YARA scanning %d files", len(files)))
		yf, err := runYara(ctx, o, files)
		if err != nil {
			res.YaraError = err.Error()
			o.Progress("YARA: " + err.Error())
		}
		for _, f := range yf {
			if k, ok := byPath[f.Path]; ok {
				f.Size = files[k].size
				mt := files[k].mtime
				f.ModTime = &mt
				f.MD5, f.SHA256 = hashes[k][0], hashes[k][2]
			}
			res.Findings = append(res.Findings, f)
		}
	}

	// Noise control: one low-score rule (e.g. "file named like a CVE ID" on a
	// researcher's laptop) must not bury real alerts. Notices keep at most
	// noticeCap examples per rule; the rest are counted.
	res.RuleCounts = map[string]int{}
	var kept []Finding
	perRule := map[string]int{}
	for _, f := range res.Findings {
		key := f.Rule + " | " + f.Description
		res.RuleCounts[key]++
		if f.Score < 60 {
			if perRule[key]++; perRule[key] > noticeCap {
				res.Suppressed++
				continue
			}
		}
		kept = append(kept, f)
	}
	res.Findings = kept
	if res.Suppressed > 0 {
		o.Progress(fmt.Sprintf("%d low-score matches beyond %d per rule were counted but not listed", res.Suppressed, noticeCap))
	}

	// 4. Origin and hash for every file with a finding.
	for k := range res.Findings {
		f := &res.Findings[k]
		if f.SHA256 == "" {
			f.MD5, _, f.SHA256 = hashAll(f.Path)
		}
		if org := fileorigin.Of(f.Path); !org.Empty() {
			f.Origin = &org
		}
	}
	sort.SliceStable(res.Findings, func(i, j int) bool { return res.Findings[i].Score > res.Findings[j].Score })
	res.Ended = time.Now().UTC()
	o.Progress(fmt.Sprintf("scan finished: %d findings in %s", len(res.Findings), res.Ended.Sub(res.Started).Round(time.Second)))
	return res, nil
}

func filenameFinding(p string, size int64, mtime time.Time, fi *FilenameIOC) Finding {
	mt := mtime.UTC()
	return Finding{Type: "filename", Path: p, Rule: "Filename IOC", Description: "matches pattern " + fi.Raw, Score: fi.Score, Size: size, ModTime: &mt}
}

func runYara(ctx context.Context, o Options, files []fileInfo) ([]Finding, error) {
	list, err := os.CreateTemp("", "ircollect-scanlist-*.txt")
	if err != nil {
		return nil, err
	}
	defer os.Remove(list.Name())
	w := bufio.NewWriter(list)
	for _, f := range files {
		w.WriteString(f.path + "\n")
	}
	w.Flush()
	list.Close()

	threads := o.Threads
	if threads <= 0 {
		threads = halfCPU() // leave room for the user's work
	}
	args := []string{"scan", "--scan-list", "--output-format=ndjson", "--print-meta", "--disable-console-logs",
		"--disable-warnings", "--threads=" + strconv.Itoa(threads)}
	args = append(args, o.YaraRules...)
	args = append(args, list.Name())
	cmd := exec.CommandContext(ctx, o.YaraBin, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	var out []Finding
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	for sc.Scan() {
		out = append(out, parseYaraLine(sc.Bytes())...)
	}
	werr := cmd.Wait()
	if werr != nil && len(out) == 0 {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 500 {
			msg = msg[:500]
		}
		return out, fmt.Errorf("%v: %s", werr, msg)
	}
	return out, nil
}

type yaraLine struct {
	Path  string `json:"path"`
	Rules []struct {
		Identifier string          `json:"identifier"`
		Namespace  string          `json:"namespace"`
		Meta       json.RawMessage `json:"meta"`
	} `json:"rules"`
}

func parseYaraLine(b []byte) []Finding {
	var l yaraLine
	if json.Unmarshal(b, &l) != nil || l.Path == "" {
		return nil
	}
	var out []Finding
	for _, r := range l.Rules {
		f := Finding{Type: "yara", Path: l.Path, Rule: r.Identifier, Score: 70}
		meta := metaMap(r.Meta)
		f.Description = meta["description"]
		f.Author = meta["author"]
		f.Reference = meta["reference"]
		if s, err := strconv.Atoi(meta["score"]); err == nil && s > 0 {
			f.Score = s
		}
		out = append(out, f)
	}
	return out
}

// metaMap accepts YARA-X metadata as [[key, value], ...] or {key: value}.
func metaMap(raw json.RawMessage) map[string]string {
	m := map[string]string{}
	var pairs [][]any
	if json.Unmarshal(raw, &pairs) == nil {
		for _, p := range pairs {
			if len(p) == 2 {
				if k, ok := p[0].(string); ok {
					m[k] = fmt.Sprint(p[1])
				}
			}
		}
		return m
	}
	var obj map[string]any
	if json.Unmarshal(raw, &obj) == nil {
		for k, v := range obj {
			m[k] = fmt.Sprint(v)
		}
	}
	return m
}

func hashAll(p string) (md5h, sha1h, sha256h string) {
	f, err := os.Open(p)
	if err != nil {
		return
	}
	defer f.Close()
	a, b, c := md5.New(), sha1.New(), sha256.New()
	if _, err := io.Copy(io.MultiWriter(a, b, c), f); err != nil {
		return
	}
	return hex.EncodeToString(a.Sum(nil)), hex.EncodeToString(b.Sum(nil)), hex.EncodeToString(c.Sum(nil))
}

func isExcluded(p string, ex []string) bool {
	for _, e := range ex {
		if e != "" && (p == e || strings.HasPrefix(p, e+string(os.PathSeparator))) {
			return true
		}
	}
	return false
}

func pseudoDir(p string) bool {
	switch p {
	case "/proc", "/sys", "/dev", "/vmfs", "/vmfs/volumes", "/System/Volumes", "/private/var/vm", "/Volumes":
		return true
	}
	return false
}

// DefaultRoots are user-writable places where droppers, web shells and
// staged tools usually sit.
func DefaultRoots() []string {
	switch runtime.GOOS {
	case "windows":
		return []string{`C:\Users`, `C:\ProgramData`, `C:\Windows\Temp`, `C:\Windows\Tasks`, `C:\PerfLogs`, `C:\inetpub`, `C:\Windows\Fonts\*.exe`, `C:\Windows\Tracing`}
	case "darwin":
		return []string{"/Users", "/private/tmp", "/private/var/tmp", "/Library/LaunchAgents", "/Library/LaunchDaemons", "/Library/Application Support", "/usr/local/bin"}
	default:
		return []string{"/tmp", "/var/tmp", "/dev/shm", "/home", "/root", "/var/www", "/srv", "/opt", "/usr/local/bin", "/etc/cron.d", "/etc/systemd/system", "/etc/rc.local.d", "/scratch", "/store"}
	}
}

// FindYara locates the YARA-X binary in the kit or on PATH.
func FindYara(toolsDir string) string {
	name := "yr"
	if runtime.GOOS == "windows" {
		name = "yr.exe"
	}
	for _, c := range []string{filepath.Join(toolsDir, "yara-x", name), filepath.Join(toolsDir, name)} {
		if fi, err := os.Stat(c); err == nil && fi.Mode().IsRegular() {
			return c
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return ""
}

// FindRules returns YARA source files or directories under rulesDir/yara.
func FindRules(rulesDir string) []string {
	dir := filepath.Join(rulesDir, "yara")
	var out []string
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		n := strings.ToLower(e.Name())
		if e.IsDir() || strings.HasSuffix(n, ".yar") || strings.HasSuffix(n, ".yara") {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(out)
	return out
}

// halfCPU leaves room for the user's work.
func halfCPU() int {
	if n := runtime.NumCPU() / 2; n > 1 {
		return n
	}
	return 1
}
