// Package acquire makes full captures: physical disk images, memory dumps and
// packet captures. They are too large for a zip package, so each capture is
// written as plain files in its own folder with an acquisition.json record
// tied to the machine's source ID. Mulder and other forensic tools read
// these formats directly (raw .dd/.001 images, .raw/LiME memory, pcap/pcapng).
package acquire

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"ircollect/internal/model"
)

// Session holds what every capture needs to record.
type Session struct {
	Source   *model.Fingerprint
	Case     string
	Operator string
	OutRoot  string
	ToolsDir string
	Progress func(string)
	Clock    []model.ClockCheck
}

var unsafe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func safe(s string) string {
	s = strings.Trim(unsafe.ReplaceAllString(s, "-"), "-")
	if s == "" {
		return "unknown"
	}
	if len(s) > 60 {
		s = s[:60]
	}
	return s
}

// newDir creates <case>_<host>_<source-id>_<UTC time>_acq-<kind>.
func (s *Session) newDir(kind string) (string, error) {
	name := fmt.Sprintf("%s_%s_%s_%s_acq-%s", safe(s.Case), safe(s.Source.Hostname), s.Source.SourceID,
		time.Now().UTC().Format("20060102T150405Z"), kind)
	dir := filepath.Join(s.OutRoot, name)
	return dir, os.MkdirAll(dir, 0o700)
}

func (s *Session) progress(format string, a ...any) {
	if s.Progress != nil {
		s.Progress(fmt.Sprintf(format, a...))
	}
}

// Result is a finished capture.
type Result struct {
	Dir    string
	Record *model.Acquisition
}

// finish writes acquisition.json (and its .sha256) into dir.
func (s *Session) finish(dir string, item model.AcqItem) (*Result, error) {
	rec := &model.Acquisition{Schema: model.AcquisitionSchema, ToolVersion: model.Version, ToolSHA256: selfHash(),
		Case: s.Case, Operator: s.Operator, Source: s.Source, Items: []model.AcqItem{item}, Clock: s.Clock}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return nil, err
	}
	p := filepath.Join(dir, "acquisition.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	os.WriteFile(p+".sha256", []byte(hex.EncodeToString(sum[:])+"  acquisition.json\n"), 0o600)
	return &Result{Dir: dir, Record: rec}, nil
}

func selfHash() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	h, _ := hashFile(exe)
	return h
}

func hashFile(p string) (string, int64) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0
	}
	defer f.Close()
	h := sha256.New()
	n, _ := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n
}

// fileRecord hashes a finished output file.
func fileRecord(dir, name string) model.AcqFile {
	sum, n := hashFile(filepath.Join(dir, name))
	return model.AcqFile{Name: name, Size: n, SHA256: sum}
}

// Verify re-hashes every file listed in an acquisition folder.
func Verify(dir string) (*model.Acquisition, []string, error) {
	b, err := os.ReadFile(filepath.Join(dir, "acquisition.json"))
	if err != nil {
		return nil, nil, err
	}
	var rec model.Acquisition
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, nil, err
	}
	var problems []string
	if want, err := os.ReadFile(filepath.Join(dir, "acquisition.json.sha256")); err == nil {
		sum := sha256.Sum256(b)
		if f := strings.Fields(string(want)); len(f) > 0 && f[0] != hex.EncodeToString(sum[:]) {
			problems = append(problems, "acquisition.json does not match its .sha256 (edited?)")
		}
	}
	for _, it := range rec.Items {
		for _, f := range it.Files {
			got, n := hashFile(filepath.Join(dir, f.Name))
			if got == "" {
				problems = append(problems, f.Name+": missing or unreadable")
			} else if got != f.SHA256 || n != f.Size {
				problems = append(problems, fmt.Sprintf("%s: hash %s, recorded %s", f.Name, got, f.SHA256))
			}
		}
		if !it.Complete {
			problems = append(problems, fmt.Sprintf("%s capture of %s is marked incomplete: %s", it.Type, it.Target, it.Error))
		}
	}
	return &rec, problems, nil
}

// IsAcquisitionDir reports whether dir holds an acquisition record.
func IsAcquisitionDir(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "acquisition.json"))
	return err == nil
}
