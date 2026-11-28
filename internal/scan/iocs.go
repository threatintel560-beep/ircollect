// Package scan is a THOR-Lite-style triage scanner: hash, filename and C2
// indicator matching in Go, plus YARA content matching through the YARA-X
// command-line tool shipped in the field kit. It runs on the machine before
// collection, so files that match can be included and everything else can
// be left alone.
package scan

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// IOCs holds indicator sets loaded from signature-base style text files:
//
//	hash-iocs.txt      <md5|sha1|sha256>;<description>
//	filename-iocs.txt  <regex>;<score>[;<false-positive regex>]
//	c2-iocs.txt        <domain or IP>[;<description>]
type IOCs struct {
	Hashes    map[string]string // lower-case hash -> description
	Filenames []FilenameIOC
	C2        map[string]string // lower-case domain or IP -> description
	Skipped   int               // lines that could not be used (e.g. regexes RE2 cannot compile)
}

// FilenameIOC is one filename/path pattern.
type FilenameIOC struct {
	Re    *regexp.Regexp
	FP    *regexp.Regexp
	Score int
	Raw   string
}

// LoadIOCs reads every *.txt file in dir, classifying by file name.
func LoadIOCs(dir string) (*IOCs, error) {
	i := &IOCs{Hashes: map[string]string{}, C2: map[string]string{}}
	files, err := filepath.Glob(filepath.Join(dir, "*.txt"))
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		name := strings.ToLower(filepath.Base(f))
		switch {
		case strings.Contains(name, "hash"):
			err = eachLine(f, i.addHash)
		case strings.Contains(name, "filename"):
			err = eachLine(f, i.addFilename)
		case strings.Contains(name, "c2"):
			err = eachLine(f, i.addC2)
		}
		if err != nil {
			return nil, err
		}
	}
	return i, nil
}

// Count summarises what was loaded.
func (i *IOCs) Count() (hashes, filenames, c2 int) {
	if i == nil {
		return 0, 0, 0
	}
	return len(i.Hashes), len(i.Filenames), len(i.C2)
}

func eachLine(path string, fn func(string)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<16), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fn(line)
	}
	return sc.Err()
}

var hexRe = regexp.MustCompile(`^[0-9a-fA-F]+$`)

func (i *IOCs) addHash(line string) {
	h, desc, _ := strings.Cut(line, ";")
	h = strings.ToLower(strings.TrimSpace(h))
	if (len(h) == 32 || len(h) == 40 || len(h) == 64) && hexRe.MatchString(h) {
		i.Hashes[h] = strings.TrimSpace(desc)
	} else {
		i.Skipped++
	}
}

func (i *IOCs) addFilename(line string) {
	parts := strings.Split(line, ";")
	score := 60
	if len(parts) > 1 {
		if s, err := strconv.Atoi(strings.TrimSpace(parts[1])); err == nil {
			score = s
		}
	}
	re, err := regexp.Compile("(?i)" + parts[0])
	if err != nil {
		i.Skipped++ // e.g. look-ahead, which RE2 does not support
		return
	}
	fi := FilenameIOC{Re: re, Score: score, Raw: parts[0]}
	if len(parts) > 2 && strings.TrimSpace(parts[2]) != "" {
		if fp, err := regexp.Compile("(?i)" + parts[2]); err == nil {
			fi.FP = fp
		}
	}
	i.Filenames = append(i.Filenames, fi)
}

func (i *IOCs) addC2(line string) {
	v, desc, _ := strings.Cut(line, ";")
	v = strings.ToLower(strings.TrimSpace(v))
	if v != "" && !strings.ContainsAny(v, " /\\") {
		i.C2[v] = strings.TrimSpace(desc)
	}
}

// MatchFilename tests a path in both Windows and Unix separator forms, since
// the published patterns are mostly written with backslashes.
func (i *IOCs) MatchFilename(path string) (*FilenameIOC, bool) {
	if i == nil {
		return nil, false
	}
	win := strings.ReplaceAll(path, "/", `\`)
	for k := range i.Filenames {
		f := &i.Filenames[k]
		if f.Re.MatchString(win) || f.Re.MatchString(path) {
			if f.FP != nil && (f.FP.MatchString(win) || f.FP.MatchString(path)) {
				continue
			}
			return f, true
		}
	}
	return nil, false
}
