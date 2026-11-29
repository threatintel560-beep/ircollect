package userfiles

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"path"
	"sort"
	"strings"
	"time"

	"ircollect/internal/fileorigin"
	"ircollect/internal/ntfsraw"
)

// errStop ends a walk early once every root has used its budget.
var errStop = errors.New("budget reached")

// segMatch matches a backslash path against a backslash glob segment by
// segment, case-insensitively (Windows semantics on every OS).
func segMatch(pattern, p string) bool {
	ps := strings.Split(strings.ToLower(pattern), `\`)
	xs := strings.Split(strings.ToLower(p), `\`)
	if len(ps) != len(xs) {
		return false
	}
	for i := range ps {
		if ok, _ := path.Match(ps[i], xs[i]); !ok {
			return false
		}
	}
	return true
}

// InventoryFromVolume lists user files by reading the MFT of one NTFS volume
// instead of walking directories. drive is the letter the roots use ("C:").
// It applies the same limits as the directory walk (per-root file budget,
// depth, per-directory cap, skipped cache folders).
func InventoryFromVolume(ctx context.Context, v *ntfsraw.Volume, drive string, o Options) ([]Entry, error) {
	if o.Days <= 0 {
		o.Days = 30
	}
	if o.MaxSizeMB <= 0 {
		o.MaxSizeMB = 100
	}
	if o.MaxFiles <= 0 {
		o.MaxFiles = 20000
	}
	if o.MaxDepth <= 0 {
		o.MaxDepth = 6
	}
	if o.MaxPerDir <= 0 {
		o.MaxPerDir = 5000
	}
	if o.Progress == nil {
		o.Progress = func(string) {}
	}
	drive = strings.ToUpper(strings.TrimSuffix(drive, `\`))
	var roots []string
	for _, r := range o.Roots {
		if strings.HasPrefix(strings.ToUpper(r), drive) {
			roots = append(roots, strings.TrimLeft(r[len(drive):], `\`))
		}
	}
	if len(roots) == 0 {
		return nil, nil
	}
	cutoff := time.Now().AddDate(0, 0, -o.Days)
	maxSize := o.MaxSizeMB << 20
	perRoot := map[string]int{}
	perDir := map[string]int{}
	var out []Entry
	o.Progress("reading the MFT of " + drive)
	err := v.Walk(ctx, func(e ntfsraw.Entry) error {
		if e.IsDir || strings.Contains(e.Path, ":") { // directories and alternate streams
			return nil
		}
		comps := strings.Split(e.Path, `\`)
		for k := 1; k < len(comps); k++ {
			prefix := strings.Join(comps[:k], `\`)
			for _, root := range roots {
				if !segMatch(root, prefix) {
					continue
				}
				below := comps[k : len(comps)-1]
				if len(below) > o.MaxDepth {
					return nil
				}
				for _, d := range below {
					if skipDir(d) {
						return nil
					}
				}
				if perRoot[root] >= o.MaxFiles {
					return nil
				}
				dir := strings.Join(comps[:len(comps)-1], `\`)
				if perDir[dir]++; perDir[dir] > o.MaxPerDir {
					return nil
				}
				perRoot[root]++
				full := drive + `\` + e.Path
				name := comps[len(comps)-1]
				ext := ""
				if i := strings.LastIndex(name, "."); i > 0 {
					ext = strings.ToLower(name[i+1:])
				}
				en := Entry{Path: full, Size: e.Size, ModTime: e.Modified.UTC(), Ext: ext, Risky: RiskyExt[ext],
					Recent: e.Modified.After(cutoff), Location: drive + `\` + prefix}
				if e.HasADS {
					if zs, err := v.OpenFile(e.Path + ":Zone.Identifier"); err == nil {
						if b, err := io.ReadAll(io.LimitReader(zs.Reader(), 64<<10)); err == nil {
							en.Origin = fileorigin.ParseZoneIdentifier(string(b))
						}
					}
				}
				if en.Origin.URL != "" && !benignExt[ext] {
					en.Risky = true
				}
				en.Suggest = en.Risky && en.Recent && en.Size <= maxSize
				if (en.Risky || en.Recent) && en.Size > 0 && en.Size <= maxSize {
					if st, err := v.OpenFile(e.Path); err == nil {
						h := sha256.New()
						if _, err := io.Copy(h, st.Reader()); err == nil {
							en.SHA256 = hex.EncodeToString(h.Sum(nil))
						}
					}
				}
				out = append(out, en)
				return nil
			}
		}
		return nil
	})
	if err != nil && !errors.Is(err, errStop) {
		return out, err
	}
	for root, n := range perRoot {
		if n >= o.MaxFiles {
			o.Progress("stopped listing " + drive + `\` + root + " after " + itoa(o.MaxFiles) + " files")
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Suggest != out[j].Suggest {
			return out[i].Suggest
		}
		return out[i].ModTime.After(out[j].ModTime)
	})
	o.Progress(itoa(len(out)) + " files listed from the MFT of " + drive)
	return out, nil
}
