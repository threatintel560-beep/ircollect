// Package profile defines what to collect for each kind of source. Profiles
// are YAML files embedded in the binary; a directory of extra or replacement
// profiles can be supplied at runtime with --profiles-dir, so the team can add
// a new device type in the field without rebuilding.
package profile

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"ircollect/internal/model"
)

//go:embed profiles/*.yaml
var embedded embed.FS

// Profile is the collection plan for one platform.
type Profile struct {
	ID          string   `yaml:"id"`
	Name        string   `yaml:"name"`
	Description string   `yaml:"description"`
	Kind        string   `yaml:"kind"`  // host | network | cloud
	Match       []string `yaml:"match"` // fingerprint tags; any one matches
	// Remote session settings for network devices.
	Session    string     `yaml:"session"` // exec | interactive
	Setup      []string   `yaml:"setup"`   // session-only commands, e.g. "terminal length 0"
	Pager      string     `yaml:"pager"`   // regex for "--More--" style prompts
	Runner     string     `yaml:"runner"`  // "" | pwsh (cloud scripts run in one session)
	Categories []Category `yaml:"categories"`
	Notes      []string   `yaml:"notes"`
	Origin     string     `yaml:"-"`
}

// Category is a group of items the operator selects or deselects together.
type Category struct {
	ID            string   `yaml:"id"`
	Name          string   `yaml:"name"`
	Description   string   `yaml:"description"`
	Default       bool     `yaml:"default"`
	RequiresAdmin bool     `yaml:"requires_admin"`
	RequiresTags  []string `yaml:"requires_tags"`
	Warning       string   `yaml:"warning"`
	Items         []Item   `yaml:"items"`
}

// Item is one collection step.
//
//	command: run Cmd, save stdout to Out (default <id>.txt)
//	files:   copy Paths (globs; directories are walked if Recursive)
//	tool:    run a bundled third-party collector found under the tools dir
//	pwsh:    PowerShell snippet; all snippets in a profile with runner=pwsh run in one session
//	userfiles: inventory user folders (Paths, or the OS defaults) with download
//	         origins; copy the suggested risky, recent files (neutralised)
//	scan:    YARA and IOC scan of Paths (or the OS defaults); copy files that
//	         match at or above MinScore (neutralised)
type Item struct {
	ID           string   `yaml:"id"`
	Name         string   `yaml:"name"`
	Type         string   `yaml:"type"`
	Cmd          string   `yaml:"cmd"`
	Shell        string   `yaml:"shell"` // sh | cmd | powershell | pwsh | none
	Out          string   `yaml:"out"`
	Paths        []string `yaml:"paths"`
	Recursive    bool     `yaml:"recursive"`
	MaxSizeMB    int64    `yaml:"max_size_mb"`
	Tool         []string `yaml:"tool"` // candidate paths (globs) relative to tools dir
	Args         string   `yaml:"args"`
	InToolDir    bool     `yaml:"in_tool_dir"`
	TimeoutSec   int      `yaml:"timeout"`
	RequiresTags []string `yaml:"requires_tags"`
	RequiresVars []string `yaml:"requires_vars"`
	PerRegion    bool     `yaml:"per_region"`
	LocalOnly    bool     `yaml:"local_only"`
	MinScore     int      `yaml:"min_score"`   // scan: copy matches at or above this score
	Device       string   `yaml:"device"`      // ntfs: raw volume or image (default: from the path's drive letter)
	Incremental  bool     `yaml:"incremental"` // files: with --since, skip files not modified since then
	URL          string   `yaml:"url"`         // http: first page (placeholders allowed)
	AuthEnv      string   `yaml:"auth_env"`    // http: environment variable holding the API token
	AuthScheme   string   `yaml:"auth_scheme"` // http: Authorization scheme (Bearer, SSWS, ...)
}

// ItemKey is the stable "profile/category/item" name.
func ItemKey(p *Profile, c *Category, it *Item) string { return p.ID + "/" + c.ID + "/" + it.ID }

// Selected pairs a category with the profile it came from.
type Selected struct {
	Profile  *Profile
	Category *Category
}

// Load returns embedded profiles, overridden or extended by YAML files in dir.
func Load(dir string) ([]*Profile, error) {
	byID := map[string]*Profile{}
	var order []string
	add := func(p *Profile) {
		if _, ok := byID[p.ID]; !ok {
			order = append(order, p.ID)
		}
		byID[p.ID] = p
	}
	err := fs.WalkDir(embedded, "profiles", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := embedded.ReadFile(path)
		if err != nil {
			return err
		}
		p, err := parse(b, "embedded:"+path)
		if err != nil {
			return err
		}
		add(p)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if dir != "" {
		files, _ := filepath.Glob(filepath.Join(dir, "*.yaml"))
		more, _ := filepath.Glob(filepath.Join(dir, "*.yml"))
		files = append(files, more...)
		sort.Strings(files)
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			p, err := parse(b, f)
			if err != nil {
				return nil, err
			}
			add(p)
		}
	}
	out := make([]*Profile, 0, len(order))
	for _, id := range order {
		out = append(out, byID[id])
	}
	return out, nil
}

func parse(b []byte, origin string) (*Profile, error) {
	var p Profile
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("%s: %w", origin, err)
	}
	p.Origin = origin
	if err := p.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", origin, err)
	}
	return &p, nil
}

func (p *Profile) validate() error {
	if p.ID == "" || p.Name == "" {
		return fmt.Errorf("profile needs id and name")
	}
	switch p.Kind {
	case model.KindHost, model.KindNetwork, model.KindCloud:
	default:
		return fmt.Errorf("profile %s: kind must be host, network or cloud", p.ID)
	}
	seen := map[string]bool{}
	for ci := range p.Categories {
		c := &p.Categories[ci]
		if c.ID == "" || seen[c.ID] {
			return fmt.Errorf("profile %s: category id missing or duplicated: %q", p.ID, c.ID)
		}
		seen[c.ID] = true
		items := map[string]bool{}
		for ii := range c.Items {
			it := &c.Items[ii]
			if it.ID == "" || items[it.ID] {
				return fmt.Errorf("profile %s/%s: item id missing or duplicated: %q", p.ID, c.ID, it.ID)
			}
			items[it.ID] = true
			if it.Name == "" {
				it.Name = it.ID
			}
			switch it.Type {
			case "command", "pwsh":
				if it.Cmd == "" {
					return fmt.Errorf("profile %s/%s/%s: cmd required", p.ID, c.ID, it.ID)
				}
			case "files":
				if len(it.Paths) == 0 {
					return fmt.Errorf("profile %s/%s/%s: paths required", p.ID, c.ID, it.ID)
				}
			case "tool":
				if len(it.Tool) == 0 {
					return fmt.Errorf("profile %s/%s/%s: tool required", p.ID, c.ID, it.ID)
				}
			case "ntfs":
				if len(it.Paths) == 0 {
					return fmt.Errorf("profile %s/%s/%s: paths required", p.ID, c.ID, it.ID)
				}
				it.LocalOnly = true
			case "userfiles", "scan":
				it.LocalOnly = true // these walk the local file system
			case "http":
				if it.URL == "" {
					return fmt.Errorf("profile %s/%s/%s: url required", p.ID, c.ID, it.ID)
				}
			default:
				return fmt.Errorf("profile %s/%s/%s: unknown type %q", p.ID, c.ID, it.ID, it.Type)
			}
		}
	}
	return nil
}

// Matches reports whether the profile applies to the fingerprint.
func (p *Profile) Matches(f *model.Fingerprint) bool {
	for _, t := range p.Match {
		if f.HasTag(t) {
			return true
		}
	}
	return false
}

// TagsOK reports whether all required tags are present.
func TagsOK(req []string, f *model.Fingerprint) bool {
	for _, t := range req {
		if strings.HasPrefix(t, "!") {
			if f.HasTag(t[1:]) {
				return false
			}
			continue
		}
		if !f.HasTag(t) {
			return false
		}
	}
	return true
}

// Applicable returns the categories of the matching profiles that apply to f.
// If forced is non-empty only those profile IDs are used.
func Applicable(all []*Profile, f *model.Fingerprint, kind string, forced []string) []Selected {
	var out []Selected
	for _, p := range all {
		if kind != "" && p.Kind != kind {
			continue
		}
		if len(forced) > 0 {
			if !contains(forced, p.ID) {
				continue
			}
		} else if !p.Matches(f) {
			continue
		}
		for ci := range p.Categories {
			c := &p.Categories[ci]
			if TagsOK(c.RequiresTags, f) {
				out = append(out, Selected{Profile: p, Category: c})
			}
		}
	}
	return out
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// Key is the stable "profile/category" name used on the command line.
func (s Selected) Key() string { return s.Profile.ID + "/" + s.Category.ID }
