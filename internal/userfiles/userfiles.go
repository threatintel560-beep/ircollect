// Package userfiles inventories the places users receive files (Downloads,
// Desktop, mail attachment caches, temp folders), flags risky file types and
// records each file's download origin, so the operator can choose what to
// copy instead of copying everything.
package userfiles

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"ircollect/internal/fileorigin"
	"ircollect/internal/ntfsraw"
)

// Entry is one file found in a user folder.
type Entry struct {
	Path     string            `json:"path"`
	Size     int64             `json:"size"`
	ModTime  time.Time         `json:"mtime"`
	Ext      string            `json:"ext"`
	Risky    bool              `json:"risky"`
	Recent   bool              `json:"recent"`
	SHA256   string            `json:"sha256,omitempty"`
	Origin   fileorigin.Origin `json:"origin"`
	Suggest  bool              `json:"suggested"` // risky, recent and under the size cap
	Location string            `json:"location"`  // which root it was found under
}

// RiskyExt are file types commonly used to deliver malware by email, chat or
// download: executables, scripts, disk images, archives, macro documents,
// shortcuts and HTML smuggling carriers.
var RiskyExt = map[string]bool{}

func init() {
	for _, e := range strings.Fields(`exe dll scr com pif cpl sys msi msix msixbundle appx appxbundle msc
		lnk url library-ms search-ms settingcontent-ms iso img vhd vhdx udf
		zip rar 7z cab gz tgz tar bz2 xz ace arj lzh uue z
		js jse vbs vbe wsf wsh wsc hta ps1 psm1 psd1 bat cmd sh bash zsh py pyw pl rb jar class
		one onepkg doc docm dot dotm xls xlsm xlsb xlt xltm xll xla xlam ppt pptm pot potm ppam ppsm sldm
		rtf pdf chm svg html htm shtml xhtml mht mhtml xml eml msg ics
		dmg pkg mpkg app command tool scpt applescript workflow terminal
		elf so dylib deb rpm appimage desktop run bin
		reg inf sct iqy slk dqy rdp application gadget hlp ins isp jnlp`) {
		RiskyExt[e] = true
	}
}

var benignExt = map[string]bool{}

func init() {
	for _, e := range strings.Fields(`jpg jpeg png gif bmp webp heic tif tiff mp3 mp4 m4a mov avi mkv wav flac txt csv json md log ttf otf woff woff2`) {
		benignExt[e] = true
	}
}

// DefaultRoots returns the folders to inventory on this OS.
func DefaultRoots() []string {
	switch runtime.GOOS {
	case "windows":
		return []string{
			`C:\Users\*\Downloads`, `C:\Users\*\Desktop`, `C:\Users\*\Documents`,
			`C:\Users\*\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook`,
			`C:\Users\*\AppData\Local\Microsoft\Olk\Attachments`,
			`C:\Users\*\AppData\Local\Temp`, `C:\Users\Public`,
		}
	case "darwin":
		return []string{
			"/Users/*/Downloads", "/Users/*/Desktop", "/Users/*/Documents",
			"/Users/*/Library/Containers/com.apple.mail/Data/Library/Mail Downloads",
			"/Users/*/Library/Containers/com.microsoft.Outlook/Data/Library/Caches/Microsoft/Outlook/Attachments",
			"/Users/Shared", "/private/tmp",
		}
	default:
		return []string{
			"/home/*/Downloads", "/home/*/Desktop", "/home/*/Documents",
			"/root/Downloads", "/root/Desktop", "/tmp", "/var/tmp", "/dev/shm",
		}
	}
}

// Options controls an inventory run.
type Options struct {
	Roots     []string
	Days      int   // files modified within this many days are "recent"
	MaxSizeMB int64 // files larger than this are never suggested or hashed
	MaxFiles  int   // per root folder: stop listing it after this many files
	MaxDepth  int   // levels below each root (default 6)
	MaxPerDir int   // files listed from any single directory (default 5000)
	UseMFT    bool  // Windows: read the MFT of each drive instead of walking (needs admin)
	Exclude   []string
	Progress  func(string)
}

// Inventory walks the roots and returns every regular file found.
func Inventory(ctx context.Context, o Options) ([]Entry, error) {
	if len(o.Roots) == 0 {
		o.Roots = DefaultRoots()
	}
	if o.Days <= 0 {
		o.Days = 30
	}
	if o.MaxSizeMB <= 0 {
		o.MaxSizeMB = 100
	}
	if o.MaxFiles <= 0 {
		o.MaxFiles = 20000
	}
	if o.Progress == nil {
		o.Progress = func(string) {}
	}
	if o.MaxDepth <= 0 {
		o.MaxDepth = 6
	}
	if o.MaxPerDir <= 0 {
		o.MaxPerDir = 5000
	}
	if o.UseMFT && runtime.GOOS == "windows" {
		if out, err := inventoryViaMFT(ctx, o); err == nil {
			return out, nil
		} else {
			o.Progress("MFT listing unavailable (" + err.Error() + "); walking folders instead")
		}
	}
	cutoff := time.Now().AddDate(0, 0, -o.Days)
	maxSize := o.MaxSizeMB << 20
	var out []Entry
	seen := map[string]bool{}
	for _, pat := range o.Roots {
		roots, _ := filepath.Glob(pat)
		for _, root := range roots {
			o.Progress("listing " + root)
			// Each root gets its own budget, so one huge folder cannot hide the others.
			inRoot := 0
			perDir := map[string]int{}
			cutDirs := map[string]bool{}
			rootDepth := strings.Count(filepath.Clean(root), string(os.PathSeparator))
			deep := 0
			_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					return nil
				}
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if d.IsDir() {
					if excluded(p, o.Exclude) || (p != root && skipDir(d.Name())) {
						return filepath.SkipDir
					}
					if strings.Count(p, string(os.PathSeparator))-rootDepth > o.MaxDepth {
						o.Progress("not going deeper than " + itoa(o.MaxDepth) + " levels: " + p)
						return filepath.SkipDir
					}
					// macOS .app bundles are directories: record the bundle, not its contents.
					if strings.HasSuffix(strings.ToLower(d.Name()), ".app") && runtime.GOOS == "darwin" {
						out = append(out, Entry{Path: p, Ext: "app", Risky: true, Location: root, Origin: fileorigin.Of(p)})
						return filepath.SkipDir
					}
					return nil
				}
				if !d.Type().IsRegular() || seen[p] {
					return nil
				}
				if inRoot >= o.MaxFiles {
					o.Progress("stopped listing " + root + " after " + itoa(o.MaxFiles) + " files")
					return filepath.SkipAll
				}
				dir := filepath.Dir(p)
				if perDir[dir]++; perDir[dir] > o.MaxPerDir {
					if !cutDirs[dir] {
						cutDirs[dir] = true
						o.Progress("folder has more than " + itoa(o.MaxPerDir) + " files, listing cut short: " + dir)
					}
					return filepath.SkipDir // skips the rest of this directory
				}
				inRoot++
				info, err := d.Info()
				if err != nil {
					return nil
				}
				seen[p] = true
				ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(p)), ".")
				e := Entry{Path: p, Size: info.Size(), ModTime: info.ModTime().UTC(), Ext: ext,
					Risky: RiskyExt[ext] || noExtExecutable(info), Recent: info.ModTime().After(cutoff), Location: root}
				e.Origin = fileorigin.Of(p)
				// A downloaded file of an unusual type is worth a look; plain media is not.
				if e.Origin.URL != "" && !benignExt[ext] {
					e.Risky = true
				}
				e.Suggest = e.Risky && e.Recent && e.Size <= maxSize
				out = append(out, e)
				return nil
			})
			if deep > 0 {
				o.Progress(itoa(deep) + " folders deeper than " + itoa(o.MaxDepth) + " levels under " + root + " were not listed")
			}
		}
	}
	// Hash only the files worth hashing; hashing every document is slow.
	n := 0
	for i := range out {
		e := &out[i]
		if (e.Risky || e.Recent) && e.Size > 0 && e.Size <= maxSize {
			if ctx.Err() != nil {
				break
			}
			e.SHA256 = hashFile(e.Path)
			n++
			if n%200 == 0 {
				o.Progress("hashed " + itoa(n) + " files")
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Suggest != out[j].Suggest {
			return out[i].Suggest
		}
		return out[i].ModTime.After(out[j].ModTime)
	})
	return out, ctx.Err()
}

func skipDir(name string) bool {
	switch strings.ToLower(name) {
	case "node_modules", ".git", ".svn", "__pycache__", ".cache", "cache", "caches", ".npm", ".cargo", ".rustup", "go",
		"site-packages", "dist-packages", ".venv", "venv", ".tox", ".gradle", ".m2", "bower_components", ".next", ".terraform":
		return true
	}
	return false
}

func excluded(p string, ex []string) bool {
	for _, e := range ex {
		if e != "" && (p == e || strings.HasPrefix(p, e+string(os.PathSeparator))) {
			return true
		}
	}
	return false
}

// noExtExecutable flags extension-less files with the execute bit (Unix
// droppers rarely have an extension).
func noExtExecutable(info fs.FileInfo) bool {
	return runtime.GOOS != "windows" && filepath.Ext(info.Name()) == "" && info.Mode()&0o111 != 0
}

func hashFile(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// inventoryViaMFT groups the roots by drive letter and reads each drive's MFT.
func inventoryViaMFT(ctx context.Context, o Options) ([]Entry, error) {
	drives := map[string]bool{}
	for _, r := range o.Roots {
		if len(r) >= 2 && r[1] == ':' {
			drives[strings.ToUpper(r[:2])] = true
		} else {
			return nil, errNotDriveRoot
		}
	}
	var all []Entry
	for d := range drives {
		v, err := ntfsraw.Open(`\\.\` + d)
		if err != nil {
			return nil, err
		}
		es, err := InventoryFromVolume(ctx, v, d, o)
		v.Close()
		if err != nil {
			return nil, err
		}
		all = append(all, es...)
	}
	return all, nil
}

var errNotDriveRoot = errors.New("roots are not all drive-letter paths")
