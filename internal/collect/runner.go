package collect

import (
	"context"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"ircollect/internal/fingerprint"
	"ircollect/internal/ntfsraw"
)

// FileRef is a file found by a Runner.
type FileRef struct {
	Path    string
	Size    int64
	ModTime *time.Time
}

// Runner executes commands and reads files on the source: the local machine,
// or a remote device over SSH.
type Runner interface {
	Local() bool
	DefaultShell() string
	// Run executes cmd and streams its output. It returns the exit code.
	Run(ctx context.Context, cmd, shell, dir string, stdout, stderr io.Writer) (int, error)
	// List expands patterns into regular files.
	List(ctx context.Context, patterns []string, recursive bool) ([]FileRef, []error)
	// Open opens a file for reading. viaShadow is true when a Windows volume
	// shadow copy had to be used because the file was locked.
	Open(ctx context.Context, path string) (rc io.ReadCloser, viaShadow bool, err error)
	Close() error
}

// LocalRunner runs on the machine the collector was launched on.
type LocalRunner struct {
	NoShadow  bool
	NoRawNTFS bool
	Log       func(string, ...any)
	shadows   *shadowSet
	volumes   map[string]*ntfsraw.Volume
}

// rawReader marks a file read straight from the NTFS volume.
type rawReader struct{ io.Reader }

func (rawReader) Close() error { return nil }

// openRaw reads a locked file from the raw NTFS volume (Windows, admin).
func (l *LocalRunner) openRaw(path string) (io.ReadCloser, error) {
	dev, rel, err := ntfsraw.DeviceFor(path)
	if err != nil {
		return nil, err
	}
	if l.volumes == nil {
		l.volumes = map[string]*ntfsraw.Volume{}
	}
	v := l.volumes[dev]
	if v == nil {
		if v, err = ntfsraw.Open(dev); err != nil {
			return nil, err
		}
		l.volumes[dev] = v
	}
	st, err := v.OpenFile(rel)
	if err != nil {
		return nil, err
	}
	return rawReader{st.Reader()}, nil
}

func (l *LocalRunner) Local() bool { return true }

func (l *LocalRunner) DefaultShell() string {
	if runtime.GOOS == "windows" {
		return "cmd"
	}
	return "sh"
}

func (l *LocalRunner) Run(ctx context.Context, cmd, shell, dir string, stdout, stderr io.Writer) (int, error) {
	c, err := buildCmd(ctx, cmd, shell)
	if err != nil {
		return -1, err
	}
	c.Dir = dir
	c.Stdout, c.Stderr = stdout, stderr
	c.Stdin = nil
	c.WaitDelay = 10 * time.Second
	err = c.Run()
	if c.ProcessState != nil {
		code := c.ProcessState.ExitCode()
		if _, ok := err.(*exec.ExitError); ok {
			return code, nil // non-zero exit is recorded, not treated as failure
		}
		return code, err
	}
	return -1, err
}

func buildCmd(ctx context.Context, cmd, shell string) (*exec.Cmd, error) {
	switch shell {
	case "powershell":
		return exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", fingerprint.EncodePS(cmd)), nil
	case "pwsh":
		bin := "pwsh"
		if _, err := exec.LookPath(bin); err != nil && runtime.GOOS == "windows" {
			bin = "powershell.exe"
		}
		return exec.CommandContext(ctx, bin, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", fingerprint.EncodePS(cmd)), nil
	case "cmd":
		c := exec.CommandContext(ctx, "cmd.exe")
		setRawCmdLine(c, `cmd.exe /d /s /c "`+cmd+`"`)
		return c, nil
	case "none":
		argv := SplitArgs(cmd)
		if len(argv) == 0 {
			return nil, os.ErrInvalid
		}
		return exec.CommandContext(ctx, argv[0], argv[1:]...), nil
	default: // sh
		return exec.CommandContext(ctx, "/bin/sh", "-c", cmd), nil
	}
}

func (l *LocalRunner) List(ctx context.Context, patterns []string, recursive bool) ([]FileRef, []error) {
	var out []FileRef
	var errs []error
	seen := map[string]bool{}
	add := func(p string, info fs.FileInfo) {
		if seen[p] || !info.Mode().IsRegular() {
			return
		}
		seen[p] = true
		mt := info.ModTime().UTC()
		out = append(out, FileRef{Path: p, Size: info.Size(), ModTime: &mt})
	}
	for _, pat := range patterns {
		pat = ExpandEnv(pat)
		matches, err := filepath.Glob(pat)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, m := range matches {
			if ctx.Err() != nil {
				return out, append(errs, ctx.Err())
			}
			info, err := os.Lstat(m)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if info.IsDir() {
				if !recursive {
					entries, err := os.ReadDir(m)
					if err != nil {
						errs = append(errs, err)
						continue
					}
					for _, e := range entries {
						if fi, err := e.Info(); err == nil {
							add(filepath.Join(m, e.Name()), fi)
						}
					}
					continue
				}
				_ = filepath.WalkDir(m, func(p string, d fs.DirEntry, err error) error {
					if err != nil {
						errs = append(errs, err)
						return nil
					}
					if ctx.Err() != nil {
						return ctx.Err()
					}
					if d.IsDir() && skipDir(p) {
						return filepath.SkipDir
					}
					if fi, err := d.Info(); err == nil {
						add(p, fi)
					}
					return nil
				})
				continue
			}
			add(m, info)
		}
	}
	return out, errs
}

// skipDir keeps recursive walks out of pseudo filesystems and VM datastores.
func skipDir(p string) bool {
	switch p {
	case "/proc", "/sys", "/dev", "/vmfs", "/vmfs/volumes", "/run/user":
		return true
	}
	return false
}

func (l *LocalRunner) Open(ctx context.Context, path string) (io.ReadCloser, bool, error) {
	f, err := os.Open(path)
	if err == nil {
		return f, false, nil
	}
	if !isLockedErr(err) {
		return nil, false, err
	}
	// Locked: read it from the raw volume first (no system change), then
	// fall back to a shadow copy.
	if !l.NoRawNTFS {
		if rc, rerr := l.openRaw(path); rerr == nil {
			if l.Log != nil {
				l.Log("read locked file from raw NTFS: %s", path)
			}
			return rc, false, nil
		}
	}
	if l.NoShadow {
		return nil, false, err
	}
	if l.shadows == nil {
		l.shadows = newShadowSet(l.Log)
	}
	sp, serr := l.shadows.path(path)
	if serr != nil {
		return nil, false, err
	}
	f, err2 := os.Open(sp)
	if err2 != nil {
		return nil, false, err2
	}
	return f, true, nil
}

func (l *LocalRunner) Close() error {
	for _, v := range l.volumes {
		v.Close()
	}
	if l.shadows != nil {
		l.shadows.cleanup()
	}
	return nil
}

// ExpandEnv expands $VAR, ${VAR} and Windows-style %VAR%.
func ExpandEnv(s string) string {
	if strings.Contains(s, "%") {
		var b strings.Builder
		for {
			i := strings.IndexByte(s, '%')
			if i < 0 {
				b.WriteString(s)
				break
			}
			j := strings.IndexByte(s[i+1:], '%')
			if j < 0 {
				b.WriteString(s)
				break
			}
			name := s[i+1 : i+1+j]
			if v, ok := os.LookupEnv(name); ok && name != "" {
				b.WriteString(s[:i])
				b.WriteString(v)
			} else {
				b.WriteString(s[:i+2+j])
			}
			s = s[i+2+j:]
		}
		s = b.String()
	}
	if runtime.GOOS != "windows" {
		s = os.ExpandEnv(s)
	}
	return s
}

// SplitArgs splits a command line with simple single/double quote handling.
func SplitArgs(s string) []string {
	var args []string
	var cur strings.Builder
	inArg := false
	var quote rune
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote = r
			inArg = true
		case r == ' ' || r == '\t' || r == '\n':
			if inArg {
				args = append(args, cur.String())
				cur.Reset()
				inArg = false
			}
		default:
			cur.WriteRune(r)
			inArg = true
		}
	}
	if inArg {
		args = append(args, cur.String())
	}
	return args
}
