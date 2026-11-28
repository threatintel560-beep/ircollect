package gui

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

func canElevate() bool {
	switch runtime.GOOS {
	case "windows", "darwin":
		return true
	case "linux":
		_, err := exec.LookPath("pkexec")
		return err == nil
	}
	return false
}

func freePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

// apiElevate starts an elevated copy of the collector on a new port, carrying
// over the settings entered so far. The page then moves to the new copy and
// this one exits.
func (a *App) apiElevate(w http.ResponseWriter, r *http.Request) (any, error) {
	if !canElevate() {
		return nil, errors.New("this system has no way to ask for administrator rights from here; restart the collector as administrator or root")
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	port, err := freePort()
	if err != nil {
		return nil, err
	}
	b := make([]byte, 16)
	rand.Read(b)
	tok := hex.EncodeToString(b)
	a.mu.Lock()
	o := a.opt
	a.mu.Unlock()
	args := []string{"gui", "--no-browser", "--listen", fmt.Sprintf("127.0.0.1:%d", port), "--ui-token", tok,
		"--out", o.Out, "--tools", o.Tools, "--rules", o.Rules, "--days", fmt.Sprint(o.Days)}
	for _, kv := range [][2]string{{"--case", o.Case}, {"--operator", o.Operator}, {"--server", o.Server}, {"--token", o.Token}, {"--pin", o.Pin}, {"--config", o.ConfigPath}, {"--profiles-dir", o.ProfilesDir}} {
		if kv[1] != "" {
			args = append(args, kv[0], kv[1])
		}
	}
	if o.Insecure {
		args = append(args, "--insecure")
	}
	switch runtime.GOOS {
	case "windows":
		q := make([]string, len(args))
		for i, s := range args {
			q[i] = "'" + strings.ReplaceAll(`"`+s+`"`, "'", "''") + "'"
		}
		ps := fmt.Sprintf("Start-Process -FilePath '%s' -ArgumentList %s -Verb RunAs", strings.ReplaceAll(exe, "'", "''"), strings.Join(q, ","))
		err = exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps).Run()
	case "darwin":
		var sh strings.Builder
		sh.WriteString(shq(exe))
		for _, s := range args {
			sh.WriteString(" " + shq(s))
		}
		sh.WriteString(" >/dev/null 2>&1 &")
		script := fmt.Sprintf(`do shell script %s with administrator privileges with prompt "ircollect needs administrator rights to read protected evidence on this Mac."`, asq(sh.String()))
		err = exec.Command("osascript", "-e", script).Run()
	default:
		err = exec.Command("pkexec", append([]string{exe}, args...)...).Start()
	}
	if err != nil {
		return nil, fmt.Errorf("elevation was cancelled or failed: %v", err)
	}
	a.logf("started an elevated copy on port %d; switching over", port)
	return map[string]string{
		"url":  fmt.Sprintf("http://127.0.0.1:%d/?t=%s", port, tok),
		"ping": fmt.Sprintf("http://127.0.0.1:%d/ping.gif", port),
	}, nil
}

// shq quotes for POSIX sh.
func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// asq quotes for AppleScript string literals.
func asq(s string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
}
