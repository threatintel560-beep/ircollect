//go:build windows

package collect

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"ircollect/internal/fingerprint"
)

func setRawCmdLine(c *exec.Cmd, line string) {
	c.SysProcAttr = &syscall.SysProcAttr{CmdLine: line}
}

func isLockedErr(err error) bool {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno == 32 || errno == 33 // ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION
	}
	return false
}

// shadowSet creates at most one volume shadow copy per volume, on demand, and
// deletes them when collection ends. Creating a shadow copy is a change to the
// system, so every creation and deletion is logged.
type shadowSet struct {
	log    func(string, ...any)
	byVol  map[string]shadow
	failed map[string]error
}

type shadow struct{ id, device string }

func newShadowSet(log func(string, ...any)) *shadowSet {
	if log == nil {
		log = func(string, ...any) {}
	}
	return &shadowSet{log: log, byVol: map[string]shadow{}, failed: map[string]error{}}
}

func (s *shadowSet) path(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	vol := strings.ToUpper(filepath.VolumeName(abs))
	if len(vol) != 2 || vol[1] != ':' {
		return "", fmt.Errorf("no shadow copy support for %s", abs)
	}
	if err, ok := s.failed[vol]; ok {
		return "", err
	}
	sh, ok := s.byVol[vol]
	if !ok {
		sh, err = createShadow(vol + `\`)
		if err != nil {
			s.failed[vol] = err
			s.log("shadow copy of %s failed: %v", vol, err)
			return "", err
		}
		s.byVol[vol] = sh
		s.log("created shadow copy %s of %s (%s) to read locked files", sh.id, vol, sh.device)
	}
	return sh.device + abs[len(vol):], nil
}

func (s *shadowSet) cleanup() {
	for vol, sh := range s.byVol {
		script := fmt.Sprintf(`$s=Get-WmiObject Win32_ShadowCopy | Where-Object { $_.ID -eq '%s' }; if($s){ $s.Delete() }`, sh.id)
		if _, err := ps(script, 2*time.Minute); err != nil {
			s.log("could not delete shadow copy %s of %s: %v (delete it manually with vssadmin)", sh.id, vol, err)
		} else {
			s.log("deleted shadow copy %s of %s", sh.id, vol)
		}
	}
}

func createShadow(volume string) (shadow, error) {
	script := fmt.Sprintf(`$r=(Get-WmiObject -List Win32_ShadowCopy).Create('%s','ClientAccessible')
if($r.ReturnValue -ne 0){ throw "Win32_ShadowCopy.Create returned $($r.ReturnValue)" }
$s=Get-WmiObject Win32_ShadowCopy | Where-Object { $_.ID -eq $r.ShadowID }
Write-Output ($s.ID + '|' + $s.DeviceObject)`, volume)
	out, err := ps(script, 5*time.Minute)
	if err != nil {
		return shadow{}, fmt.Errorf("%v: %s", err, out)
	}
	id, dev, ok := strings.Cut(strings.TrimSpace(out), "|")
	if !ok || dev == "" {
		return shadow{}, fmt.Errorf("unexpected output %q", out)
	}
	return shadow{id: id, device: dev}, nil
}

func ps(script string, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", fingerprint.EncodePS(script)).CombinedOutput()
	return string(out), err
}
