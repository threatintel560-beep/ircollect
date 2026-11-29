package remote

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"ircollect/internal/collect"
	"ircollect/internal/fingerprint"
	"ircollect/internal/model"
)

// Device is a fingerprinted remote source plus the session used to talk to it.
type Device struct {
	Conn   *Conn
	Shell  *Shell // nil for exec-mode devices
	Exec   bool   // POSIX shell available over exec channels
	Enable string
}

type probe struct {
	cmd      string
	platform string
	tags     []string
	match    *regexp.Regexp
}

// Order matters: specific signatures before generic ones.
var showVersionProbes = []probe{
	{"", "netscaler", []string{"citrix", "netscaler"}, regexp.MustCompile(`NetScaler NS[0-9]|Citrix ADC|NetScaler ADC`)},
	{"", "arista-eos", []string{"arista", "arista-eos"}, regexp.MustCompile(`(?m)^Arista |Arista Networks|Software image version:\s*4\.`)},
	{"", "aruba-aoscx", []string{"aruba", "aruba-aoscx"}, regexp.MustCompile(`ArubaOS-CX|AOS-CX`)},
	{"", "cisco-asa", []string{"cisco", "cisco-asa"}, regexp.MustCompile(`Cisco Adaptive Security Appliance|Firepower Threat Defense`)},
	{"", "cisco-nxos", []string{"cisco", "cisco-nxos"}, regexp.MustCompile(`Cisco Nexus Operating System|NX-OS`)},
	{"", "cisco-iosxr", []string{"cisco", "cisco-iosxr"}, regexp.MustCompile(`Cisco IOS XR Software`)},
	{"", "cisco-iosxe", []string{"cisco", "cisco-ios", "cisco-iosxe"}, regexp.MustCompile(`Cisco IOS[ -]XE Software|IOS-XE`)},
	{"", "cisco-ios", []string{"cisco", "cisco-ios"}, regexp.MustCompile(`Cisco IOS Software|Cisco Internetwork Operating System`)},
	{"", "junos", []string{"juniper", "junos"}, regexp.MustCompile(`(?i)JUNOS|Junos:`)},
}

var fieldRes = map[string][]*regexp.Regexp{
	"serial": {
		regexp.MustCompile(`(?i)Processor board ID\s+(\S+)`),
		regexp.MustCompile(`(?m)^Serial Number:\s*(\S+)`),
		regexp.MustCompile(`(?mi)^serial:\s*(\S+)`),
		regexp.MustCompile(`(?mi)^Serial-Number:\s*(\S+)`),
		regexp.MustCompile(`(?m)^Chassis\s+\S*\s*(\S+)`),
		regexp.MustCompile(`(?mi)^Serial number:\s*(\S+)`),
		regexp.MustCompile(`(?mi)^Serial Number\s+:\s*(\S+)`),
		regexp.MustCompile(`(?mi)^\s*serial-number:\s*(\S+)`),
	},
	"hostname": {
		regexp.MustCompile(`(?m)^(\S+) uptime is`),
		regexp.MustCompile(`(?mi)^Hostname:\s*(\S+)`),
		regexp.MustCompile(`(?mi)^\s*Device name:\s*(\S+)`),
	},
	"version": {
		regexp.MustCompile(`(?i)Version\s+([0-9][^\s,]*)`),
		regexp.MustCompile(`(?mi)^Junos:\s*(\S+)`),
		regexp.MustCompile(`(?mi)^sw-version:\s*(\S+)`),
		regexp.MustCompile(`(?mi)^Version:\s*(.+)$`),
		regexp.MustCompile(`NetScaler (NS[0-9.]+: Build [0-9]+(?:\.[0-9]+)*)`),
		regexp.MustCompile(`(?mi)^Software image version:\s*(\S+)`),
		regexp.MustCompile(`(?mi)^Version\s+:\s*(\S+)`),
		regexp.MustCompile(`(?mi)^\s*version:\s*(.+)$`),
	},
	"model": {
		regexp.MustCompile(`(?mi)^Model:\s*(.+)$`),
		regexp.MustCompile(`(?mi)^model:\s*(\S+)`),
		regexp.MustCompile(`(?mi)^Hardware:\s*([^,\n]+)`),
		regexp.MustCompile(`(?mi)^cisco (\S+) .*processor`),
		regexp.MustCompile(`(?m)^Arista (\S+)`),
		regexp.MustCompile(`(?mi)^Product Name\s+:\s*(.+)$`),
		regexp.MustCompile(`(?mi)^\s*board-name:\s*(.+)$`),
	},
	"image": {
		regexp.MustCompile(`System image file is "([^"]+)"`),
		regexp.MustCompile(`NXOS image file is:\s*(\S+)`),
		regexp.MustCompile(`(?m)^\s*system:\s+image file is:\s*(\S+)`),
	},
}

func firstMatch(field, s string) string {
	for _, re := range fieldRes[field] {
		if m := re.FindStringSubmatch(s); m != nil {
			return strings.TrimSpace(m[1])
		}
	}
	return ""
}

// Fingerprint identifies the device at the other end of conn.
func Fingerprint(ctx context.Context, conn *Conn, pager, enable string) (*model.Fingerprint, *Device, error) {
	f := &model.Fingerprint{Kind: model.KindNetwork, TimeAtScan: time.Now().UTC(), Tags: []string{}, Extra: map[string]string{}}
	f.Extra["ssh_host"] = conn.opt.Host
	f.Extra["ssh_host_key"] = conn.HostKeyType + " " + conn.HostKey
	f.IPs = []string{conn.opt.Host}
	dev := &Device{Conn: conn, Enable: enable}

	// 1. POSIX shell over exec (ESXi, Linux appliances, F5 bash).
	ectx, cancel := context.WithTimeout(ctx, 20*time.Second)
	uname, err := conn.ExecString(ectx, "uname -a")
	cancel()
	if err == nil && looksPosix(uname) {
		dev.Exec = true
		f.Kind = model.KindHost
		f.AddTag("unix")
		f.AddTag("remote")
		f.Extra["uname"] = strings.TrimSpace(uname)
		if strings.Contains(uname, "VMkernel") {
			f.Platform = "esxi"
			f.AddTag("esxi")
			f.OS = "VMware ESXi"
			ver := execQuiet(ctx, conn, "vmware -vl")
			uuid := execQuiet(ctx, conn, "esxcli system uuid get")
			plat := execQuiet(ctx, conn, "esxcli hardware platform get")
			host := execQuiet(ctx, conn, "esxcli system hostname get")
			fingerprint.ApplyESXi(f, ver, uuid, plat, host)
		} else {
			posixLinux(ctx, conn, f)
		}
		if f.Hostname == "" {
			f.Hostname = strings.TrimSpace(execQuiet(ctx, conn, "hostname"))
		}
		f.ComputeSourceID()
		return f, dev, nil
	}

	// 2. Network OS CLI.
	sh, err := conn.OpenShell(pager)
	if err != nil {
		return nil, nil, fmt.Errorf("no POSIX shell and no interactive CLI: %w", err)
	}
	dev.Shell = sh
	f.Extra["prompt"] = sh.Prompt()
	identified := false
	try := func(cmd string) string {
		c, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		out, _ := sh.Run(c, cmd, "")
		return out
	}
	if out := try("show version"); out != "" {
		for _, p := range showVersionProbes {
			if p.match.MatchString(out) {
				f.Platform = p.platform
				for _, t := range p.tags {
					f.AddTag(t)
				}
				identified = true
				applyFields(f, out)
				break
			}
		}
		if f.HasTag("junos") {
			applyFields(f, try("show chassis hardware | match Chassis"))
		}
	}
	if !identified {
		if out := try("get system status"); strings.Contains(out, "Forti") {
			f.Platform = "fortios"
			f.AddTag("fortinet")
			f.AddTag("fortios")
			applyFields(f, out)
			identified = true
		}
	}
	if !identified {
		if out := try("show system info"); regexp.MustCompile(`(?mi)^sw-version:|^model:\s*PA-`).MatchString(out) {
			f.Platform = "panos"
			f.AddTag("paloalto")
			f.AddTag("panos")
			applyFields(f, out)
			identified = true
		}
	}
	if !identified {
		if out := try("show ns version"); regexp.MustCompile(`NetScaler|Citrix ADC`).MatchString(out) {
			f.Platform = "netscaler"
			f.AddTag("citrix")
			f.AddTag("netscaler")
			applyFields(f, out)
			identified = true
		}
	}
	if !identified {
		if out := try("/system resource print"); regexp.MustCompile(`(?mi)^\s*(board-name|architecture-name):|RouterOS`).MatchString(out) {
			f.Platform = "mikrotik"
			f.AddTag("mikrotik")
			applyFields(f, out)
			applyFields(f, try("/system routerboard print"))
			if id := try("/system identity print"); id != "" {
				if m := regexp.MustCompile(`(?mi)^\s*name:\s*(\S+)`).FindStringSubmatch(id); m != nil {
					f.Hostname = m[1]
				}
			}
			identified = true
		}
	}
	if !identified {
		f.Platform = "unknown-network"
		f.Extra["warning"] = "device type not recognised; use --profile to pick one"
	}
	f.AddTag("network")
	if f.Hostname == "" {
		f.Hostname = strings.TrimRight(sh.Prompt(), "#>$% ")
		if i := strings.LastIndex(f.Hostname, "@"); i >= 0 {
			f.Hostname = f.Hostname[i+1:]
		}
		f.Hostname = strings.Trim(f.Hostname, "[] ")
	}
	f.Vendor = vendorOf(f.Platform)
	f.ComputeSourceID()
	return f, dev, nil
}

func applyFields(f *model.Fingerprint, out string) {
	if v := firstMatch("serial", out); v != "" && f.Serial == "" {
		f.Serial = v
	}
	if v := firstMatch("hostname", out); v != "" && f.Hostname == "" {
		f.Hostname = v
	}
	if v := firstMatch("version", out); v != "" && f.OSVersion == "" {
		f.OSVersion = v
	}
	if v := firstMatch("model", out); v != "" && f.Model == "" {
		f.Model = v
	}
	if v := firstMatch("image", out); v != "" {
		f.SetVar("image", v)
	}
	f.OS = f.Platform
}

func vendorOf(p string) string {
	switch {
	case strings.HasPrefix(p, "cisco"):
		return "Cisco"
	case p == "junos":
		return "Juniper"
	case p == "fortios":
		return "Fortinet"
	case p == "panos":
		return "Palo Alto Networks"
	case p == "arista-eos":
		return "Arista"
	case p == "aruba-aoscx":
		return "HPE Aruba Networking"
	case p == "netscaler":
		return "Cloud Software Group (Citrix)"
	case p == "mikrotik":
		return "MikroTik"
	}
	return ""
}

func looksPosix(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	for _, bad := range []string{"Invalid", "Unknown", "% ", "Error", "error:", "not found", "Syntax"} {
		if strings.Contains(s, bad) {
			return false
		}
	}
	return regexp.MustCompile(`^(Linux|VMkernel|FreeBSD|Darwin|SunOS)\b`).MatchString(s)
}

func execQuiet(ctx context.Context, c *Conn, cmd string) string {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	s, _ := c.ExecString(cctx, cmd)
	return s
}

const linuxProbe = `cat /etc/os-release 2>/dev/null; echo "IRC_MACHINEID=$(cat /etc/machine-id 2>/dev/null)"; echo "IRC_UUID=$(cat /sys/class/dmi/id/product_uuid 2>/dev/null)"; echo "IRC_SERIAL=$(cat /sys/class/dmi/id/product_serial 2>/dev/null)"; echo "IRC_VENDOR=$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null)"; echo "IRC_MODEL=$(cat /sys/class/dmi/id/product_name 2>/dev/null)"; echo "IRC_HOST=$(hostname 2>/dev/null)"; echo "IRC_UID=$(id -u)"; [ -d /usr/lib/vmware-vpx ] && echo IRC_TAG=vcsa; grep -qs BIG-IP /VERSION && echo IRC_TAG=f5-bigip; [ -d /run/systemd/system ] && echo IRC_TAG=systemd; [ -S /var/run/docker.sock ] && echo IRC_TAG=docker; [ -d /etc/nginx ] && echo IRC_TAG=nginx; [ -d /etc/httpd ] || [ -d /etc/apache2 ] && echo IRC_TAG=apache; [ -d /var/www ] && echo IRC_TAG=webroot; true`

func posixLinux(ctx context.Context, c *Conn, f *model.Fingerprint) {
	out := execQuiet(ctx, c, linuxProbe)
	osr := map[string]string{}
	ids := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		if k == "IRC_TAG" {
			f.AddTag(v)
		} else if strings.HasPrefix(k, "IRC_") {
			ids[k] = v
		} else {
			osr[k] = v
		}
	}
	f.Platform = "linux"
	f.AddTag("linux")
	f.OS = osr["PRETTY_NAME"]
	f.OSVersion = osr["VERSION_ID"]
	f.MachineID, f.HardwareUUID, f.Serial = ids["IRC_MACHINEID"], ids["IRC_UUID"], ids["IRC_SERIAL"]
	f.Vendor, f.Model, f.Hostname = ids["IRC_VENDOR"], ids["IRC_MODEL"], ids["IRC_HOST"]
	f.IsAdmin = ids["IRC_UID"] == "0"
	if f.HasTag("vcsa") {
		f.Platform = "vcsa"
	}
}

// Runner adapts a Device to collect.Runner.
type Runner struct {
	Dev *Device
	Log func(string, ...any)
}

func (r *Runner) Local() bool { return false }

func (r *Runner) DefaultShell() string { return "sh" }

func (r *Runner) Run(ctx context.Context, cmd, shell, dir string, stdout, stderr io.Writer) (int, error) {
	if r.Dev.Shell != nil {
		out, err := r.Dev.Shell.Run(ctx, cmd, r.Dev.Enable)
		io.WriteString(stdout, out)
		if err != nil {
			return -1, err
		}
		return 0, nil
	}
	return r.Dev.Conn.Exec(ctx, cmd, stdout, stderr)
}

// shQuote single-quotes for POSIX sh but leaves glob characters working by
// quoting only the non-glob segments.
func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func globQuote(p string) string {
	var b strings.Builder
	seg := ""
	flush := func() {
		if seg != "" {
			b.WriteString(shQuote(seg))
			seg = ""
		}
	}
	for _, r := range p {
		if r == '*' || r == '?' || r == '[' || r == ']' {
			flush()
			b.WriteRune(r)
		} else {
			seg += string(r)
		}
	}
	flush()
	return b.String()
}

// listScript prints "<mtime epoch>\t<size>\t<path>" for every regular file.
// It prefers GNU find -printf (one process for the whole tree) and falls back
// to stat (GNU/BusyBox "-c", BSD "-f") or date -r / wc -c per file, so it
// works on ESXi BusyBox, appliances and BSD-based systems.
const listScript = `if find / -maxdepth 0 -printf '' >/dev/null 2>&1; then IRC_FP=1; fi
irc_emit() { m=$(stat -c %%Y "$1" 2>/dev/null || stat -f %%m "$1" 2>/dev/null || date -r "$1" +%%s 2>/dev/null); s=$(stat -c %%s "$1" 2>/dev/null || stat -f %%z "$1" 2>/dev/null || wc -c < "$1" 2>/dev/null); printf '%%s\t%%s\t%%s\n' "$m" "$s" "$1"; }
for p in %s; do
  if [ -d "$p" ]; then
    if [ -n "$IRC_FP" ]; then find "$p" -xdev %s-type f -printf '%%T@\t%%s\t%%p\n' 2>/dev/null
    else find "$p" -xdev %s-type f 2>/dev/null | while IFS= read -r f; do irc_emit "$f"; done; fi
  elif [ -f "$p" ]; then irc_emit "$p"; fi
done`

func (r *Runner) List(ctx context.Context, patterns []string, recursive bool) ([]collect.FileRef, []error) {
	if !r.Dev.Exec {
		return nil, []error{fmt.Errorf("file collection needs a shell; this device only has a CLI")}
	}
	depth := "-maxdepth 1 "
	if recursive {
		depth = ""
	}
	var refs []collect.FileRef
	var errs []error
	seen := map[string]bool{}
	for _, p := range patterns {
		// -xdev keeps us off /vmfs datastores and network mounts.
		script := fmt.Sprintf(listScript, globQuote(p), depth, depth)
		var out, errb bytes.Buffer
		cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		_, err := r.Dev.Conn.Exec(cctx, script, &out, &errb)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Errorf("listing %s: %w", p, err))
			continue
		}
		for _, line := range strings.Split(out.String(), "\n") {
			ref, ok := parseListLine(line)
			if !ok || seen[ref.Path] || strings.HasPrefix(ref.Path, "/vmfs/") || strings.HasPrefix(ref.Path, "/proc/") {
				continue
			}
			seen[ref.Path] = true
			refs = append(refs, ref)
		}
	}
	return refs, errs
}

// parseListLine reads "<mtime>\t<size>\t<path>"; mtime may be fractional.
func parseListLine(line string) (collect.FileRef, bool) {
	line = strings.TrimRight(line, "\r")
	parts := strings.SplitN(line, "\t", 3)
	if len(parts) != 3 || parts[2] == "" {
		return collect.FileRef{}, false
	}
	ref := collect.FileRef{Path: parts[2]}
	if sec, err := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64); err == nil && sec > 0 {
		t := time.Unix(int64(sec), int64((sec-float64(int64(sec)))*1e9)).UTC()
		ref.ModTime = &t
	}
	if n, err := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64); err == nil {
		ref.Size = n
	}
	return ref, true
}

// Open streams a remote file with cat over its own exec channel.
func (r *Runner) Open(ctx context.Context, path string) (io.ReadCloser, bool, error) {
	if !r.Dev.Exec {
		return nil, false, fmt.Errorf("no shell")
	}
	pr, pw := io.Pipe()
	go func() {
		var errb bytes.Buffer
		code, err := r.Dev.Conn.Exec(ctx, "cat "+shQuote(path), pw, &errb)
		if err == nil && code != 0 {
			err = fmt.Errorf("cat exit %d: %s", code, strings.TrimSpace(errb.String()))
		}
		pw.CloseWithError(err)
	}()
	return pr, false, nil
}

func (r *Runner) Close() error {
	if r.Dev.Shell != nil {
		r.Dev.Shell.Close()
	}
	return r.Dev.Conn.Close()
}

// DeviceClock reads the device's clock over SSH and returns its offset from
// this machine's clock (collector minus device: add it to device timestamps to
// express them in collector time), plus the round-trip time.
func DeviceClock(ctx context.Context, c *Conn) (offset, rtt time.Duration, err error) {
	t1 := time.Now()
	out, err := c.ExecString(ctx, "date -u +%s")
	t2 := time.Now()
	if err != nil {
		return 0, 0, err
	}
	sec, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("unexpected date output %q", strings.TrimSpace(out))
	}
	rtt = t2.Sub(t1)
	mid := t1.Add(rtt / 2)
	// date prints whole seconds: compare against the middle of that second.
	offset = mid.Sub(time.Unix(sec, 5e8))
	return offset, rtt, nil
}
