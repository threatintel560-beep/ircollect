// Package fingerprint identifies the machine the collector is running on.
package fingerprint

import (
	"bufio"
	"context"
	"encoding/base64"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"ircollect/internal/model"
)

// Local fingerprints the machine this process runs on.
func Local() *model.Fingerprint {
	f := &model.Fingerprint{
		Kind:       model.KindHost,
		Arch:       runtime.GOARCH,
		TimeAtScan: time.Now().UTC(),
		Tags:       []string{},
	}
	f.Hostname, _ = os.Hostname()
	name, off := time.Now().Zone()
	f.Timezone = name + " (UTC" + offset(off) + ")"
	f.IPs, f.MACs = interfaces()

	switch runtime.GOOS {
	case "windows":
		windows(f)
	case "darwin":
		darwin(f)
	default:
		linuxOrESXi(f)
	}
	f.ComputeSourceID()
	return f
}

func offset(sec int) string {
	sign := "+"
	if sec < 0 {
		sign = "-"
		sec = -sec
	}
	return sign + time.Duration(sec*int(time.Second)).String()
}

func interfaces() (ips, macs []string) {
	ifs, err := net.Interfaces()
	if err != nil {
		return
	}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			continue
		}
		if m := i.HardwareAddr.String(); m != "" {
			macs = append(macs, m)
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLinkLocalUnicast() {
				ips = append(ips, ipn.IP.String())
			}
		}
	}
	sort.Strings(ips)
	sort.Strings(macs)
	return
}

// run executes a program with a timeout and returns trimmed stdout.
func run(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	return strings.TrimSpace(string(out)), err
}

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// EncodePS encodes a PowerShell script for -EncodedCommand, which avoids
// every quoting problem with cmd.exe and CreateProcess.
func EncodePS(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, len(u)*2)
	for i, r := range u {
		b[i*2] = byte(r)
		b[i*2+1] = byte(r >> 8)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// winScript runs on every Windows PowerShell from 2.0 (Windows 7 / 2008 R2
// out of the box) to 5.1: WMI instead of CIM, plain key=value output instead
// of ConvertTo-Json.
const winScript = `$ErrorActionPreference='SilentlyContinue'
$cs=Get-WmiObject Win32_ComputerSystem; $os=Get-WmiObject Win32_OperatingSystem
$p=Get-WmiObject Win32_ComputerSystemProduct; $b=Get-WmiObject Win32_BIOS
$mg=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid).MachineGuid
$svc=@(); foreach($n in 'NTDS','W3SVC','MSExchangeIS','MSSQLSERVER','vmms','DNS','CertSvc','adfssrv','Sysmon','Sysmon64','TermService','MSExchangeFrontEndTransport'){ if(Get-Service -Name $n -ErrorAction SilentlyContinue){$svc+=$n} }
$admin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
"Hostname=$env:COMPUTERNAME"; "Domain=$($cs.Domain)"; "PartOfDomain=$($cs.PartOfDomain)"; "DomainRole=$($cs.DomainRole)"
"Manufacturer=$($cs.Manufacturer)"; "Model=$($cs.Model)"; "OS=$($os.Caption)"; "Version=$($os.Version)"; "ProductType=$($os.ProductType)"
"UUID=$($p.UUID)"; "Serial=$($b.SerialNumber)"; "MachineGuid=$mg"; "Services=$($svc -join ',')"; "IsAdmin=$admin"
"ExchangePath=$env:ExchangeInstallPath"; "PSVersion=$($PSVersionTable.PSVersion)"`

type winInfo struct {
	Hostname     string
	Domain       string
	PartOfDomain bool
	DomainRole   int
	Manufacturer string
	Model        string
	OS           string
	Version      string
	ProductType  int
	UUID         string
	Serial       string
	MachineGuid  string
	Services     []string
	IsAdmin      bool
	ExchangePath string
	PSVersion    string
	Method       string
}

// parseKV reads key=value lines (PowerShell output or wmic /value).
func parseKV(out string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && k != "" {
			if _, seen := m[k]; !seen || m[k] == "" {
				m[k] = strings.TrimSpace(v)
			}
		}
	}
	return m
}

func winInfoFrom(m map[string]string) *winInfo {
	atoi := func(s string) int { n, _ := strconv.Atoi(strings.TrimSpace(s)); return n }
	w := &winInfo{Hostname: m["Hostname"], Domain: m["Domain"], PartOfDomain: strings.EqualFold(m["PartOfDomain"], "true"),
		DomainRole: atoi(m["DomainRole"]), Manufacturer: m["Manufacturer"], Model: m["Model"], OS: m["OS"], Version: m["Version"],
		ProductType: atoi(m["ProductType"]), UUID: m["UUID"], Serial: m["Serial"], MachineGuid: m["MachineGuid"],
		IsAdmin: strings.EqualFold(m["IsAdmin"], "true"), ExchangePath: m["ExchangePath"], PSVersion: m["PSVersion"]}
	for _, s := range strings.Split(m["Services"], ",") {
		if s = strings.TrimSpace(s); s != "" {
			w.Services = append(w.Services, s)
		}
	}
	return w
}

func windows(f *model.Fingerprint) {
	f.Platform = "windows"
	f.AddTag("windows")
	out, err := run(60*time.Second, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", EncodePS(winScript))
	m := parseKV(out)
	if m["Hostname"] != "" && m["Version"] != "" {
		w := winInfoFrom(m)
		w.Method = "powershell"
		applyWindows(f, w)
		return
	}
	// PowerShell missing, blocked by policy, or broken: fall back to wmic and reg.
	w := windowsWMIC()
	if w == nil {
		msg := "powershell and wmic queries failed"
		if err != nil {
			msg += ": " + err.Error()
		}
		f.Extra = map[string]string{"fingerprint_error": msg}
		return
	}
	applyWindows(f, w)
}

func windowsWMIC() *winInfo {
	m := map[string]string{}
	for _, q := range [][]string{
		{"computersystem", "get", "Domain,PartOfDomain,DomainRole,Manufacturer,Model", "/value"},
		{"os", "get", "Caption,Version,ProductType", "/value"},
		{"csproduct", "get", "UUID", "/value"},
		{"bios", "get", "SerialNumber", "/value"},
	} {
		out, _ := run(30*time.Second, "wmic", q...)
		for k, v := range parseKV(strings.ReplaceAll(out, "\r", "")) {
			m[k] = v
		}
	}
	if m["Version"] == "" {
		return nil
	}
	m["OS"], m["Serial"] = m["Caption"], m["SerialNumber"]
	m["Hostname"] = os.Getenv("COMPUTERNAME")
	m["ExchangePath"] = os.Getenv("ExchangeInstallPath")
	if out, err := run(15*time.Second, "reg", "query", `HKLM\SOFTWARE\Microsoft\Cryptography`, "/v", "MachineGuid"); err == nil {
		if fs := strings.Fields(out); len(fs) > 0 {
			m["MachineGuid"] = fs[len(fs)-1]
		}
	}
	if _, err := run(15*time.Second, "net", "session"); err == nil {
		m["IsAdmin"] = "true"
	}
	var svcs []string
	for _, n := range []string{"NTDS", "W3SVC", "MSExchangeIS", "MSSQLSERVER", "vmms", "DNS", "CertSvc", "adfssrv", "Sysmon", "Sysmon64", "TermService", "MSExchangeFrontEndTransport"} {
		if _, err := run(10*time.Second, "sc", "query", n); err == nil {
			svcs = append(svcs, n)
		}
	}
	m["Services"] = strings.Join(svcs, ",")
	w := winInfoFrom(m)
	w.Method = "wmic"
	return w
}

// windowsGeneration tags hosts whose tooling differs: NT 6.1 and older
// (Windows 7 / 2008 R2 and before) lack the NetTCPIP and Defender cmdlets;
// PowerShell before 5.1 lacks Get-LocalUser and (before 4) Get-FileHash;
// PowerShell 2 lacks CIM and JSON.
func windowsGeneration(f *model.Fingerprint, w *winInfo) {
	major, minor := verPair(w.Version)
	if major < 6 || (major == 6 && minor < 2) {
		f.AddTag("windows-legacy")
	}
	if w.PSVersion == "" {
		f.AddTag("ps-legacy")
		f.AddTag("ps2")
		f.AddTag("no-powershell")
		return
	}
	pmaj, pmin := verPair(w.PSVersion)
	if pmaj < 5 || (pmaj == 5 && pmin < 1) {
		f.AddTag("ps-legacy")
	}
	if pmaj < 3 {
		f.AddTag("ps2")
	}
}

func verPair(v string) (int, int) {
	parts := strings.SplitN(v, ".", 3)
	a, _ := strconv.Atoi(parts[0])
	b := 0
	if len(parts) > 1 {
		b, _ = strconv.Atoi(parts[1])
	}
	return a, b
}

func applyWindows(f *model.Fingerprint, w *winInfo) {
	if w.Hostname != "" {
		f.Hostname = w.Hostname
	}
	if w.PartOfDomain {
		f.Domain = w.Domain
		f.FQDN = strings.ToLower(f.Hostname + "." + w.Domain)
		f.AddTag("domain-joined")
	}
	f.Vendor, f.Model = w.Manufacturer, w.Model
	f.OS, f.OSVersion = w.OS, w.Version
	f.HardwareUUID, f.Serial, f.MachineGUID = w.UUID, w.Serial, w.MachineGuid
	f.IsAdmin = w.IsAdmin
	if w.ProductType == 1 {
		f.AddTag("windows-workstation")
	} else {
		f.AddTag("windows-server")
	}
	if w.DomainRole >= 4 {
		f.AddTag("domain-controller")
	}
	tagFor := map[string]string{
		"NTDS": "domain-controller", "W3SVC": "iis", "MSExchangeIS": "exchange",
		"MSExchangeFrontEndTransport": "exchange", "MSSQLSERVER": "mssql", "vmms": "hyperv",
		"DNS": "dns-server", "CertSvc": "adcs", "adfssrv": "adfs", "Sysmon": "sysmon",
		"Sysmon64": "sysmon", "TermService": "rdp",
	}
	for _, svc := range w.Services {
		f.AddTag(tagFor[svc])
	}
	f.SetVar("exchange_path", strings.TrimRight(w.ExchangePath, `\`))
	windowsGeneration(f, w)
	if f.Extra == nil {
		f.Extra = map[string]string{}
	}
	f.Extra["fingerprint_method"] = w.Method
	if w.PSVersion != "" {
		f.Extra["powershell_version"] = w.PSVersion
	}
}

func darwin(f *model.Fingerprint) {
	f.Platform = "macos"
	f.AddTag("macos")
	f.AddTag("unix")
	f.OS = "macOS"
	f.OSVersion, _ = run(10*time.Second, "sw_vers", "-productVersion")
	f.Model, _ = run(10*time.Second, "sysctl", "-n", "hw.model")
	f.Vendor = "Apple"
	io, _ := run(15*time.Second, "ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
	f.HardwareUUID = ioregValue(io, "IOPlatformUUID")
	f.Serial = ioregValue(io, "IOPlatformSerialNumber")
	f.IsAdmin = os.Geteuid() == 0
}

func ioregValue(out, key string) string {
	re := regexp.MustCompile(`"` + regexp.QuoteMeta(key) + `"\s*=\s*"([^"]*)"`)
	if m := re.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return ""
}

func linuxOrESXi(f *model.Fingerprint) {
	f.AddTag("unix")
	f.IsAdmin = os.Geteuid() == 0
	kernel, _ := run(10*time.Second, "uname", "-s")
	if kernel == "VMkernel" {
		esxiLocal(f)
		return
	}
	f.Platform = "linux"
	f.AddTag("linux")
	osr := parseOSRelease(readTrim("/etc/os-release"))
	applyLinux(f, osr, linuxIDs{
		machineID: readTrim("/etc/machine-id"),
		uuid:      readTrim("/sys/class/dmi/id/product_uuid"),
		serial:    readTrim("/sys/class/dmi/id/product_serial"),
		vendor:    readTrim("/sys/class/dmi/id/sys_vendor"),
		model:     readTrim("/sys/class/dmi/id/product_name"),
	})
	if fq, err := run(5*time.Second, "hostname", "-f"); err == nil && strings.Contains(fq, ".") {
		f.FQDN = fq
	}
	markers := map[string]string{
		"/usr/lib/vmware-vpx":              "vcsa",
		"/etc/vmware/deployment.node.type": "vcsa",
		"/var/run/docker.sock":             "docker",
		"/etc/kubernetes":                  "kubernetes",
		"/etc/nginx":                       "nginx",
		"/etc/apache2":                     "apache",
		"/etc/httpd":                       "apache",
		"/.dockerenv":                      "container",
		"/run/systemd/system":              "systemd",
		"/etc/ssh/sshd_config":             "sshd",
		"/var/www":                         "webroot",
		"/opt/tomcat":                      "tomcat",
		"/usr/share/tomcat":                "tomcat",
	}
	for p, tag := range markers {
		if tag != "" && exists(p) {
			f.AddTag(tag)
		}
	}
	if v := readTrim("/VERSION"); strings.Contains(v, "BIG-IP") {
		f.AddTag("f5-bigip")
	}
	if f.HasTag("vcsa") {
		f.Platform = "vcsa"
	}
}

type linuxIDs struct{ machineID, uuid, serial, vendor, model string }

func applyLinux(f *model.Fingerprint, osr map[string]string, ids linuxIDs) {
	f.OS = osr["PRETTY_NAME"]
	if f.OS == "" {
		f.OS = "Linux"
	}
	f.OSVersion = osr["VERSION_ID"]
	f.MachineID, f.HardwareUUID, f.Serial = ids.machineID, ids.uuid, ids.serial
	f.Vendor, f.Model = ids.vendor, ids.model
	family := strings.ToLower(osr["ID"] + " " + osr["ID_LIKE"])
	switch {
	case strings.Contains(family, "debian") || strings.Contains(family, "ubuntu"):
		f.AddTag("debian")
	case strings.Contains(family, "rhel") || strings.Contains(family, "fedora") || strings.Contains(family, "centos") || strings.Contains(family, "amzn"):
		f.AddTag("rhel")
	case strings.Contains(family, "suse"):
		f.AddTag("suse")
	case strings.Contains(family, "photon"):
		f.AddTag("photon")
	case strings.Contains(family, "alpine"):
		f.AddTag("alpine")
	}
}

func parseOSRelease(s string) map[string]string {
	m := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if ok {
			m[k] = strings.Trim(v, `"'`)
		}
	}
	return m
}

func esxiLocal(f *model.Fingerprint) {
	f.Platform = "esxi"
	f.AddTag("esxi")
	f.OS = "VMware ESXi"
	ver, _ := run(15*time.Second, "vmware", "-vl")
	uuid, _ := run(15*time.Second, "esxcli", "system", "uuid", "get")
	plat, _ := run(15*time.Second, "esxcli", "hardware", "platform", "get")
	host, _ := run(15*time.Second, "esxcli", "system", "hostname", "get")
	ApplyESXi(f, ver, uuid, plat, host)
}

// ApplyESXi fills fields from esxcli/vmware output. Shared with remote mode.
func ApplyESXi(f *model.Fingerprint, ver, uuid, plat, host string) {
	f.OSVersion = strings.ReplaceAll(strings.TrimSpace(ver), "\n", " ")
	f.MachineID = strings.TrimSpace(uuid)
	kv := ColonFields(plat)
	f.Serial = kv["Serial Number"]
	f.Vendor = kv["Vendor Name"]
	f.Model = kv["Product Name"]
	f.HardwareUUID = kv["UUID"]
	hk := ColonFields(host)
	if hk["Host Name"] != "" {
		f.Hostname = hk["Host Name"]
	}
	if hk["Fully Qualified Domain Name"] != "" {
		f.FQDN = hk["Fully Qualified Domain Name"]
	}
	f.Domain = hk["Domain Name"]
}

// ColonFields parses "   Key: value" lines.
func ColonFields(s string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok {
			m[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return m
}
