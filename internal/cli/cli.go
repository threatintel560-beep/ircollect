// Package cli wires the subcommands together.
package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"ircollect/internal/acquire"
	"ircollect/internal/clock"
	"ircollect/internal/cloud"
	"ircollect/internal/collect"
	"ircollect/internal/fingerprint"
	"ircollect/internal/gui"
	"ircollect/internal/menu"
	"ircollect/internal/model"
	"ircollect/internal/profile"
	"ircollect/internal/remote"
	"ircollect/internal/scan"
	"ircollect/internal/seal"
	"ircollect/internal/transport"
)

// attachKit gives a session the kit's YARA engine, rules and IOCs, which the
// scan items and the C2 sweep use.
func (c *common) attachKit(s *collect.Session) {
	s.YaraBin = scan.FindYara(c.cfg.Tools)
	s.YaraRules = scan.FindRules(c.cfg.Rules)
	if i, err := scan.LoadIOCs(filepath.Join(c.cfg.Rules, "iocs")); err == nil {
		if h, f, c2 := i.Count(); h+f+c2 > 0 {
			s.IOCs = i
			fmt.Printf("  Threat intel: %d hash, %d filename and %d C2 indicators", h, f, c2)
			if s.YaraBin != "" && len(s.YaraRules) > 0 {
				fmt.Printf("; YARA-X with %d rule file(s)", len(s.YaraRules))
			}
			fmt.Println()
		}
	}
}

func runGUI(args []string) error {
	fs := newFlags("gui")
	var c common
	c.register(fs)
	listen := fs.String("listen", "127.0.0.1:0", "loopback address for the GUI")
	uiToken := fs.String("ui-token", "", "access token for the GUI (default: random)")
	noBrowser := fs.Bool("no-browser", false, "do not open a browser")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c.noCaseCheck = true
	if err := c.finalize(fs); err != nil {
		return err
	}
	days := c.days
	if days == 90 && !flagSet(fs, "days") {
		days = 30
	}
	return gui.Run(gui.Options{Case: c.cfg.Case, Operator: c.cfg.Operator, Server: c.cfg.Server, Token: c.cfg.Token, Pin: c.cfg.Pin,
		Insecure: c.cfg.Insecure, Out: c.cfg.Out, Tools: c.cfg.Tools, Rules: c.cfg.Rules, ProfilesDir: c.cfg.ProfilesDir,
		ConfigPath: c.configPath, Days: days, Listen: *listen, UIToken: *uiToken, NoBrowser: *noBrowser, EncryptTo: c.encryptKeys()})
}

func flagSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

func runDecode(args []string) error {
	if len(args) != 2 {
		return errors.New("usage: ircollect decode <file.ircq> <output file>  (the output is the original, possibly malicious file: handle it in an isolated lab)")
	}
	if err := collect.Decode(args[0], args[1]); err != nil {
		return err
	}
	sum, _, _ := collect.HashFile(args[1])
	fmt.Printf("Restored %s\nSHA-256 %s (compare with orig_sha256 in the package manifest)\n", args[1], sum)
	return nil
}

const usage = `ircollect %s - agentless incident response collector

Usage:
  ircollect                          On a desktop: open the GUI. Otherwise: the text menu.
  ircollect gui [flags]              Point-and-click collection in the local browser
  ircollect [collect] [flags]        Collect from this machine with the text menu or flags
                                     (Windows, Linux, macOS, ESXi, vCenter)
  ircollect remote --host H [flags]  Collect from a router, firewall, VPN, ESXi or appliance over SSH
  ircollect cloud [flags]            Collect from M365/Entra, AWS, Azure or GCP using read-only access
  ircollect serve [flags]            Run the case server that receives packages
  ircollect push <package.zip>...    Upload packages that could not be sent at collection time
  ircollect verify <zip|store dir>   Re-check package and ledger hashes (run this in the lab)
  ircollect acquire list|disk|memory|pcap  Disk images, memory dumps, packet captures
  ircollect mulder-prep <store|zip|acq>... Build a Mulder evidence folder from verified evidence
  ircollect decode <file.ircq> <out> Restore a neutralised (possibly malicious) file in the lab
  ircollect keygen [--out FILE]      Create the lab key pair for encrypted packages
  ircollect decrypt --identity F <package.zip.age>...  Open sealed packages in the lab
  ircollect fleet [flags]            Show which hosts have reported in (fleet mode)
  ircollect revoke --store DIR <source-id>  Block a host's upload tokens
  ircollect fingerprint              Show how this machine is identified, without collecting
  ircollect profiles [--all]         List what can be collected
  ircollect version

Settings can come from ircollect.json next to the binary (case, operator,
server, token, pin, out, tools). Flags override it. Run any command with -h
for its flags.
`

// Config is read from ircollect.json beside the executable or --config.
type Config struct {
	Case        string   `json:"case"`
	Operator    string   `json:"operator"`
	Server      string   `json:"server"`
	Token       string   `json:"token"`
	Pin         string   `json:"pin"`
	Insecure    bool     `json:"insecure"`
	Out         string   `json:"out"`
	Tools       string   `json:"tools"`
	ProfilesDir string   `json:"profiles_dir"`
	Rules       string   `json:"rules"`
	EncryptTo   []string `json:"encrypt_to"`
}

type common struct {
	cfg         Config
	configPath  string
	noCaseCheck bool
	noPush      bool
	keep        bool
	all         bool
	defaults    bool
	only        string
	skip        string
	forced      string
	yes         bool
	days        int
	ntp         string
	trustedTime string
	encryptTo   string
	since       string
	fleet       bool
	hostToken   string
	addPlan     []string
}

func exeDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	return filepath.Dir(exe)
}

func (c *common) register(fs *flag.FlagSet) {
	fs.StringVar(&c.configPath, "config", "", "settings file (default: ircollect.json next to the binary)")
	fs.StringVar(&c.cfg.Case, "case", "", "case ID, e.g. ACME-2026-014")
	fs.StringVar(&c.cfg.Operator, "operator", "", "name of the person running the collection")
	fs.StringVar(&c.cfg.Server, "server", "", "case server URL, e.g. https://10.0.5.20:8443")
	fs.StringVar(&c.cfg.Token, "token", "", "case server token")
	fs.StringVar(&c.cfg.Pin, "pin", "", "case server certificate pin (printed by 'ircollect serve')")
	fs.BoolVar(&c.cfg.Insecure, "insecure", false, "accept any server certificate (testing only)")
	fs.StringVar(&c.cfg.Out, "out", "", "where packages are written (default: ircollect-output next to the binary)")
	fs.StringVar(&c.cfg.Tools, "tools", "", "directory of bundled collectors such as KAPE, UAC, winpmem, avml (default: tools next to the binary)")
	fs.StringVar(&c.cfg.ProfilesDir, "profiles-dir", "", "extra or replacement profile YAML files")
	fs.StringVar(&c.cfg.Rules, "rules", "", "YARA rules (rules/yara) and IOC lists (rules/iocs) (default: rules next to the binary)")
	fs.BoolVar(&c.noPush, "no-push", false, "do not upload; leave the package in --out")
	fs.BoolVar(&c.keep, "keep", false, "keep the unzipped collection folder as well as the zip")
	fs.BoolVar(&c.all, "all", false, "select every category, without the menu")
	fs.BoolVar(&c.defaults, "defaults", false, "select the default categories, without the menu")
	fs.StringVar(&c.only, "only", "", "comma-separated categories to collect, e.g. windows/eventlogs,windows/registry")
	fs.StringVar(&c.skip, "skip", "", "comma-separated categories to leave out")
	fs.StringVar(&c.forced, "profile", "", "use these profile IDs instead of auto-detection (comma-separated)")
	fs.BoolVar(&c.yes, "yes", false, "do not ask for confirmation")
	fs.IntVar(&c.days, "days", 90, "how far back to collect logs where a time range applies")
	fs.StringVar(&c.encryptTo, "encrypt-to", "", "lab public key(s) (age1...) to encrypt packages to, comma-separated (see 'ircollect keygen')")
	fs.StringVar(&c.since, "since", "", "incremental: skip log files unchanged since this time (RFC 3339, a duration like 72h, or 'last')")
	fs.BoolVar(&c.fleet, "fleet", false, "fleet mode: take the collection plan from the case server and report progress to its dashboard")
	fs.StringVar(&c.ntp, "ntp", "", "also check this machine's clock against an NTP server (e.g. the client's domain controller)")
	fs.StringVar(&c.trustedTime, "trusted-time", "", "the correct current time read from a trusted clock, RFC 3339 (e.g. 2026-11-29T10:15:00+05:30)")
}

// finalize merges the config file under the flags and fills defaults.
func (c *common) finalize(fs *flag.FlagSet) error {
	path := c.configPath
	if path == "" {
		path = filepath.Join(exeDir(), "ircollect.json")
	}
	var file Config
	if b, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(b, &file); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	} else if c.configPath != "" {
		return err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	merge := func(name string, dst *string, v string) {
		if !set[name] && v != "" {
			*dst = v
		}
	}
	merge("case", &c.cfg.Case, file.Case)
	merge("operator", &c.cfg.Operator, file.Operator)
	merge("server", &c.cfg.Server, file.Server)
	merge("token", &c.cfg.Token, file.Token)
	merge("pin", &c.cfg.Pin, file.Pin)
	merge("out", &c.cfg.Out, file.Out)
	merge("tools", &c.cfg.Tools, file.Tools)
	merge("profiles-dir", &c.cfg.ProfilesDir, file.ProfilesDir)
	if !set["encrypt-to"] && len(file.EncryptTo) > 0 {
		c.cfg.EncryptTo = file.EncryptTo
	}
	if !set["insecure"] && file.Insecure {
		c.cfg.Insecure = true
	}
	if c.cfg.Out == "" {
		c.cfg.Out = filepath.Join(exeDir(), "ircollect-output")
	}
	if c.cfg.Tools == "" {
		c.cfg.Tools = filepath.Join(exeDir(), "tools")
	}
	merge("rules", &c.cfg.Rules, file.Rules)
	if c.cfg.Rules == "" {
		c.cfg.Rules = filepath.Join(exeDir(), "rules")
	}
	if c.cfg.Operator == "" {
		c.cfg.Operator = firstNonEmpty(os.Getenv("USER"), os.Getenv("USERNAME"), "unknown")
	}
	c.configPath = path
	if c.noCaseCheck {
		return nil
	}
	if c.cfg.Case == "" && interactive() {
		c.cfg.Case = ask("Case ID: ")
	}
	if c.cfg.Case == "" {
		return errors.New("a case ID is required (--case or ircollect.json)")
	}
	if collect.Safe(c.cfg.Case) != c.cfg.Case {
		return fmt.Errorf("case ID %q may only contain letters, digits, '.', '_' and '-'", c.cfg.Case)
	}
	return os.MkdirAll(c.cfg.Out, 0o700)
}

func (c *common) pushOpts() transport.PushOptions {
	tok := c.cfg.Token
	if c.hostToken != "" {
		tok = c.hostToken
	}
	return transport.PushOptions{Server: c.cfg.Server, Token: tok, Pin: c.cfg.Pin, Insecure: c.cfg.Insecure,
		Log: func(f string, a ...any) { fmt.Printf("  "+f+"\n", a...) }}
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}

func interactive() bool { return term.IsTerminal(int(os.Stdin.Fd())) }

var stdin = bufio.NewReader(os.Stdin)

func ask(prompt string) string {
	fmt.Print(prompt)
	s, _ := stdin.ReadString('\n')
	return strings.TrimSpace(s)
}

func askSecret(prompt string) string {
	fmt.Print(prompt)
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		return ""
	}
	return string(b)
}

// Run is the program entry point.
func Run(args []string) int {
	cmd := "collect"
	if len(args) == 0 && gui.HasDesktop() && !model.LegacyBuild {
		// Double-clicked on a desktop: open the point-and-click interface.
		cmd = "gui"
	}
	if len(args) == 0 && model.LegacyBuild {
		// Old Windows usually has only Internet Explorer, which cannot run the
		// GUI page: use the text menu. 'ircollect gui' still works with a
		// modern browser installed.
		fmt.Println("Legacy Windows build: using the text menu ('ircollect gui' opens the browser interface if a modern browser is installed).")
	}
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "gui":
		err = runGUI(args)
	case "tui":
		err = runLocal(args)
	case "decode":
		err = runDecode(args)
	case "collect":
		err = runLocal(args)
	case "remote":
		err = runRemote(args)
	case "cloud":
		err = runCloud(args)
	case "serve":
		err = runServe(args)
	case "push":
		err = runPush(args)
	case "verify":
		return runVerify(args)
	case "acquire":
		err = runAcquire(args)
	case "keygen":
		err = runKeygen(args)
	case "decrypt":
		err = runDecrypt(args)
	case "revoke":
		err = runRevoke(args)
	case "fleet":
		err = runFleet(args)
	case "mulder-prep":
		err = runMulderPrep(args)
	case "fingerprint":
		err = runFingerprint(args)
	case "profiles":
		err = runProfiles(args)
	case "version":
		fmt.Printf("ircollect %s %s/%s\n", model.Version, runtime.GOOS, runtime.GOARCH)
	case "help", "-h", "--help":
		fmt.Printf(usage, model.Version)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		fmt.Printf(usage, model.Version)
		return 2
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	return 0
}

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage of ircollect %s:\n", name)
		fs.PrintDefaults()
	}
	return fs
}

func splitList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func printFingerprint(f *model.Fingerprint) {
	fmt.Println()
	fmt.Printf("  Source ID   %s\n", f.SourceID)
	fmt.Printf("  Hostname    %s\n", firstNonEmpty(f.FQDN, f.Hostname))
	fmt.Printf("  Platform    %s  %s %s\n", f.Platform, f.OS, f.OSVersion)
	if f.Vendor != "" || f.Model != "" {
		fmt.Printf("  Hardware    %s %s\n", f.Vendor, f.Model)
	}
	if f.Serial != "" {
		fmt.Printf("  Serial      %s\n", f.Serial)
	}
	if len(f.IPs) > 0 {
		fmt.Printf("  Addresses   %s\n", strings.Join(f.IPs, ", "))
	}
	fmt.Printf("  Tags        %s\n", strings.Join(f.Tags, ", "))
	if f.Kind == model.KindHost {
		fmt.Printf("  Admin/root  %v\n", f.IsAdmin)
	}
	for k, v := range f.Extra {
		if strings.Contains(k, "warning") || strings.Contains(k, "error") {
			fmt.Printf("  ! %s: %s\n", k, v)
		}
	}
}

// choose picks categories from flags or the interactive menu.
func (c *common) choose(cats []profile.Selected, isAdmin bool) ([]profile.Selected, error) {
	if len(cats) == 0 {
		return nil, errors.New("no collection profile matches this source; use --profile (see 'ircollect profiles')")
	}
	pick := func(pred func(profile.Selected) bool) []profile.Selected {
		var out []profile.Selected
		for _, s := range cats {
			if pred(s) {
				out = append(out, s)
			}
		}
		return out
	}
	skip := splitList(c.skip)
	notSkipped := func(s profile.Selected) bool { return !matchesAny(s, skip) }
	switch {
	case len(c.addPlan) > 0:
		return pick(func(s profile.Selected) bool {
			return (s.Category.Default || matchesAny(s, c.addPlan)) && notSkipped(s)
		}), nil
	case c.only != "":
		only := splitList(c.only)
		got := pick(func(s profile.Selected) bool { return matchesAny(s, only) && notSkipped(s) })
		if len(got) == 0 {
			return nil, fmt.Errorf("--only matched nothing; available: %s", keys(cats))
		}
		return got, nil
	case c.all:
		return pick(notSkipped), nil
	case c.defaults || !interactive():
		if !interactive() && !c.defaults {
			fmt.Println("  No terminal attached: collecting the default categories.")
		}
		return pick(func(s profile.Selected) bool { return s.Category.Default && notSkipped(s) }), nil
	}
	chosen, ok := menu.Choose(stdin, os.Stdout, cats, isAdmin)
	if !ok {
		return nil, errors.New("cancelled")
	}
	return pick(func(s profile.Selected) bool { return containsSel(chosen, s) && notSkipped(s) }), nil
}

func matchesAny(s profile.Selected, names []string) bool {
	for _, n := range names {
		if n == s.Key() || n == s.Category.ID {
			return true
		}
	}
	return false
}

func containsSel(xs []profile.Selected, s profile.Selected) bool {
	for _, x := range xs {
		if x.Key() == s.Key() {
			return true
		}
	}
	return false
}

func keys(cats []profile.Selected) string {
	var k []string
	for _, c := range cats {
		k = append(k, c.Key())
	}
	return strings.Join(k, ", ")
}

// execute runs a session, then uploads the package.
func (c *common) execute(s *collect.Session) error {
	push := !c.noPush && c.cfg.Server != ""
	if push {
		fmt.Printf("\n  Checking case server %s ... ", c.cfg.Server)
		if off, rtt, err := transport.PingClock(c.pushOpts()); err != nil {
			fmt.Println("FAILED")
			fmt.Printf("  %v\n  The package will stay in %s; send it later with 'ircollect push'.\n", err, c.cfg.Out)
			push = false
		} else {
			fmt.Println("ok")
			s.Clock = append(s.Clock, clock.Check("case-server", c.cfg.Server, off, rtt))
			c.enroll(s.Source)
		}
	}
	if len(c.encryptKeys()) > 0 {
		s.EncryptTo = c.encryptKeys()
		fmt.Printf("  Packages will be encrypted to %d lab key(s); only the lab can open them.\n", len(s.EncryptTo))
	}
	s.Clock = append(s.Clock, c.clockChecks()...)
	printClock(s.Clock)
	if !push && !c.noPush && c.cfg.Server == "" {
		fmt.Println("\n  No case server configured: the package will stay in", c.cfg.Out)
	}
	fmt.Printf("\n  %d categories selected. Output: %s\n", len(s.Selected), c.cfg.Out)
	if !c.yes && interactive() {
		if a := strings.ToLower(ask("  Start collection? [Y/n] ")); a == "n" || a == "no" {
			return errors.New("cancelled")
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		fmt.Println("\n  Interrupted: stopping and packaging what was collected (Ctrl-C again to abort)")
		cancel()
		<-sig
		os.Exit(130)
	}()
	defer signal.Stop(sig)

	fmt.Println()
	start := time.Now()
	if push {
		c.checkin(s.Source, "collecting", fmt.Sprintf("%d categories", len(s.Selected)))
	}
	res, err := s.Run(ctx)
	if err != nil {
		if push {
			c.checkin(s.Source, "failed", err.Error())
		}
		return err
	}
	fmt.Printf("\n  Package   %s\n  Size      %s\n  SHA-256   %s\n  Steps     %d run, %d failed (see collection.log in the package)\n  Took      %s\n",
		res.ZipPath, humanSize(res.Size), res.SHA256, len(res.Manifest.Actions), res.Failed, time.Since(start).Round(time.Second))
	if !push {
		return nil
	}
	fmt.Println("\n  Uploading to the case server ...")
	c.checkin(s.Source, "uploading", humanSize(res.Size))
	r, err := transport.Push(res.ZipPath, transport.PushMeta{Case: s.Case, SourceID: s.Source.SourceID, Hostname: s.Source.Hostname,
		Platform: s.Source.Platform, SHA256: res.SHA256, Collected: res.Manifest.Started}, c.pushOpts())
	if err != nil {
		c.checkin(s.Source, "failed", "upload: "+err.Error())
		fmt.Printf("  Upload failed: %v\n  The package is safe in %s. Retry with:\n    ircollect push %q\n", err, c.cfg.Out, res.ZipPath)
		return nil
	}
	fmt.Printf("  Stored on server as %s (receipt #%d, hash verified by server)\n", r.StoredAs, r.Seq)
	c.checkin(s.Source, "done", fmt.Sprintf("%d steps, %d failed", len(res.Manifest.Actions), res.Failed))
	return nil
}

func humanSize(n int64) string {
	const u = 1024
	if n < u {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(u), 0
	for m := n / u; m >= u; m /= u {
		div *= u
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func runLocal(args []string) error {
	fs := newFlags("collect")
	var c common
	c.register(fs)
	noShadow := fs.Bool("no-shadow", false, "Windows: never create a volume shadow copy to read locked files")
	if err := fs.Parse(args); err != nil {
		return err
	}
	fmt.Printf("ircollect %s - identifying this machine ...\n", model.Version)
	fp := fingerprint.Local()
	printFingerprint(fp)
	if err := c.finalize(fs); err != nil {
		return err
	}
	if fp.HasTag("esxi") && !strings.HasPrefix(c.cfg.Out, "/vmfs/volumes/") {
		fmt.Println("\n  ! ESXi has a small RAM disk. Write output to a datastore, e.g.")
		fmt.Println("    --out /vmfs/volumes/datastore1/ircollect")
	}
	if !fp.IsAdmin {
		fmt.Println("\n  ! Not running as administrator/root: many logs will be unreadable.")
	}
	if c.fleet {
		if err := c.applyPlan(); err != nil {
			return err
		}
	}
	profiles, err := profile.Load(c.cfg.ProfilesDir)
	if err != nil {
		return err
	}
	cats := profile.Applicable(profiles, fp, model.KindHost, splitList(c.forced))
	chosen, err := c.choose(cats, fp.IsAdmin)
	if err != nil {
		return err
	}
	since, err := c.resolveSince(fp)
	if err != nil {
		return err
	}
	s := &collect.Session{Source: fp, Selected: chosen, Mode: "local", Case: c.cfg.Case, Operator: c.cfg.Operator,
		OutRoot: c.cfg.Out, ToolsDir: c.cfg.Tools, Days: c.days, Keep: c.keep, Exclude: []string{exeDir()}, Since: since}
	c.attachKit(s)
	lr := &collect.LocalRunner{NoShadow: *noShadow, Log: s.Logf}
	s.Runner = lr
	return c.execute(s)
}

func runRemote(args []string) error {
	fs := newFlags("remote")
	var c common
	c.register(fs)
	host := fs.String("host", "", "device address")
	port := fs.Int("port", 22, "SSH port")
	user := fs.String("user", "", "SSH user (read-only account recommended)")
	key := fs.String("key", "", "SSH private key file")
	hostKey := fs.String("host-key", "", "expected SSH host key, SHA256:... (refuse to connect otherwise)")
	askEnable := fs.Bool("enable", false, "prompt for an enable password (Cisco ASA/IOS)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *host == "" || *user == "" {
		return errors.New("--host and --user are required")
	}
	if err := c.finalize(fs); err != nil {
		return err
	}
	pw := os.Getenv("IRCOLLECT_SSH_PASSWORD")
	if pw == "" && *key == "" {
		pw = askSecret(fmt.Sprintf("Password for %s@%s: ", *user, *host))
	}
	enable := os.Getenv("IRCOLLECT_ENABLE_PASSWORD")
	if *askEnable && enable == "" {
		enable = askSecret("Enable password: ")
	}
	fmt.Printf("Connecting to %s:%d ...\n", *host, *port)
	conn, err := remote.Dial(remote.Options{Host: *host, Port: *port, User: *user, Password: pw, KeyFile: *key, HostKeySHA256: *hostKey})
	if err != nil {
		return err
	}
	fmt.Printf("  Host key %s %s\n  Identifying the device ...\n", conn.HostKeyType, conn.HostKey)
	profiles, err := profile.Load(c.cfg.ProfilesDir)
	if err != nil {
		conn.Close()
		return err
	}
	fp, dev, err := remote.Fingerprint(context.Background(), conn, "", enable)
	if err != nil {
		conn.Close()
		return err
	}
	printFingerprint(fp)
	cats := profile.Applicable(profiles, fp, "", splitList(c.forced))
	// Only host/network profiles apply over SSH.
	var usable []profile.Selected
	for _, s := range cats {
		if s.Profile.Kind != model.KindCloud {
			usable = append(usable, s)
		}
	}
	chosen, err := c.choose(usable, fp.IsAdmin || fp.Kind == model.KindNetwork)
	if err != nil {
		conn.Close()
		return err
	}
	if dev.Shell != nil {
		// Session-only settings such as "terminal length 0". Never config changes.
		done := map[string]bool{}
		for _, s := range chosen {
			if done[s.Profile.ID] {
				continue
			}
			done[s.Profile.ID] = true
			for _, cmd := range s.Profile.Setup {
				cctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				if _, err := dev.Shell.Run(cctx, cmd, enable); err != nil {
					fmt.Printf("  setup %q: %v\n", cmd, err)
				}
				cancel()
			}
		}
	}
	s := &collect.Session{Source: fp, Selected: chosen, Mode: "remote", Case: c.cfg.Case, Operator: c.cfg.Operator,
		OutRoot: c.cfg.Out, ToolsDir: c.cfg.Tools, Days: c.days, Keep: c.keep,
		Notes: []string{"collected over SSH from " + *host + " by " + hostName() + "; host key " + conn.HostKey}}
	s.Runner = &remote.Runner{Dev: dev, Log: s.Logf}
	if dev.Exec {
		// The device's own clock is what its logs use: compare it with ours.
		if off, rtt, err := remote.DeviceClock(context.Background(), conn); err == nil {
			ck := clock.Check("device", "device clock vs collector clock (add the collector's own offset, if any)", off, rtt)
			s.Clock = append(s.Clock, ck)
		}
	} else {
		s.Notes = append(s.Notes, "device clock not measured automatically (CLI device); compare 'show clock' output in the package with the collection time")
	}
	c.attachKit(s) // C2 sweep over the device output
	return c.execute(s)
}

func hostName() string {
	h, _ := os.Hostname()
	return h
}

func runCloud(args []string) error {
	fs := newFlags("cloud")
	var c common
	c.register(fs)
	provider := fs.String("provider", "", "aws, azure, gcp, m365, kubernetes or okta (default: ask, or the only one signed in)")
	var opt cloud.Options
	fs.StringVar(&opt.Tenant, "tenant", "", "M365 tenant domain, e.g. contoso.onmicrosoft.com")
	fs.StringVar(&opt.AppID, "app-id", "", "M365 app registration client ID (certificate sign-in)")
	fs.StringVar(&opt.CertThumb, "cert-thumbprint", "", "certificate thumbprint for --app-id")
	fs.StringVar(&opt.AWSProfile, "aws-profile", "", "AWS CLI profile to use")
	fs.StringVar(&opt.KubeContext, "kube-context", "", "Kubernetes: kubectl context (default: current)")
	fs.StringVar(&opt.OktaOrg, "okta-org", "", "Okta: org URL, e.g. https://example.okta.com (API token in OKTA_API_TOKEN)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := c.finalize(fs); err != nil {
		return err
	}
	fmt.Println("Checking cloud access from this workstation ...")
	cands := cloud.Detect(opt)
	var ready []cloud.Candidate
	for _, cd := range cands {
		mark := "-"
		if cd.Ready {
			mark = "+"
			ready = append(ready, cd)
		}
		fmt.Printf("  %s %-6s %s\n", mark, cd.Provider, cd.Detail)
	}
	var pick *cloud.Candidate
	for i := range ready {
		if ready[i].Provider == *provider {
			pick = &ready[i]
		}
	}
	switch {
	case pick != nil:
	case *provider != "":
		return fmt.Errorf("%s is not ready (see above)", *provider)
	case len(ready) == 1:
		pick = &ready[0]
	case len(ready) == 0:
		return errors.New("no cloud provider is ready; sign in with its CLI first")
	default:
		if !interactive() {
			return errors.New("several providers are signed in; choose one with --provider")
		}
		names := []string{}
		for _, r := range ready {
			names = append(names, r.Provider)
		}
		ans := ask(fmt.Sprintf("Collect from which? (%s): ", strings.Join(names, "/")))
		for i := range ready {
			if ready[i].Provider == ans {
				pick = &ready[i]
			}
		}
		if pick == nil {
			return errors.New("no provider chosen")
		}
	}
	fp := pick.FP
	printFingerprint(fp)
	profiles, err := profile.Load(c.cfg.ProfilesDir)
	if err != nil {
		return err
	}
	cats := profile.Applicable(profiles, fp, model.KindCloud, splitList(c.forced))
	chosen, err := c.choose(cats, true)
	if err != nil {
		return err
	}
	s := &collect.Session{Source: fp, Selected: chosen, Mode: "cloud", Case: c.cfg.Case, Operator: c.cfg.Operator,
		OutRoot: c.cfg.Out, ToolsDir: c.cfg.Tools, Days: c.days, Keep: c.keep,
		Notes: []string{"collected via provider APIs from analyst workstation " + hostName()}}
	s.Runner = &collect.LocalRunner{NoShadow: true}
	c.attachKit(s) // C2 sweep over the cloud logs
	if pick.Provider == "aws" {
		s.Regions = cloud.AWSRegions(opt)
	}
	if pick.Provider == "m365" {
		s.PwshPreamble = cloud.M365Preamble(opt)
	}
	return c.execute(s)
}

func runServe(args []string) error {
	fs := newFlags("serve")
	listen := fs.String("listen", ":8443", "address to listen on")
	store := fs.String("store", "ircollect-store", "directory where packages are kept")
	token := fs.String("token", os.Getenv("IRCOLLECT_TOKEN"), "shared case token (or IRCOLLECT_TOKEN); at least 16 characters")
	hosts := fs.String("hosts", "", "comma-separated names/IPs for the certificate")
	maxGB := fs.Int64("max-gb", 0, "reject uploads larger than this many GB (0 = no limit)")
	requireHost := fs.Bool("require-host-tokens", false, "refuse uploads with the case token: every host must enrol for its own token")
	tokenDays := fs.Int("host-token-days", 30, "how long per-host tokens stay valid")
	plan := fs.String("plan", "", "fleet collection plan (YAML: days, only, add, skip, note)")
	expect := fs.String("expect", "", "file listing expected hosts, one per line: hostname[,ip]")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg := transport.ServerConfig{Listen: *listen, Store: *store, Token: *token, Hosts: splitList(*hosts), MaxBytes: *maxGB << 30,
		RequireHostTokens: *requireHost, HostTokenTTL: time.Duration(*tokenDays) * 24 * time.Hour, PlanFile: *plan, ExpectFile: *expect}
	return transport.Serve(cfg, func(pin string) {
		abs, _ := filepath.Abs(*store)
		fmt.Printf("ircollect case server %s\n  Listening  https://%s\n  Store      %s\n  Pin        %s\n\n", model.Version, *listen, abs, pin)
		fmt.Println("  Give collectors: --server https://<this-host>" + portOf(*listen) + " --token <token> --pin " + pin)
		fmt.Println("  or put them in ircollect.json next to the collector.")
		fmt.Println("  Fleet dashboard: https://<this-host>" + portOf(*listen) + "/dashboard (password: the case token)")
		fmt.Println()
	})
}

func portOf(listen string) string {
	if i := strings.LastIndex(listen, ":"); i >= 0 {
		return listen[i:]
	}
	return ""
}

func runPush(args []string) error {
	fs := newFlags("push")
	var c common
	c.register(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("give one or more package .zip or .zip.age files")
	}
	// push does not need a case prompt: the case comes from each manifest.
	c.cfg.Case = "push"
	if err := c.finalize(fs); err != nil {
		return err
	}
	if c.cfg.Server == "" {
		return errors.New("--server is required")
	}
	failed := 0
	for _, p := range fs.Args() {
		meta, err := pushMeta(p)
		if err != nil {
			fmt.Printf("  %s: %v\n", p, err)
			failed++
			continue
		}
		r, err := transport.Push(p, meta, c.pushOpts())
		if err != nil {
			fmt.Printf("  %s: %v\n", filepath.Base(p), err)
			failed++
			continue
		}
		if r.Status == "duplicate" {
			fmt.Printf("  %s: already on the server as %s (hash matches)\n", filepath.Base(p), r.StoredAs)
		} else {
			fmt.Printf("  %s: stored as %s (receipt #%d)\n", filepath.Base(p), r.StoredAs, r.Seq)
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d package(s) not sent", failed)
	}
	return nil
}

func readSidecar(zipPath string) (*model.Manifest, error) {
	b, err := os.ReadFile(strings.TrimSuffix(zipPath, ".zip") + ".manifest.json")
	if err != nil {
		return nil, fmt.Errorf("manifest beside the package not found: %w", err)
	}
	var m model.Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	if m.Source == nil {
		return nil, errors.New("manifest has no source")
	}
	return &m, nil
}

func runVerify(args []string) int {
	fs := newFlags("verify")
	ids := identityFlag(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	args = fs.Args()
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: ircollect verify [--identity lab.txt] <package.zip | package.zip.age | store directory | acquisition folder>")
		return 2
	}
	var r transport.VerifyReport
	if *ids != "" {
		idents, err := seal.LoadIdentities(splitList(*ids))
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		r.Identities = idents
	}
	for _, p := range args {
		fi, err := os.Stat(p)
		if err != nil {
			r.Problems = append(r.Problems, err.Error())
			continue
		}
		if fi.IsDir() && acquire.IsAcquisitionDir(p) {
			rec, probs, err := acquire.Verify(p)
			if err != nil {
				r.Problems = append(r.Problems, p+": "+err.Error())
				continue
			}
			for _, it := range rec.Items {
				r.Artifacts += len(it.Files)
			}
			r.Packages++
			for _, x := range probs {
				r.Problems = append(r.Problems, filepath.Base(p)+": "+x)
			}
		} else if fi.IsDir() {
			transport.VerifyStore(p, &r)
		} else {
			transport.VerifyPackage(p, "", &r)
		}
	}
	fmt.Printf("Checked %d package(s), %d artifact(s).\n", r.Packages, r.Artifacts)
	if r.SealedOnlyHash > 0 {
		fmt.Printf("%d sealed package(s) checked by hash only; add --identity to check their contents.\n", r.SealedOnlyHash)
	}
	if len(r.Problems) == 0 {
		fmt.Println("All hashes match. Ledger chain intact.")
		return 0
	}
	fmt.Printf("%d problem(s):\n", len(r.Problems))
	for _, p := range r.Problems {
		fmt.Println("  - " + p)
	}
	return 1
}

func runFingerprint(args []string) error {
	fs := newFlags("fingerprint")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	fp := fingerprint.Local()
	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(fp)
	}
	printFingerprint(fp)
	profiles, err := profile.Load("")
	if err != nil {
		return err
	}
	fmt.Println("\n  Categories available here:")
	for _, s := range profile.Applicable(profiles, fp, model.KindHost, nil) {
		d := " "
		if s.Category.Default {
			d = "*"
		}
		fmt.Printf("   %s %s\n", d, s.Key())
	}
	fmt.Println("\n  * = selected by default")
	return nil
}

func runProfiles(args []string) error {
	fs := newFlags("profiles")
	dir := fs.String("profiles-dir", "", "extra profile directory")
	verbose := fs.Bool("all", false, "show every item")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ps, err := profile.Load(*dir)
	if err != nil {
		return err
	}
	w := io.Writer(os.Stdout)
	for _, p := range ps {
		fmt.Fprintf(w, "\n%s (%s) - %s, matches: %s\n", p.Name, p.ID, p.Kind, strings.Join(p.Match, ", "))
		for _, c := range p.Categories {
			d := " "
			if c.Default {
				d = "*"
			}
			fmt.Fprintf(w, "  %s %-28s %s\n", d, p.ID+"/"+c.ID, c.Name)
			if *verbose {
				for _, it := range c.Items {
					fmt.Fprintf(w, "        - %s [%s]\n", it.Name, it.Type)
				}
			}
		}
	}
	return nil
}

// clockChecks runs the NTP and trusted-time checks requested on the command line.
func (c *common) clockChecks() []model.ClockCheck {
	var out []model.ClockCheck
	if c.ntp != "" {
		if off, rtt, err := clock.SNTP(c.ntp, 5*time.Second); err != nil {
			fmt.Printf("  ! NTP check against %s failed: %v\n", c.ntp, err)
		} else {
			out = append(out, clock.Check("ntp", c.ntp, off, rtt))
		}
	}
	if c.trustedTime != "" {
		if t, err := time.Parse(time.RFC3339, c.trustedTime); err != nil {
			fmt.Printf("  ! --trusted-time %q is not RFC 3339 (e.g. 2026-11-29T10:15:00Z): ignored\n", c.trustedTime)
		} else {
			out = append(out, clock.Manual(t, startTime, "operator-entered trusted time"))
		}
	}
	return out
}

// startTime is when the program started; --trusted-time refers to it.
var startTime = time.Now()

func printClock(checks []model.ClockCheck) {
	for _, ck := range checks {
		if ck.Warning != "" {
			fmt.Printf("\n  !!! CLOCK WARNING (%s, %s): %s\n      Timestamps are kept as they are; the offset is recorded in the manifest\n      and applied when the evidence is analysed.\n", ck.Method, ck.Reference, ck.Warning)
		} else {
			fmt.Printf("  Clock vs %s (%s): offset %+.3f s, within tolerance\n", ck.Method, ck.Reference, ck.OffsetSeconds)
		}
	}
}
