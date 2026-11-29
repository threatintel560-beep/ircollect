package cli

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"ircollect/internal/collect"
	"ircollect/internal/model"
	"ircollect/internal/seal"
	"ircollect/internal/transport"
)

// encryptKeys returns the lab public keys from --encrypt-to / encrypt_to.
func (c *common) encryptKeys() []string {
	if c.encryptTo != "" {
		return splitList(c.encryptTo)
	}
	return c.cfg.EncryptTo
}

// enroll swaps the case token for a token bound to this source. Old servers
// without enrolment keep using the case token.
func (c *common) enroll(src *model.Fingerprint) {
	tok, err := transport.Enroll(c.pushOpts(), src.SourceID, src.Hostname)
	if err != nil {
		fmt.Printf("  (per-host token not issued: %v; using the case token)\n", err)
		return
	}
	c.hostToken = tok
	fmt.Println("  Enrolled with the case server: uploads use a token bound to this machine.")
}

func (c *common) checkin(src *model.Fingerprint, state, msg string) {
	if c.cfg.Server == "" || c.noPush {
		return
	}
	if err := transport.Checkin(c.pushOpts(), src.SourceID, src.Hostname, src.Platform, src.IPs, state, msg); err != nil && c.fleet {
		fmt.Printf("  (fleet check-in failed: %v)\n", err)
	}
}

// applyPlan fetches the fleet plan and turns it into the selection flags.
func (c *common) applyPlan() error {
	if c.cfg.Server == "" {
		return errors.New("--fleet needs a case server (--server, --token, --pin or ircollect.json)")
	}
	p, err := transport.FetchPlan(c.pushOpts())
	if err != nil {
		return fmt.Errorf("fetching the fleet plan: %w", err)
	}
	c.yes = true
	if p.Days > 0 {
		c.days = p.Days
	}
	switch {
	case len(p.Only) > 0:
		c.only = strings.Join(p.Only, ",")
	case len(p.Add) > 0:
		c.defaults = false
		c.addPlan = p.Add
	default:
		c.defaults = true
	}
	if len(p.Skip) > 0 {
		c.skip = strings.Join(append(splitList(c.skip), p.Skip...), ",")
	}
	note := p.Note
	if note == "" {
		note = "defaults"
	}
	fmt.Printf("  Fleet plan from the case server: %s (days %d)\n", note, c.days)
	return nil
}

// resolveSince turns --since (RFC 3339, a duration like 72h, or "last")
// into a time.
func (c *common) resolveSince(src *model.Fingerprint) (*time.Time, error) {
	if c.since == "" {
		return nil, nil
	}
	var t time.Time
	switch {
	case c.since == "last":
		if c.cfg.Server == "" {
			return nil, errors.New("--since last needs a case server")
		}
		last, err := transport.LastCollected(c.pushOpts(), src.SourceID)
		if err != nil {
			return nil, err
		}
		if last.IsZero() {
			fmt.Println("  No earlier package from this machine on the server: collecting everything.")
			return nil, nil
		}
		t = last
	default:
		if d, err := time.ParseDuration(c.since); err == nil {
			t = time.Now().Add(-d)
		} else if t, err = time.Parse(time.RFC3339, c.since); err != nil {
			return nil, fmt.Errorf("--since: use RFC 3339, a duration such as 72h, or 'last'")
		}
	}
	t = t.UTC()
	fmt.Printf("  Incremental: log files unchanged since %s are skipped.\n", t.Format(time.RFC3339))
	return &t, nil
}

func runKeygen(args []string) error {
	fs := newFlags("keygen")
	out := fs.String("out", "ircollect-lab-identity.txt", "where to write the secret lab identity (keep it off field kits)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pub, err := seal.GenerateIdentity(*out)
	if err != nil {
		return err
	}
	fmt.Printf("Lab identity written to %s (secret: keep it in the lab, back it up).\n\nPublic key for collectors (ircollect.json \"encrypt_to\" or --encrypt-to):\n\n  %s\n", *out, pub)
	return nil
}

func identityFlag(fs *flag.FlagSet) *string {
	return fs.String("identity", "", "lab identity file(s) to open sealed packages, comma-separated")
}

func runDecrypt(args []string) error {
	fs := newFlags("decrypt")
	ids := identityFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *ids == "" || fs.NArg() == 0 {
		return errors.New("usage: ircollect decrypt --identity lab.txt <package.zip.age>...")
	}
	idents, err := seal.LoadIdentities(splitList(*ids))
	if err != nil {
		return err
	}
	for _, p := range fs.Args() {
		dst := strings.TrimSuffix(p, seal.Suffix)
		sum, err := seal.OpenFile(p, dst, idents)
		if err != nil {
			return err
		}
		if m, _ := seal.ReadMeta(p); m != nil && m.PlainSHA256 != "" && m.PlainSHA256 != sum {
			return fmt.Errorf("%s: decrypted hash %s does not match the recorded %s", p, sum, m.PlainSHA256)
		}
		fmt.Printf("  %s -> %s (sha256 %s, matches the sealed record)\n", filepath.Base(p), filepath.Base(dst), sum)
	}
	return nil
}

func runRevoke(args []string) error {
	fs := newFlags("revoke")
	store := fs.String("store", "ircollect-store", "case server store")
	reason := fs.String("reason", "revoked by operator", "why")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// Accept flags after the source ID too.
	if fs.NArg() > 1 {
		id := fs.Arg(0)
		if err := fs.Parse(fs.Args()[1:]); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			args = []string{id}
			fs.Parse(args)
		}
	}
	if fs.NArg() != 1 {
		return errors.New("usage: ircollect revoke --store DIR <source-id>")
	}
	if err := transport.Revoke(*store, fs.Arg(0), *reason); err != nil {
		return err
	}
	fmt.Printf("Revoked every host token of %s. Uploads from it are refused from now on.\n", fs.Arg(0))
	return nil
}

func runFleet(args []string) error {
	fs := newFlags("fleet")
	var c common
	c.register(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	c.noCaseCheck = true
	if err := c.finalize(fs); err != nil {
		return err
	}
	if c.cfg.Server == "" {
		return errors.New("--server is required")
	}
	rows, err := transport.FleetStatus(c.pushOpts())
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "EXPECTED\tHOST\tSOURCE ID\tSTATE\tLAST SEEN (UTC)\tPACKAGES\tDETAIL")
	for _, r := range rows {
		if r.Host == nil {
			fmt.Fprintf(tw, "%s\t-\t-\tNOT SEEN\t-\t0\t\n", r.Expected)
			continue
		}
		h := r.Host
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%s\n", firstNonEmpty(r.Expected, "(not listed)"), h.Hostname, h.SourceID, h.State,
			h.LastSeen.Format("01-02 15:04:05"), h.Packages, h.Message)
	}
	tw.Flush()
	fmt.Printf("\nDashboard: %s/dashboard (any user name, password = case token)\n", strings.TrimRight(c.cfg.Server, "/"))
	return nil
}

// pushMeta builds upload metadata for a package or a sealed package.
func pushMeta(path string) (transport.PushMeta, error) {
	sum, _, err := collect.HashFile(path)
	if err != nil {
		return transport.PushMeta{}, err
	}
	if strings.HasSuffix(path, seal.Suffix) {
		m, err := seal.ReadMeta(path)
		if err != nil {
			return transport.PushMeta{}, fmt.Errorf("sealed package without its .meta.json sidecar: %w", err)
		}
		return transport.PushMeta{Case: m.Case, SourceID: m.SourceID, Hostname: m.Hostname, Platform: m.Platform, SHA256: sum, Collected: m.Created}, nil
	}
	m, err := readSidecar(path)
	if err != nil {
		return transport.PushMeta{}, err
	}
	return transport.PushMeta{Case: m.Case, SourceID: m.Source.SourceID, Hostname: m.Source.Hostname, Platform: m.Source.Platform,
		SHA256: sum, Collected: m.Started}, nil
}
