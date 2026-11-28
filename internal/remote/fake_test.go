package remote

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"ircollect/internal/collect"
	"ircollect/internal/model"
	"ircollect/internal/profile"
)

const fakeVersion = `Cisco IOS XE Software, Version 17.09.04a
Cisco IOS Software [Cupertino], ISR Software (X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 17.9.4a, RELEASE SOFTWARE (fc3)
edge-rtr1 uptime is 41 weeks, 2 days, 3 hours
System image file is "bootflash:isr4300-universalk9.17.09.04a.SPA.bin"
cisco ISR4331/K9 (1RU) processor with 1795979K/6147K bytes of memory.
Processor board ID FDO21520XYZ
`

// fakeIOS emulates an IOS XE CLI: echoes input, pages long output, has no
// exec channel (like many network OSes).
func fakeIOS(t *testing.T) (addr string, stop func()) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	cfg := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		if string(pw) == "pw" {
			return nil, nil
		}
		return nil, fmt.Errorf("denied")
	}}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go serveConn(nc, cfg)
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

func serveConn(nc net.Conn, cfg *ssh.ServerConfig) {
	_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nch := range chans {
		ch, creqs, _ := nch.Accept()
		go func() {
			for r := range creqs {
				switch r.Type {
				case "exec":
					r.Reply(true, nil)
					io.WriteString(ch.Stderr(), "% Invalid input detected\n")
					ch.SendRequest("exit-status", false, ssh.Marshal(struct{ C uint32 }{1}))
					ch.Close()
				case "pty-req":
					r.Reply(true, nil)
				case "shell":
					r.Reply(true, nil)
					go cli(ch)
				default:
					r.Reply(false, nil)
				}
			}
		}()
	}
}

func cli(ch ssh.Channel) {
	prompt := "edge-rtr1>"
	io.WriteString(ch, "\r\nUnauthorized access prohibited\r\n\r\n"+prompt)
	paging := true
	buf := make([]byte, 1)
	var line []byte
	for {
		if _, err := ch.Read(buf); err != nil {
			return
		}
		if buf[0] != '\n' {
			line = append(line, buf[0])
			continue
		}
		cmd := strings.TrimSpace(string(line))
		line = line[:0]
		io.WriteString(ch, cmd+"\r\n") // echo
		var out string
		switch cmd {
		case "":
		case "enable":
			io.WriteString(ch, "Password: ")
			pw := []byte{}
			for {
				ch.Read(buf)
				if buf[0] == '\n' {
					break
				}
				pw = append(pw, buf[0])
			}
			if string(pw) == "secret" {
				prompt = "edge-rtr1#"
			} else {
				out = "% Access denied\r\n"
			}
		case "terminal length 0":
			paging = false
		case "show version":
			out = strings.ReplaceAll(fakeVersion, "\n", "\r\n")
		case "show running-config":
			var b strings.Builder
			for i := 0; i < 60; i++ {
				fmt.Fprintf(&b, "interface GigabitEthernet0/0/%d\r\n description link %d #not-a-prompt\r\n", i, i)
			}
			out = b.String()
		case "exit":
			ch.Close()
			return
		default:
			out = "% Invalid input detected at '^' marker.\r\n"
		}
		lines := strings.SplitAfter(out, "\r\n")
		for i, l := range lines {
			io.WriteString(ch, l)
			if paging && i > 0 && i%24 == 0 && i < len(lines)-1 {
				io.WriteString(ch, " --More-- ")
				ch.Read(buf) // space
				io.WriteString(ch, "\b\b\b\b\b\b\b\b\b\b          \b\b\b\b\b\b\b\b\b\b")
			}
		}
		io.WriteString(ch, prompt)
	}
}

func TestFakeIOSEndToEnd(t *testing.T) {
	addr, stop := fakeIOS(t)
	defer stop()
	host, port, _ := net.SplitHostPort(addr)
	var p int
	fmt.Sscan(port, &p)
	conn, err := Dial(Options{Host: host, Port: p, User: "ir", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	fp, dev, err := Fingerprint(ctx, conn, "", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if fp.Platform != "cisco-iosxe" || fp.Serial != "FDO21520XYZ" || fp.Hostname != "edge-rtr1" {
		t.Fatalf("fingerprint wrong: platform=%s serial=%s host=%s", fp.Platform, fp.Serial, fp.Hostname)
	}
	if fp.Vars["image"] != "bootflash:isr4300-universalk9.17.09.04a.SPA.bin" {
		t.Fatalf("image var = %q", fp.Vars["image"])
	}
	if !fp.HasTag("cisco-ios") || fp.SourceID == "" {
		t.Fatalf("tags %v id %q", fp.Tags, fp.SourceID)
	}

	// enable must learn the new prompt, then paging must be handled.
	if _, err := dev.Shell.Run(ctx, "enable", "secret"); err != nil {
		t.Fatal(err)
	}
	if dev.Shell.Prompt() != "edge-rtr1#" {
		t.Fatalf("prompt after enable = %q", dev.Shell.Prompt())
	}
	out, err := dev.Shell.Run(ctx, "show running-config", "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "More") || !strings.Contains(out, "GigabitEthernet0/0/59") || strings.Contains(out, "show running-config") {
		t.Fatalf("paged output not clean:\n%s", out)
	}
	if n := strings.Count(out, "interface "); n != 60 {
		t.Fatalf("got %d interfaces, want 60", n)
	}

	// Full session through the collector with the real cisco-ios profile.
	ps, err := profile.Load("")
	if err != nil {
		t.Fatal(err)
	}
	cats := profile.Applicable(ps, fp, "", nil)
	var chosen []profile.Selected
	for _, c := range cats {
		if c.Category.ID == "identity" || c.Category.ID == "config" {
			chosen = append(chosen, c)
		}
	}
	dir := t.TempDir()
	s := &collect.Session{Source: fp, Selected: chosen, Mode: "remote", Case: "T-1", Operator: "test", OutRoot: dir, Console: io.Discard}
	s.Runner = &Runner{Dev: dev}
	res, err := s.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Manifest.Source.SourceID != fp.SourceID {
		t.Fatal("manifest source mismatch")
	}
	found := false
	for _, a := range res.Manifest.Artifacts {
		if a.SourceID != fp.SourceID {
			t.Fatalf("artifact %s not tied to source", a.Path)
		}
		if strings.HasSuffix(a.Path, "config/running/running.txt") {
			found = true
		}
	}
	if !found {
		t.Fatalf("running config missing; artifacts: %+v", res.Manifest.Artifacts)
	}
	if _, err := os.Stat(filepath.Join(dir, filepath.Base(res.ZipPath))); err != nil {
		t.Fatal(err)
	}
	_ = model.KindNetwork
}
