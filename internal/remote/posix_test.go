package remote

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"ircollect/internal/collect"
	"ircollect/internal/model"
	"ircollect/internal/profile"
)

// fakePosix runs exec requests with the local /bin/sh, like an appliance
// with a bash shell.
// fakeBin, when set, is put first on PATH for commands the fake host runs.
var fakeBin string

func fakePosix(t *testing.T) (string, int) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nch := range chans {
					ch, creqs, _ := nch.Accept()
					go func() {
						for r := range creqs {
							if r.Type != "exec" {
								r.Reply(false, nil)
								continue
							}
							var p struct{ Cmd string }
							ssh.Unmarshal(r.Payload, &p)
							r.Reply(true, nil)
							c := exec.Command("/bin/sh", "-c", p.Cmd)
							if fakeBin != "" {
								c.Env = append(os.Environ(), "PATH="+fakeBin+":"+os.Getenv("PATH"))
							}
							c.Stdout, c.Stderr = ch, ch.Stderr()
							c.Run()
							code := uint32(0)
							if c.ProcessState != nil {
								code = uint32(c.ProcessState.ExitCode())
							}
							ch.SendRequest("exit-status", false, ssh.Marshal(struct{ C uint32 }{code}))
							ch.Close()
						}
					}()
				}
			}()
		}
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	var p int
	fmt.Sscan(port, &p)
	return host, p
}

func TestRemotePosixFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs /bin/sh")
	}
	host, port := fakePosix(t)
	conn, err := Dial(Options{Host: host, Port: port, User: "root"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	src := t.TempDir()
	os.MkdirAll(filepath.Join(src, "sub dir"), 0o755)
	os.WriteFile(filepath.Join(src, "a.log"), []byte("alpha\n"), 0o644)
	os.WriteFile(filepath.Join(src, "sub dir", "it's.log"), []byte("quoted name\n"), 0o644)
	want := time.Date(2024, 3, 14, 9, 26, 53, 0, time.UTC)
	os.Chtimes(filepath.Join(src, "a.log"), want, want)
	os.Chtimes(filepath.Join(src, "sub dir", "it's.log"), want, want)

	fp := &model.Fingerprint{Kind: model.KindHost, Platform: "linux", Hostname: "appliance", Tags: []string{"linux"}, MachineID: "m-1"}
	fp.ComputeSourceID()
	dev := &Device{Conn: conn, Exec: true}
	cat := profile.Category{ID: "c", Name: "c", Items: []profile.Item{
		{ID: "files", Name: "files", Type: "files", Recursive: true, Paths: []string{src}},
		{ID: "glob", Name: "glob", Type: "files", Paths: []string{filepath.Join(src, "*.log")}},
		{ID: "cmd", Name: "cmd", Type: "command", Cmd: "echo hello-from-remote"},
	}}
	sel := []profile.Selected{{Profile: &profile.Profile{ID: "t", Name: "t", Kind: "host"}, Category: &cat}}
	out := t.TempDir()
	s := &collect.Session{Source: fp, Selected: sel, Mode: "remote", Case: "T-2", Operator: "t", OutRoot: out, Console: io.Discard, Runner: &Runner{Dev: dev}}
	res, err := s.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range res.Manifest.Actions {
		if a.Error != "" || a.Skipped {
			t.Fatalf("action %s: err=%q skip=%q", a.Item, a.Error, a.SkipReason)
		}
	}
	got := map[string]bool{}
	for _, a := range res.Manifest.Artifacts {
		got[filepath.Base(a.Path)] = true
		if strings.HasSuffix(a.Path, ".log") {
			if a.OrigModTime == nil || a.OrigModTime.Unix() != want.Unix() || a.OrigSize == 0 {
				t.Fatalf("remote copy lacks original timestamp/size: %+v", a)
			}
		}
		if a.SourceID != fp.SourceID {
			t.Fatal("artifact not tied to source")
		}
	}
	for _, want := range []string{"a.log", "it's.log", "cmd.txt"} {
		if !got[want] {
			t.Fatalf("missing %s in %v", want, got)
		}
	}
}

func TestDeviceClockSkew(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs /bin/sh")
	}
	fakeBin = t.TempDir()
	defer func() { fakeBin = "" }()
	// A device whose clock runs 10 minutes slow.
	os.WriteFile(filepath.Join(fakeBin, "date"), []byte("#!/bin/sh\necho $(( $(/bin/date -u +%s) - 600 ))\n"), 0o755)
	host, port := fakePosix(t)
	conn, err := Dial(Options{Host: host, Port: port, User: "root"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	off, _, err := DeviceClock(context.Background(), conn)
	if err != nil {
		t.Fatal(err)
	}
	if off < 598*time.Second || off > 602*time.Second {
		t.Fatalf("device 10 minutes slow should give about +600 s, got %s", off)
	}
}
