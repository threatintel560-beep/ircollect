package collect

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ircollect/internal/model"
	"ircollect/internal/profile"
	"ircollect/internal/scan"
)

func TestXORRoundTrip(t *testing.T) {
	data := []byte("MZ\x90\x00 this would trip antivirus " + strings.Repeat("x", 5000))
	enc, _ := io.ReadAll(&XORStream{R: bytes.NewReader(data)})
	if bytes.Contains(enc, []byte("MZ\x90")) || bytes.Equal(enc, data) {
		t.Fatal("not neutralised")
	}
	dec, _ := io.ReadAll(&XORStream{R: &slowReader{b: enc}})
	if !bytes.Equal(dec, data) {
		t.Fatal("round trip failed across short reads")
	}
}

type slowReader struct{ b []byte }

func (s *slowReader) Read(p []byte) (int, error) {
	if len(s.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p[:minInt(len(p), 7)], s.b)
	s.b = s.b[n:]
	return n, nil
}

// TestSessionExtrasAndC2 runs a session with an operator-chosen file, a
// pre-scan and the C2 sweep, then checks the manifest and the stored bytes.
func TestSessionExtrasAndC2(t *testing.T) {
	src := t.TempDir()
	payload := filepath.Join(src, "invoice.iso")
	orig := []byte("ISO payload contacting evil-c2.example")
	os.WriteFile(payload, orig, 0o644)
	cmdOut := filepath.Join(src, "conns.txt")
	os.WriteFile(cmdOut, []byte("tcp 10.0.0.2:5000 203.0.113.66:443 ESTABLISHED\n"), 0o644)

	iocDir := t.TempDir()
	os.WriteFile(filepath.Join(iocDir, "c2-iocs.txt"), []byte("evil-c2.example\n203.0.113.66\n"), 0o644)
	iocs, _ := scan.LoadIOCs(iocDir)

	cat := profile.Category{ID: "c", Name: "c", Items: []profile.Item{
		{ID: "conns", Name: "conns", Type: "files", Paths: []string{cmdOut}},
		{ID: "skipme", Name: "skip me", Type: "command", Cmd: "echo should-not-run"},
	}}
	p := &profile.Profile{ID: "t", Name: "t", Kind: "host"}
	fp := &model.Fingerprint{Platform: "linux", Hostname: "h1", MachineID: "m"}
	fp.ComputeSourceID()
	out := t.TempDir()
	s := &Session{Source: fp, Selected: []profile.Selected{{Profile: p, Category: &cat}}, Mode: "local", Case: "T-3",
		Operator: "t", OutRoot: out, Console: io.Discard, Runner: &LocalRunner{}, IOCs: iocs,
		ItemFilter: func(k string) bool { return k != "t/c/skipme" },
		ExtraFiles: []ChosenFile{{Path: payload, Group: "user-files", Reason: "downloaded from https://evil.example"}},
		PreScan:    &scan.Result{Findings: []scan.Finding{{Type: "yara", Path: payload, Rule: "X", Score: 85}}},
	}
	res, err := s.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range res.Manifest.Actions {
		if a.Item == "skipme" {
			t.Fatal("item filtered out by the operator still ran")
		}
	}
	m := res.Manifest
	// One C2 hit: the connection table. The neutralised payload is not swept.
	if m.Findings == nil || m.Findings.Alerts != 1 || m.Findings.C2Hits != 1 {
		t.Fatalf("findings summary: %+v", m.Findings)
	}
	var art *model.Artifact
	for i := range m.Artifacts {
		if strings.HasSuffix(m.Artifacts[i].Path, "invoice.iso"+NeutralSuffix) {
			art = &m.Artifacts[i]
		}
	}
	if art == nil {
		t.Fatalf("chosen file missing: %+v", m.Artifacts)
	}
	want := sha256.Sum256(orig)
	if art.OrigSHA256 != hex.EncodeToString(want[:]) || art.Encoding == "" || art.Reason == "" || art.OrigPath != payload {
		t.Fatalf("neutralised artifact metadata: %+v", art)
	}
	zr, err := zip.OpenReader(res.ZipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	var stored []byte
	sawC2 := false
	for _, f := range zr.File {
		if strings.HasSuffix(f.Name, art.Path) {
			rc, _ := f.Open()
			stored, _ = io.ReadAll(rc)
			rc.Close()
		}
		if strings.HasSuffix(f.Name, "artifacts/_scan/c2-hits.jsonl") {
			sawC2 = true
		}
	}
	if bytes.Contains(stored, []byte("ISO payload")) {
		t.Fatal("payload stored in clear")
	}
	dec, _ := io.ReadAll(&XORStream{R: bytes.NewReader(stored)})
	if !bytes.Equal(dec, orig) {
		t.Fatal("decoded payload differs from original")
	}
	if !sawC2 {
		t.Fatal("C2 sweep results missing from package")
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
