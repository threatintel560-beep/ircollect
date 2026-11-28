package scan

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
)

func writeIOCs(t *testing.T, dir string, sha string) {
	t.Helper()
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "hash-iocs.txt"), []byte("# test\n"+sha+";Test dropper\nnot-a-hash;bad\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "filename-iocs.txt"), []byte(`\\stage2\.dll;85
\\(?=lookahead)x;70
\\svchost\.exe;65;\\Windows\\System32\\
`), 0o644)
	os.WriteFile(filepath.Join(dir, "c2-iocs.txt"), []byte("evil-c2.example\n203.0.113.66\n"), 0o644)
}

func TestIOCLoadAndMatch(t *testing.T) {
	d := t.TempDir()
	writeIOCs(t, d, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
	i, err := LoadIOCs(d)
	if err != nil {
		t.Fatal(err)
	}
	h, f, c := i.Count()
	if h != 1 || f != 2 || c != 2 || i.Skipped != 2 {
		t.Fatalf("counts h=%d f=%d c=%d skipped=%d", h, f, c, i.Skipped)
	}
	if _, ok := i.MatchFilename(`C:\Users\bob\AppData\Roaming\stage2.dll`); !ok {
		t.Fatal("windows path should match")
	}
	if _, ok := i.MatchFilename(`/tmp/x/STAGE2.DLL`); !ok {
		t.Fatal("unix path with backslash pattern should match, case-insensitive")
	}
	if _, ok := i.MatchFilename(`C:\Windows\System32\svchost.exe`); ok {
		t.Fatal("false-positive pattern should suppress the match")
	}
	if _, ok := i.MatchFilename(`C:\Users\bob\svchost.exe`); !ok {
		t.Fatal("svchost outside System32 should match")
	}
}

func TestC2Search(t *testing.T) {
	d := t.TempDir()
	writeIOCs(t, d, "")
	i, _ := LoadIOCs(d)
	p := filepath.Join(d, "netstat.txt")
	os.WriteFile(p, []byte("TCP 10.0.0.5:51515 203.0.113.66:443 ESTABLISHED\nGET https://cdn.evil-c2.example/a.bin\nnot-evil-c2.example.org\n10.203.0.113.66\n"), 0o644)
	hits, err := i.SearchC2(p, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, h := range hits {
		got[h.Indicator] = h.Count
	}
	if got["203.0.113.66"] != 1 {
		t.Fatalf("IP should match once (not inside a longer dotted token): %v", got)
	}
	if got["evil-c2.example"] != 1 {
		t.Fatalf("sub-domain should match its parent once, unrelated .org should not: %v", got)
	}
}

func TestEngineIOCsAndYARA(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "stage2.dll"), []byte("hello"), 0o644)
	os.WriteFile(filepath.Join(root, "empty.bin"), []byte{}, 0o644)
	os.WriteFile(filepath.Join(root, "shell.php"), []byte(`<?php @eval($_POST["cmd"]); ?>`), 0o644)
	os.WriteFile(filepath.Join(root, "clean.txt"), []byte("nothing here"), 0o644)
	iocDir := t.TempDir()
	writeIOCs(t, iocDir, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") // sha256 of empty file
	i, _ := LoadIOCs(iocDir)

	rules := filepath.Join(t.TempDir(), "t.yar")
	os.WriteFile(rules, []byte(`rule Test_PHP_Eval { meta: description = "eval of request input" score = 75 strings: $a = "eval($_POST" condition: $a }`), 0o644)
	yr := os.Getenv("IRCOLLECT_TEST_YR")
	if yr == "" {
		yr = FindYara(filepath.Join("..", "..", "dist", "kits", "ircollect-kit-"+runtime.GOOS+"-"+runtime.GOARCH, "tools"))
	}
	o := Options{Roots: []string{root}, IOCs: i}
	if yr != "" {
		o.YaraBin, o.YaraRules = yr, []string{rules}
	}
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	types := map[string]Finding{}
	for _, f := range res.Findings {
		types[f.Type+":"+filepath.Base(f.Path)] = f
	}
	if _, ok := types["filename:stage2.dll"]; !ok {
		t.Fatalf("filename IOC missing: %+v", res.Findings)
	}
	if f, ok := types["hash:empty.bin"]; !ok || f.Score != 100 {
		t.Fatalf("hash IOC missing: %+v", res.Findings)
	}
	if yr == "" {
		t.Log("YARA-X not found; skipped content matching (build a kit or set IRCOLLECT_TEST_YR)")
		return
	}
	f, ok := types["yara:shell.php"]
	if !ok {
		t.Fatalf("YARA finding missing (yara error %q): %+v", res.YaraError, res.Findings)
	}
	if f.Score != 75 || f.Description != "eval of request input" || f.SHA256 == "" {
		t.Fatalf("YARA metadata not parsed: %+v", f)
	}
	if res.Findings[0].Score < res.Findings[len(res.Findings)-1].Score {
		t.Fatal("findings should be sorted by score")
	}
}

func TestExcludeKit(t *testing.T) {
	root := t.TempDir()
	kit := filepath.Join(root, "kit")
	os.MkdirAll(kit, 0o755)
	os.WriteFile(filepath.Join(kit, "stage2.dll"), []byte("x"), 0o644)
	iocDir := t.TempDir()
	writeIOCs(t, iocDir, "")
	i, _ := LoadIOCs(iocDir)
	res, _ := Run(context.Background(), Options{Roots: []string{root}, Exclude: []string{kit}, IOCs: i})
	if len(res.Findings) != 0 {
		t.Fatalf("excluded kit folder was scanned: %+v", res.Findings)
	}
}

func TestNoticeCap(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < noticeCap+12; i++ {
		os.WriteFile(filepath.Join(root, "CVE-2026-"+itoa5(10000+i)+".json"), []byte("x"), 0o644)
	}
	os.WriteFile(filepath.Join(root, "stage2.dll"), []byte("y"), 0o644)
	iocDir := t.TempDir()
	writeIOCs(t, iocDir, "")
	os.WriteFile(filepath.Join(iocDir, "filename-extra-iocs.txt"), []byte(`\\(cve|CVE)-20[0-9]{2}-[0-9]{4,5};55`+"\n"), 0o644)
	i, _ := LoadIOCs(iocDir)
	res, err := Run(context.Background(), Options{Roots: []string{root}, IOCs: i})
	if err != nil {
		t.Fatal(err)
	}
	if res.Suppressed != 12 || len(res.Findings) != noticeCap+1 {
		t.Fatalf("suppressed=%d listed=%d", res.Suppressed, len(res.Findings))
	}
	if res.Findings[0].Score != 85 {
		t.Fatal("the high-score finding must survive and sort first")
	}
}

func itoa5(n int) string { return strconv.Itoa(n) }
