//go:build !windows

package userfiles

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestInventorySuggestions(t *testing.T) {
	root := t.TempDir()
	dl := filepath.Join(root, "Downloads")
	os.MkdirAll(filepath.Join(dl, "node_modules"), 0o755)
	write := func(name string, age time.Duration, size int) string {
		p := filepath.Join(dl, name)
		os.WriteFile(p, make([]byte, size), 0o644)
		mt := time.Now().Add(-age)
		os.Chtimes(p, mt, mt)
		return p
	}
	write("invoice.iso", time.Hour, 100)
	write("old-setup.exe", 400*24*time.Hour, 100)
	write("photo.jpg", time.Hour, 100)
	write("big.zip", time.Hour, 3<<20)
	write("node_modules/x.js", time.Hour, 10)
	pic := write("from-web.jpg", time.Hour, 10)
	odd := write("report.bin", time.Hour, 10)
	if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
		name := "user.xdg.origin.url"
		val := []byte("https://evil.example/report.bin")
		if runtime.GOOS == "darwin" {
			name = "com.apple.metadata:kMDItemWhereFroms"
			val = whereFroms("https://evil.example/report.bin", "https://mail.example/")
		}
		if err := unix.Setxattr(odd, name, val, 0); err != nil {
			t.Logf("cannot set xattr here (%v); origin checks skipped", err)
		}
		unix.Setxattr(pic, name, val, 0)
	}
	entries, err := Inventory(context.Background(), Options{Roots: []string{dl}, Days: 30, MaxSizeMB: 1})
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Entry{}
	for _, e := range entries {
		by[filepath.Base(e.Path)] = e
	}
	if _, ok := by["x.js"]; ok {
		t.Fatal("node_modules should be skipped")
	}
	if e := by["invoice.iso"]; !e.Suggest || e.SHA256 == "" {
		t.Fatalf("recent ISO should be suggested and hashed: %+v", e)
	}
	if e := by["old-setup.exe"]; e.Suggest || !e.Risky {
		t.Fatalf("old exe is risky but not recent: %+v", e)
	}
	if e := by["photo.jpg"]; e.Risky {
		t.Fatalf("photo is not risky: %+v", e)
	}
	if e := by["big.zip"]; e.Suggest {
		t.Fatalf("over the size cap should not be suggested: %+v", e)
	}
	if e := by["report.bin"]; e.Origin.URL != "" {
		if e.Origin.URL != "https://evil.example/report.bin" || !e.Risky {
			t.Fatalf("downloaded unknown type should be risky with origin: %+v", e)
		}
		if runtime.GOOS == "darwin" && e.Origin.Referrer != "https://mail.example/" {
			t.Fatalf("where-from referrer: %+v", e.Origin)
		}
		if p := by["from-web.jpg"]; p.Risky {
			t.Fatalf("a downloaded photo is still not risky: %+v", p)
		}
	}
	if !entries[0].Suggest {
		t.Fatal("suggested files should sort first")
	}
}

func whereFroms(urls ...string) []byte {
	b := []byte("bplist00")
	offs := []int{len(b)}
	b = append(b, 0xA0|byte(len(urls)))
	for i := range urls {
		b = append(b, byte(i+1))
	}
	for _, u := range urls {
		offs = append(offs, len(b))
		b = append(b, 0x5F, 0x10, byte(len(u)))
		b = append(b, u...)
	}
	table := len(b)
	for _, o := range offs {
		b = binary.BigEndian.AppendUint16(b, uint16(o))
	}
	tr := make([]byte, 32)
	tr[6], tr[7] = 2, 1
	binary.BigEndian.PutUint64(tr[8:], uint64(len(offs)))
	binary.BigEndian.PutUint64(tr[24:], uint64(table))
	return append(b, tr...)
}
