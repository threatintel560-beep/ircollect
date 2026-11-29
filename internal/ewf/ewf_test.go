package ewf

import (
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func media(n int) []byte {
	b := make([]byte, n)
	rand.Read(b[:n/3])                                                       // incompressible
	copy(b[n/3:], bytes.Repeat([]byte("ircollect evidence block "), n/3/25)) // compressible
	return b                                                                 // the rest stays zero
}

func write(t *testing.T, dir string, data []byte, o Options) *Result {
	w, err := NewWriter(dir, "img", o)
	if err != nil {
		t.Fatal(err)
	}
	for p := data; len(p) > 0; {
		n := 100000
		if n > len(p) {
			n = len(p)
		}
		if _, err := w.Write(p[:n]); err != nil {
			t.Fatal(err)
		}
		p = p[n:]
	}
	res, err := w.Close()
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestRoundTrip(t *testing.T) {
	data := media(5*1024*1024 + 3*512 + 100) // not a chunk multiple
	for _, compress := range []bool{true, false} {
		dir := t.TempDir()
		info := Info{Case: "IR-42", Evidence: "PhysicalDrive0", Examiner: "lab", Notes: "test", Acquired: time.Date(2026, 11, 29, 6, 8, 52, 0, time.UTC)}
		res := write(t, dir, data, Options{MediaSize: int64(len(data)), SegmentBytes: 2 << 20, Compress: compress, Info: info})
		if res.PaddedBytes != 512-100 {
			t.Fatalf("padding %d", res.PaddedBytes)
		}
		data := append(append([]byte{}, data...), make([]byte, res.PaddedBytes)...)
		wantMD5 := md5.Sum(data)
		wantSHA := sha256.Sum256(data)
		if res.MD5 != hex.EncodeToString(wantMD5[:]) || res.SHA256 != hex.EncodeToString(wantSHA[:]) {
			t.Fatal("writer hashes wrong")
		}
		if !compress && len(res.Segments) < 3 {
			t.Fatalf("expected several segments, got %d", len(res.Segments))
		}
		c, err := Verify(filepath.Join(dir, "img.E01"))
		if err != nil {
			t.Fatalf("compress=%v: %v", compress, err)
		}
		if c.SHA256 != res.SHA256 || c.MediaBytes != int64(len(data)) || c.StoredMD5 != res.MD5 {
			t.Fatalf("compress=%v: read back %+v", compress, c)
		}
		libewf(t, dir, data, res)
	}
}

// libewf checks the image with the reference implementation when installed.
func libewf(t *testing.T, dir string, data []byte, res *Result) {
	if _, err := exec.LookPath("ewfverify"); err != nil {
		t.Log("ewfverify not installed: skipping the libewf cross-check")
		return
	}
	out, err := exec.Command("ewfverify", "-q", filepath.Join(dir, "img.E01")).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "SUCCESS") {
		t.Fatalf("ewfverify: %v\n%s", err, out)
	}
	if !strings.Contains(strings.ToLower(string(out)), res.MD5) {
		t.Fatalf("ewfverify MD5 differs:\n%s", out)
	}
	info, _ := exec.Command("ewfinfo", filepath.Join(dir, "img.E01")).CombinedOutput()
	if !strings.Contains(string(info), "IR-42") || !strings.Contains(string(info), res.SHA1) {
		t.Fatalf("ewfinfo is missing the case or SHA-1:\n%s", info)
	}
	raw := filepath.Join(dir, "export")
	if out, err := exec.Command("ewfexport", "-q", "-u", "-t", raw, "-f", "raw", filepath.Join(dir, "img.E01")).CombinedOutput(); err != nil {
		t.Fatalf("ewfexport: %v\n%s", err, out)
	}
	got, err := os.ReadFile(raw + ".raw")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("ewfexport output differs from the media (%d vs %d bytes)", len(got), len(data))
	}
}

func TestTruncatedStaysReadable(t *testing.T) {
	data := media(3 * 1024 * 1024)
	dir := t.TempDir()
	w, err := NewWriter(dir, "img", Options{MediaSize: int64(len(data)) * 2, Compress: true, Info: Info{Case: "IR-42"}})
	if err != nil {
		t.Fatal(err)
	}
	w.Write(data)
	res, err := w.Close()
	if err != nil || res.TruncatedFromBytes == 0 {
		t.Fatalf("truncation not reported: %v %+v", err, res)
	}
	c, err := Verify(filepath.Join(dir, "img.E01"))
	if err != nil || c.MediaBytes != int64(len(data)) {
		t.Fatalf("truncated image: %v %+v", err, c)
	}
	libewf(t, dir, data, res)
}

func TestSegmentNames(t *testing.T) {
	for n, want := range map[int]string{1: "x.E01", 99: "x.E99", 100: "x.EAA", 101: "x.EAB", 126: "x.EBA"} {
		if got := SegmentName("x", n); got != want {
			t.Errorf("segment %d: %s, want %s", n, got, want)
		}
	}
}
