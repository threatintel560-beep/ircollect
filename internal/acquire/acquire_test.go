package acquire

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"ircollect/internal/model"
)

// flakyDisk returns errors for reads touching [badOff, badOff+badLen).
type flakyDisk struct {
	data           []byte
	badOff, badLen int64
}

func (d *flakyDisk) ReadAt(p []byte, off int64) (int, error) {
	end := off + int64(len(p))
	if off < d.badOff+d.badLen && end > d.badOff {
		return 0, errors.New("I/O error")
	}
	if off >= int64(len(d.data)) {
		return 0, errors.New("past end")
	}
	return copy(p, d.data[off:]), nil
}

func sess(t *testing.T) *Session {
	fp := &model.Fingerprint{Hostname: "h1", SourceID: "src-test", Platform: "linux"}
	return &Session{Source: fp, Case: "T-ACQ", Operator: "t", OutRoot: t.TempDir()}
}

func TestImageWithBadSectorsAndSplit(t *testing.T) {
	size := int64(3*chunk + 777*sector) // not a multiple of the chunk size
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i * 7)
	}
	bad := int64(chunk + 3*sector)
	disk := &flakyDisk{data: data, badOff: bad, badLen: 2 * sector}
	s := sess(t)
	dir, _ := s.newDir("disk")
	item, err := s.imageFrom(context.Background(), disk, size, dir, "disk-test", DiskOptions{SplitBytes: chunk + 100, Verify: true})
	if err != nil {
		t.Fatal(err)
	}
	if !item.Complete || len(item.Files) != 4 {
		t.Fatalf("complete=%v parts=%d err=%s", item.Complete, len(item.Files), item.Error)
	}
	if len(item.BadRanges) != 1 || item.BadRanges[0].Offset != bad || item.BadRanges[0].Length != 2*sector {
		t.Fatalf("bad ranges: %+v", item.BadRanges)
	}
	want := append([]byte{}, data...)
	copy(want[bad:bad+2*sector], make([]byte, 2*sector))
	var got bytes.Buffer
	for _, p := range item.Files {
		b, _ := os.ReadFile(filepath.Join(dir, p.Name))
		got.Write(b)
	}
	if !bytes.Equal(got.Bytes(), want) {
		t.Fatal("image content differs from source (with zero-filled bad sectors)")
	}
	sh, md := sha256.Sum256(want), md5.Sum(want)
	if item.SHA256 != hex.EncodeToString(sh[:]) || item.MD5 != hex.EncodeToString(md[:]) {
		t.Fatal("whole-image hashes wrong")
	}
	if item.Files[0].Name != "disk-test.001" {
		t.Fatalf("split naming: %s", item.Files[0].Name)
	}
}

func TestImageDiskFromFileAndVerify(t *testing.T) {
	src := filepath.Join(t.TempDir(), "fake-device.bin")
	data := bytes.Repeat([]byte("ircollect"), 300000)
	os.WriteFile(src, data, 0o600)
	s := sess(t)
	res, err := s.ImageDisk(context.Background(), DiskOptions{Device: src})
	if err != nil {
		t.Fatal(err)
	}
	it := res.Record.Items[0]
	if !it.Complete || it.Size != int64(len(data)) || it.Files[0].Name != "disk-fake-device.bin.dd" {
		t.Fatalf("%+v", it)
	}
	if _, probs, err := Verify(res.Dir); err != nil || len(probs) != 0 {
		t.Fatalf("verify: %v %v", err, probs)
	}
	f, _ := os.OpenFile(filepath.Join(res.Dir, it.Files[0].Name), os.O_WRONLY, 0)
	f.WriteAt([]byte("X"), 100)
	f.Close()
	if _, probs, _ := Verify(res.Dir); len(probs) != 1 {
		t.Fatalf("tampering not detected: %v", probs)
	}
}

func TestMemoryToolMissing(t *testing.T) {
	bin, _, why := MemoryTool(t.TempDir())
	if bin != "" || why == "" {
		t.Fatalf("expected an explanation, got bin=%q why=%q", bin, why)
	}
}
