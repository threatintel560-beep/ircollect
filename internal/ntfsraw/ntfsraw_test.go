package ntfsraw

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// image unpacks go-ntfs's 10 MB test volume (Apache-2.0, see testdata).
func image(t *testing.T) string {
	in, err := os.Open(filepath.Join("testdata", "test.ntfs.dd.gz"))
	if err != nil {
		t.Skip("test image not available")
	}
	defer in.Close()
	zr, err := gzip.NewReader(in)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "test.ntfs.dd")
	out, _ := os.Create(p)
	io.Copy(out, zr)
	out.Close()
	return p
}

func TestWalkAndCopy(t *testing.T) {
	v, err := Open(image(t))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	var files []Entry
	err = v.Walk(context.Background(), func(e Entry) error {
		if !e.IsDir {
			files = append(files, e)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 5 {
		t.Fatalf("only %d files", len(files))
	}
	var regular *Entry
	for i := range files {
		t.Logf("%s %d", files[i].Path, files[i].Size)
		if !strings.HasPrefix(files[i].Path, "$") && files[i].Size > 0 && regular == nil {
			regular = &files[i]
		}
	}
	s, err := v.OpenFile("$MFT")
	if err != nil || s.Size == 0 {
		t.Fatalf("$MFT: %v size %d", err, s.Size)
	}
	var buf bytes.Buffer
	n, _, err := s.CopyTo(context.Background(), &buf, false)
	if err != nil || n != s.Size || !bytes.HasPrefix(buf.Bytes(), []byte("FILE")) {
		t.Fatalf("copy $MFT: n=%d size=%d err=%v head=%q", n, s.Size, err, buf.Bytes()[:4])
	}
	if regular != nil {
		f, err := v.OpenFile(regular.Path)
		if err != nil {
			t.Fatalf("open %s: %v", regular.Path, err)
		}
		var out bytes.Buffer
		if n, _, err := f.CopyTo(context.Background(), &out, false); err != nil || n != regular.Size {
			t.Fatalf("copy %s: %d/%d %v", regular.Path, n, regular.Size, err)
		}
	}
}
