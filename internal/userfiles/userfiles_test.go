package userfiles

import (
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"ircollect/internal/ntfsraw"
)

func TestInventoryFromMFT(t *testing.T) {
	in, err := os.Open(filepath.Join("..", "ntfsraw", "testdata", "test.ntfs.dd.gz"))
	if err != nil {
		t.Skip("no test image")
	}
	defer in.Close()
	zr, _ := gzip.NewReader(in)
	img := filepath.Join(t.TempDir(), "vol.dd")
	out, _ := os.Create(img)
	io.Copy(out, zr)
	out.Close()
	v, err := ntfsraw.Open(img)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	entries, err := InventoryFromVolume(context.Background(), v, "C:", Options{Roots: []string{`C:\Folder A`, `C:\System Volume Information`}, Days: 100000})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Entry{}
	for _, e := range entries {
		got[e.Path] = e
	}
	e, ok := got[`C:\Folder A\Folder B\Hello world text document.txt`]
	if !ok || e.Size != 12 || e.SHA256 == "" {
		t.Fatalf("MFT listing: %+v", entries)
	}
	if _, ok := got[`C:\ones.bin`]; ok {
		t.Fatal("file outside the roots listed")
	}
	if !segMatch(`users\*\downloads`, `Users\Bob\Downloads`) || segMatch(`users\*\downloads`, `Users\Bob\Desktop`) {
		t.Fatal("segMatch")
	}
}
