package collect

import (
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ircollect/internal/model"
	"ircollect/internal/profile"
)

func TestNTFSItemFromImage(t *testing.T) {
	in, err := os.Open(filepath.Join("..", "ntfsraw", "testdata", "test.ntfs.dd.gz"))
	if err != nil {
		t.Skip("no test image")
	}
	zr, _ := gzip.NewReader(in)
	img := filepath.Join(t.TempDir(), "vol.dd")
	out, _ := os.Create(img)
	io.Copy(out, zr)
	out.Close()
	in.Close()

	cat := &profile.Category{ID: "ntfs_metadata", Name: "n", Items: []profile.Item{{ID: "meta", Name: "m", Type: "ntfs", Device: img,
		Paths: []string{`C:\$MFT`, `C:\$LogFile`, `C:\Folder A\Folder B\Hello world text document.txt:goodbye.txt`}}}}
	fp := &model.Fingerprint{Platform: "windows", Hostname: "img", MachineID: "x"}
	fp.ComputeSourceID()
	s := &Session{Source: fp, Selected: []profile.Selected{{Profile: &profile.Profile{ID: "windows", Name: "w", Kind: "host"}, Category: cat}},
		Mode: "local", Case: "N-1", Operator: "t", OutRoot: t.TempDir(), Console: io.Discard, Runner: &LocalRunner{}}
	res, err := s.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range res.Manifest.Actions {
		if a.Error != "" {
			t.Fatalf("action error: %s", a.Error)
		}
	}
	found := map[string]model.Artifact{}
	for _, a := range res.Manifest.Artifacts {
		found[filepath.Base(a.Path)] = a
	}
	for _, name := range []string{"$MFT", "$LogFile", "Hello world text document.txt_goodbye.txt"} {
		a, ok := found[name]
		if !ok || !a.ViaRawNTFS || a.Size == 0 {
			t.Fatalf("%s: %+v (have %v)", name, a, keysOf(found))
		}
	}
	if found["$MFT"].Size != 262144 {
		t.Fatalf("$MFT size %d", found["$MFT"].Size)
	}
}

func keysOf(m map[string]model.Artifact) string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	return strings.Join(k, ", ")
}
