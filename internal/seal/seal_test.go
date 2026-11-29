package seal

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestSealRoundTrip(t *testing.T) {
	d := t.TempDir()
	pub, err := GenerateIdentity(filepath.Join(d, "lab.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(d, "lab.txt")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("identity file mode %v", fi.Mode().Perm())
	}
	plain := bytes.Repeat([]byte("evidence "), 100000)
	os.WriteFile(filepath.Join(d, "p.zip"), plain, 0o600)
	r, err := ParseRecipients([]string{pub})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SealFile(filepath.Join(d, "p.zip"), filepath.Join(d, "p.zip.age"), r); err != nil {
		t.Fatal(err)
	}
	ct, _ := os.ReadFile(filepath.Join(d, "p.zip.age"))
	if bytes.Contains(ct, []byte("evidence evidence")) {
		t.Fatal("ciphertext contains plaintext")
	}
	ids, _ := LoadIdentities([]string{filepath.Join(d, "lab.txt")})
	if _, err := OpenFile(filepath.Join(d, "p.zip.age"), filepath.Join(d, "out.zip"), ids); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(d, "out.zip")); !bytes.Equal(got, plain) {
		t.Fatal("round trip mismatch")
	}
	if _, err := ParseRecipients([]string{"age1notakey"}); err == nil {
		t.Fatal("bad key accepted")
	}
}
