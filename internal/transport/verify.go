package transport

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/age"

	"ircollect/internal/model"
	"ircollect/internal/seal"
)

// VerifyReport summarises a verification run.
type VerifyReport struct {
	Packages  int
	Artifacts int
	Problems  []string
	// Identities open sealed (.zip.age) packages so their contents can be
	// checked too; without them only the ciphertext hash is checked.
	Identities     []age.Identity
	SealedOnlyHash int
}

func (r *VerifyReport) add(format string, a ...any) {
	r.Problems = append(r.Problems, fmt.Sprintf(format, a...))
}

// VerifyPackage checks a package's sidecar hash and every artifact hash
// recorded in its manifest.
func VerifyPackage(path string, expectSHA string, r *VerifyReport) {
	if strings.HasSuffix(path, seal.Suffix) {
		verifySealed(path, expectSHA, r)
		return
	}
	r.Packages++
	sum, err := fileSHA(path)
	if err != nil {
		r.add("%s: %v", path, err)
		return
	}
	if expectSHA == "" {
		if b, err := os.ReadFile(path + ".sha256"); err == nil {
			expectSHA = strings.Fields(string(b))[0]
		}
	}
	if expectSHA != "" && !strings.EqualFold(expectSHA, sum) {
		r.add("%s: package hash %s does not match recorded %s", path, sum, expectSHA)
		return
	}
	zr, err := zip.OpenReader(path)
	if err != nil {
		r.add("%s: %v", path, err)
		return
	}
	defer zr.Close()
	var man *model.Manifest
	files := map[string]*zip.File{}
	for _, f := range zr.File {
		parts := strings.SplitN(f.Name, "/", 2)
		if len(parts) != 2 {
			continue
		}
		files[parts[1]] = f
		if parts[1] == "manifest.json" {
			rc, err := f.Open()
			if err == nil {
				var m model.Manifest
				if json.NewDecoder(rc).Decode(&m) == nil {
					man = &m
				}
				rc.Close()
			}
		}
	}
	if man == nil {
		r.add("%s: no readable manifest.json", path)
		return
	}
	for _, a := range man.Artifacts {
		r.Artifacts++
		f, ok := files[a.Path]
		if !ok {
			r.add("%s: artifact missing from package: %s", filepath.Base(path), a.Path)
			continue
		}
		if a.SourceID != man.Source.SourceID {
			r.add("%s: artifact %s tagged with source %s, package is %s", filepath.Base(path), a.Path, a.SourceID, man.Source.SourceID)
		}
		rc, err := f.Open()
		if err != nil {
			r.add("%s: %s: %v", filepath.Base(path), a.Path, err)
			continue
		}
		h := sha256.New()
		_, err = io.Copy(h, rc)
		rc.Close()
		if err != nil {
			r.add("%s: %s: %v", filepath.Base(path), a.Path, err)
			continue
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != a.SHA256 {
			r.add("%s: %s hash %s does not match manifest %s", filepath.Base(path), a.Path, got, a.SHA256)
		}
	}
}

// VerifyStore checks the ledger chain and every package listed in it, and
// flags packages on disk that the ledger does not know about.
func VerifyStore(store string, r *VerifyReport) {
	entries, err := ReadLedger(filepath.Join(store, "ledger.jsonl"))
	if err != nil {
		r.add("ledger: %v", err)
	}
	for _, p := range CheckChain(entries) {
		r.add("ledger: %s", p)
	}
	known := map[string]bool{}
	for _, e := range entries {
		p := filepath.Join(store, filepath.FromSlash(e.StoredAs))
		known[filepath.Clean(p)] = true
		if _, err := os.Stat(p); err != nil {
			r.add("ledger entry %d: %s is missing", e.Seq, e.StoredAs)
			continue
		}
		VerifyPackage(p, e.SHA256, r)
	}
	filepath.WalkDir(store, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && (strings.HasSuffix(p, ".zip") || strings.HasSuffix(p, ".zip.age")) && !known[filepath.Clean(p)] {
			r.add("%s is not in the ledger", p)
		}
		return nil
	})
}

// verifySealed checks a sealed package's ciphertext hash and, when an
// identity is available, decrypts it to a temporary file and verifies
// everything inside.
func verifySealed(path, expectSHA string, r *VerifyReport) {
	sum, err := fileSHA(path)
	if err != nil {
		r.Packages++
		r.add("%s: %v", path, err)
		return
	}
	meta, _ := seal.ReadMeta(path)
	if expectSHA == "" && meta != nil {
		expectSHA = meta.CipherSHA256
	}
	if expectSHA == "" {
		if b, err := os.ReadFile(path + ".sha256"); err == nil {
			expectSHA = strings.Fields(string(b))[0]
		}
	}
	if expectSHA != "" && !strings.EqualFold(expectSHA, sum) {
		r.Packages++
		r.add("%s: sealed package hash %s does not match recorded %s", path, sum, expectSHA)
		return
	}
	if len(r.Identities) == 0 {
		r.Packages++
		r.SealedOnlyHash++
		return
	}
	tmpDir, err := os.MkdirTemp("", "ircollect-open-*")
	if err != nil {
		r.add("%s: %v", path, err)
		return
	}
	defer os.RemoveAll(tmpDir)
	plain := filepath.Join(tmpDir, strings.TrimSuffix(filepath.Base(path), seal.Suffix))
	psum, err := seal.OpenFile(path, plain, r.Identities)
	if err != nil {
		r.Packages++
		r.add("%s: %v", path, err)
		return
	}
	if meta != nil && meta.PlainSHA256 != "" && meta.PlainSHA256 != psum {
		r.Packages++
		r.add("%s: decrypted package hash %s does not match the recorded %s", path, psum, meta.PlainSHA256)
		return
	}
	VerifyPackage(plain, psum, r)
}
