// Package seal encrypts evidence packages to the lab's public key with age
// (X25519), so the case server, USB drives and couriers only ever hold
// ciphertext. Only the lab, holding the identity file, can open them.
package seal

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"filippo.io/age"
)

// Suffix is appended to encrypted packages: package.zip.age
const Suffix = ".age"

// Meta is written beside an encrypted package (<package>.zip.age.meta.json).
// It holds only what the case server needs to file the package.
type Meta struct {
	Schema       string    `json:"schema"`
	Package      string    `json:"package"`
	Case         string    `json:"case"`
	SourceID     string    `json:"source_id"`
	Hostname     string    `json:"hostname"`
	Platform     string    `json:"platform,omitempty"`
	Created      time.Time `json:"created"`
	PlainSHA256  string    `json:"plain_sha256"`
	CipherSHA256 string    `json:"cipher_sha256"`
	Recipients   []string  `json:"recipients"`
}

// MetaSchema identifies Meta.
const MetaSchema = "ircollect/sealed/v1"

// GenerateIdentity creates a new lab key pair and writes the secret identity
// to path (mode 0600). It returns the public recipient to give to collectors.
func GenerateIdentity(path string) (string, error) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return "", err
	}
	content := fmt.Sprintf("# ircollect lab identity, created %s\n# public key: %s\n# KEEP THIS FILE SECRET AND BACKED UP: without it, sealed packages cannot be opened.\n%s\n",
		time.Now().UTC().Format(time.RFC3339), id.Recipient(), id)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := f.WriteString(content); err != nil {
		f.Close()
		return "", err
	}
	return id.Recipient().String(), f.Close()
}

// ParseRecipients parses age1... public keys.
func ParseRecipients(keys []string) ([]age.Recipient, error) {
	var out []age.Recipient
	for _, k := range keys {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		r, err := age.ParseX25519Recipient(k)
		if err != nil {
			return nil, fmt.Errorf("bad lab public key %q: %w", k, err)
		}
		out = append(out, r)
	}
	return out, nil
}

// LoadIdentities reads identity files.
func LoadIdentities(paths []string) ([]age.Identity, error) {
	var out []age.Identity
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		ids, err := age.ParseIdentities(f)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		out = append(out, ids...)
	}
	return out, nil
}

// SealFile encrypts src to dst and returns the SHA-256 of the ciphertext.
func SealFile(src, dst string, recipients []age.Recipient) (string, error) {
	if len(recipients) == 0 {
		return "", errors.New("no recipients")
	}
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	w, err := age.Encrypt(io.MultiWriter(out, h), recipients...)
	if err != nil {
		out.Close()
		os.Remove(dst)
		return "", err
	}
	if _, err := io.Copy(w, in); err != nil {
		out.Close()
		os.Remove(dst)
		return "", err
	}
	if err := w.Close(); err != nil {
		out.Close()
		os.Remove(dst)
		return "", err
	}
	if err := out.Close(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// OpenFile decrypts src to dst and returns the SHA-256 of the plaintext.
func OpenFile(src, dst string, ids []age.Identity) (string, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()
	r, err := age.Decrypt(in, ids...)
	if err != nil {
		return "", fmt.Errorf("cannot decrypt %s with the given identity: %w", src, err)
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, h), r)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(dst)
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// WriteMeta writes the sidecar for a sealed package.
func WriteMeta(sealedPath string, m Meta) error {
	m.Schema = MetaSchema
	b, _ := json.MarshalIndent(m, "", "  ")
	return os.WriteFile(sealedPath+".meta.json", b, 0o600)
}

// ReadMeta reads the sidecar of a sealed package.
func ReadMeta(sealedPath string) (*Meta, error) {
	b, err := os.ReadFile(sealedPath + ".meta.json")
	if err != nil {
		return nil, err
	}
	var m Meta
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return &m, nil
}
