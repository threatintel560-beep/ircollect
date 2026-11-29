package transport

import (
	"strings"
	"testing"
	"time"
)

func TestHostTokens(t *testing.T) {
	store := t.TempDir()
	secret, err := loadSecret(store)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{cfg: ServerConfig{Store: store}, secret: secret}
	tok := s.issueHostToken("src-a", time.Now().Add(time.Hour))
	if src, err := s.checkHostToken(tok); err != nil || src != "src-a" {
		t.Fatalf("valid token: %v %q", err, src)
	}
	if _, err := s.checkHostToken(strings.Replace(tok, "src-a", "src-b", 1)); err == nil {
		t.Fatal("token rebound to another source must fail the signature")
	}
	if _, err := s.checkHostToken(s.issueHostToken("src-a", time.Now().Add(-time.Minute))); err == nil {
		t.Fatal("expired token accepted")
	}
	other := &Server{cfg: ServerConfig{Store: t.TempDir()}, secret: []byte("another-server-secret-32-bytes!!")}
	if _, err := other.checkHostToken(tok); err == nil {
		t.Fatal("token from another server accepted")
	}
	if err := Revoke(store, "src-a", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.checkHostToken(tok); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked token accepted: %v", err)
	}
	if again, _ := loadSecret(store); string(again) != string(secret) {
		t.Fatal("secret must persist across restarts")
	}
}
