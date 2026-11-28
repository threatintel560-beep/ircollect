package transport

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ircollect/internal/model"
)

func TestLedgerChain(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ledger.jsonl")
	l, err := OpenLedger(p)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := l.Append(&model.LedgerEntry{ReceivedAt: time.Now().UTC(), Package: "p.zip", SHA256: strings.Repeat("a", 64)}); err != nil {
			t.Fatal(err)
		}
	}
	entries, _ := ReadLedger(p)
	if probs := CheckChain(entries); len(probs) != 0 {
		t.Fatalf("fresh ledger reported problems: %v", probs)
	}
	// Reopening must continue the chain.
	l2, err := OpenLedger(p)
	if err != nil {
		t.Fatal(err)
	}
	if seq, _ := l2.Append(&model.LedgerEntry{ReceivedAt: time.Now().UTC(), Package: "q.zip"}); seq != 4 {
		t.Fatalf("seq %d", seq)
	}
	// Deleting a line must be detected.
	b, _ := os.ReadFile(p)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	os.WriteFile(p, []byte(strings.Join(append(lines[:1], lines[2:]...), "\n")+"\n"), 0o600)
	entries, _ = ReadLedger(p)
	if len(CheckChain(entries)) == 0 {
		t.Fatal("removed entry not detected")
	}
	if _, err := OpenLedger(p); err == nil {
		t.Fatal("server must refuse to start on a broken ledger")
	}
}
