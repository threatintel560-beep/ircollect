package transport

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"

	"ircollect/internal/model"
)

// Ledger is an append-only JSON-lines receipt log. Each entry carries the hash
// of the previous one, so deleting or editing a line breaks the chain and
// shows up in 'ircollect verify'.
type Ledger struct {
	path string
	mu   sync.Mutex
	seq  int64
	last string
}

// OpenLedger opens (or creates) a ledger and checks its chain.
func OpenLedger(path string) (*Ledger, error) {
	l := &Ledger{path: path}
	entries, err := ReadLedger(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if probs := CheckChain(entries); len(probs) > 0 {
		return nil, fmt.Errorf("ledger %s failed its integrity check: %v", path, probs[0])
	}
	if n := len(entries); n > 0 {
		l.seq, l.last = entries[n-1].Seq, entries[n-1].Hash
	}
	return l, nil
}

// Append adds an entry and returns its sequence number.
func (l *Ledger) Append(e *model.LedgerEntry) (int64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e.Seq = l.seq + 1
	e.PrevHash = l.last
	e.Hash = entryHash(e)
	b, err := json.Marshal(e)
	if err != nil {
		return 0, err
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return 0, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return 0, err
	}
	if err := f.Close(); err != nil {
		return 0, err
	}
	l.seq, l.last = e.Seq, e.Hash
	return e.Seq, nil
}

func entryHash(e *model.LedgerEntry) string {
	c := *e
	c.Hash = ""
	b, _ := json.Marshal(c)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ReadLedger loads all entries.
func ReadLedger(path string) ([]model.LedgerEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []model.LedgerEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	line := 0
	for sc.Scan() {
		line++
		if len(sc.Bytes()) == 0 {
			continue
		}
		var e model.LedgerEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return out, fmt.Errorf("ledger line %d: %w", line, err)
		}
		out = append(out, e)
	}
	return out, sc.Err()
}

// CheckChain returns a description of every break in the hash chain.
func CheckChain(entries []model.LedgerEntry) []string {
	var probs []string
	prev := ""
	for i := range entries {
		e := &entries[i]
		if e.PrevHash != prev {
			probs = append(probs, fmt.Sprintf("entry %d: previous-hash link broken (entry removed or reordered?)", e.Seq))
		}
		if entryHash(e) != e.Hash {
			probs = append(probs, fmt.Sprintf("entry %d: contents do not match its hash (edited?)", e.Seq))
		}
		if e.Seq != int64(i+1) {
			probs = append(probs, fmt.Sprintf("entry at line %d has sequence %d", i+1, e.Seq))
		}
		prev = e.Hash
	}
	return probs
}
