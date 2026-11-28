package scan

import (
	"bufio"
	"io"
	"os"
	"strings"
)

// C2Hit is a known command-and-control indicator found inside a file.
type C2Hit struct {
	Indicator   string `json:"indicator"`
	Description string `json:"description,omitempty"`
	Count       int    `json:"count"`
	Context     string `json:"context"` // first line it appeared on, trimmed
}

func isTokenChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_'
}

// SearchC2 looks for C2 domains and IPs in a file of any format: command
// output, logs, or binary databases such as browser history (URLs are stored
// as plain text inside SQLite). Sub-domains of a listed domain also match.
func (i *IOCs) SearchC2(path string, maxBytes int64) ([]C2Hit, error) {
	if i == nil || len(i.C2) == 0 {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := bufio.NewReaderSize(io.LimitReader(f, maxBytes), 1<<20)
	hits := map[string]*C2Hit{}
	var order []string
	for {
		line, err := r.ReadSlice('\n')
		if len(line) > 0 {
			i.scanLine(line, hits, &order)
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			break
		}
	}
	out := make([]C2Hit, 0, len(order))
	for _, k := range order {
		out = append(out, *hits[k])
	}
	return out, nil
}

func (i *IOCs) scanLine(line []byte, hits map[string]*C2Hit, order *[]string) {
	start := -1
	for p := 0; p <= len(line); p++ {
		if p < len(line) && isTokenChar(line[p]) {
			if start < 0 {
				start = p
			}
			continue
		}
		if start >= 0 {
			tok := strings.ToLower(strings.Trim(string(line[start:p]), ".-_"))
			start = -1
			if !strings.Contains(tok, ".") || len(tok) < 4 {
				continue
			}
			// Check the token and each parent domain: a.b.evil.com -> b.evil.com -> evil.com
			for cand := tok; strings.Count(cand, ".") >= 1; {
				if desc, ok := i.C2[cand]; ok {
					h := hits[cand]
					if h == nil {
						ctx := strings.TrimSpace(string(line))
						if len(ctx) > 300 {
							ctx = ctx[:300]
						}
						h = &C2Hit{Indicator: cand, Description: desc, Context: printable(ctx)}
						hits[cand] = h
						*order = append(*order, cand)
					}
					h.Count++
					break
				}
				if !strings.ContainsAny(cand, "abcdefghijklmnopqrstuvwxyz") {
					break // IP addresses match exactly, never by suffix
				}
				dot := strings.IndexByte(cand, '.')
				cand = cand[dot+1:]
			}
		}
	}
}

func printable(s string) string {
	b := []byte(s)
	for k, c := range b {
		if c < 0x20 || c > 0x7e {
			b[k] = '.'
		}
	}
	return string(b)
}
