package collect

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"ircollect/internal/model"
	"ircollect/internal/profile"
)

// HTTPClient is replaceable in tests.
var HTTPClient = &http.Client{Timeout: 2 * time.Minute}

var linkNext = regexp.MustCompile(`<([^>]+)>\s*;\s*rel="next"`)

// doHTTP collects a paginated JSON API (Okta and similar) into JSON lines:
// one record per line, following Link: rel="next" headers. The credential is
// read from the environment variable named by auth_env at run time and is
// never written to the package.
func (s *Session) doHTTP(ctx context.Context, it *profile.Item, dir string, a *model.Action) {
	u, missing := s.expand(it.URL, dir, "")
	if len(missing) > 0 {
		a.Error = "missing values: " + strings.Join(missing, ", ")
		return
	}
	pu, err := url.Parse(u)
	if err != nil || (pu.Scheme != "https" && !(pu.Scheme == "http" && (pu.Hostname() == "127.0.0.1" || pu.Hostname() == "localhost"))) {
		a.Error = "only https URLs are allowed: " + u
		return
	}
	token := ""
	if it.AuthEnv != "" {
		if token = os.Getenv(it.AuthEnv); token == "" {
			a.Error = "environment variable " + it.AuthEnv + " is not set"
			return
		}
	}
	name := it.Out
	if name == "" {
		name = it.ID + ".jsonl"
	}
	f, err := os.Create(filepath.Join(dir, name))
	if err != nil {
		a.Error = err.Error()
		return
	}
	defer f.Close()
	bw := bufio.NewWriter(f)
	defer bw.Flush()
	pages, records := 0, 0
	next := u
	for next != "" && pages < 100000 {
		if ctx.Err() != nil {
			a.Error = "stopped: " + ctx.Err().Error()
			break
		}
		body, link, err := s.httpGet(ctx, next, it.AuthScheme, token)
		if err != nil {
			a.Error = fmt.Sprintf("page %d: %v", pages+1, err)
			break
		}
		pages++
		n, err := writeJSONLines(bw, body)
		if err != nil {
			a.Error = fmt.Sprintf("page %d: %v", pages, err)
			break
		}
		records += n
		// Some APIs (Okta System Log) return a next link even when the last
		// page was empty, to support polling: stop there.
		if n == 0 || link == next {
			break
		}
		next = link
	}
	a.Command = fmt.Sprintf("GET %s (%d page(s), %d record(s))", u, pages, records)
}

func (s *Session) httpGet(ctx context.Context, u, scheme, token string) ([]byte, string, error) {
	for attempt := 0; attempt < 8; attempt++ {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "ircollect/"+model.Version)
		if token != "" {
			if scheme == "" {
				scheme = "Bearer"
			}
			req.Header.Set("Authorization", scheme+" "+token)
		}
		resp, err := HTTPClient.Do(req)
		if err != nil {
			return nil, "", err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
		resp.Body.Close()
		if err != nil {
			return nil, "", err
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			wait := 10 * time.Second
			if reset, err := strconv.ParseInt(resp.Header.Get("X-Rate-Limit-Reset"), 10, 64); err == nil {
				if d := time.Until(time.Unix(reset, 0)) + time.Second; d > 0 && d < 2*time.Minute {
					wait = d
				}
			}
			s.logf("     rate limited, waiting %s", wait.Round(time.Second))
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return nil, "", ctx.Err()
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			msg := strings.TrimSpace(string(body))
			if len(msg) > 300 {
				msg = msg[:300]
			}
			return nil, "", fmt.Errorf("%s: %s", resp.Status, msg)
		}
		next := ""
		for _, l := range resp.Header.Values("Link") {
			if m := linkNext.FindStringSubmatch(l); m != nil {
				next = m[1]
			}
		}
		return body, next, nil
	}
	return nil, "", fmt.Errorf("still rate limited after several retries")
}

// writeJSONLines writes an array's elements (or one object) as JSON lines.
func writeJSONLines(w io.Writer, body []byte) (int, error) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return 0, nil
	}
	if body[0] != '[' {
		var c bytes.Buffer
		if err := json.Compact(&c, body); err != nil {
			return 0, fmt.Errorf("response is not JSON: %w", err)
		}
		c.WriteByte('\n')
		_, err := w.Write(c.Bytes())
		return 1, err
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(body, &arr); err != nil {
		return 0, fmt.Errorf("response is not JSON: %w", err)
	}
	for _, r := range arr {
		var c bytes.Buffer
		json.Compact(&c, r)
		c.WriteByte('\n')
		if _, err := w.Write(c.Bytes()); err != nil {
			return 0, err
		}
	}
	return len(arr), nil
}
