package transport

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// PushOptions configures an upload.
type PushOptions struct {
	Server   string // https://host:8443
	Token    string
	Pin      string
	Insecure bool
	Retries  int
	Log      func(string, ...any)
}

// PushMeta identifies the package for the server.
type PushMeta struct {
	Case      string
	SourceID  string
	Hostname  string
	SHA256    string
	Platform  string
	Collected time.Time
}

// PushResult is the server's reply.
type PushResult = uploadReply

func client(o PushOptions) (*http.Client, error) {
	tlsCfg, err := ClientTLS(o.Pin, o.Insecure)
	if err != nil {
		return nil, err
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg, Proxy: nil, ResponseHeaderTimeout: 10 * time.Minute}}, nil
}

// Ping checks the server and token before collection starts, so a bad pin
// or token is found before an hour of collecting.
func Ping(o PushOptions) error {
	_, _, err := PingClock(o)
	return err
}

// PingClock checks the server like Ping and also measures this machine's
// clock offset against the server (server minus local, half-RTT corrected).
func PingClock(o PushOptions) (offset, rtt time.Duration, err error) {
	c, err := client(o)
	if err != nil {
		return 0, 0, err
	}
	req, _ := http.NewRequest(http.MethodGet, strings.TrimRight(o.Server, "/")+"/api/ping", nil)
	req.Header.Set("Authorization", "Bearer "+o.Token)
	c.Timeout = 20 * time.Second
	t1 := time.Now()
	resp, err := c.Do(req)
	t2 := time.Now()
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return 0, 0, fmt.Errorf("server said %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	var body struct {
		ServerTime string `json:"server_time"`
	}
	json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&body)
	rtt = t2.Sub(t1)
	if st, perr := time.Parse(time.RFC3339Nano, body.ServerTime); perr == nil {
		offset = st.Sub(t1.Add(rtt / 2))
	}
	return offset, rtt, nil
}

// Push uploads a package, retrying with backoff. The server re-hashes what it
// receives and refuses anything that does not match.
func Push(path string, meta PushMeta, o PushOptions) (*PushResult, error) {
	if o.Retries <= 0 {
		o.Retries = 5
	}
	if o.Log == nil {
		o.Log = func(string, ...any) {}
	}
	c, err := client(o)
	if err != nil {
		return nil, err
	}
	var last error
	for attempt := 1; attempt <= o.Retries; attempt++ {
		res, err := pushOnce(c, path, meta, o)
		if err == nil {
			return res, nil
		}
		last = err
		if pe, ok := err.(permanentErr); ok {
			return nil, pe.error
		}
		wait := time.Duration(attempt*attempt) * 5 * time.Second
		o.Log("upload attempt %d/%d failed: %v; retrying in %s", attempt, o.Retries, err, wait)
		time.Sleep(wait)
	}
	return nil, last
}

type permanentErr struct{ error }

func pushOnce(c *http.Client, path string, meta PushMeta, o PushOptions) (*PushResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, permanentErr{err}
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, permanentErr{err}
	}
	req, err := http.NewRequest(http.MethodPut, strings.TrimRight(o.Server, "/")+"/api/upload", f)
	if err != nil {
		return nil, permanentErr{err}
	}
	req.ContentLength = fi.Size()
	req.Header.Set("Content-Type", "application/zip")
	req.Header.Set("Authorization", "Bearer "+o.Token)
	req.Header.Set("X-Package", filepath.Base(path))
	req.Header.Set("X-Case", meta.Case)
	req.Header.Set("X-Source-ID", meta.SourceID)
	req.Header.Set("X-Hostname", meta.Hostname)
	req.Header.Set("X-SHA256", meta.SHA256)
	req.Header.Set("X-Client-Time", time.Now().UTC().Format(time.RFC3339Nano))
	if meta.Platform != "" {
		req.Header.Set("X-Platform", meta.Platform)
	}
	if !meta.Collected.IsZero() {
		req.Header.Set("X-Collected", meta.Collected.UTC().Format(time.RFC3339))
	}
	resp, err := c.Do(req)
	if err != nil {
		if strings.Contains(err.Error(), "pin mismatch") {
			// Wrong server (or interception): retrying will not help.
			return nil, permanentErr{err}
		}
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated:
		var r PushResult
		if err := json.Unmarshal(body, &r); err != nil {
			return nil, err
		}
		if r.SHA256 != meta.SHA256 {
			return nil, fmt.Errorf("server reports sha256 %s, expected %s", r.SHA256, meta.SHA256)
		}
		return &r, nil
	case http.StatusUnauthorized, http.StatusBadRequest, http.StatusForbidden:
		return nil, permanentErr{fmt.Errorf("server said %s: %s", resp.Status, strings.TrimSpace(string(body)))}
	default:
		return nil, fmt.Errorf("server said %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
}

func call(o PushOptions, method, path string, in, out any) error {
	c, err := client(o)
	if err != nil {
		return err
	}
	c.Timeout = 30 * time.Second
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = strings.NewReader(string(b))
	}
	req, _ := http.NewRequest(method, strings.TrimRight(o.Server, "/")+path, body)
	req.Header.Set("Authorization", "Bearer "+o.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("server said %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

// Enroll exchanges the case token for a token bound to this source.
func Enroll(o PushOptions, sourceID, hostname string) (string, error) {
	var out struct{ Token string }
	if err := call(o, http.MethodPost, "/api/enroll", map[string]string{"source_id": sourceID, "hostname": hostname}, &out); err != nil {
		return "", err
	}
	if out.Token == "" {
		return "", errors.New("server returned no token")
	}
	return out.Token, nil
}

// Checkin reports this host's progress to the fleet dashboard.
func Checkin(o PushOptions, sourceID, hostname, platform string, ips []string, state, msg string) error {
	return call(o, http.MethodPost, "/api/checkin", map[string]any{"source_id": sourceID, "hostname": hostname,
		"platform": platform, "ips": ips, "state": state, "message": msg}, nil)
}

// FetchPlan downloads the fleet collection plan.
func FetchPlan(o PushOptions) (*Plan, error) {
	var p Plan
	return &p, call(o, http.MethodGet, "/api/plan", nil, &p)
}

// LastCollected asks when this source's newest package was collected.
func LastCollected(o PushOptions, sourceID string) (time.Time, error) {
	var out struct {
		Last string `json:"last_collected"`
	}
	if err := call(o, http.MethodGet, "/api/last?source_id="+url.QueryEscape(sourceID), nil, &out); err != nil {
		return time.Time{}, err
	}
	if out.Last == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339, out.Last)
}

// FleetStatus returns the fleet view.
func FleetStatus(o PushOptions) ([]FleetRow, error) {
	var rows []FleetRow
	return rows, call(o, http.MethodGet, "/api/fleet", nil, &rows)
}
