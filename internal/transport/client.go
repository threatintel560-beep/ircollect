package transport

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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
	Case     string
	SourceID string
	Hostname string
	SHA256   string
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
	c, err := client(o)
	if err != nil {
		return err
	}
	req, _ := http.NewRequest(http.MethodGet, strings.TrimRight(o.Server, "/")+"/api/ping", nil)
	req.Header.Set("Authorization", "Bearer "+o.Token)
	c.Timeout = 20 * time.Second
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("server said %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	return nil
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
	case http.StatusUnauthorized, http.StatusBadRequest:
		return nil, permanentErr{fmt.Errorf("server said %s: %s", resp.Status, strings.TrimSpace(string(body)))}
	default:
		return nil, fmt.Errorf("server said %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
}
