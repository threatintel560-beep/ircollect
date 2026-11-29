package gui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestGUIEndToEnd starts the real GUI server and drives it the way the page
// does: security checks, selection, user files, collection.
func TestGUIEndToEnd(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	out := t.TempDir()
	home := t.TempDir()
	dl := filepath.Join(home, "Downloads")
	os.MkdirAll(dl, 0o755)
	os.WriteFile(filepath.Join(dl, "invoice.hta"), []byte("<script>x</script>"), 0o644)

	done := make(chan error, 1)
	go func() {
		done <- Run(Options{Case: "GUI-T1", Operator: "tester", Out: out, Tools: t.TempDir(), Rules: t.TempDir(),
			Listen: addr, UIToken: "testtoken", NoBrowser: true, Days: 7})
	}()
	base := "http://" + addr
	for i := 0; i < 100; i++ {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	call := func(method, path, token, host string, body any) (int, map[string]any, []byte) {
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, base+path, rd)
		if token != "" {
			req.Header.Set("X-IR-Token", token)
		}
		if host != "" {
			req.Host = host
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		var m map[string]any
		json.Unmarshal(raw, &m)
		return resp.StatusCode, m, raw
	}

	// Security.
	if code, _, _ := call("GET", "/api/state", "", "", nil); code != 401 {
		t.Fatalf("no token: %d", code)
	}
	if code, _, _ := call("GET", "/api/state", "wrong", "", nil); code != 401 {
		t.Fatalf("wrong token: %d", code)
	}
	if code, _, _ := call("GET", "/api/state", "testtoken", "evil.example:80", nil); code != 403 {
		t.Fatalf("DNS rebinding host: %d", code)
	}
	if code, _, raw := call("GET", "/?t=testtoken", "", "", nil); code != 200 || !strings.Contains(string(raw), "ircollect") {
		t.Fatalf("index: %d", code)
	}

	// State and selection: turn everything off except one cheap category.
	code, st, _ := call("GET", "/api/state", "testtoken", "", nil)
	if code != 200 {
		t.Fatalf("state %d", code)
	}
	cats := st["categories"].([]any)
	off := map[string]bool{}
	var keep string
	for _, c := range cats {
		k := c.(map[string]any)["key"].(string)
		off[k] = false
		if strings.HasSuffix(k, "/system") && keep == "" {
			keep = k
		}
	}
	if keep == "" {
		t.Fatal("no system category for this OS")
	}
	off[keep] = true
	if code, m, _ := call("POST", "/api/selection", "testtoken", "", map[string]any{"categories": off}); code != 200 {
		t.Fatalf("selection: %v", m)
	}
	if code, m, _ := call("POST", "/api/config", "testtoken", "", map[string]any{"Case": "bad id!"}); code != 400 {
		t.Fatalf("bad case id accepted: %v", m)
	}

	// User files in a custom folder.
	wait := func() {
		for i := 0; i < 600; i++ {
			_, s, _ := call("GET", "/api/state", "testtoken", "", nil)
			if j := s["job"].(map[string]any); !j["running"].(bool) {
				if e, ok := j["error"].(string); ok && e != "" {
					t.Fatalf("job error: %s", e)
				}
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("job did not finish")
	}
	if code, m, _ := call("POST", "/api/userfiles/find", "testtoken", "", map[string]any{"days": 7, "max_size_mb": 10, "roots": []string{dl}}); code != 200 {
		t.Fatalf("find: %v", m)
	}
	wait()
	_, _, raw := call("GET", "/api/userfiles", "testtoken", "", nil)
	var files []map[string]any
	json.Unmarshal(raw, &files)
	if len(files) != 1 || files[0]["selected"] != true {
		t.Fatalf("user files: %s", raw)
	}
	// A path the inventory never found must not be selectable.
	call("POST", "/api/userfiles/select", "testtoken", "", map[string]any{"paths": map[string]bool{"/etc/passwd": true}})
	_, st, _ = call("GET", "/api/state", "testtoken", "", nil)
	if n := st["userfiles"].(map[string]any)["selected"].(float64); n != 1 {
		t.Fatalf("arbitrary path was accepted: %v selected", n)
	}

	// Acquisition endpoints only accept disks and interfaces the collector listed.
	if code, m, _ := call("POST", "/api/acquire/disk", "testtoken", "", map[string]any{"device": "/etc/passwd"}); code != 400 {
		t.Fatalf("arbitrary disk path accepted: %v", m)
	}
	if code, m, _ := call("POST", "/api/acquire/pcap", "testtoken", "", map[string]any{"iface": "evil;rm -rf", "minutes": 1}); code != 400 {
		t.Fatalf("arbitrary interface accepted: %v", m)
	}
	if _, st, _ := call("GET", "/api/state", "testtoken", "", nil); st["acquire"] == nil {
		t.Fatal("acquire state missing")
	}

	// Clock: a trusted clock 10 minutes behind this machine must warn.
	behind := time.Now().Add(-10 * time.Minute).Format(time.RFC3339)
	if code, m, _ := call("POST", "/api/clock", "testtoken", "", map[string]any{"method": "manual", "trusted_time": behind}); code != 200 || m["warning"] == "" || m["warning"] == nil {
		t.Fatalf("clock check: %d %v", code, m)
	}

	// Collect.
	if code, m, _ := call("POST", "/api/collect", "testtoken", "", map[string]any{}); code != 200 {
		t.Fatalf("collect: %v", m)
	}
	wait()
	_, st, _ = call("GET", "/api/state", "testtoken", "", nil)
	res, ok := st["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result: %v", st["job"])
	}
	zip := res["zip"].(string)
	if _, err := os.Stat(zip); err != nil {
		t.Fatal(err)
	}
	man, _ := os.ReadFile(strings.TrimSuffix(zip, ".zip") + ".manifest.json")
	if !bytes.Contains(man, []byte(`"method": "manual"`)) {
		t.Fatal("clock check not saved in the manifest")
	}
	if !bytes.Contains(man, []byte("invoice.hta.ircq")) || !bytes.Contains(man, []byte(`"case": "GUI-T1"`)) {
		t.Fatalf("manifest missing chosen file or case:\n%s", man[:minInt(len(man), 2000)])
	}
	if bytes.Contains(man, []byte(`"category": "`+strings.Replace(keep, "/system", "/volatile", 1))) {
		t.Fatal("a category the operator switched off was collected")
	}
	if code, m, _ := call("POST", "/api/push", "testtoken", "", map[string]any{}); code != 400 {
		t.Fatalf("push without server should be refused: %v", m)
	}

	call("POST", "/api/quit", "testtoken", "", map[string]any{})
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("GUI did not stop")
	}
	fmt.Fprintln(io.Discard)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
