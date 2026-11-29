package collect

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ircollect/internal/model"
	"ircollect/internal/profile"
)

func TestHTTPItemPaginatesAndKeepsTokenOut(t *testing.T) {
	const token = "00SECRET-okta-token"
	var hits, limited int32
	var sawSince string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "SSWS "+token {
			http.Error(w, "bad token", 401)
			return
		}
		n := atomic.AddInt32(&hits, 1)
		if n == 2 && atomic.AddInt32(&limited, 1) == 1 {
			w.Header().Set("X-Rate-Limit-Reset", fmt.Sprint(time.Now().Unix()+1))
			http.Error(w, "slow down", 429)
			return
		}
		page := r.URL.Query().Get("after")
		switch page {
		case "":
			sawSince = r.URL.Query().Get("since")
			w.Header().Set("Link", fmt.Sprintf(`<%s/api/v1/logs?after=2>; rel="next"`, srv.URL))
			fmt.Fprint(w, `[{"uuid":"a","eventType":"user.session.start"},{"uuid":"b","eventType":"user.account.lock"}]`)
		case "2":
			w.Header().Set("Link", fmt.Sprintf(`<%s/api/v1/logs?after=3>; rel="next"`, srv.URL))
			fmt.Fprint(w, `[{"uuid":"c","eventType":"system.api_token.create"}]`)
		default:
			// Okta keeps offering a next link for polling; the page is empty.
			w.Header().Set("Link", fmt.Sprintf(`<%s/api/v1/logs?after=3>; rel="next"`, srv.URL))
			fmt.Fprint(w, `[]`)
		}
	}))
	defer srv.Close()
	t.Setenv("OKTA_API_TOKEN", token)

	cat := profile.Category{ID: "system_log", Name: "log", Items: []profile.Item{{ID: "logs", Name: "logs", Type: "http",
		URL: "{var:okta_org}/api/v1/logs?since={start_iso}&limit=1000", AuthEnv: "OKTA_API_TOKEN", AuthScheme: "SSWS", Out: "system-log.jsonl"}}}
	fp := &model.Fingerprint{Kind: model.KindCloud, Platform: "okta", Hostname: "okta-test", SourceID: "okta-test"}
	fp.SetVar("okta_org", srv.URL)
	s := &Session{Source: fp, Selected: []profile.Selected{{Profile: &profile.Profile{ID: "okta", Name: "okta", Kind: "cloud"}, Category: &cat}},
		Mode: "cloud", Case: "T", Operator: "t", OutRoot: t.TempDir(), Console: io.Discard, Runner: &LocalRunner{NoShadow: true}, Days: 7}
	res, err := s.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(sawSince, "Z") || len(sawSince) != 24 {
		t.Fatalf("since parameter %q", sawSince)
	}
	var act *model.Action
	for i := range res.Manifest.Actions {
		if res.Manifest.Actions[i].Item == "logs" {
			act = &res.Manifest.Actions[i]
		}
	}
	if act == nil || act.Error != "" || !strings.Contains(act.Command, "3 record(s)") {
		t.Fatalf("action: %+v", act)
	}
	zr, err := zip.OpenReader(res.ZipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	var lines string
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		if strings.Contains(string(b), token) {
			t.Fatalf("API token leaked into %s", f.Name)
		}
		if strings.HasSuffix(f.Name, "system-log.jsonl") {
			lines = string(b)
		}
	}
	if strings.Count(lines, "\n") != 3 || !strings.Contains(lines, "system.api_token.create") {
		t.Fatalf("jsonl:\n%s", lines)
	}
}
