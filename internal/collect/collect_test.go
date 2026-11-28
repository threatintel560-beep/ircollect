package collect

import (
	"path/filepath"
	"reflect"
	"runtime"
	"testing"

	"ircollect/internal/model"
	"ircollect/internal/profile"
)

func TestSplitArgs(t *testing.T) {
	got := SplitArgs(`aws logs --query "Regions[].RegionName" --name 'a b'  x`)
	want := []string{"aws", "logs", "--query", "Regions[].RegionName", "--name", "a b", "x"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%q", got)
	}
}

func TestDestPath(t *testing.T) {
	cases := map[string]string{
		`C:\Windows\System32\winevt\Logs\Security.evtx`: "C/Windows/System32/winevt/Logs/Security.evtx",
		"/var/log/../../etc/shadow":                     "var/log/_/_/etc/shadow",
		"/root/.bash_history":                           "root/.bash_history",
	}
	for in, want := range cases {
		if got := filepath.ToSlash(destPath(in)); got != want {
			t.Errorf("destPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSourceIDStable(t *testing.T) {
	a := &model.Fingerprint{Platform: "linux", Hostname: "web1", MachineID: "abc", HardwareUUID: "U-1"}
	b := &model.Fingerprint{Platform: "linux", Hostname: "renamed", MachineID: "abc", HardwareUUID: "U-1", IPs: []string{"10.0.0.9"}}
	a.ComputeSourceID()
	b.ComputeSourceID()
	if a.SourceID != b.SourceID {
		t.Fatal("source ID should not depend on hostname or IP when hardware IDs exist")
	}
	c := &model.Fingerprint{Platform: "linux", Hostname: "web1", HardwareUUID: "00000000-0000-0000-0000-000000000000", MACs: []string{"aa:bb"}}
	c.ComputeSourceID()
	if c.Extra["source_id_basis"] == "" {
		t.Fatal("junk UUID should fall back to hostname+MACs and say so")
	}
}

func TestProfilesLoadAndMatch(t *testing.T) {
	ps, err := profile.Load("")
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) < 16 {
		t.Fatalf("only %d profiles", len(ps))
	}
	dc := &model.Fingerprint{Tags: []string{"windows", "windows-server", "domain-controller"}}
	cats := profile.Applicable(ps, dc, model.KindHost, nil)
	has := map[string]bool{}
	for _, c := range cats {
		has[c.Key()] = true
	}
	if !has["windows/domain_controller"] || !has["windows/eventlogs"] || has["windows/iis"] || has["linux/logs"] {
		t.Fatalf("unexpected categories for a DC: %v", has)
	}
	vc := &model.Fingerprint{Tags: []string{"linux", "vcsa", "unix"}}
	cats = profile.Applicable(ps, vc, model.KindHost, nil)
	seen := map[string]bool{}
	for _, c := range cats {
		seen[c.Profile.ID] = true
	}
	if !seen["linux"] || !seen["vcsa"] {
		t.Fatalf("vCenter should get linux + vcsa profiles: %v", seen)
	}
}

func TestExpandEnvWindowsStyle(t *testing.T) {
	t.Setenv("IRTESTROOT", "/x")
	got := ExpandEnv(`%IRTESTROOT%\a\%NOPE%\b`)
	want := `/x\a\%NOPE%\b`
	if runtime.GOOS == "windows" {
		want = `/x\a\%NOPE%\b`
	}
	if got != want {
		t.Fatalf("%q", got)
	}
}
