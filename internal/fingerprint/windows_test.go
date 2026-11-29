package fingerprint

import (
	"testing"

	"ircollect/internal/model"
)

func TestWindowsGenerations(t *testing.T) {
	cases := []struct {
		name, out string
		want, not []string
	}{
		{"Windows 7 with PowerShell 2", "Hostname=WIN7\r\nVersion=6.1.7601\r\nProductType=1\r\nPSVersion=2.0\r\nServices=TermService,Sysmon\r\nIsAdmin=True\r\n",
			[]string{"windows-legacy", "ps-legacy", "ps2", "windows-workstation", "rdp", "sysmon"}, nil},
		{"Server 2012 R2 with PowerShell 4", "Hostname=DC1\r\nVersion=6.3.9600\r\nProductType=2\r\nDomainRole=5\r\nPSVersion=4.0\r\nPartOfDomain=True\r\nDomain=corp.local\r\n",
			[]string{"ps-legacy", "windows-server", "domain-controller", "domain-joined"}, []string{"windows-legacy", "ps2"}},
		{"Server 2022", "Hostname=SRV\r\nVersion=10.0.20348\r\nProductType=3\r\nPSVersion=5.1.20348.2849\r\n",
			[]string{"windows-server"}, []string{"windows-legacy", "ps-legacy", "ps2"}},
	}
	for _, c := range cases {
		f := &model.Fingerprint{}
		w := winInfoFrom(parseKV(c.out))
		w.Method = "powershell"
		applyWindows(f, w)
		for _, tag := range c.want {
			if !f.HasTag(tag) {
				t.Errorf("%s: missing tag %s (tags %v)", c.name, tag, f.Tags)
			}
		}
		for _, tag := range c.not {
			if f.HasTag(tag) {
				t.Errorf("%s: unexpected tag %s", c.name, tag)
			}
		}
	}
	// wmic /value output (no PowerShell at all).
	m := parseKV("\r\r\nCaption=Microsoft Windows Server 2008 R2 Standard \r\r\nProductType=3\r\r\nVersion=6.1.7601\r\r\n")
	if m["Version"] != "6.1.7601" || m["Caption"] != "Microsoft Windows Server 2008 R2 Standard" {
		t.Fatalf("wmic parse: %v", m)
	}
}
