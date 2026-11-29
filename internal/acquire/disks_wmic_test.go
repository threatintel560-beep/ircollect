package acquire

import "testing"

func TestParseWMICDisks(t *testing.T) {
	out := "\r\n\r\nIndex=0\r\nInterfaceType=IDE\r\nMediaType=Fixed hard disk media\r\nModel=ST500DM002\r\nSize=500105249280\r\n\r\n\r\nIndex=1\r\nInterfaceType=USB\r\nMediaType=Removable Media\r\nModel=SanDisk Cruzer\r\nSize=15634268160\r\n\r\n"
	d := parseWMICDisks(out)
	if len(d) != 2 {
		t.Fatalf("got %d disks: %+v", len(d), d)
	}
	if d[0].Path != `\\.\PhysicalDrive0` || !d[0].System || d[0].Removable || d[0].Size != 500105249280 {
		t.Fatalf("disk 0: %+v", d[0])
	}
	if !d[1].Removable || d[1].System || d[1].Model != "SanDisk Cruzer" {
		t.Fatalf("disk 1: %+v", d[1])
	}
}
