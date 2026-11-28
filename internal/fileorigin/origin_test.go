package fileorigin

import (
	"encoding/binary"
	"testing"
)

// whereFroms builds a binary plist array of ASCII strings, the format macOS
// uses for com.apple.metadata:kMDItemWhereFroms.
func whereFroms(urls ...string) []byte {
	b := []byte("bplist00")
	var offs []int
	offs = append(offs, len(b))
	b = append(b, 0xA0|byte(len(urls)))
	for i := range urls {
		b = append(b, byte(i+1))
	}
	for _, u := range urls {
		offs = append(offs, len(b))
		if len(u) < 15 {
			b = append(b, 0x50|byte(len(u)))
		} else {
			b = append(b, 0x5F, 0x10, byte(len(u)))
		}
		b = append(b, u...)
	}
	table := len(b)
	for _, o := range offs {
		b = binary.BigEndian.AppendUint16(b, uint16(o))
	}
	tr := make([]byte, 32)
	tr[6], tr[7] = 2, 1
	binary.BigEndian.PutUint64(tr[8:], uint64(len(offs)))
	binary.BigEndian.PutUint64(tr[24:], uint64(table))
	return append(b, tr...)
}

func TestWhereFroms(t *testing.T) {
	got := URLsIn(whereFroms("https://cdn.evil.example/invoice.iso", "https://mail.example/inbox"))
	if len(got) != 2 || got[0] != "https://cdn.evil.example/invoice.iso" || got[1] != "https://mail.example/inbox" {
		t.Fatalf("%q", got)
	}
	if URLsIn([]byte("bplist00 garbage")) != nil {
		t.Fatal("malformed plist should yield nothing, not panic")
	}
}

func TestZoneIdentifier(t *testing.T) {
	o := ParseZoneIdentifier("[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://mail.example/\r\nHostUrl=https://cdn.evil.example/a.iso\r\n")
	if o.Zone != "3" || o.URL != "https://cdn.evil.example/a.iso" || o.Referrer != "https://mail.example/" {
		t.Fatalf("%+v", o)
	}
	if ParseQuarantine("0083;65f1c2a0;Safari;4B9A") != "Safari" {
		t.Fatal("quarantine agent")
	}
}
