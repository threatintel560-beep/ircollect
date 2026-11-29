package clock

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// fakeNTP answers with a clock that runs `skew` ahead of ours.
func fakeNTP(t *testing.T, skew time.Duration) string {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 48)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil || n < 48 {
				return
			}
			resp := make([]byte, 48)
			resp[0] = 0x24 // version 4, mode 4
			resp[1] = 2    // stratum
			copy(resp[24:32], buf[40:48])
			now := toNTP(time.Now().Add(skew))
			binary.BigEndian.PutUint64(resp[32:], now)
			binary.BigEndian.PutUint64(resp[40:], now)
			pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestSNTPOffset(t *testing.T) {
	addr := fakeNTP(t, 5*time.Minute)
	off, rtt, err := SNTP(addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if off < 5*time.Minute-time.Second || off > 5*time.Minute+time.Second || rtt < 0 {
		t.Fatalf("offset %s rtt %s", off, rtt)
	}
	c := Check("ntp", addr, off, rtt)
	if c.Warning == "" || c.OffsetSeconds < 299 {
		t.Fatalf("expected a warning: %+v", c)
	}
	if ok := Check("ntp", addr, 30*time.Second, 0); ok.Warning != "" {
		t.Fatal("30 s should not warn")
	}
}

func TestManual(t *testing.T) {
	read := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	c := Manual(read.Add(-10*time.Minute), read, "phone")
	if c.OffsetSeconds != -600 || c.Warning == "" {
		t.Fatalf("%+v", c)
	}
}
