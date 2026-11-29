// Package clock measures how far a machine's clock is from a trusted
// reference, so timelines can be corrected. Evidence is never modified:
// the offset is recorded in the manifest and applied at analysis time.
package clock

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"time"

	"ircollect/internal/model"
)

// WarnAfter is the offset beyond which operators are warned.
const WarnAfter = 2 * time.Minute

// ntpEpoch is the NTP era-0 epoch (1900-01-01) in Unix seconds.
const ntpEpoch = 2208988800

func toNTP(t time.Time) uint64 {
	secs := uint64(t.Unix() + ntpEpoch)
	frac := uint64(t.Nanosecond()) << 32 / 1e9
	return secs<<32 | frac
}

func fromNTP(v uint64) time.Time {
	secs := int64(v>>32) - ntpEpoch
	nanos := int64((v & 0xffffffff) * 1e9 >> 32)
	return time.Unix(secs, nanos).UTC()
}

// SNTP queries an NTP server (RFC 4330) and returns the clock offset
// (reference minus local; add it to local times to get reference time) and
// the round-trip time.
func SNTP(server string, timeout time.Duration) (offset, rtt time.Duration, err error) {
	if _, _, e := net.SplitHostPort(server); e != nil {
		server = net.JoinHostPort(server, "123")
	}
	conn, err := net.DialTimeout("udp", server, timeout)
	if err != nil {
		return 0, 0, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	req := make([]byte, 48)
	req[0] = 0x23 // LI 0, version 4, mode 3 (client)
	t1 := time.Now()
	binary.BigEndian.PutUint64(req[40:], toNTP(t1))
	if _, err := conn.Write(req); err != nil {
		return 0, 0, err
	}
	resp := make([]byte, 48)
	n, err := conn.Read(resp)
	t4 := time.Now()
	if err != nil {
		return 0, 0, err
	}
	if n < 48 || resp[0]&0x07 != 4 { // mode 4 = server
		return 0, 0, errors.New("not an NTP server reply")
	}
	if binary.BigEndian.Uint64(resp[24:]) != toNTP(t1) {
		return 0, 0, errors.New("NTP reply does not match the request")
	}
	if resp[1] == 0 { // stratum 0: kiss-of-death
		return 0, 0, errors.New("NTP server refused (kiss-of-death)")
	}
	t2 := fromNTP(binary.BigEndian.Uint64(resp[32:]))
	t3 := fromNTP(binary.BigEndian.Uint64(resp[40:]))
	offset = (t2.Sub(t1) + t3.Sub(t4)) / 2
	rtt = t4.Sub(t1) - t3.Sub(t2)
	return offset, rtt, nil
}

// Check builds a record from an offset measurement.
func Check(method, reference string, offset, rtt time.Duration) model.ClockCheck {
	now := time.Now()
	c := model.ClockCheck{Method: method, Reference: reference, MeasuredAt: now.UTC(),
		LocalTime: now.Format(time.RFC3339Nano), ReferenceTime: now.Add(offset).UTC().Format(time.RFC3339Nano),
		OffsetSeconds: math.Round(offset.Seconds()*1000) / 1000, RTTMillis: rtt.Milliseconds()}
	if abs(offset) >= WarnAfter {
		c.Warning = fmt.Sprintf("this machine's clock is %s %s the reference: add %+.0f s to its timestamps", Human(offset), aheadBehind(offset), offset.Seconds())
	}
	return c
}

// Manual records a reference time the operator read from a trusted clock.
func Manual(trusted time.Time, readAt time.Time, note string) model.ClockCheck {
	c := Check("manual", note, trusted.Sub(readAt), 0)
	c.LocalTime = readAt.Format(time.RFC3339Nano)
	c.ReferenceTime = trusted.UTC().Format(time.RFC3339Nano)
	return c
}

func abs(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

func aheadBehind(offset time.Duration) string {
	if offset > 0 {
		return "behind" // reference is later than local: local is behind
	}
	return "ahead of"
}

// Human formats a duration like "3m12s".
func Human(d time.Duration) string { return abs(d).Round(time.Second).String() }
