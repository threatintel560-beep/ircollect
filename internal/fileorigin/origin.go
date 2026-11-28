// Package fileorigin reads where a file was downloaded from: the Windows
// Mark-of-the-Web (Zone.Identifier stream), macOS quarantine and where-from
// attributes, and the Linux xdg origin attributes some browsers set.
package fileorigin

import (
	"bytes"
	"encoding/binary"
	"regexp"
	"strings"
	"unicode/utf16"
)

// Origin describes a downloaded file's provenance. Empty when unknown.
type Origin struct {
	URL      string `json:"url,omitempty"`
	Referrer string `json:"referrer,omitempty"`
	Zone     string `json:"zone,omitempty"`  // Windows security zone (3 = Internet)
	Agent    string `json:"agent,omitempty"` // macOS: app that downloaded it
	Raw      string `json:"raw,omitempty"`   // the attribute exactly as stored
}

// Empty reports whether nothing was found.
func (o Origin) Empty() bool { return o.URL == "" && o.Referrer == "" && o.Zone == "" && o.Raw == "" }

// Of returns the origin of path.
func Of(path string) Origin { return read(path) }

// ParseZoneIdentifier parses a Zone.Identifier stream:
//
//	[ZoneTransfer]
//	ZoneId=3
//	ReferrerUrl=https://mail.example.com/
//	HostUrl=https://cdn.example.net/invoice.iso
func ParseZoneIdentifier(s string) Origin {
	o := Origin{Raw: strings.TrimSpace(s)}
	for _, line := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch strings.ToLower(k) {
		case "zoneid":
			o.Zone = v
		case "hosturl":
			o.URL = v
		case "referrerurl":
			o.Referrer = v
		}
	}
	return o
}

var urlRe = regexp.MustCompile(`(?i)^(https?|ftp|file)://`)

// URLsIn extracts URLs from an attribute value: a binary plist (macOS
// kMDItemWhereFroms) or plain text.
func URLsIn(b []byte) []string {
	var strs []string
	if bytes.HasPrefix(b, []byte("bplist00")) {
		strs = bplistStrings(b)
	} else {
		strs = strings.Fields(string(b))
	}
	var out []string
	for _, s := range strs {
		if urlRe.MatchString(s) {
			out = append(out, s)
		}
	}
	return out
}

// bplistStrings returns every string object in a binary property list, in
// object order. It handles only what where-from attributes contain (an array
// of strings) and returns nil on anything malformed.
func bplistStrings(b []byte) (out []string) {
	defer func() {
		if recover() != nil {
			out = nil
		}
	}()
	if len(b) < 40 {
		return nil
	}
	tr := b[len(b)-32:]
	offSize := int(tr[6])
	numObj := int(binary.BigEndian.Uint64(tr[8:16]))
	tableOff := int(binary.BigEndian.Uint64(tr[24:32]))
	if offSize < 1 || offSize > 8 || numObj > 1000 || tableOff >= len(b) {
		return nil
	}
	readInt := func(p []byte) int {
		v := 0
		for _, c := range p {
			v = v<<8 | int(c)
		}
		return v
	}
	for i := 0; i < numObj; i++ {
		o := readInt(b[tableOff+i*offSize : tableOff+(i+1)*offSize])
		marker := b[o]
		kind, n := marker>>4, int(marker&0x0f)
		start := o + 1
		if (kind == 5 || kind == 6) && n == 0x0f { // length stored in a following int object
			isz := 1 << (b[start] & 0x0f)
			n = readInt(b[start+1 : start+1+isz])
			start += 1 + isz
		}
		switch kind {
		case 5: // ASCII
			out = append(out, string(b[start:start+n]))
		case 6: // UTF-16BE
			u := make([]uint16, n)
			for k := 0; k < n; k++ {
				u[k] = binary.BigEndian.Uint16(b[start+2*k:])
			}
			out = append(out, string(utf16.Decode(u)))
		}
	}
	return out
}

// ParseQuarantine parses a macOS com.apple.quarantine value:
// "0083;65f1c2a0;Safari;4B9A0C1E-...".
func ParseQuarantine(s string) (agent string) {
	parts := strings.Split(s, ";")
	if len(parts) >= 3 {
		return parts[2]
	}
	return ""
}
