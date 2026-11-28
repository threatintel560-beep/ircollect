//go:build darwin || linux

package fileorigin

import (
	"strings"

	"golang.org/x/sys/unix"
)

func getxattr(path, name string) []byte {
	buf := make([]byte, 4096)
	n, err := unix.Getxattr(path, name, buf)
	if err != nil || n <= 0 {
		return nil
	}
	return buf[:n]
}

func read(path string) Origin {
	var o Origin
	// macOS
	if q := getxattr(path, "com.apple.quarantine"); q != nil {
		o.Raw = strings.TrimRight(string(q), "\x00")
		o.Agent = ParseQuarantine(o.Raw)
	}
	if wf := getxattr(path, "com.apple.metadata:kMDItemWhereFroms"); wf != nil {
		urls := URLsIn(wf)
		if len(urls) > 0 {
			o.URL = urls[0]
		}
		if len(urls) > 1 {
			o.Referrer = urls[1]
		}
	}
	// Linux (Chromium, Firefox and wget can set these)
	if u := getxattr(path, "user.xdg.origin.url"); u != nil && o.URL == "" {
		o.URL = strings.TrimRight(string(u), "\x00")
	}
	if r := getxattr(path, "user.xdg.referrer.url"); r != nil && o.Referrer == "" {
		o.Referrer = strings.TrimRight(string(r), "\x00")
	}
	return o
}
