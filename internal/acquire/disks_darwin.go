//go:build darwin

package acquire

import (
	"context"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var diskLine = regexp.MustCompile(`(?m)^(/dev/disk\d+) \(([^)]*)\):`)
var bytesRe = regexp.MustCompile(`\((\d+) Bytes\)`)

func listDisks() ([]Disk, error) {
	out, err := runOut("diskutil", "list", "physical")
	if err != nil {
		return nil, err
	}
	sys, _ := runOut("diskutil", "info", "/")
	var disks []Disk
	for _, m := range diskLine.FindAllStringSubmatch(out, -1) {
		dev := m[1]
		info, _ := runOut("diskutil", "info", dev)
		d := Disk{Path: strings.Replace(dev, "/dev/disk", "/dev/rdisk", 1), Name: strings.TrimPrefix(dev, "/dev/"),
			Removable: !strings.Contains(m[2], "internal")}
		if b := bytesRe.FindStringSubmatch(field(info, "Disk Size")); b != nil {
			d.Size, _ = strconv.ParseInt(b[1], 10, 64)
		}
		d.Model = field(info, "Device / Media Name")
		if strings.Contains(sys, "Physical Store") && strings.Contains(sys, d.Name) {
			d.System = true
		}
		if !d.Removable {
			d.Note = "internal Apple SSDs are hardware-encrypted: a raw image is ciphertext. Prefer logical collection."
		}
		disks = append(disks, d)
	}
	return disks, nil
}

func field(info, key string) string {
	for _, l := range strings.Split(info, "\n") {
		k, v, ok := strings.Cut(l, ":")
		if ok && strings.TrimSpace(k) == key {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func runOut(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, name, args...).Output()
	return string(b), err
}
