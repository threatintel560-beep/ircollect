//go:build linux

package acquire

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func listDisks() ([]Disk, error) {
	entries, err := os.ReadDir("/sys/block")
	if err != nil {
		return esxiDisks()
	}
	rootDev := rootDevice()
	var out []Disk
	for _, e := range entries {
		n := e.Name()
		if strings.HasPrefix(n, "loop") || strings.HasPrefix(n, "ram") || strings.HasPrefix(n, "zram") || strings.HasPrefix(n, "sr") {
			continue
		}
		base := filepath.Join("/sys/block", n)
		sectors, _ := strconv.ParseInt(strings.TrimSpace(read(base+"/size")), 10, 64)
		if sectors == 0 {
			continue
		}
		d := Disk{Path: "/dev/" + n, Name: n, Size: sectors * 512,
			Model:     strings.TrimSpace(read(base+"/device/model") + " " + read(base+"/device/vendor")),
			Removable: strings.TrimSpace(read(base+"/removable")) == "1"}
		if strings.HasPrefix(n, "dm-") {
			d.Note = "logical volume " + strings.TrimSpace(read(base+"/dm/name"))
		}
		if rootDev != "" && strings.HasPrefix(rootDev, n) {
			d.System = true
		}
		out = append(out, d)
	}
	return out, nil
}

func read(p string) string {
	b, _ := os.ReadFile(p)
	return string(b)
}

// rootDevice returns the kernel name of the device mounted at /.
func rootDevice() string {
	f, err := os.Open("/proc/mounts")
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) > 1 && fields[1] == "/" && strings.HasPrefix(fields[0], "/dev/") {
			return strings.TrimPrefix(fields[0], "/dev/")
		}
	}
	return ""
}

// esxiDisks lists ESXi storage devices (no /sys/block there).
func esxiDisks() ([]Disk, error) {
	entries, err := os.ReadDir("/vmfs/devices/disks")
	if err != nil {
		return nil, err
	}
	var out []Disk
	for _, e := range entries {
		n := e.Name()
		if strings.Contains(n, ":") { // partitions are naa.xxx:1
			continue
		}
		p := "/vmfs/devices/disks/" + n
		var size int64
		if f, err := os.Open(p); err == nil {
			size, _ = f.Seek(0, 2)
			f.Close()
		}
		out = append(out, Disk{Path: p, Name: n, Size: size, Note: "ESXi device: imaging a datastore disk copies every VM on it"})
	}
	return out, nil
}
