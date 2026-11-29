package acquire

import (
	"fmt"
	"strconv"
	"strings"
)

func parseWMICDisks(out string) []Disk {
	var disks []Disk
	for _, block := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n\n") {
		m := map[string]string{}
		for _, line := range strings.Split(block, "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
				m[k] = strings.TrimSpace(v)
			}
		}
		idx, err := strconv.Atoi(m["Index"])
		if err != nil {
			continue
		}
		size, _ := strconv.ParseInt(m["Size"], 10, 64)
		media := strings.ToLower(m["MediaType"])
		disks = append(disks, Disk{Path: fmt.Sprintf(`\\.\PhysicalDrive%d`, idx), Name: fmt.Sprintf("PhysicalDrive%d", idx), Model: m["Model"],
			Size: size, Removable: m["InterfaceType"] == "USB" || strings.Contains(media, "removable"),
			// WMI does not say which disk boots; disk 0 is the usual system disk.
			System: idx == 0})
	}
	return disks
}
