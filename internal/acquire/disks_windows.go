//go:build windows

package acquire

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"ircollect/internal/fingerprint"
)

func listDisks() ([]Disk, error) {
	script := `Get-Disk | Select-Object Number,FriendlyName,Size,BusType,IsBoot,IsSystem | ConvertTo-Json -Compress`
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", fingerprint.EncodePS(script)).Output()
	if err != nil || len(strings.TrimSpace(string(b))) == 0 {
		// Windows 7 / 2008 R2 have no Get-Disk: ask WMI instead.
		return listDisksWMI()
	}
	type row struct {
		Number       int
		FriendlyName string
		Size         int64
		BusType      any
		IsBoot       bool
		IsSystem     bool
	}
	var rows []row
	if err := json.Unmarshal(b, &rows); err != nil {
		var one row
		if err2 := json.Unmarshal(b, &one); err2 != nil {
			return nil, err
		}
		rows = []row{one}
	}
	var out []Disk
	for _, r := range rows {
		bus := fmt.Sprint(r.BusType)
		out = append(out, Disk{Path: fmt.Sprintf(`\\.\PhysicalDrive%d`, r.Number), Name: fmt.Sprintf("PhysicalDrive%d", r.Number),
			Model: r.FriendlyName, Size: r.Size, Removable: bus == "USB" || bus == "7" || bus == "SD" || bus == "12", System: r.IsBoot || r.IsSystem})
	}
	return out, nil
}

// listDisksWMI works on every Windows version (wmic, no PowerShell needed).
func listDisksWMI() ([]Disk, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, "wmic", "diskdrive", "get", "Index,Model,Size,InterfaceType,MediaType", "/format:list").Output()
	if err != nil {
		return nil, fmt.Errorf("listing disks (Get-Disk and wmic both failed): %w", err)
	}
	return parseWMICDisks(string(b)), nil
}
