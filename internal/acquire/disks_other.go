//go:build !linux && !darwin && !windows

package acquire

import "errors"

func listDisks() ([]Disk, error) { return nil, errors.New("disk listing is not supported on this OS") }
