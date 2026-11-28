//go:build windows

package fileorigin

import "os"

func read(path string) Origin {
	b, err := os.ReadFile(path + ":Zone.Identifier")
	if err != nil {
		return Origin{}
	}
	return ParseZoneIdentifier(string(b))
}
