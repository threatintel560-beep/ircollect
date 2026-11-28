//go:build !windows && !darwin && !linux

package fileorigin

func read(path string) Origin { return Origin{} }
