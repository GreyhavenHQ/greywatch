//go:build !linux

package sockmark

func setMark(int) error { return nil }
