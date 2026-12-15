//go:build !linux

package vayu

func setReusePort(fd uintptr) {}
