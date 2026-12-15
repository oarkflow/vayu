//go:build !linux

package vayu

import "errors"

// IOUringProbe reports io_uring availability (Linux only).
func IOUringProbe() error {
	return errors.New("vayu: io_uring is Linux-only")
}
