//go:build !linux

package vayu

import "errors"

// writeFlushFD is the epoll reactor's fd flush target; only the
// Linux reactor sets ctx.flushFD.
func writeFlushFD(fd int, b []byte) error {
	return errors.New("vayu: fd flush is Linux-only")
}
