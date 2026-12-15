//go:build !linux

package vayu

import "errors"

func (a *App) startIOUring(addr string) error {
	return errors.New("vayu: io_uring is Linux-only")
}
