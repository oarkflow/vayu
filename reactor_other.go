//go:build !linux && !darwin && !windows

package vayu

import "errors"

func (a *App) startEpoll(addr string) error {
	return errors.New("vayu: epoll reactor is Linux-only; use the default goroutine engine on this platform")
}
