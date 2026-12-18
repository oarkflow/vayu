package vayu

import (
	"context"
	"crypto/sha256"
	"os"
	"time"
)

// WatchConfigFile polls path every interval and invokes onReload whenever the file's
// SHA-256 content digest changes. Stops when ctx is canceled.
func WatchConfigFile(ctx context.Context, path string, interval time.Duration, onReload func([]byte) error) error {
	if interval <= 0 {
		interval = time.Second
	}
	initial, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lastSum := sha256.Sum256(initial)
	var lastMod time.Time
	if st, err := os.Stat(path); err == nil {
		lastMod = st.ModTime()
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			st, err := os.Stat(path)
			if err != nil || st.ModTime().Equal(lastMod) {
				continue
			}
			data, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			sum := sha256.Sum256(data)
			if sum == lastSum {
				lastMod = st.ModTime()
				continue
			}
			if onReload != nil {
				if err := onReload(data); err != nil {
					continue
				}
			}
			lastSum = sum
			lastMod = st.ModTime()
		}
	}
}
