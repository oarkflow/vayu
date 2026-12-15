package vayu

import (
	"net/http"
	"os"
	"sync"
	"time"
)

func sleepMs(ms int) { time.Sleep(time.Duration(ms) * time.Millisecond) }

func writeFileOS(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o644)
}

// setOutput records a node output (lazy map allocation).
func (c *ctx) setOutput(name string, v any) {
	if c.stateMu == nil {
		c.stateMu = &sync.Mutex{}
	}
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if c.outputs == nil {
		c.outputs = map[string]any{}
	}
	c.outputs[name] = v
}

var dateCache struct {
	sync.Mutex
	sec int64
	val string
}

// cachedDate returns the HTTP Date header value, recomputed once/second.
func cachedDate() string {
	now := time.Now().Unix()
	dateCache.Lock()
	defer dateCache.Unlock()
	if dateCache.sec != now {
		dateCache.sec = now
		dateCache.val = time.Unix(now, 0).UTC().Format(http.TimeFormat)
	}
	return dateCache.val
}
