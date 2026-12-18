package vayu

import (
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oarkflow/vayu/json"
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
var dateAtomic atomic.Value // string, refreshed once per second
var dateSec atomic.Int64

func cachedDate() string {
	now := time.Now().Unix()
	if dateSec.Load() != now {
		if dateSec.CompareAndSwap(dateSec.Load(), now) {
			dateAtomic.Store(time.Unix(now, 0).UTC().Format(httpTimeFormat))
		}
	}
	if v := dateAtomic.Load(); v != nil {
		return v.(string)
	}
	return time.Unix(now, 0).UTC().Format(httpTimeFormat)
}

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }

// statusText: own HTTP status text table (no net/http).
func statusText(code int) string {
	switch code {
	case 100:
		return "Continue"
	case 101:
		return "Switching Protocols"
	case 200:
		return "OK"
	case 201:
		return "Created"
	case 202:
		return "Accepted"
	case 204:
		return "No Content"
	case 206:
		return "Partial Content"
	case 301:
		return "Moved Permanently"
	case 302:
		return "Found"
	case 303:
		return "See Other"
	case 304:
		return "Not Modified"
	case 307:
		return "Temporary Redirect"
	case 308:
		return "Permanent Redirect"
	case 400:
		return "Bad Request"
	case 401:
		return "Unauthorized"
	case 403:
		return "Forbidden"
	case 404:
		return "Not Found"
	case 405:
		return "Method Not Allowed"
	case 408:
		return "Request Timeout"
	case 409:
		return "Conflict"
	case 410:
		return "Gone"
	case 413:
		return "Request Entity Too Large"
	case 414:
		return "Request URI Too Long"
	case 415:
		return "Unsupported Media Type"
	case 422:
		return "Unprocessable Entity"
	case 429:
		return "Too Many Requests"
	case 431:
		return "Request Header Fields Too Large"
	case 500:
		return "Internal Server Error"
	case 501:
		return "Not Implemented"
	case 502:
		return "Bad Gateway"
	case 503:
		return "Service Unavailable"
	case 504:
		return "Gateway Timeout"
	}
	return "Status"
}

const httpTimeFormat = "Mon, 02 Jan 2006 15:04:05 GMT"

func canonicalHeaderKey(s string) string {
	b := []byte(s)
	upper := true
	for i, c := range b {
		if upper && c >= 'a' && c <= 'z' {
			b[i] = c - 32
		} else if !upper && c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
		upper = c == '-'
	}
	return string(b)
}
