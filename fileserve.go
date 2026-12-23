package vayu

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// fileInlineMax is the largest file body served from memory with an
	// exact Content-Length on every protocol. Larger bodies are streamed.
	fileInlineMax = 1 << 20
	gmtLayout     = "Mon, 02 Jan 2006 15:04:05 GMT"
)

func httpDate(t time.Time) string { return t.UTC().Format(gmtLayout) }

// fileETag is a weak validator from size and mtime, so serving never has
// to read or hash the file.
func fileETag(info os.FileInfo) string {
	return fmt.Sprintf(`W/"%x-%x"`, info.Size(), info.ModTime().UnixNano())
}

// etagMatch implements the weak comparison used by If-None-Match.
func etagMatch(header, etag string) bool {
	if strings.TrimSpace(header) == "*" {
		return true
	}
	norm := func(s string) string { return strings.TrimPrefix(strings.TrimSpace(s), "W/") }
	want := norm(etag)
	for _, p := range strings.Split(header, ",") {
		if norm(p) == want {
			return true
		}
	}
	return false
}

type rangeState int

const (
	rangeIgnore        rangeState = iota // absent, malformed or unsupported: serve 200
	rangeOK                              // one satisfiable range
	rangeUnsatisfiable                   // 416
)

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// parseByteRange parses a single "bytes=" range against size (RFC 9110
// section 14). Multiple ranges are not supported and are ignored, which
// the RFC permits: the full representation is served instead.
func parseByteRange(h string, size int64) (start, length int64, st rangeState) {
	const unit = "bytes="
	if len(h) < len(unit) || !strings.EqualFold(h[:len(unit)], unit) {
		return 0, 0, rangeIgnore
	}
	spec := strings.TrimSpace(h[len(unit):])
	if strings.Contains(spec, ",") {
		return 0, 0, rangeIgnore
	}
	a, b, found := strings.Cut(spec, "-")
	if !found {
		return 0, 0, rangeIgnore
	}
	if a == "" { // suffix range: last n bytes
		if !allDigits(b) {
			return 0, 0, rangeIgnore
		}
		n, err := strconv.ParseInt(b, 10, 64)
		if err != nil || n > size {
			n = size // overflow or longer than the file: whole file
		}
		if n == 0 || size == 0 {
			return 0, 0, rangeUnsatisfiable
		}
		return size - n, n, rangeOK
	}
	if !allDigits(a) || (b != "" && !allDigits(b)) {
		return 0, 0, rangeIgnore
	}
	s, err := strconv.ParseInt(a, 10, 64)
	if err != nil || s >= size {
		return 0, 0, rangeUnsatisfiable
	}
	end := size - 1
	if b != "" {
		e, err := strconv.ParseInt(b, 10, 64)
		if err == nil {
			if e < s {
				return 0, 0, rangeIgnore // invalid: last < first
			}
			if e < end {
				end = e
			}
		}
	}
	return s, end - s + 1, rangeOK
}

// lenOr returns the Content-Length to advertise: the explicit HEAD length
// when set, otherwise n.
func (c *ctx) lenOr(n int) int {
	if c.hasHeadLen {
		return int(c.headLen)
	}
	return n
}

// serveFile writes f as the response with validators, conditional
// requests, single-range support and bounded memory. The caller owns f.
func (c *ctx) serveFile(f *os.File, info os.FileInfo, contentType, cacheControl string) error {
	size, mod := info.Size(), info.ModTime()
	etag := fileETag(info)
	c.Set("ETag", etag)
	c.Set("Last-Modified", httpDate(mod))
	c.Set("Accept-Ranges", "bytes")
	if cacheControl != "" {
		c.Set("Cache-Control", cacheControl)
	}
	modSec := mod.Truncate(time.Second)
	if inm := c.Get("If-None-Match"); inm != "" {
		if etagMatch(inm, etag) {
			c.Status(304)
			return nil
		}
	} else if ims := c.Get("If-Modified-Since"); ims != "" {
		if t, err := time.Parse(gmtLayout, ims); err == nil && !modSec.After(t) {
			c.Status(304)
			return nil
		}
	}

	start, length, status := int64(0), size, 200
	if rh := c.Get("Range"); rh != "" && (c.method == "GET" || c.method == "HEAD") {
		honor := true
		if ir := c.Get("If-Range"); ir != "" {
			// Only a date validator can be compared strongly with our
			// weak ETag; anything else means "send the whole thing".
			t, err := time.Parse(gmtLayout, ir)
			honor = err == nil && modSec.Equal(t)
		}
		if honor {
			switch s, l, st := parseByteRange(rh, size); st {
			case rangeOK:
				start, length, status = s, l, 206
				c.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", s, s+l-1, size))
			case rangeUnsatisfiable:
				c.Set("Content-Range", fmt.Sprintf("bytes */%d", size))
				c.Status(416)
				return nil
			}
		}
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	c.Set("Content-Type", contentType)
	c.Status(status)

	if c.headOnly {
		c.headLen, c.hasHeadLen = length, true
		return nil
	}
	if length <= fileInlineMax || c.flushFn == nil {
		buf := make([]byte, length)
		n, err := f.ReadAt(buf, start)
		if int64(n) != length {
			if err == nil || err == io.EOF {
				err = io.ErrUnexpectedEOF // file changed underneath us
			}
			return Err(500, "read file")
		}
		c.respBody = buf
		return nil
	}
	if c.conn != nil && (c.protocol == "http1" || c.protocol == "") {
		return c.sendFileRaw(f, start, length, status)
	}
	sr := io.NewSectionReader(f, start, length)
	buf := make([]byte, 64<<10)
	for {
		n, err := sr.Read(buf)
		if n > 0 {
			if werr := c.WriteStream(buf[:n]); werr != nil {
				return werr
			}
		}
		if err == io.EOF {
			return c.EndStream()
		}
		if err != nil {
			return err
		}
	}
}

// sendFileRaw writes headers with an exact Content-Length and copies the
// byte range straight to the socket (sendfile where the OS allows it).
// The connection is closed afterwards, as for any streamed response.
func (c *ctx) sendFileRaw(f *os.File, start, length int64, status int) error {
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", status, statusText(status))
	for k, vs := range c.respHeader {
		if strings.ContainsAny(k, "\r\n:") || strings.EqualFold(k, "Content-Length") ||
			strings.EqualFold(k, "Connection") || strings.EqualFold(k, "Transfer-Encoding") {
			continue
		}
		for _, v := range vs {
			if strings.ContainsAny(v, "\r\n") {
				continue // header injection guard
			}
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\nConnection: close\r\n\r\n", length)
	if err := c.flushFn([]byte(b.String())); err != nil {
		return err
	}
	c.streaming, c.written = true, true
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return err
	}
	_, err := io.CopyN(c.conn, f, length)
	return err
}
