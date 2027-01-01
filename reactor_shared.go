package vayu

import (
	"bytes"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

func connFD(c any) (int, error) {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return 0, errors.New("vayu: conn does not expose fd")
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return 0, err
	}
	fd := -1
	err = raw.Control(func(f uintptr) { fd = int(f) })
	return fd, err
}

// unsafeStr views b without copying (fasthttp-style). The view is
// valid until the reactor reuses its buffer after dispatch; handlers
// must copy strings they retain beyond the request.
func unsafeStr(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return unsafe.String(&b[0], len(b))
}

// scanOriginTarget reports whether target is origin-form without
// escapes (leading '/', no '%') and the index of '?' (-1 if none),
// in a single scan. ok=false sends the caller to full URL parsing,
// exactly as the previous Contains/IndexByte pair did.
func scanOriginTarget(target string) (queryIdx int, ok bool) {
	if len(target) == 0 || target[0] != '/' {
		return -1, false
	}
	queryIdx = -1
	for i := 1; i < len(target); i++ {
		switch target[i] {
		case '%':
			return -1, false
		case '?':
			if queryIdx < 0 {
				queryIdx = i
			}
		}
	}
	return queryIdx, true
}

// trimSpaceFast is bytes.TrimSpace with an ASCII fast path: when both
// end bytes are ASCII non-space, TrimSpace is the identity. Any other
// shape (including non-ASCII ends, which may be Unicode space) falls
// back to bytes.TrimSpace, so results are identical for all inputs.
func trimSpaceFast(b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	if isASCIINonSpace(b[0]) && isASCIINonSpace(b[len(b)-1]) {
		return b
	}
	// Common header shape: strip ASCII space/tab only, then confirm
	// the new ends need no further (Unicode) trimming.
	lo, hi := 0, len(b)
	for lo < hi && (b[lo] == ' ' || b[lo] == '\t') {
		lo++
	}
	for hi > lo && (b[hi-1] == ' ' || b[hi-1] == '\t') {
		hi--
	}
	if lo == hi {
		return b[:0]
	}
	if isASCIINonSpace(b[lo]) && isASCIINonSpace(b[hi-1]) {
		return b[lo:hi]
	}
	return bytes.TrimSpace(b)
}

func isASCIINonSpace(c byte) bool {
	return c < 0x80 && c != ' ' && c != '\t' && c != '\n' && c != '\v' && c != '\f' && c != '\r'
}

// parseBuffered parses a request from buf. complete=false means more
// bytes are needed. Zero-allocation in steady state: path/header
// values are unsafe views into buf.
func (a *App) parseBuffered(conn net.Conn, buf []byte) (c *ctx, consumed int, keepAlive, complete bool, err error) {
	headEnd := bytes.Index(buf, []byte("\r\n\r\n"))
	if headEnd < 0 {
		if len(buf) > a.cfg.MaxHeaderBytes {
			return nil, 0, false, false, Err(431, "headers too large")
		}
		return nil, 0, false, false, nil
	}
	head := buf[:headEnd]
	// Request line: METHOD SP TARGET SP VERSION
	lineEnd := bytes.Index(head, []byte("\r\n"))
	var reqLine, rest []byte
	if lineEnd < 0 {
		reqLine = head
	} else {
		reqLine, rest = head[:lineEnd], head[lineEnd+2:]
	}
	sp1 := bytes.IndexByte(reqLine, ' ')
	if sp1 <= 0 {
		return nil, 0, false, false, Err(400, "bad request line")
	}
	sp2rel := bytes.IndexByte(reqLine[sp1+1:], ' ')
	if sp2rel < 0 {
		return nil, 0, false, false, Err(400, "bad request line")
	}
	sp2 := sp1 + 1 + sp2rel
	version := reqLine[sp2+1:]
	if !bytes.HasPrefix(version, []byte("HTTP/")) {
		return nil, 0, false, false, Err(400, "bad request line")
	}
	method := internMethodBytes(reqLine[:sp1])
	target := unsafeStr(reqLine[sp1+1 : sp2])
	c = getCtx(a)
	c.method = method
	c.protocol = "http1"
	c.conn = conn
	if method == "CONNECT" {
		c.authority = target
		c.path = "/" + target
	} else if qi, ok := scanOriginTarget(target); ok {
		// Origin-form fast path (no escapes).
		if qi >= 0 {
			c.path, c.rawQuery = target[:qi], target[qi+1:]
		} else {
			c.path = target
		}
		if c.path == "" {
			c.path = "/"
		}
	} else {
		u, uerr := url.ParseRequestURI(target)
		if uerr != nil {
			if target == "*" {
				c.path = "*"
			} else if u2, err2 := url.Parse(target); err2 == nil {
				c.path, c.rawQuery, c.host = u2.Path, u2.RawQuery, u2.Host
			} else {
				putCtx(c)
				return nil, 0, false, false, Err(400, "bad request target")
			}
		} else {
			c.path, c.rawQuery = u.Path, u.RawQuery
		}
		if c.path == "" {
			c.path = "/"
		}
	}
	var contentLength int64 = -1
	chunked := false
	keepAlive = string(version) == "HTTP/1.1"
	for len(rest) > 0 {
		var hl []byte
		if i := bytes.Index(rest, []byte("\r\n")); i >= 0 {
			hl, rest = rest[:i], rest[i+2:]
		} else {
			hl, rest = rest, nil
		}
		i := bytes.IndexByte(hl, ':')
		if i <= 0 {
			putCtx(c)
			return nil, 0, false, false, Err(400, "bad header")
		}
		key := internHeaderKeyBytes(trimSpaceFast(hl[:i]))
		val := unsafeStr(trimSpaceFast(hl[i+1:]))
		if !c.setCommonHeader(key, val) {
			c.headers[key] = append(c.headers[key], val)
		}
		switch key {
		case "host":
			c.host = val
		case "content-length":
			n, perr := strconv.ParseInt(val, 10, 64)
			if perr != nil || n < 0 {
				putCtx(c)
				return nil, 0, false, false, Err(400, "bad content-length")
			}
			if contentLength >= 0 && contentLength != n {
				putCtx(c)
				return nil, 0, false, false, Err(400, "conflicting content-length")
			}
			contentLength = n
		case "transfer-encoding":
			if containsFold(val, "chunked") {
				chunked = true
			}
		case "connection":
			if containsFold(val, "close") {
				keepAlive = false
			}
			if containsFold(val, "keep-alive") {
				keepAlive = true
			}
		}
	}
	if chunked && contentLength >= 0 {
		putCtx(c)
		return nil, 0, false, false, Err(400, "both chunked and content-length")
	}
	bodyStart := headEnd + 4
	if chunked {
		body, trailers, used, done, derr := decodeChunkedBytes(buf[bodyStart:], a.cfg.MaxBodyBytes)
		if derr != nil {
			return nil, 0, false, false, derr
		}
		if !done {
			return nil, 0, false, false, nil
		}
		c.body = body
		c.reqTrailers = trailers
		consumed = bodyStart + used
	} else if contentLength > 0 {
		if contentLength > a.cfg.MaxBodyBytes {
			return nil, 0, false, false, Err(413, "body too large")
		}
		if int64(len(buf)-bodyStart) < contentLength {
			return nil, 0, false, false, nil
		}
		c.body = append([]byte{}, buf[bodyStart:bodyStart+int(contentLength)]...)
		consumed = bodyStart + int(contentLength)
	} else {
		consumed = bodyStart
	}
	if method == "HEAD" {
		c.headOnly = true
	}
	return c, consumed, keepAlive, true, nil
}

func decodeChunkedBytes(buf []byte, max int64) (body []byte, trailers map[string][]string, used int, done bool, err error) {
	pos := 0
	for {
		nl := bytes.Index(buf[pos:], []byte("\r\n"))
		if nl < 0 {
			return nil, nil, 0, false, nil
		}
		sizeStr := strings.SplitN(string(buf[pos:pos+nl]), ";", 2)[0]
		size, perr := strconv.ParseInt(strings.TrimSpace(sizeStr), 16, 64)
		if perr != nil || size < 0 {
			return nil, nil, 0, false, Err(400, "bad chunk size")
		}
		pos += nl + 2
		if size == 0 {
			nTrailers := 0
			for {
				eol := bytes.Index(buf[pos:], []byte("\r\n"))
				if eol < 0 {
					return nil, nil, 0, false, nil
				}
				if eol == 0 {
					return body, trailers, pos + 2, true, nil
				}
				line := string(buf[pos : pos+eol])
				pos += eol + 2
				if trailers == nil {
					trailers = map[string][]string{}
				}
				nTrailers++
				if nTrailers > 64 {
					return nil, nil, 0, false, Err(431, "too many trailers")
				}
				if i := strings.IndexByte(line, ':'); i > 0 {
					name := strings.ToLower(strings.TrimSpace(line[:i]))
					if !forbiddenTrailer[name] {
						trailers[name] = append(trailers[name], strings.TrimSpace(line[i+1:]))
					}
				}
			}
		}
		if int64(len(body))+size > max {
			return nil, nil, 0, false, Err(413, "body too large")
		}
		if int64(len(buf)-pos) < size+2 {
			return nil, nil, 0, false, nil
		}
		if buf[pos+int(size)] != '\r' || buf[pos+int(size)+1] != '\n' {
			return nil, nil, 0, false, Err(400, "bad chunk terminator")
		}
		body = append(body, buf[pos:pos+int(size)]...)
		pos += int(size) + 2
	}
}

// containsFold reports whether s contains the lower-case ASCII token
// sub, case-insensitively, without allocating a lower-cased copy of
// s (strings.ToLower on every Connection/Transfer-Encoding header).
// Non-ASCII input falls back to the exact strings.ToLower semantics.
func containsFold(s, sub string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return strings.Contains(strings.ToLower(s), sub)
		}
	}
	if len(sub) == 0 {
		return true
	}
	for i := 0; i+len(sub) <= len(s); i++ {
		match := true
		for j := 0; j < len(sub); j++ {
			c := s[i+j]
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != sub[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}
