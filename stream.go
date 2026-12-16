package vayu

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
)

// ---- Stream read/write ----
// Read: Config{StreamRequestBody:true} dispatches after headers;
// handler pulls body incrementally via c.BodyReader() (chunked or
// Content-Length), never buffering whole upload. Body() lazily
// materializes if called.
// Write: c.ResponseWriter() / c.WriteStream() / c.Stream() emit
// chunked HTTP/1.1 (DATA frames on H2/H3 via flushFn) incrementally
// with backpressure from the socket; nothing buffered whole.

type bodyStreamReader struct {
	br        *bufio.Reader
	remaining int64 // CL mode; -1 chunked
	chunkLeft int64
	done      bool
	max       int64
	read      int64
}

func (r *bodyStreamReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.done {
		return 0, io.EOF
	}
	if r.remaining >= 0 {
		if r.remaining == 0 {
			r.done = true
			return 0, io.EOF
		}
		if int64(len(p)) > r.remaining {
			p = p[:r.remaining]
		}
		n, err := r.br.Read(p)
		r.remaining -= int64(n)
		r.read += int64(n)
		if r.max > 0 && r.read > r.max {
			r.done = true
			return n, Err(413, "body too large")
		}
		if err != nil {
			r.done = true
			if err == io.EOF && r.remaining > 0 {
				err = io.ErrUnexpectedEOF
			}
		}
		return n, err
	}
	// chunked
	if r.chunkLeft == 0 {
		line, err := readLine(r.br, 8192)
		if err != nil {
			return 0, err
		}
		sizeStr := strings.TrimSpace(strings.SplitN(line, ";", 2)[0])
		size, err := strconv.ParseInt(sizeStr, 16, 64)
		if err != nil || size < 0 {
			return 0, Err(400, "bad chunk size")
		}
		if size == 0 {
			// trailers until empty line
			for {
				tl, err := readLine(r.br, 8192)
				if err != nil || tl == "" {
					break
				}
			}
			r.done = true
			return 0, io.EOF
		}
		r.chunkLeft = size
	}
	if int64(len(p)) > r.chunkLeft {
		p = p[:r.chunkLeft]
	}
	n, err := r.br.Read(p)
	r.chunkLeft -= int64(n)
	r.read += int64(n)
	if r.max > 0 && r.read > r.max {
		r.done = true
		return n, Err(413, "body too large")
	}
	if err != nil {
		r.done = true
		return n, err
	}
	if r.chunkLeft == 0 {
		// Consume the exact CRLF after the chunk; anything else is
		// a framing error, not something to silently skip.
		var crlf [2]byte
		if _, err := io.ReadFull(r.br, crlf[:]); err != nil || crlf != [2]byte{'\r', '\n'} {
			r.done = true
			return n, Err(400, "bad chunk terminator")
		}
	}
	return n, nil
}

// BodyReader returns streaming request-body reader.
func (c *ctx) BodyReader() io.Reader {
	if c.bodyReader != nil {
		return c.bodyReader
	}
	return bytes.NewReader(c.body)
}

// ResponseWriter returns streaming response writer (chunked).
func (c *ctx) ResponseWriter() io.Writer {
	return &streamWriter{c: c}
}

type streamWriter struct{ c *ctx }

func (w *streamWriter) Write(p []byte) (int, error) {
	if err := w.c.WriteStream(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// WriteStream writes one chunk immediately, starting chunked
// response on first call.
func (c *ctx) WriteStream(p []byte) error {
	if len(p) == 0 {
		return nil // an empty chunk would terminate the response
	}
	if c.streamEnded {
		return errors.New("vayu: WriteStream after EndStream")
	}
	if c.flushFn == nil {
		c.respBody = append(c.respBody, p...)
		return nil
	}
	if !c.streamStarted {
		var b strings.Builder
		status := c.status
		if status == 0 {
			status = 200
		}
		if c.protocol == "http1" || c.protocol == "" {
			fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", status, statusText(status))
			if c.contentType != "" && !strings.ContainsAny(c.contentType, "\r\n") {
				fmt.Fprintf(&b, "Content-Type: %s\r\n", c.contentType)
			}
			for k, vs := range c.respHeader {
				if strings.ContainsAny(k, "\r\n:") {
					continue
				}
				for _, v := range vs {
					if strings.ContainsAny(v, "\r\n") {
						continue // header injection guard
					}
					fmt.Fprintf(&b, "%s: %s\r\n", k, v)
				}
			}
			b.WriteString("Transfer-Encoding: chunked\r\n\r\n")
			if err := c.flushFn([]byte(b.String())); err != nil {
				return err
			}
		}
		c.streamStarted = true
		c.streaming = true
		c.written = true
	}
	if c.protocol == "http1" || c.protocol == "" {
		chunk := make([]byte, 0, len(p)+16)
		chunk = strconv.AppendInt(chunk, int64(len(p)), 16)
		chunk = append(chunk, '\r', '\n')
		chunk = append(chunk, p...)
		chunk = append(chunk, '\r', '\n')
		return c.flushFn(chunk)
	}
	return c.flushFn(p)
}

// EndStream terminates chunked response.
func (c *ctx) EndStream() error {
	if c.streamEnded {
		return nil // idempotent: a second 0-chunk corrupts keep-alive
	}
	c.streamEnded = true
	if c.streamStarted && (c.protocol == "http1" || c.protocol == "") && c.flushFn != nil {
		return c.flushFn([]byte("0\r\n\r\n"))
	}
	return nil
}

// chanReader: streaming body queue for H2/H3 DATA frames. Write never
// blocks the connection read loop (a slow handler must not stall
// WINDOW_UPDATE/PING for every other stream); total bytes are bounded
// by MaxBodyBytes enforcement in the protocol layer.
type chanReader struct {
	mu     sync.Mutex
	cond   *sync.Cond
	queue  [][]byte
	buf    []byte
	closed bool
}

func newChanReader() *chanReader {
	r := &chanReader{}
	r.cond = sync.NewCond(&r.mu)
	return r
}

func (r *chanReader) Write(p []byte) {
	if len(p) == 0 {
		return
	}
	cp := append([]byte{}, p...)
	r.mu.Lock()
	if !r.closed {
		r.queue = append(r.queue, cp)
		r.cond.Signal()
	}
	r.mu.Unlock()
}

func (r *chanReader) Close() {
	r.mu.Lock()
	r.closed = true
	r.cond.Broadcast()
	r.mu.Unlock()
}

func (r *chanReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for len(r.buf) == 0 {
		if len(r.queue) > 0 {
			r.buf = r.queue[0]
			r.queue = r.queue[1:]
			continue
		}
		if r.closed {
			return 0, io.EOF
		}
		r.cond.Wait()
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}
