package vayu

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// RawHTTPResponse holds the response from SendRawHTTP without net/http types.
type RawHTTPResponse struct {
	Status  int
	Headers map[string][]string
	Body    []byte
}

// SendRawHTTP performs an HTTP/1.1 request over raw TCP or TLS without net/http.
// The destination is operator-configured (cluster peer, proxy upstream,
// webhook receiver), so private targets are permitted — but the dial
// still goes through the Kavach egress plane (resolve once, pin IP).
// For user-influenced URLs use SendRawHTTPWithPolicy with a zero
// EgressPolicy (default-deny private).
func SendRawHTTP(ctx context.Context, method, rawURL string, headers map[string][]string, body []byte, timeout time.Duration, tlsCfg *tls.Config) (*RawHTTPResponse, error) {
	return SendRawHTTPWithPolicy(ctx, EgressPolicy{AllowPrivate: true, MaxBytes: -1}, method, rawURL, headers, body, timeout, tlsCfg)
}

// SendRawHTTPWithPolicy is SendRawHTTP under an explicit egress
// policy: allowlist, private-IP denial, pinned-IP dial preserving
// SNI/Host, and a response body cap (policy.MaxBytes; 0 = 32 MiB).
// Redirects are not followed (raw transport); callers that follow
// must revalidate each hop — Fetch does that for you.
func SendRawHTTPWithPolicy(ctx context.Context, policy EgressPolicy, method, rawURL string, headers map[string][]string, body []byte, timeout time.Duration, tlsCfg *tls.Config) (*RawHTTPResponse, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if err := policy.ValidateEgressURL(u); err != nil {
		return nil, err
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		if u.Scheme == "https" {
			host += ":443"
		} else {
			host += ":80"
		}
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	conn, err := policy.DialContextFor(timeout)(ctx, "tcp", host)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if u.Scheme == "https" {
		cfg := tlsCfg
		if cfg == nil {
			cfg = &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
		} else if cfg.ServerName == "" && !cfg.InsecureSkipVerify {
			cfg = cfg.Clone()
			cfg.ServerName = u.Hostname() // SNI/cert name = hostname, dial = pinned IP
		}
		tconn := tls.Client(conn, cfg)
		if err := tconn.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		conn = tconn
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}

	var reqBuf strings.Builder
	reqBuf.WriteString(method)
	reqBuf.WriteByte(' ')
	reqBuf.WriteString(path)
	reqBuf.WriteString(" HTTP/1.1\r\nHost: ")
	reqBuf.WriteString(u.Host)
	reqBuf.WriteString("\r\nConnection: close\r\n")
	hasCL := false
	for k, vs := range headers {
		lk := strings.ToLower(k)
		if lk == "host" || lk == "connection" {
			continue
		}
		if lk == "content-length" {
			hasCL = true
		}
		for _, v := range vs {
			reqBuf.WriteString(k)
			reqBuf.WriteString(": ")
			reqBuf.WriteString(v)
			reqBuf.WriteString("\r\n")
		}
	}
	if len(body) > 0 && !hasCL {
		reqBuf.WriteString("Content-Length: ")
		reqBuf.WriteString(strconv.Itoa(len(body)))
		reqBuf.WriteString("\r\n")
	}
	reqBuf.WriteString("\r\n")
	if _, err := io.WriteString(conn, reqBuf.String()); err != nil {
		return nil, err
	}
	if len(body) > 0 {
		if _, err := conn.Write(body); err != nil {
			return nil, err
		}
	}

	br := bufio.NewReaderSize(conn, 4096)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		return nil, err
	}
	statusLine = strings.TrimRight(statusLine, "\r\n")
	parts := strings.SplitN(statusLine, " ", 3)
	if len(parts) < 2 {
		return nil, errors.New("vayu: malformed HTTP/1.1 status line")
	}
	code, err := strconv.Atoi(parts[1])
	if err != nil {
		return nil, err
	}

	respHeaders := make(map[string][]string)
	contentLen := -1
	chunked := false
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		if colon := strings.IndexByte(line, ':'); colon > 0 {
			k := strings.TrimSpace(line[:colon])
			v := strings.TrimSpace(line[colon+1:])
			respHeaders[k] = append(respHeaders[k], v)
			switch strings.ToLower(k) {
			case "content-length":
				if n, err := strconv.Atoi(v); err == nil {
					contentLen = n
				}
			case "transfer-encoding":
				if strings.Contains(strings.ToLower(v), "chunked") {
					chunked = true
				}
			}
		}
	}

	maxBytes := policy.maxBytes()
	var respBody []byte
	if chunked {
		respBody, err = readChunkedBody(br, maxBytes)
	} else if contentLen >= 0 {
		if maxBytes > 0 && int64(contentLen) > maxBytes {
			return nil, errors.New("vayu: raw HTTP response exceeds egress MaxBytes")
		}
		respBody = make([]byte, contentLen)
		_, err = io.ReadFull(br, respBody)
	} else if maxBytes > 0 {
		respBody, err = io.ReadAll(io.LimitReader(br, maxBytes+1))
		if err == nil && int64(len(respBody)) > maxBytes {
			return nil, errors.New("vayu: raw HTTP response exceeds egress MaxBytes")
		}
	} else {
		respBody, err = io.ReadAll(br)
	}
	if err != nil {
		return nil, err
	}
	return &RawHTTPResponse{Status: code, Headers: respHeaders, Body: respBody}, nil
}

func readChunkedBody(br *bufio.Reader, maxBytes int64) ([]byte, error) {
	var out []byte
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if semi := strings.IndexByte(line, ';'); semi >= 0 {
			line = line[:semi]
		}
		sz, err := strconv.ParseInt(strings.TrimSpace(line), 16, 64)
		if err != nil || sz < 0 {
			return nil, errors.New("vayu: invalid chunk size")
		}
		if sz == 0 {
			break
		}
		if maxBytes > 0 && int64(len(out))+sz > maxBytes {
			return nil, errors.New("vayu: raw HTTP response exceeds egress MaxBytes")
		}
		chunk := make([]byte, sz)
		if _, err := io.ReadFull(br, chunk); err != nil {
			return nil, err
		}
		out = append(out, chunk...)
		if _, err := br.ReadString('\n'); err != nil {
			return nil, err
		}
	}
	return out, nil
}
