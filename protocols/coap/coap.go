// Package coap is Vayu's CoAP (RFC 7252) server adapter,
// independent of the vayu root package.
package coap

import (
	"context"
	"net"
	"strings"
	"time"
)

// ---- CoAP (RFC 7252) server ----
//
// Audited in v6.5.0: cumulative option numbers (multi-segment
// Uri-Path works), extended option delta/length, token echoed,
// CON answered with ACK and NON with NON, method-appropriate success
// codes, payload copied out of the receive buffer, handler panics
// answered 5.00 instead of killing the server.

type Handler func(path string, payload []byte) []byte

// Request is one parsed CoAP request.
type Request struct {
	Type    byte // 0 CON, 1 NON
	Code    byte // method: 1 GET, 2 POST, 3 PUT, 4 DELETE
	MID     [2]byte
	Token   []byte
	Path    string
	Payload []byte
}

func Parse(buf []byte) (*Request, bool) {
	if len(buf) < 4 || buf[0]>>6 != 1 {
		return nil, false
	}
	tkl := int(buf[0] & 0x0f)
	if tkl > 8 || 4+tkl > len(buf) {
		return nil, false
	}
	req := &Request{Type: (buf[0] >> 4) & 0x3, Code: buf[1]}
	copy(req.MID[:], buf[2:4])
	req.Token = append([]byte{}, buf[4:4+tkl]...)
	pos := 4 + tkl
	optNum := 0
	var pathParts, queryParts []string
	for pos < len(buf) {
		if buf[pos] == 0xff {
			if pos+1 == len(buf) {
				return nil, false // payload marker with no payload
			}
			req.Payload = append([]byte{}, buf[pos+1:]...)
			break
		}
		delta, length := int(buf[pos]>>4), int(buf[pos]&0x0f)
		pos++
		ext := func(v int) (int, bool) {
			switch v {
			case 13:
				if pos >= len(buf) {
					return 0, false
				}
				v = 13 + int(buf[pos])
				pos++
			case 14:
				if pos+2 > len(buf) {
					return 0, false
				}
				v = 269 + int(buf[pos])<<8 + int(buf[pos+1])
				pos += 2
			case 15:
				return 0, false
			}
			return v, true
		}
		var ok bool
		if delta, ok = ext(delta); !ok {
			return nil, false
		}
		if length, ok = ext(length); !ok {
			return nil, false
		}
		optNum += delta
		if pos+length > len(buf) {
			return nil, false
		}
		value := string(buf[pos : pos+length])
		pos += length
		switch optNum {
		case 11: // Uri-Path
			pathParts = append(pathParts, value)
		case 15: // Uri-Query
			queryParts = append(queryParts, value)
		}
	}
	req.Path = "/" + strings.Join(pathParts, "/")
	if len(queryParts) > 0 {
		req.Path += "?" + strings.Join(queryParts, "&")
	}
	return req, true
}

func SuccessCode(method byte) byte {
	switch method {
	case 1: // GET
		return 0x45 // 2.05 Content
	case 4: // DELETE
		return 0x42 // 2.02 Deleted
	default: // POST, PUT
		return 0x44 // 2.04 Changed
	}
}

// Response builds the wire response: ACK for CON, NON for NON,
// token and message ID echoed.
func Response(req *Request, resp []byte, code byte) []byte {
	respType := byte(2)
	if req.Type == 1 {
		respType = 1
	}
	out := []byte{0x40 | respType<<4 | byte(len(req.Token)), code, req.MID[0], req.MID[1]}
	out = append(out, req.Token...)
	if len(resp) > 0 {
		out = append(out, 0xff)
		out = append(out, resp...)
	}
	return out
}

// Serve serves CoAP requests on conn until it errors or is closed.
func Serve(conn *net.UDPConn, handler Handler) error {
	return ServeContext(context.Background(), conn, handler)
}

// ServeContext is Serve that stops when ctx is cancelled.
func ServeContext(ctx context.Context, conn *net.UDPConn, handler Handler) error {
	return ServeLoop(ctx, conn, func(req *Request, addr *net.UDPAddr) ([]byte, byte) {
		return handler(req.Path, req.Payload), SuccessCode(req.Code)
	})
}

// ServeLoop is the shared CoAP receive loop: parse, answer CON
// with ACK / NON with NON, token echoed, handler panics -> 5.00.
func ServeLoop(ctx context.Context, conn *net.UDPConn, handler func(req *Request, addr *net.UDPAddr) ([]byte, byte)) error {
	buf := make([]byte, 65535)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return err
		}
		req, ok := Parse(buf[:n])
		if !ok || req.Type > 1 {
			continue // malformed, or ACK/RST: nothing to answer
		}
		resp, code := func() (resp []byte, code byte) {
			defer func() {
				if recover() != nil {
					resp, code = nil, 0xa0 // 5.00
				}
			}()
			return handler(req, addr)
		}()
		_, _ = conn.WriteToUDP(Response(req, resp, code), addr)
	}
}
