package vayu

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// gRPC helpers: length-prefixed message framing over HTTP/2 (or HTTP/1.1
// for testing). Protobuf payloads stay opaque bytes — bring your own
// generated marshal/unmarshal; the core stays dependency-free.

// GRPC registers a gRPC method handler at /package.Service/Method.
func (a *App) GRPC(path string, h Handler) *Route {
	return a.Post(path, func(c Ctx) error {
		if !strings.HasPrefix(c.Get("Content-Type"), "application/grpc") {
			return Err(415, "expected application/grpc")
		}
		c.Set("Content-Type", "application/grpc")
		return h(c)
	})
}

// ReadGRPCMessage decodes one length-prefixed gRPC message from the body.
func (c *ctx) ReadGRPCMessage() ([]byte, error) {
	return DecodeGRPCFrame(c.body)
}

// SendGRPCMessage sends one length-prefixed gRPC message with status 0.
func (c *ctx) SendGRPCMessage(payload []byte) error {
	c.Set("Content-Type", "application/grpc")
	c.SetTrailer("Grpc-Status", "0")
	c.respBody = EncodeGRPCFrame(payload)
	return nil
}

// GRPCError sends a gRPC error status.
func (c *ctx) GRPCError(code int, message string) error {
	c.Set("Content-Type", "application/grpc")
	c.SetTrailer("Grpc-Status", fmt.Sprint(code))
	c.Set("Grpc-Message", message)
	c.respBody = nil
	return nil
}

// EncodeGRPCFrame frames a payload: 1 byte compressed flag + 4 byte length.
func EncodeGRPCFrame(payload []byte) []byte {
	out := make([]byte, 5+len(payload))
	binary.BigEndian.PutUint32(out[1:5], uint32(len(payload)))
	copy(out[5:], payload)
	return out
}

// DecodeGRPCFrame extracts the first message payload from a frame.
func DecodeGRPCFrame(frame []byte) ([]byte, error) {
	if len(frame) < 5 {
		return nil, Err(400, "grpc frame too short")
	}
	n := binary.BigEndian.Uint32(frame[1:5])
	if int(n) > len(frame)-5 {
		return nil, Err(400, "grpc frame truncated")
	}
	return frame[5 : 5+n], nil
}
