// Package kernel holds Vayu's protocol-agnostic core types: the
// canonical Exchange every protocol adapter translates to and from,
// the authenticated Principal shared by all protocols, adapter
// capabilities used for startup validation, and canonical error
// mapping to per-protocol codes. It depends on nothing in vayu, so
// adapters and plugins can depend on it without import cycles.
package kernel

import "io"

// Capability is something a protocol adapter supports, or a route /
// middleware requires. Requirements are validated against the
// enabled protocols at startup (fail fast, never degrade silently).
type Capability string

const (
	CapStreaming     Capability = "streaming"
	CapTrailers      Capability = "trailers"
	CapMultiplex     Capability = "multiplex"
	CapDatagrams     Capability = "datagrams"
	CapRetained      Capability = "retained"
	CapQoS           Capability = "qos"
	CapPush          Capability = "push"
	CapBidirectional Capability = "bidirectional"
	CapUpgrade       Capability = "upgrade"
)

// Principal is the authenticated identity of an exchange, produced
// by whichever auth mechanism the protocol used (JWT, API key,
// MQTT CONNECT credentials, mTLS, ...) and consumed identically by
// handlers and authorization middleware on every protocol.
type Principal struct {
	ID            string
	Name          string
	Roles         []string
	Claims        map[string]any
	Authenticated bool
}

// HasRole reports whether the principal carries role.
func (p Principal) HasRole(role string) bool {
	for _, r := range p.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// Exchange is the canonical unit every protocol adapter produces:
// an operation on a target, with metadata, a streaming body, an
// authenticated principal and typed protocol-specific extensions.
// A unary request is a stream with one message.
type Exchange interface {
	Protocol() string  // "http1" | "http2" | "http3" | "mqtt" | "coap" | ...
	Operation() string // GET, QUERY, PUBLISH, RPC method, ...
	Target() string    // /users/42, sensors/temp, UserService/Get
	Metadata(key string) string
	BodyReader() io.Reader
	Principal() Principal
	Ext(key string) any // typed protocol-specific data (mqtt qos, coap token, ...)
}

// GRPCCode maps an HTTP-style status to a gRPC status code.
func GRPCCode(status int) int {
	switch {
	case status >= 200 && status < 300:
		return 0 // OK
	case status == 400, status == 422:
		return 3 // InvalidArgument
	case status == 401:
		return 16 // Unauthenticated
	case status == 403:
		return 7 // PermissionDenied
	case status == 404:
		return 5 // NotFound
	case status == 409:
		return 6 // AlreadyExists
	case status == 429:
		return 8 // ResourceExhausted
	case status == 499:
		return 1 // Canceled
	case status == 501:
		return 12 // Unimplemented
	case status == 503:
		return 14 // Unavailable
	case status == 504:
		return 4 // DeadlineExceeded
	default:
		return 2 // Unknown
	}
}

// CoAPCode maps an HTTP-style status to a CoAP response code byte
// (class.detail packed as class<<5 | detail).
func CoAPCode(status int) byte {
	switch {
	case status >= 200 && status < 300:
		return 0x45 // 2.05 Content
	case status == 400, status == 422:
		return 0x80 // 4.00 Bad Request
	case status == 401:
		return 0x81 // 4.01 Unauthorized
	case status == 403:
		return 0x83 // 4.03 Forbidden
	case status == 404:
		return 0x84 // 4.04 Not Found
	case status == 405:
		return 0x85 // 4.05 Method Not Allowed
	case status == 409:
		return 0x89 // 4.09 Conflict
	case status == 413:
		return 0x8d // 4.13 Request Entity Too Large
	case status == 415:
		return 0x8f // 4.15 Unsupported Content-Format
	case status == 429:
		return 0x9d // 4.29 Too Many Requests
	case status == 501:
		return 0xa1 // 5.01 Not Implemented
	case status == 503:
		return 0xa3 // 5.03 Service Unavailable
	default:
		return 0xa0 // 5.00 Internal Server Error
	}
}

// MQTTReasonCode maps an HTTP-style status to an MQTT 5 reason code
// (also usable as a CONNACK/PUBACK failure indicator in 3.1.1 code
// that only distinguishes success from failure).
func MQTTReasonCode(status int) byte {
	switch {
	case status >= 200 && status < 300:
		return 0x00 // Success
	case status == 401:
		return 0x87 // Not authorized
	case status == 403:
		return 0x87
	case status == 404:
		return 0x8f // Topic Name invalid / not found
	case status == 413:
		return 0x95 // Packet too large
	case status == 429:
		return 0x97 // Quota exceeded
	default:
		return 0x80 // Unspecified error
	}
}
