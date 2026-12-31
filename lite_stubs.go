//go:build vayu_lite

package vayu

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strings"
	"time"
)

// Lite build (-tags vayu_lite): HTTP/3+QUIC+QPACK, MQTT broker and
// CoAP server are compiled out, not merely flagged. Entry points
// remain so applications compile unchanged and fail clearly at
// runtime if they actually try to serve a stripped protocol.
// HTTP/1.1, HTTP/2, WebSocket, SSE, gRPC framing, DoH, workflow,
// middleware and the Exchange kernel are all included.

var ErrLiteProtocol = errors.New("vayu: protocol not included in lite build (rebuild without -tags vayu_lite)")

func (a *App) StartHTTP3(addr, certFile, keyFile string) error  { return ErrLiteProtocol }
func (a *App) ListenHTTP3(addr, certFile, keyFile string) error { return ErrLiteProtocol }
func (a *App) StartHTTP3TLS(addr string, tc *tls.Config) error  { return ErrLiteProtocol }

// MQTTBroker mirrors the exported fields of protocols/mqtt.Broker so
// applications compile unchanged under vayu_lite; serving fails with
// ErrLiteProtocol.
type MQTTBroker struct {
	MaxPacketBytes            int
	MaxSessions               int
	MaxSubscriptionsPerClient int
	MaxQueuedBytes            int64
	MaxRetainedMessages       int
	MaxRetainedBytes          int64
	AllowAnonymous            bool
	Auth                      func(clientID, username string, password []byte) bool
	OnPublish                 func(msg MQTTMessage, retain bool, src MQTTClientInfo)
	ACL                       func(info MQTTClientInfo, action, topic string) bool
	app                       *App
}

// MQTTMessage / MQTTClientInfo mirror protocols/mqtt types.
type MQTTMessage struct {
	Topic   string
	Payload []byte
	QoS     byte
}
type MQTTClientInfo struct {
	ID            string
	Username      string
	Remote        string
	Authenticated bool
}

func NewMQTTBroker() *MQTTBroker                      { return &MQTTBroker{} }
func (b *MQTTBroker) Serve(ln net.Listener) error     { return ErrLiteProtocol }
func (b *MQTTBroker) ServeMQTT(ln net.Listener) error { return ErrLiteProtocol }

type CoAPHandler func(path string, payload []byte) []byte

func ServeCoAP(conn *net.UDPConn, handler CoAPHandler) error { return ErrLiteProtocol }
func ServeCoAPContext(ctx context.Context, conn *net.UDPConn, handler CoAPHandler) error {
	return ErrLiteProtocol
}
func ServeCoAPDTLS(addr string, cfg *tls.Config, handler CoAPHandler) error {
	return ErrLiteProtocol
}

type DTLSConfig struct {
	LookupPSK        func(identity string) ([]byte, bool)
	Identity         string
	Key              []byte
	CookieSecret     []byte
	HandshakeTimeout time.Duration

	Certificates       []tls.Certificate
	RootCAs            *x509.CertPool
	ServerName         string
	InsecureSkipVerify bool

	MaxPeers        int
	PeerIdleTimeout time.Duration
}

func ServeCoAPDTLSPSK(addr string, cfg DTLSConfig, handler CoAPHandler) error {
	return ErrLiteProtocol
}
func (a *App) ServeCoAPDTLSAddr(addr string, cfg DTLSConfig) error {
	return ErrLiteProtocol
}

// App-level MQTT/CoAP registration still records routes (handlers
// remain reachable over HTTP); serving them is what lite strips.
func (a *App) MQTTTopic(filter string, h Handler) *App {
	a.mqttRoutes = append(a.mqttRoutes, mqttRoute{filter: filter, h: h})
	return a
}
func (a *App) MQTTBroker() *MQTTBroker {
	if a.mqttBroker == nil {
		a.mqttBroker = NewMQTTBroker()
		a.mqttBroker.app = a
	}
	return a.mqttBroker
}
func (a *App) ServeMQTTListener(ln net.Listener) error { return ErrLiteProtocol }
func (a *App) ServeMQTT(addr string) error             { return ErrLiteProtocol }
func (a *App) CoAP(method, path string, h Handler) *Route {
	return a.Method(strings.ToUpper(method), path, h)
}
func (a *App) ServeCoAPApp(ctx context.Context, conn *net.UDPConn) error {
	return ErrLiteProtocol
}
func (a *App) ServeCoAPAddr(ctx context.Context, addr string) error {
	return ErrLiteProtocol
}
