package vayu

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"sync"
)

// ---- gRPC streaming (length-prefixed messages over stream r/w) ----

type GRPCStream struct {
	r      io.Reader
	c      Ctx
	mu     sync.Mutex
	closed bool
}

func (c *ctx) GRPCStream() *GRPCStream {
	return &GRPCStream{r: c.BodyReader(), c: c}
}

// Recv reads next gRPC message; io.EOF at end.
func (s *GRPCStream) Recv() ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(s.r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 0 {
		return nil, Err(415, "compressed grpc messages not supported")
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if n > 64<<20 {
		return nil, Err(413, "grpc message too large")
	}
	buf := make([]byte, n)
	_, err := io.ReadFull(s.r, buf)
	return buf, err
}

// Send writes one gRPC message immediately (streaming).
func (s *GRPCStream) Send(payload []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return io.ErrClosedPipe
	}
	frame := make([]byte, 5+len(payload))
	binary.BigEndian.PutUint32(frame[1:], uint32(len(payload)))
	copy(frame[5:], payload)
	return s.c.WriteStream(frame)
}

func (s *GRPCStream) CloseSend() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.c.EndStream()
}

// ---- TLS hardening: OCSP stapling + ECH ----

// TLSHardening returns tls.Config with OCSP staple + ECH keys set
// from config fields when provided.
func (a *App) TLSHardening(base *tls.Config) *tls.Config {
	if base == nil {
		base = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	cfg := base.Clone()
	if len(a.cfg.OCSPStaple) > 0 && len(cfg.Certificates) > 0 {
		cfg.Certificates[0].OCSPStaple = a.cfg.OCSPStaple
	}
	if len(a.cfg.ECHKeys) > 0 {
		cfg.EncryptedClientHelloKeys = []tls.EncryptedClientHelloKey{
			{Config: a.cfg.ECHKeys, PrivateKey: a.cfg.ECHPrivateKey},
		}
	}
	return cfg
}

// ---- WebTransport session ----
// Wire protocol: extended CONNECT (:protocol=webtransport) over
// HTTP/3 with QUIC DATAGRAM routing by quarter-stream-id
// (http3_early.go). Handlers get the session via
// c.Ext("webtransport.session"). A session created directly with
// NewWebTransportSession is in-memory only (tests/embedding).

type WebTransportSession struct {
	mu         sync.Mutex
	datagrams  [][]byte
	closed     bool
	OnDatagram func([]byte)
	sendFn     func([]byte) error // wire send, when bound to H3

	// HTTP/3 binding (streams): set by newWebTransportSession.
	conn       *quicConnState
	id         uint64 // CONNECT stream id = session id
	accepted   bool
	connectOff uint64
	bidiCh     chan *WTStream
	uniCh      chan *WTStream
	done       chan struct{}
}

func NewWebTransportSession() *WebTransportSession {
	return &WebTransportSession{
		bidiCh: make(chan *WTStream, wtMaxAcceptBacklog),
		uniCh:  make(chan *WTStream, wtMaxAcceptBacklog),
	}
}

func (s *WebTransportSession) SendDatagram(b []byte) error {
	if s.conn != nil {
		if _, err := s.ready(); err != nil {
			return err
		}
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return io.ErrClosedPipe
	}
	sendFn := s.sendFn
	if sendFn == nil {
		s.datagrams = append(s.datagrams, append([]byte{}, b...))
	}
	s.mu.Unlock()
	if sendFn != nil {
		return sendFn(b)
	}
	return nil
}

// deliverDatagram records an inbound datagram and fires OnDatagram.
func (s *WebTransportSession) deliverDatagram(b []byte) {
	s.mu.Lock()
	s.datagrams = append(s.datagrams, append([]byte{}, b...))
	fn := s.OnDatagram
	s.mu.Unlock()
	if fn != nil {
		fn(b)
	}
}
func (s *WebTransportSession) Datagrams() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte{}, s.datagrams...)
}
func (s *WebTransportSession) Close() {
	s.mu.Lock()
	already := s.closed
	s.closed = true
	if s.done == nil {
		s.done = make(chan struct{})
	}
	done := s.done
	s.mu.Unlock()
	if !already {
		close(done)
	}
}
