package dtls

import (
	"crypto/rand"
	"errors"
	"net"
	"sync"
	"time"
)

// Listener multiplexes many DTLS peers over one PacketConn.
//
// A single goroutine reads the socket. A datagram from an unknown address
// is answered statelessly with a HelloVerifyRequest cookie (RFC 6347 4.2.1)
// and costs the server nothing: no goroutine and no memory is allocated
// until the client echoes a valid cookie, so spoofed-source floods cannot
// exhaust the listener. Authenticated addresses get a virtual PacketConn and
// their own handshake goroutine; established connections are returned from
// Accept. At most Config.MaxPeers peers (default 4096) exist at once and
// peers silent for Config.PeerIdleTimeout (default 5 minutes) are reaped.
type Listener struct {
	pc  net.PacketConn
	cfg Config

	maxPeers    int
	idleTimeout time.Duration

	mu     sync.Mutex
	peers  map[string]*peerConn
	accept chan *Conn
	closed chan struct{}
	once   sync.Once
	err    error
}

// NewListener starts serving pc. The caller owns pc until Close.
func NewListener(pc net.PacketConn, cfg Config) *Listener {
	if len(cfg.CookieSecret) == 0 {
		cfg.CookieSecret = make([]byte, 32)
		_, _ = rand.Read(cfg.CookieSecret)
	}
	l := &Listener{
		pc: pc, cfg: cfg, maxPeers: cfg.MaxPeers, idleTimeout: cfg.PeerIdleTimeout,
		peers: map[string]*peerConn{}, accept: make(chan *Conn, 64), closed: make(chan struct{}),
	}
	if l.maxPeers <= 0 {
		l.maxPeers = 4096
	}
	if l.idleTimeout <= 0 {
		l.idleTimeout = 5 * time.Minute
	}
	go l.readLoop()
	go l.reapLoop()
	return l
}

// Accept returns the next fully handshaken connection.
func (l *Listener) Accept() (*Conn, error) {
	select {
	case c := <-l.accept:
		return c, nil
	case <-l.closed:
		if l.err != nil {
			return nil, l.err
		}
		return nil, net.ErrClosed
	}
}

// Close stops the listener, closes the socket and every peer.
func (l *Listener) Close() error {
	l.shutdown(net.ErrClosed)
	return l.pc.Close()
}

func (l *Listener) shutdown(err error) {
	l.once.Do(func() {
		l.err = err
		close(l.closed)
		l.mu.Lock()
		peers := l.peers
		l.peers = map[string]*peerConn{}
		l.mu.Unlock()
		// Closed outside the lock: peerConn.close re-enters l.mu to remove itself.
		for _, p := range peers {
			p.close()
		}
	})
}

// Addr returns the local address.
func (l *Listener) Addr() net.Addr { return l.pc.LocalAddr() }

func (l *Listener) readLoop() {
	buf := make([]byte, 65535)
	for {
		n, addr, err := l.pc.ReadFrom(buf)
		if err != nil {
			select {
			case <-l.closed:
			default:
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					continue
				}
				l.shutdown(err)
			}
			return
		}
		key := addr.String()
		l.mu.Lock()
		p := l.peers[key]
		l.mu.Unlock()
		if p != nil {
			p.deliver(buf[:n])
			continue
		}
		l.unknownPeer(addr, key, buf[:n])
	}
}

// unknownPeer handles a datagram from an address with no state: only a
// ClientHello carrying a valid cookie creates a peer.
func (l *Listener) unknownPeer(addr net.Addr, key string, data []byte) {
	recs, err := parseRecords(data)
	if err != nil || len(recs) == 0 || recs[0].typ != 22 || recs[0].epoch != 0 {
		return
	}
	m, err := parseHandshake(recs[0].data)
	if err != nil || m.typ != 1 {
		return
	}
	ch, err := parseClientHello(m)
	if err != nil {
		return
	}
	want := cookieFor(l.cfg.CookieSecret, addr, ch.random)
	if !hmacEqual(ch.cookie, want) {
		body := append(append([]byte{}, version...), byte(len(want)))
		body = append(body, want...)
		hvr := marshalHandshake(3, 0, body)
		_, _ = l.pc.WriteTo(marshalRecord(record{typ: 22, epoch: 0, seq: 0, data: hvr}), addr)
		return
	}
	l.mu.Lock()
	if len(l.peers) >= l.maxPeers {
		l.mu.Unlock()
		return // shed load; the client retries
	}
	p := newPeerConn(l, addr)
	l.peers[key] = p
	l.mu.Unlock()
	p.deliver(data)
	go l.handshake(p)
}

func (l *Listener) handshake(p *peerConn) {
	conn, err := ServerHandshake(p, l.cfg)
	if err != nil {
		p.close()
		return
	}
	select {
	case l.accept <- conn:
	case <-l.closed:
		p.close()
	case <-time.After(30 * time.Second): // nobody is accepting
		p.close()
	}
}

func (l *Listener) remove(p *peerConn) {
	l.mu.Lock()
	if l.peers[p.addr.String()] == p {
		delete(l.peers, p.addr.String())
	}
	l.mu.Unlock()
}

func (l *Listener) reapLoop() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-l.closed:
			return
		case <-t.C:
			cutoff := time.Now().Add(-l.idleTimeout)
			var stale []*peerConn
			l.mu.Lock()
			for _, p := range l.peers {
				if p.lastActive().Before(cutoff) {
					stale = append(stale, p)
				}
			}
			l.mu.Unlock()
			for _, p := range stale {
				p.close()
			}
		}
	}
}

// peerConn is the virtual PacketConn one peer's handshake and Conn use.
type peerConn struct {
	l      *Listener
	addr   net.Addr
	inbox  chan []byte
	done   chan struct{}
	once   sync.Once
	mu     sync.Mutex
	dl     time.Time
	active time.Time
}

func newPeerConn(l *Listener, addr net.Addr) *peerConn {
	return &peerConn{l: l, addr: addr, inbox: make(chan []byte, 32), done: make(chan struct{}), active: time.Now()}
}

func (p *peerConn) lastActive() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.active
}

func (p *peerConn) deliver(b []byte) {
	p.mu.Lock()
	p.active = time.Now()
	p.mu.Unlock()
	select {
	case p.inbox <- append([]byte(nil), b...):
	default: // slow reader: drop, UDP semantics
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "dtls: read timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func (p *peerConn) ReadFrom(b []byte) (int, net.Addr, error) {
	p.mu.Lock()
	dl := p.dl
	p.mu.Unlock()
	var timer <-chan time.Time
	if !dl.IsZero() {
		d := time.Until(dl)
		if d <= 0 {
			return 0, nil, timeoutErr{}
		}
		t := time.NewTimer(d)
		defer t.Stop()
		timer = t.C
	}
	select {
	case data := <-p.inbox:
		return copy(b, data), p.addr, nil
	case <-p.done:
		return 0, nil, net.ErrClosed
	case <-timer:
		return 0, nil, timeoutErr{}
	}
}

func (p *peerConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	select {
	case <-p.done:
		return 0, net.ErrClosed
	default:
	}
	return p.l.pc.WriteTo(b, p.addr)
}

func (p *peerConn) close() {
	p.once.Do(func() {
		close(p.done)
		p.l.remove(p)
	})
}

func (p *peerConn) Close() error        { p.close(); return nil }
func (p *peerConn) LocalAddr() net.Addr { return p.l.pc.LocalAddr() }
func (p *peerConn) SetDeadline(t time.Time) error {
	return p.SetReadDeadline(t)
}
func (p *peerConn) SetReadDeadline(t time.Time) error {
	p.mu.Lock()
	p.dl = t
	p.mu.Unlock()
	return nil
}
func (p *peerConn) SetWriteDeadline(time.Time) error { return nil }
