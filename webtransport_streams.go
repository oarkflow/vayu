//go:build !vayu_lite

package vayu

// WebTransport over HTTP/3 streams (draft-ietf-webtrans-http3): client- and
// server-initiated bidirectional and unidirectional streams bound to a
// session, in addition to the datagrams in enhancements.go.
//
//	client bidi  stream: varint 0x41, session id, data...
//	client uni   stream: varint 0x54, session id, data...
//	server-opened streams use the same prefixes on server-initiated ids.
//
// Limits: at most wtMaxServerStreams streams opened by the server per
// connection, wtMaxAcceptBacklog unaccepted client streams per session, and
// wtMaxStreamBuffer unread bytes per stream (excess aborts the stream).
// Send-side QUIC flow control follows the existing HTTP/3 response path.

import (
	"context"
	"errors"
	"io"
	"sync"
)

const (
	wtStreamBidi uint64 = 0x41
	wtStreamUni  uint64 = 0x54

	wtMaxServerStreams = 64
	wtMaxAcceptBacklog = 32
	wtMaxStreamBuffer  = 1 << 20
)

var (
	// ErrWTNotBound is returned for streams on a session that is not attached to an HTTP/3 connection.
	ErrWTNotBound = errors.New("vayu: webtransport session is not attached to an HTTP/3 connection")
	// ErrWTStreamLimit is returned when the per-connection stream budget is spent.
	ErrWTStreamLimit = errors.New("vayu: webtransport stream limit reached")
	// ErrWTSessionClosed is returned once the session has ended.
	ErrWTSessionClosed = errors.New("vayu: webtransport session closed")
	errWTOverflow      = errors.New("vayu: webtransport stream receive buffer exceeded")
)

// WTStream is one WebTransport stream. Bidirectional streams support Read
// and Write; unidirectional streams are read-only (client-opened) or
// write-only (server-opened).
type WTStream struct {
	id   uint64
	sess *WebTransportSession

	canRead, canWrite bool

	mu      sync.Mutex
	cond    *sync.Cond
	rbuf    []byte
	rfin    bool
	rerr    error
	sendOff uint64
	sendEnd bool
}

func newWTStream(sess *WebTransportSession, id uint64, canRead, canWrite bool) *WTStream {
	s := &WTStream{id: id, sess: sess, canRead: canRead, canWrite: canWrite}
	s.cond = sync.NewCond(&s.mu)
	return s
}

// ID returns the QUIC stream id.
func (s *WTStream) ID() uint64 { return s.id }

// feed appends received bytes; fin marks the end of the stream.
func (s *WTStream) feed(b []byte, fin bool) {
	s.mu.Lock()
	if s.rerr == nil {
		if len(s.rbuf)+len(b) > wtMaxStreamBuffer {
			s.rerr = errWTOverflow
			s.rbuf = nil
		} else {
			s.rbuf = append(s.rbuf, b...)
		}
	}
	if fin {
		s.rfin = true
	}
	s.cond.Broadcast()
	s.mu.Unlock()
}

func (s *WTStream) abort(err error) {
	s.mu.Lock()
	if s.rerr == nil {
		s.rerr = err
	}
	s.cond.Broadcast()
	s.mu.Unlock()
}

// Read implements io.Reader; io.EOF once the peer finished the stream.
func (s *WTStream) Read(p []byte) (int, error) {
	if !s.canRead {
		return 0, errors.New("vayu: write-only webtransport stream")
	}
	if len(p) == 0 {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.rbuf) == 0 {
		if s.rerr != nil {
			return 0, s.rerr
		}
		if s.rfin {
			return 0, io.EOF
		}
		s.cond.Wait()
	}
	n := copy(p, s.rbuf)
	s.rbuf = s.rbuf[n:]
	return n, nil
}

// Write implements io.Writer, sending the bytes on the stream.
func (s *WTStream) Write(p []byte) (int, error) {
	if !s.canWrite {
		return 0, errors.New("vayu: read-only webtransport stream")
	}
	s.mu.Lock()
	if s.sendEnd {
		s.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	s.mu.Unlock()
	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > 1000 {
			n = 1000
		}
		s.mu.Lock()
		off := s.sendOff
		s.sendOff += uint64(n)
		s.mu.Unlock()
		if err := s.sess.conn.sendStreamFrame(s.id, off, p[:n], false); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

// Close finishes the sending side (FIN). Reading continues until the peer finishes.
func (s *WTStream) Close() error {
	if !s.canWrite {
		return nil
	}
	s.mu.Lock()
	if s.sendEnd {
		s.mu.Unlock()
		return nil
	}
	s.sendEnd = true
	off := s.sendOff
	s.mu.Unlock()
	return s.sess.conn.sendStreamFrame(s.id, off, nil, true)
}

func (c *quicConnState) sendStreamFrame(id, off uint64, data []byte, fin bool) error {
	if c == nil {
		return ErrWTNotBound
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return io.ErrClosedPipe
	}
	c.sendPacket(spaceApp, EncodeQUICFrame(nil, QUICFrame{
		Type: QUICFrameStreamBase, StreamID: id, Offset: off, Data: data, Fin: fin,
	}))
	c.flushQueue()
	return nil
}

// ---- session API ----

// Done is closed when the session ends (CONNECT stream finished or Close).
func (s *WebTransportSession) Done() <-chan struct{} { return s.doneCh() }

func (s *WebTransportSession) doneCh() chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done == nil {
		s.done = make(chan struct{})
		if s.closed {
			close(s.done)
		}
	}
	return s.done
}

// Accept sends the 200 response that establishes the session. It is called
// implicitly by the first stream or datagram operation, and by returning
// from the handler. Browsers wait for it before opening streams.
func (s *WebTransportSession) Accept() error {
	s.mu.Lock()
	if s.accepted || s.conn == nil {
		s.mu.Unlock()
		return nil
	}
	s.accepted = true
	s.mu.Unlock()
	hdr := EncodeQPACKHeaders([][2]string{{":status", "200"}, {"sec-webtransport-http3-draft", "draft02"}})
	data := EncodeH3Frame(nil, H3FrameHeaders, hdr)
	s.mu.Lock()
	off := s.connectOff
	s.connectOff += uint64(len(data))
	s.mu.Unlock()
	return s.conn.sendStreamFrame(s.id, off, data, false)
}

func (s *WebTransportSession) ready() (*quicConnState, error) {
	if s.conn == nil {
		return nil, ErrWTNotBound
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return nil, ErrWTSessionClosed
	}
	if err := s.Accept(); err != nil {
		return nil, err
	}
	return s.conn, nil
}

func (s *WebTransportSession) acceptFrom(ch chan *WTStream, ctx context.Context) (*WTStream, error) {
	if _, err := s.ready(); err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case st := <-ch:
		return st, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.doneCh():
		return nil, ErrWTSessionClosed
	}
}

// AcceptStream waits for the next client-opened bidirectional stream.
func (s *WebTransportSession) AcceptStream(ctx context.Context) (*WTStream, error) {
	return s.acceptFrom(s.bidiCh, ctx)
}

// AcceptUniStream waits for the next client-opened unidirectional stream.
func (s *WebTransportSession) AcceptUniStream(ctx context.Context) (*WTStream, error) {
	return s.acceptFrom(s.uniCh, ctx)
}

func (s *WebTransportSession) open(bidi bool) (*WTStream, error) {
	c, err := s.ready()
	if err != nil {
		return nil, err
	}
	c.wtMu.Lock()
	if c.wtServerStreams >= wtMaxServerStreams {
		c.wtMu.Unlock()
		return nil, ErrWTStreamLimit
	}
	c.wtServerStreams++
	var id uint64
	prefix := wtStreamUni
	if bidi {
		id = 1 + 4*c.wtNextBidi
		c.wtNextBidi++
		prefix = wtStreamBidi
	} else {
		id = 15 + 4*c.wtNextUni // 3, 7, 11 carry control and QPACK
		c.wtNextUni++
	}
	c.wtMu.Unlock()
	st := newWTStream(s, id, bidi, true)
	if bidi {
		c.wtMu.Lock()
		if c.wtOwn == nil {
			c.wtOwn = map[uint64]*WTStream{}
		}
		c.wtOwn[id] = st // the packet goroutine binds inbound data on this id
		c.wtMu.Unlock()
	}
	hdr := AppendQUICVarint(AppendQUICVarint(nil, prefix), s.id)
	st.mu.Lock()
	st.sendOff = uint64(len(hdr))
	st.mu.Unlock()
	if err := c.sendStreamFrame(id, 0, hdr, false); err != nil {
		return nil, err
	}
	return st, nil
}

// OpenStream opens a server-initiated bidirectional stream.
func (s *WebTransportSession) OpenStream() (*WTStream, error) { return s.open(true) }

// OpenUniStream opens a server-initiated, write-only stream.
func (s *WebTransportSession) OpenUniStream() (*WTStream, error) { return s.open(false) }

// ---- inbound dispatch (called from handleStreamData) ----

// handleWTStream feeds stream data to a WebTransport stream when st is one.
// It reports whether the stream belongs to WebTransport.
func (c *quicConnState) handleWTStream(st *h3Stream, uni bool) bool {
	if st.wt == nil {
		want := wtStreamBidi
		if uni {
			want = wtStreamUni
		}
		buf := st.buf
		if uni {
			if !st.typeRead || uint64(st.uniType) != wtStreamUni {
				return false
			}
		} else {
			typ, n, err := ReadQUICVarint(buf)
			if err != nil || typ != want {
				return false
			}
			buf = buf[n:]
			st.buf = buf
			st.typeRead = true
		}
		sid, n, err := ReadQUICVarint(st.buf)
		if err != nil {
			return true // session id incomplete: wait for more bytes
		}
		st.buf = st.buf[n:]
		c.wtMu.Lock()
		sess := c.wtSessions[sid]
		c.wtMu.Unlock()
		if sess == nil || sess.conn == nil {
			st.handled = true
			st.buf = nil
			return true // unknown session: drop
		}
		ws := newWTStream(sess, st.id, true, !uni)
		ch := sess.bidiCh
		if uni {
			ch = sess.uniCh
		}
		select {
		case ch <- ws:
		default:
			st.handled = true
			st.buf = nil
			return true // accept backlog full: refuse the stream
		}
		st.wt = ws
		st.handled = true
		if !uni {
			ws.sendOff = 0
		}
	}
	if len(st.buf) > 0 || st.fin {
		st.wt.feed(st.buf, st.fin)
		st.buf = nil
	}
	return true
}
