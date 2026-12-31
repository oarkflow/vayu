//go:build !vayu_lite

package vayu

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// HTTP/3 server transport (phase 5): QUIC v1 over UDP with TLS 1.3 via
// crypto/tls QUIC API, packet protection, ACK generation, anti-
// amplification budget, stream reassembly, QPACK header blocks, and
// dispatch into the same router/handlers as HTTP/1.1 and HTTP/2.
//
// Scope (honest): single-path, no Retry, no 0-RTT, no connection
// migration, no datagrams, QPACK dynamic table disabled via SETTINGS
// (capacity 0), loss recovery is ACK + retransmit-on-ACK-timeout for
// handshake crypto only. Interop target: quic-go / browsers for
// request-response workloads. See STATUS.md.

const (
	spaceInitial = iota
	spaceHandshake
	spaceApp
	spaceEarly
)

type quicKeys struct {
	*QUICPacketKeys
	suite uint16
}

func deriveKeys(secret []byte, suite uint16) (*quicKeys, error) {
	keyLen, hpLen := 16, 16
	if suite == 0x1302 { // TLS_AES_256_GCM_SHA384
		keyLen, hpLen = 32, 32
	}
	if suite == 0x1303 { // TLS_CHACHA20_POLY1305_SHA256
		keyLen, hpLen = 32, 32
	}
	key, err := hkdfExpandLabelSuite(secret, "quic key", keyLen, suite)
	if err != nil {
		return nil, err
	}
	iv, err := hkdfExpandLabelSuite(secret, "quic iv", 12, suite)
	if err != nil {
		return nil, err
	}
	hp, err := hkdfExpandLabelSuite(secret, "quic hp", hpLen, suite)
	if err != nil {
		return nil, err
	}
	// AES-256 needs 32-byte key; Seal/Open use aes.NewCipher(Key) which
	// accepts 16/24/32. HP mask uses AES block encrypt with hp key.
	return &quicKeys{QUICPacketKeys: &QUICPacketKeys{Key: key, IV: iv, HP: hp, Suite: suite}, suite: suite}, nil
}

type h3Stream struct {
	id       uint64
	buf      []byte
	chunks   map[uint64][]byte
	nextOff  uint64
	fin      bool
	handled  bool
	uniType  int64
	typeRead bool
	wsPipe   *io.PipeWriter
	// Early dispatch (streaming routes): handler runs on headers,
	// DATA frames feed earlyBody as they arrive.
	earlyBody   *chanReader
	earlyParsed int
	early       bool      // any data arrived in 0-RTT packets (replayable)
	wt          *WTStream // set once the stream is bound to a WebTransport session
}

type quicConnState struct {
	app    *App
	server *h3Server
	remote *net.UDPAddr

	origDCID   []byte // client-chosen DCID (Initial keys)
	clientSCID []byte // client's source CID (our DCID when sending)
	serverSCID []byte // our source CID

	tlsConn *tls.QUICConn
	mu      sync.Mutex

	readKeys       [4]*quicKeys
	writeKeys      [4]*quicKeys
	readSecretApp  []byte
	writeSecretApp []byte
	keyPhase       byte
	writeKeyPhase  byte
	pnSend         [4]uint64
	pnLargest      [4]int64
	pnSmallest     [4]int64

	cryptoRecvOff [4]uint64
	cryptoRecvBuf [4]map[uint64][]byte
	cryptoSendOff [4]uint64
	pendingCrypto [4][]byte // crypto data waiting for write keys

	udp               *net.UDPConn // connected socket for replies (send path)
	streams           map[uint64]*h3Stream
	pendingAppPackets [][]byte // 1-RTT datagrams received before TLS installs app keys
	pendingAppBytes   int
	wtSessions        map[uint64]*WebTransportSession
	// wtMu guards all WebTransport state below. It is deliberately separate
	// from mu: frame handling already runs with mu held, and re-locking it
	// there self-deadlocks.
	wtMu                  sync.Mutex
	authedNewPN           bool                 // set when a datagram carried an authenticated new 1-RTT packet
	inEarly               bool                 // current frame arrived in a 0-RTT packet
	wtOwn                 map[uint64]*WTStream // server-opened bidi streams awaiting peer data
	wtNextBidi, wtNextUni uint64
	wtServerStreams       int
	validated             bool
	bytesRecv             int64
	bytesSent             int64
	sendQueue             []queuedPacket
	closed                bool
	lastSeen              time.Time
	hsDone                bool
	qpack                 *qpackDecoder
	qpackAckedInserts     int
	qpackDecoderOffset    uint64
	qpackEnc              *qpackEncoder
	qpackEncoderOffset    uint64
	pathChallenge         []byte

	// Loss recovery + congestion control (RFC 9002 subset: ACK-range
	// tracking, PTO retransmission, Reno-style cwnd).
	sentPackets   map[uint64]*sentPacket // key: space<<56 | pn
	bytesInFlight int
	cwnd          int
	ssthresh      int
	smoothedRTT   time.Duration
	retransmits   int
	// Pacing (RFC 9002 §7.7): token bucket at cwnd/smoothedRTT.
	pacingBudget float64
	pacingLast   time.Time
}

type queuedPacket struct {
	data  []byte
	space int
}

type sentPacket struct {
	space     int
	pn        uint64
	frames    []byte
	size      int
	sentAt    time.Time
	ackElicit bool
}

type h3Server struct {
	app         *App
	udp         *net.UDPConn
	tlsConfig   *tls.Config
	mu          sync.Mutex
	conns       map[string]*quicConnState
	bySCID      map[string]*quicConnState
	retrySecret []byte
	sem         chan struct{} // bounds concurrent datagram handlers
}

// StartHTTP3 starts an HTTP/3 (QUIC/UDP) listener with cert files.
func (a *App) StartHTTP3(addr, certFile, keyFile string) error {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}
	return a.StartHTTP3TLS(addr, &tls.Config{Certificates: []tls.Certificate{cert}})
}

// ListenHTTP3 starts HTTP/3 and blocks.
func (a *App) ListenHTTP3(addr, certFile, keyFile string) error {
	if err := a.StartHTTP3(addr, certFile, keyFile); err != nil {
		return err
	}
	<-a.done
	return nil
}

// StartHTTP3TLS starts an HTTP/3 listener with a TLS config.
func (a *App) StartHTTP3TLS(addr string, tc *tls.Config) error {
	if err := a.startup(); err != nil {
		return err
	}
	lc := net.ListenConfig{
		Control: func(network, address string, rc syscall.RawConn) error {
			return rc.Control(func(fd uintptr) { setReusePort(fd) })
		},
	}
	pc, err := lc.ListenPacket(context.Background(), "udp", addr)
	if err != nil {
		return err
	}
	udp, ok := pc.(*net.UDPConn)
	if !ok {
		pc.Close()
		return errors.New("vayu: HTTP/3 requires UDP")
	}
	cfg := tc.Clone()
	cfg.MinVersion = tls.VersionTLS13
	cfg.NextProtos = []string{"h3"}
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	s := &h3Server{app: a, udp: udp, tlsConfig: cfg,
		conns: map[string]*quicConnState{}, bySCID: map[string]*quicConnState{},
		retrySecret: secret}
	if n := a.cfg.QUICMaxInflight; n > 0 {
		s.sem = make(chan struct{}, n)
	}
	a.mu.Lock()
	a.addr = udp.LocalAddr().String()
	a.mu.Unlock()
	go s.readLoop()
	go s.cleanupLoop()
	return nil
}

func (s *h3Server) connReadLoop(c *quicConnState) {
	buf := make([]byte, 65535)
	for {
		n, err := c.udp.Read(buf)
		if err != nil {
			return
		}
		data := append([]byte{}, buf[:n]...)
		s.handleDatagram(c.remote, data)
	}
}

func (s *h3Server) cleanupLoop() {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-s.app.done:
			s.udp.Close()
			return
		case now := <-tick.C:
			s.mu.Lock()
			for k, c := range s.conns {
				c.mu.Lock()
				idle := now.Sub(c.lastSeen) > 60*time.Second
				c.mu.Unlock()
				if idle {
					delete(s.conns, k)
				}
			}
			s.mu.Unlock()
		}
	}
}

func (s *h3Server) readLoop() {
	buf := make([]byte, 65535)
	for {
		n, remote, err := s.udp.ReadFromUDP(buf)
		if err != nil {
			return
		}
		data := append([]byte{}, buf[:n]...)
		if s.sem == nil {
			go s.handleDatagram(remote, data)
			continue
		}
		select {
		case s.sem <- struct{}{}:
			go func() {
				defer func() { <-s.sem }()
				s.handleDatagram(remote, data)
			}()
		default:
			s.app.CountEvent("http3_datagram_dropped_overload", 1) // shed load instead of spawning without bound
		}
	}
}

func (s *h3Server) handleDatagram(remote *net.UDPAddr, data []byte) {
	if os.Getenv("VAYU_DEBUG") != "" {
		fmt.Fprintf(os.Stderr, "h3: datagram %d bytes from %s first=%02x\n", len(data), remote, data[0])
	}
	key := remote.String()
	s.mu.Lock()
	conn := s.conns[key]
	migrating := false
	if conn == nil && len(data) > 9 && data[0]&0x80 == 0 {
		// Short header: DCID is our server SCID (8 bytes). A known SCID
		// from a new address is only a migration *candidate*: the packet
		// must authenticate before anything about the connection changes,
		// otherwise a spoofed datagram could redirect the connection.
		if cand := s.bySCID[string(data[1:9])]; cand != nil {
			conn = cand
			migrating = true
		}
	} else if conn != nil && conn.remote.String() != key {
		migrating = true // stale mapping for a path we already migrated away from
	}
	s.mu.Unlock()
	if conn == nil {
		// Must start with a long-header Initial.
		h, err := ParseQUICLongHeader(data)
		if err != nil || h.Type != 0 {
			return
		}
		if h.Version != 1 {
			s.sendVersionNegotiation(remote, h)
			return
		}
		if len(data) < 1200 {
			return // RFC 9000 §14.1: client Initials are padded to 1200 bytes
		}
		s.mu.Lock()
		nconns := len(s.conns)
		s.mu.Unlock()
		maxConns := s.app.cfg.QUICMaxConns
		if maxConns > 0 && nconns >= maxConns {
			s.app.CountEvent("http3_conn_limit_dropped", 1)
			return
		}
		var origDCID []byte
		// Retry is mandatory when configured, and switched on automatically
		// once the table is half full (state-exhaustion defense).
		if s.app.cfg.QUICRetry || (maxConns > 0 && nconns >= maxConns/2) {
			if len(h.Token) == 0 {
				s.sendRetry(remote, h)
				return
			}
			odcid, ok := s.validateRetryToken(remote, h.Token)
			if !ok {
				s.sendRetry(remote, h)
				return
			}
			origDCID = odcid
		}
		conn = s.newConn(remote, h)
		if origDCID != nil {
			conn.origDCID = origDCID
		}
		s.mu.Lock()
		if existing := s.conns[key]; existing != nil {
			conn = existing
		} else {
			s.conns[key] = conn
			s.bySCID[string(conn.serverSCID)] = conn
		}
		s.mu.Unlock()
	}
	conn.mu.Lock()
	conn.authedNewPN = false
	conn.processDatagram(data)
	migrate := migrating && conn.authedNewPN
	if !migrating || migrate {
		conn.lastSeen = time.Now()
		conn.bytesRecv += int64(len(data))
	}
	if migrate {
		// Authenticated packet from a new address: migrate and re-validate
		// the path, sending at most 3x what we receive until it is.
		conn.remote = remote
		conn.validated = false
		conn.bytesRecv = int64(len(data))
		conn.bytesSent = 0
		challenge := make([]byte, 8)
		_, _ = rand.Read(challenge)
		conn.pathChallenge = challenge
		conn.sendPacket(spaceApp, EncodeQUICFrame(nil, QUICFrame{Type: 0x1a, Data: challenge}))
	}
	conn.flushQueue()
	conn.mu.Unlock()
	if migrate {
		// Lock order is s.mu before conn.mu elsewhere, so update the map
		// only after releasing conn.mu.
		s.mu.Lock()
		s.conns[key] = conn
		s.mu.Unlock()
	}
}

func (s *h3Server) sendVersionNegotiation(remote *net.UDPAddr, h *QUICLongHeader) {
	var pkt []byte
	pkt = append(pkt, 0x80)
	pkt = binary.BigEndian.AppendUint32(pkt, 0) // version 0 = VN
	pkt = append(pkt, byte(len(h.SCID)))
	pkt = append(pkt, h.SCID...)
	pkt = append(pkt, byte(len(h.DCID)))
	pkt = append(pkt, h.DCID...)
	pkt = binary.BigEndian.AppendUint32(pkt, 1) // supported: QUIC v1
	_, _ = s.udp.WriteToUDP(pkt, remote)
}

func encodeTransportParams(origDCID, serverSCID []byte) []byte {
	var out []byte
	param := func(id uint64, value []byte) {
		out = AppendQUICVarint(out, id)
		out = AppendQUICVarint(out, uint64(len(value)))
		out = append(out, value...)
	}
	paramVar := func(id, v uint64) {
		param(id, AppendQUICVarint(nil, v))
	}
	param(0x00, origDCID)   // original_destination_connection_id
	paramVar(0x01, 30000)   // max_idle_timeout ms
	paramVar(0x03, 65527)   // max_udp_payload_size
	paramVar(0x04, 1048576) // initial_max_data
	paramVar(0x05, 262144)  // initial_max_stream_data_bidi_local
	paramVar(0x06, 262144)  // initial_max_stream_data_bidi_remote
	paramVar(0x07, 262144)  // initial_max_stream_data_uni
	paramVar(0x08, 100)     // initial_max_streams_bidi
	paramVar(0x09, 100)     // initial_max_streams_uni
	paramVar(0x0a, 3)       // ack_delay_exponent
	paramVar(0x0b, 25)      // max_ack_delay
	paramVar(0x0e, 2)       // active_connection_id_limit
	param(0x0f, serverSCID) // initial_source_connection_id
	paramVar(0x20, 65535)   // max_datagram_frame_size (RFC 9221)
	return out
}

func (s *h3Server) newConn(remote *net.UDPAddr, h *QUICLongHeader) *quicConnState {
	serverSCID := make([]byte, 8)
	_, _ = rand.Read(serverSCID)
	s.app.CountEvent("http3_connections", 1)
	c := &quicConnState{
		app: s.app, server: s, remote: remote,
		origDCID: h.DCID, clientSCID: h.SCID, serverSCID: serverSCID,
		streams: map[uint64]*h3Stream{}, lastSeen: time.Now(),
		sentPackets: map[uint64]*sentPacket{},
		qpack:       &qpackDecoder{capacity: s.app.cfg.QPACKCapacity},
		cwnd:        10 * 1200, ssthresh: 1 << 30, smoothedRTT: 100 * time.Millisecond,
	}
	for i := range c.pnLargest {
		c.pnLargest[i] = -1
		c.pnSmallest[i] = -1
		c.cryptoRecvBuf[i] = map[uint64][]byte{}
	}
	clientSecret, serverSecret, err := QUICInitialSecrets(h.DCID)
	if err == nil {
		c.readKeys[spaceInitial], _ = deriveKeys(clientSecret, 0x1301)
		c.writeKeys[spaceInitial], _ = deriveKeys(serverSecret, 0x1301)
	}
	// Connected UDP socket for replies: more specific route for the
	// client flow and a plain send() path (some sandboxes block
	// sendto on unconnected sockets).
	dialer := net.Dialer{
		LocalAddr: s.udp.LocalAddr(),
		Control: func(network, address string, rc syscall.RawConn) error {
			return rc.Control(func(fd uintptr) { setReusePort(fd) })
		},
	}
	if conn, err := dialer.Dial("udp", remote.String()); err == nil {
		if uc, ok := conn.(*net.UDPConn); ok {
			c.udp = uc
			go s.connReadLoop(c)
		}
	}
	c.tlsConn = tls.QUICServer(&tls.QUICConfig{TLSConfig: s.tlsConfig})
	c.tlsConn.SetTransportParameters(encodeTransportParams(h.DCID, serverSCID))
	_ = c.tlsConn.Start(context.Background())
	c.drainTLSEvents()
	go c.lossTimerLoop()
	return c
}

func levelToSpace(level tls.QUICEncryptionLevel) int {
	switch level {
	case tls.QUICEncryptionLevelInitial:
		return spaceInitial
	case tls.QUICEncryptionLevelHandshake:
		return spaceHandshake
	case tls.QUICEncryptionLevelEarly:
		return spaceEarly
	default:
		return spaceApp
	}
}

func spaceToLevel(space int) tls.QUICEncryptionLevel {
	switch space {
	case spaceInitial:
		return tls.QUICEncryptionLevelInitial
	case spaceHandshake:
		return tls.QUICEncryptionLevelHandshake
	default:
		return tls.QUICEncryptionLevelApplication
	}
}

// drainTLSEvents processes TLS events: secrets, crypto data to send.
func (c *quicConnState) drainTLSEvents() {
	for {
		ev := c.tlsConn.NextEvent()
		switch ev.Kind {
		case tls.QUICNoEvent:
			return
		case tls.QUICSetReadSecret:
			space := levelToSpace(ev.Level)
			if keys, err := deriveKeys(append([]byte{}, ev.Data...), ev.Suite); err == nil {
				c.readKeys[space] = keys
			}
			if space == spaceApp {
				c.readSecretApp = append([]byte{}, ev.Data...)
			}
		case tls.QUICSetWriteSecret:
			space := levelToSpace(ev.Level)
			if keys, err := deriveKeys(append([]byte{}, ev.Data...), ev.Suite); err == nil {
				c.writeKeys[space] = keys
			}
			if space == spaceApp {
				c.writeSecretApp = append([]byte{}, ev.Data...)
			}
			if len(c.pendingCrypto[space]) > 0 {
				data := c.pendingCrypto[space]
				c.pendingCrypto[space] = nil
				c.sendCrypto(space, data)
			}
		case tls.QUICWriteData:
			space := levelToSpace(ev.Level)
			data := append([]byte{}, ev.Data...)
			if c.writeKeys[space] == nil {
				c.pendingCrypto[space] = append(c.pendingCrypto[space], data...)
			} else {
				c.sendCrypto(space, data)
			}
		case tls.QUICHandshakeDone:
			c.hsDone = true
			c.validated = true
			// HANDSHAKE_DONE + server control stream with SETTINGS.
			var frames []byte
			frames = EncodeQUICFrame(frames, QUICFrame{Type: QUICFrameHandshakeDone})
			c.sendPacket(spaceApp, frames)
			c.sendControlStream()
			if c.app.cfg.QUICMaxEarlyData > 0 {
				_ = c.tlsConn.SendSessionTicket(tls.QUICSessionTicketOptions{
					EarlyData: true,
				})
				// Ticket crypto data arrives as WriteData events;
				// drained by the caller's drainTLSEvents loop. To
				// avoid recursion, flag it: events are picked up on
				// next packet. Send a PING to flush promptly.
				c.sendPacket(spaceApp, EncodeQUICFrame(nil, QUICFrame{Type: QUICFramePing}))
			}
		case tls.QUICTransportParameters, tls.QUICResumeSession,
			tls.QUICStoreSession, tls.QUICRejectedEarlyData,
			tls.QUICTransportParametersRequired:
			// Peer params are advisory for our fixed limits.
		}
	}
}

func (c *quicConnState) sendControlStream() {
	var settings []byte
	setting := func(id, v uint64) {
		settings = AppendQUICVarint(settings, id)
		settings = AppendQUICVarint(settings, v)
	}
	setting(0x01, uint64(c.app.cfg.QPACKCapacity)) // QPACK max table capacity
	setting(0x07, 0)                               // QPACK blocked streams = 0
	setting(0x06, 65536)                           // max field section size
	setting(0x08, 1)                               // ENABLE_CONNECT_PROTOCOL (WebTransport)
	setting(0x2b603742, 16)                        // WT_MAX_SESSIONS (draft-02)
	setting(0xc671706a, 16)                        // WT_MAX_SESSIONS (later drafts)
	setting(0x33, 1)                               // H3_DATAGRAM
	var data []byte
	data = AppendQUICVarint(data, 0x00) // control stream type
	data = EncodeH3Frame(data, H3FrameSettings, settings)
	frames := EncodeQUICFrame(nil, QUICFrame{
		Type: QUICFrameStreamBase, StreamID: 3, Offset: 0, Data: data,
	})
	c.sendPacket(spaceApp, frames)
	// QPACK encoder (7) and decoder (11) uni streams, type only.
	for _, id := range []uint64{7, 11} {
		typ := byte(0x02)
		if id == 11 {
			typ = 0x03
		}
		frames := EncodeQUICFrame(nil, QUICFrame{
			Type: QUICFrameStreamBase, StreamID: id, Offset: 0, Data: []byte{typ},
		})
		c.sendPacket(spaceApp, frames)
	}
}

// sendCrypto splits CRYPTO data into packets for a space.
func (c *quicConnState) sendCrypto(space int, data []byte) {
	for len(data) > 0 {
		chunk := data
		if len(chunk) > 1000 {
			chunk = chunk[:1000]
		}
		frames := EncodeQUICFrame(nil, QUICFrame{
			Type: QUICFrameCrypto, Offset: c.cryptoSendOff[space], Data: chunk,
		})
		// Pad Initial packets so header-protection sample is available
		// and to reduce amplification asymmetry.
		if space == spaceInitial {
			for len(frames) < 64 {
				frames = append(frames, 0)
			}
		}
		c.cryptoSendOff[space] += uint64(len(chunk))
		data = data[len(chunk):]
		c.sendPacket(space, frames)
	}
}

// sendPacket builds, protects and queues one packet.
func (c *quicConnState) sendPacket(space int, frames []byte) {
	if c.closed || c.writeKeys[space] == nil {
		return
	}
	pn := c.pnSend[space]
	c.pnSend[space]++
	const pnLen = 4
	var header []byte
	if space == spaceApp {
		header = append(header, 0x40|c.writeKeyPhase<<2|(pnLen-1))
		header = append(header, c.clientSCID...)
	} else {
		typ := byte(0) // Initial
		if space == spaceHandshake {
			typ = 2
		}
		header = append(header, 0xc0|typ<<4|(pnLen-1))
		header = binary.BigEndian.AppendUint32(header, 1)
		header = append(header, byte(len(c.clientSCID)))
		header = append(header, c.clientSCID...)
		header = append(header, byte(len(c.serverSCID)))
		header = append(header, c.serverSCID...)
		if space == spaceInitial {
			header = append(header, 0) // token length
		}
		// Length = pn + ciphertext(frames + 16 tag)
		header = AppendQUICVarint(header, uint64(pnLen+len(frames)+16))
	}
	pnOffset := len(header)
	header = binary.BigEndian.AppendUint32(header, uint32(pn))
	keys := c.writeKeys[space]
	ciphertext, err := keys.SealQUICPacket(pn, header, frames)
	if err != nil {
		return
	}
	packet := append(append([]byte{}, header...), ciphertext...)
	// Header protection: sample starts 4 bytes after PN start.
	sample := packet[pnOffset+4 : pnOffset+20]
	mask, err := keys.QUICHeaderProtectionMask(sample)
	if err != nil {
		return
	}
	if space == spaceApp {
		packet[0] ^= mask[0] & 0x1f
	} else {
		packet[0] ^= mask[0] & 0x0f
	}
	for i := 0; i < pnLen; i++ {
		packet[pnOffset+i] ^= mask[1+i]
	}
	ackElicit := !(len(frames) > 0 && (frames[0] == QUICFrameACK || frames[0] == 0x03))
	if ackElicit {
		c.sentPackets[uint64(space)<<56|pn] = &sentPacket{
			space: space, pn: pn, frames: append([]byte{}, frames...),
			size: len(packet), sentAt: time.Now(), ackElicit: true,
		}
		c.bytesInFlight += len(packet)
	}
	c.sendQueue = append(c.sendQueue, queuedPacket{data: packet, space: space})
}

// lossTimerLoop retransmits unacked ack-eliciting packets after PTO
// (max(3*smoothedRTT, 300ms)) and applies congestion backoff.
func (c *quicConnState) lossTimerLoop() {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for range tick.C {
		c.mu.Lock()
		if c.closed || time.Since(c.lastSeen) > 90*time.Second {
			c.mu.Unlock()
			return
		}
		c.lossCheck(time.Now())
		c.flushQueue()
		c.mu.Unlock()
	}
}

func (c *quicConnState) lossCheck(now time.Time) {
	pto := 3 * c.smoothedRTT
	if pto < 300*time.Millisecond {
		pto = 300 * time.Millisecond
	}
	var lost []*sentPacket
	for key, sp := range c.sentPackets {
		if now.Sub(sp.sentAt) > pto {
			lost = append(lost, sp)
			delete(c.sentPackets, key)
			c.bytesInFlight -= sp.size
		}
	}
	if len(lost) == 0 {
		return
	}
	// Congestion event: halve window (Reno).
	c.ssthresh = c.cwnd / 2
	if c.ssthresh < 2*1200 {
		c.ssthresh = 2 * 1200
	}
	c.cwnd = c.ssthresh
	for _, sp := range lost {
		c.retransmits++
		c.sendPacket(sp.space, sp.frames)
	}
}

// onAck processes an ACK frame: removes acked packets, updates RTT
// and congestion window.
func (c *quicConnState) onAck(space int, f QUICFrame) {
	now := time.Now()
	for key, sp := range c.sentPackets {
		if sp.space != space {
			continue
		}
		acked := false
		for _, r := range f.AckRanges {
			if sp.pn >= r[0] && sp.pn <= r[1] {
				acked = true
				break
			}
		}
		if !acked && len(f.AckRanges) == 0 && sp.pn <= f.Max {
			acked = true
		}
		if acked {
			delete(c.sentPackets, key)
			c.bytesInFlight -= sp.size
			rtt := now.Sub(sp.sentAt)
			if rtt > 0 {
				c.smoothedRTT = (7*c.smoothedRTT + rtt) / 8
			}
			// Reno: slow-start doubling below ssthresh, else AIMD.
			if c.cwnd < c.ssthresh {
				c.cwnd += sp.size
			} else {
				c.cwnd += sp.size * sp.size / c.cwnd
			}
		}
	}
	if c.bytesInFlight < 0 {
		c.bytesInFlight = 0
	}
}

func (c *quicConnState) flushQueue() {
	// Pacing refill: rate = cwnd / smoothedRTT bytes per second,
	// bucket capped at cwnd. Handshake packets are not paced.
	now := time.Now()
	if c.pacingLast.IsZero() {
		c.pacingBudget = float64(c.cwnd)
	} else if c.smoothedRTT > 0 {
		rate := float64(c.cwnd) / c.smoothedRTT.Seconds()
		c.pacingBudget += rate * now.Sub(c.pacingLast).Seconds()
		if c.pacingBudget > float64(c.cwnd) {
			c.pacingBudget = float64(c.cwnd)
		}
	}
	c.pacingLast = now
	sentThisFlush := 0
	if os.Getenv("VAYU_DEBUG") != "" {
		fmt.Fprintf(os.Stderr, "h3: flush queue=%d validated=%v recv=%d sent=%d\n",
			len(c.sendQueue), c.validated, c.bytesRecv, c.bytesSent)
	}
	for len(c.sendQueue) > 0 {
		qp := c.sendQueue[0]
		pkt := qp.data
		if !c.validated && c.bytesSent+int64(len(pkt)) > c.bytesRecv*3 {
			return // anti-amplification limit; wait for more client bytes
		}
		if qp.space == spaceApp && c.bytesInFlight > c.cwnd+len(pkt) {
			return // congestion window full; ACKs will reopen it
		}
		if qp.space == spaceApp && sentThisFlush > 0 && c.pacingBudget < float64(len(pkt)) {
			return // pacing budget exhausted; timer/ACK will flush more
		}
		var writeErr error
		if c.udp != nil {
			_, writeErr = c.udp.Write(pkt)
		} else {
			_, writeErr = c.server.udp.WriteToUDP(pkt, c.remote)
		}
		if writeErr != nil {
			err := writeErr
			if os.Getenv("VAYU_DEBUG") != "" {
				fmt.Fprintf(os.Stderr, "h3: UDP write %d bytes to %s failed: %v\n", len(pkt), c.remote, err)
			}
			return
		}
		c.bytesSent += int64(len(pkt))
		if qp.space == spaceApp {
			c.pacingBudget -= float64(len(pkt))
			sentThisFlush += len(pkt)
		}
		c.sendQueue = c.sendQueue[1:]
	}
}

// processDatagram parses coalesced packets.
func (c *quicConnState) processDatagram(data []byte) {
	for len(data) > 0 {
		if data[0]&0x80 != 0 {
			h, err := ParseQUICLongHeader(data)
			if err != nil {
				return
			}
			pktLen := h.HeaderLen + int(h.Length)
			if pktLen > len(data) || pktLen <= 0 {
				return
			}
			c.processPacket(data[:pktLen], h)
			data = data[pktLen:]
		} else {
			c.processPacket(data, nil)
			return
		}
	}
}

func reconstructPN(truncated uint64, pnLen int, largest int64) uint64 {
	if largest < 0 {
		return truncated
	}
	expected := uint64(largest) + 1
	win := uint64(1) << (8 * pnLen)
	half := win / 2
	candidate := (expected &^ (win - 1)) | truncated
	if candidate+half < expected {
		candidate += win
	} else if candidate > expected+half && candidate >= win {
		candidate -= win
	}
	return candidate
}

func (c *quicConnState) processPacket(pkt []byte, h *QUICLongHeader) {
	var space, pnOffset int
	if h != nil {
		switch h.Type {
		case 0:
			space = spaceInitial
		case 1:
			space = spaceEarly // 0-RTT; keys arrive via TLS event
		case 2:
			space = spaceHandshake
			c.validated = true // handshake packet validates address
		default:
			return
		}
		pnOffset = h.HeaderLen
	} else {
		space = spaceApp
		pnOffset = 1 + len(c.serverSCID)
	}
	keys := c.readKeys[space]
	if keys == nil || len(pkt) < pnOffset+20 {
		if space == spaceApp && keys == nil &&
			len(c.pendingAppPackets) < 64 && c.pendingAppBytes+len(pkt) <= 1<<20 {
			c.pendingAppPackets = append(c.pendingAppPackets, append([]byte(nil), pkt...))
			c.pendingAppBytes += len(pkt)
			return
		}
		if os.Getenv("VAYU_DEBUG") != "" {
			fmt.Fprintf(os.Stderr, "h3: drop space=%d keys=%v len=%d pnOff=%d\n",
				space, keys != nil, len(pkt), pnOffset)
		}
		return
	}
	// Remove header protection.
	sample := pkt[pnOffset+4 : pnOffset+20]
	mask, err := keys.QUICHeaderProtectionMask(sample)
	if err != nil {
		return
	}
	header := append([]byte{}, pkt[:pnOffset+4]...)
	if h != nil {
		header[0] ^= mask[0] & 0x0f
	} else {
		header[0] ^= mask[0] & 0x1f
	}
	pnLen := int(header[0]&0x03) + 1
	var truncated uint64
	for i := 0; i < pnLen; i++ {
		b := pkt[pnOffset+i] ^ mask[1+i]
		header[pnOffset+i] = b
		truncated = truncated<<8 | uint64(b)
	}
	header = header[:pnOffset+pnLen]
	pn := reconstructPN(truncated, pnLen, c.pnLargest[space])
	plain, err := keys.OpenQUICPacket(pn, header, pkt[pnOffset+pnLen:])
	if err != nil && space == spaceApp && h == nil && c.readSecretApp != nil {
		// Key update (RFC 9001 §6): peer flipped key phase bit.
		phase := header[0] >> 2 & 1
		if phase != c.keyPhase {
			if nextSecret, derr := hkdfExpandLabelSuite(c.readSecretApp, "quic ku", len(c.readSecretApp), keys.suite); derr == nil {
				if nextKeys, kerr := deriveKeys(nextSecret, keys.suite); kerr == nil {
					if p2, oerr := nextKeys.OpenQUICPacket(pn, header, pkt[pnOffset+pnLen:]); oerr == nil {
						plain, err = p2, nil
						c.readKeys[spaceApp] = nextKeys
						c.readSecretApp = nextSecret
						c.keyPhase = phase
						// Rotate our write keys in response.
						if c.writeSecretApp != nil {
							if ws, werr := hkdfExpandLabelSuite(c.writeSecretApp, "quic ku", len(c.writeSecretApp), c.writeKeys[spaceApp].suite); werr == nil {
								if wk, werr2 := deriveKeys(ws, c.writeKeys[spaceApp].suite); werr2 == nil {
									c.writeKeys[spaceApp] = wk
									c.writeSecretApp = ws
									c.writeKeyPhase ^= 1
								}
							}
						}
					}
				}
			}
		}
	}
	if err != nil {
		if os.Getenv("VAYU_DEBUG") != "" {
			fmt.Fprintf(os.Stderr, "h3: AEAD open failed space=%d pn=%d: %v\n", space, pn, err)
		}
		return
	}
	if space == spaceApp && (c.pnLargest[space] < 0 || int64(pn) > c.pnLargest[space]) {
		c.authedNewPN = true // authenticated, never-seen packet number: safe basis for path migration
	}
	if c.pnLargest[space] < 0 || int64(pn) > c.pnLargest[space] {
		c.pnLargest[space] = int64(pn)
	}
	if c.pnSmallest[space] < 0 || int64(pn) < c.pnSmallest[space] {
		c.pnSmallest[space] = int64(pn)
	}
	if os.Getenv("VAYU_DEBUG") != "" {
		fmt.Fprintf(os.Stderr, "h3: packet space=%d pn=%d plain=%d bytes\n", space, pn, len(plain))
	}
	frames, err := DecodeQUICFrames(plain)
	if err != nil {
		if os.Getenv("VAYU_DEBUG") != "" {
			fmt.Fprintf(os.Stderr, "h3: frame decode space=%d: %v\n", space, err)
		}
		return
	}
	ackEliciting := false
	for _, f := range frames {
		switch {
		case f.Type == QUICFramePing || f.Type == QUICFrameCrypto ||
			f.Type >= QUICFrameStreamBase && f.Type <= 0x0f ||
			f.Type == 0x1a:
			ackEliciting = true
		}
		c.handleFrame(space, f)
	}
	c.drainTLSEvents()
	c.drainPendingAppPackets()
	ackSpace := space
	if ackSpace == spaceEarly {
		ackSpace = spaceApp
	}
	if ackEliciting && c.writeKeys[ackSpace] != nil {
		largest := uint64(c.pnLargest[space])
		smallest := uint64(c.pnSmallest[space])
		ack := EncodeQUICFrame(nil, QUICFrame{
			Type: QUICFrameACK, Max: largest, Offset: largest - smallest,
		})
		c.sendPacket(ackSpace, ack)
	}
}

// QUIC permits 1-RTT packets to arrive before the peer's final Handshake
// packet. Keep a small bounded queue until TLS derives the application keys,
// then process those packets in arrival order.
func (c *quicConnState) drainPendingAppPackets() {
	if c.readKeys[spaceApp] == nil || len(c.pendingAppPackets) == 0 {
		return
	}
	packets := c.pendingAppPackets
	c.pendingAppPackets = nil
	c.pendingAppBytes = 0
	for _, packet := range packets {
		c.processDatagram(packet)
	}
}

func (c *quicConnState) handleFrame(space int, f QUICFrame) {
	switch {
	case f.Type == QUICFrameCrypto:
		// Reassemble in-order crypto stream per space.
		c.cryptoRecvBuf[space][f.Offset] = f.Data
		for {
			chunk, ok := c.cryptoRecvBuf[space][c.cryptoRecvOff[space]]
			if !ok {
				break
			}
			delete(c.cryptoRecvBuf[space], c.cryptoRecvOff[space])
			c.cryptoRecvOff[space] += uint64(len(chunk))
			if err := c.tlsConn.HandleData(spaceToLevel(space), chunk); err != nil {
				if os.Getenv("VAYU_DEBUG") != "" {
					fmt.Fprintf(os.Stderr, "h3: TLS HandleData space=%d: %v\n", space, err)
				}
				c.closed = true
				return
			}
			c.drainTLSEvents()
		}
	case f.Type >= QUICFrameStreamBase && f.Type <= 0x0f:
		c.inEarly = space == spaceEarly
		c.handleStreamData(f)
		c.inEarly = false
	case f.Type == 0x30 || f.Type == 0x31: // DATAGRAM
		if c.routeWebTransportDatagram(f.Data) {
			// delivered to a WebTransport session
		} else if c.app.datagramHandler != nil {
			send := func(data []byte) error {
				c.mu.Lock()
				defer c.mu.Unlock()
				frames := EncodeQUICFrame(nil, QUICFrame{Type: 0x31, Data: data})
				c.sendPacket(spaceApp, frames)
				c.flushQueue()
				return nil
			}
			go c.app.datagramHandler(c.remote.String(), f.Data, send)
		}
	case f.Type == 0x1a: // PATH_CHALLENGE
		resp := EncodeQUICFrame(nil, QUICFrame{Type: 0x1b, Data: f.Data})
		c.sendPacket(spaceApp, resp)
	case f.Type == 0x1b: // PATH_RESPONSE: migration validated
		if string(f.Data) == string(c.pathChallenge) {
			c.validated = true
			c.pathChallenge = nil
		}
	case f.Type == 0x1c || f.Type == 0x1d: // CONNECTION_CLOSE
		c.closed = true
	case f.Type == QUICFrameACK || f.Type == 0x03:
		c.onAck(space, f)
		if space == spaceHandshake {
			c.validated = true
		}
	}
}

func (c *quicConnState) handleStreamData(f QUICFrame) {
	st := c.streams[f.StreamID]
	if st == nil {
		st = &h3Stream{id: f.StreamID, chunks: map[uint64][]byte{}, uniType: -1}
		c.streams[f.StreamID] = st
		if f.StreamID%4 == 1 { // server-initiated bidi: a WebTransport stream we opened
			c.wtMu.Lock()
			if ws := c.wtOwn[f.StreamID]; ws != nil {
				st.wt, st.handled = ws, true
			}
			c.wtMu.Unlock()
		}
	}
	if c.inEarly {
		st.early = true
	}
	if len(f.Data) > 0 {
		st.chunks[f.Offset] = f.Data
		for {
			chunk, ok := st.chunks[st.nextOff]
			if !ok {
				break
			}
			delete(st.chunks, st.nextOff)
			st.buf = append(st.buf, chunk...)
			st.nextOff += uint64(len(chunk))
		}
	}
	if f.Fin {
		st.fin = true
	}
	isUni := f.StreamID%4 == 2
	if isUni {
		if !st.typeRead && len(st.buf) > 0 {
			if typ, n, err := ReadQUICVarint(st.buf); err == nil {
				st.uniType = int64(typ)
				st.typeRead = true
				st.buf = st.buf[n:]
			}
		}
		if st.typeRead && st.uniType == 0x00 && len(st.buf) > 0 {
			// Client control stream: SETTINGS (QPACK capacity etc).
			data := st.buf
			for len(data) > 0 {
				ft, payload, used, err := DecodeH3Frame(data)
				if err != nil {
					break
				}
				data = data[used:]
				if ft == H3FrameSettings {
					for len(payload) > 0 {
						id, n, err := ReadQUICVarint(payload)
						if err != nil {
							break
						}
						payload = payload[n:]
						val, n, err := ReadQUICVarint(payload)
						if err != nil {
							break
						}
						payload = payload[n:]
						if id == 0x01 && val > 0 && c.qpackEnc == nil {
							c.qpackEnc = newQPACKEncoder(int(val))
						}
					}
				}
			}
			st.buf = nil
		}
		if st.typeRead && uint64(st.uniType) == wtStreamUni {
			c.handleWTStream(st, true)
			return
		}
		if st.typeRead && st.uniType == 0x02 && len(st.buf) > 0 {
			// QPACK encoder stream instructions.
			data := st.buf
			st.buf = nil
			if err := c.qpack.HandleEncoderStream(data); err == nil {
				c.sendQPACKInsertAck()
			}
		}
		return
	}
	if st.wt != nil || c.looksLikeWTBidi(st) {
		if c.handleWTStream(st, false) {
			return
		}
	}
	if c.endWTSessionIfClosed(st) {
		return
	}
	if c.tryStartH3WebSocket(st) {
		return
	}
	if st.earlyBody != nil {
		c.feedEarlyData(st)
		if st.fin {
			st.earlyBody.Close()
		}
		return
	}
	if c.tryEarlyDispatch(st) {
		if st.fin && st.earlyBody != nil {
			st.earlyBody.Close()
		}
		return
	}
	if st.fin && !st.handled {
		st.handled = true
		c.handleRequest(st)
	}
}

// handleRequest parses H3 HEADERS/DATA and dispatches to the app.
func (c *quicConnState) handleRequest(st *h3Stream) {
	var headers [][2]string
	var body []byte
	buf := st.buf
	for len(buf) > 0 {
		ft, payload, used, err := DecodeH3Frame(buf)
		if err != nil {
			break
		}
		buf = buf[used:]
		switch ft {
		case H3FrameHeaders:
			var decoded [][2]string
			var err error
			if c.app.cfg.QPACKCapacity > 0 {
				decoded, err = c.qpack.decodeBlock(payload)
				if err == nil {
					c.sendQPACKSectionAck(st.id)
				}
			} else {
				decoded, err = DecodeQPACKHeaders(payload)
			}
			if err != nil {
				if os.Getenv("VAYU_DEBUG") != "" {
					fmt.Fprintf(os.Stderr, "h3: QPACK decode: %v\n", err)
				}
				return
			}
			headers = append(headers, decoded...)
		case H3FrameData:
			body = append(body, payload...)
		}
	}
	if st.early && !c.app.earlyDataAllowed(h3Header(headers, ":method"), h3Header(headers, ":authority"), h3Header(headers, ":path"), headers) {
		c.respondTooEarly(st)
		return
	}
	ctx := getCtx(c.app)
	ctx.protocol = "http3"
	ctx.tlsState = c.tlsConnectionState()
	ctx.body = body
	if c.app.cfg.StreamRequestBody {
		cr := newChanReader()
		if len(body) > 0 {
			cr.Write(body)
		}
		cr.Close()
		ctx.bodyReader = cr
		ctx.body = nil
	}
	ctx.remoteIP = c.remote.IP.String()
	for _, h := range headers {
		switch h[0] {
		case ":method":
			ctx.method = strings.ToUpper(h[1])
		case ":path":
			if i := strings.Index(h[1], "?"); i >= 0 {
				ctx.path = h[1][:i]
				ctx.rawQuery = h[1][i+1:]
			} else {
				ctx.path = h[1]
			}
		case ":authority":
			ctx.host = h[1]
		case ":scheme":
		default:
			ctx.headers[strings.ToLower(h[0])] = append(
				ctx.headers[strings.ToLower(h[0])], h[1])
		}
	}
	if ctx.method == "" {
		ctx.method = "GET"
	}
	if ctx.path == "" {
		ctx.path = "/"
	}
	if ctx.method == "HEAD" {
		ctx.headOnly = true
	}
	c.app.dispatch(ctx)
	c.respondH3(ctx, st)
}

// respondH3 builds and sends the H3 response for a dispatched ctx.
func (c *quicConnState) respondH3(ctx *ctx, st *h3Stream) {
	c.wtMu.Lock()
	sess := c.wtSessions[st.id]
	c.wtMu.Unlock()
	if sess != nil {
		sess.mu.Lock()
		accepted, off := sess.accepted, sess.connectOff
		sess.mu.Unlock()
		if accepted {
			// The 200 already went out; the handler returning ends the session.
			_ = c.sendStreamFrame(st.id, off, nil, true)
			sess.Close()
			return
		}
	}
	// Build response HEADERS + DATA.
	respHeaders := [][2]string{{":status", strconv.Itoa(ctx.status)}}
	hasCT := ctx.contentType != ""
	if hasCT {
		respHeaders = append(respHeaders, [2]string{"content-type", ctx.contentType})
	}
	for k, vs := range ctx.respHeader {
		lk := strings.ToLower(k)
		if lk == "content-type" {
			hasCT = true
		}
		if lk == "connection" || lk == "transfer-encoding" {
			continue
		}
		for _, v := range vs {
			if validHeaderName(lk) && validHeaderValue(v) {
				respHeaders = append(respHeaders, [2]string{lk, v})
			}
		}
	}
	if !hasCT && ctx.respLen() > 0 {
		respHeaders = append(respHeaders, [2]string{"content-type", "text/plain; charset=utf-8"})
	}
	respHeaders = append(respHeaders,
		[2]string{"content-length", strconv.Itoa(ctx.lenOr(ctx.respLen()))})
	var data []byte
	if c.qpackEnc != nil {
		instr, block := c.qpackEnc.encode(respHeaders)
		if len(instr) > 0 {
			frames := EncodeQUICFrame(nil, QUICFrame{
				Type: QUICFrameStreamBase, StreamID: 7,
				Offset: c.qpackEncoderOffset, Data: instr,
			})
			c.qpackEncoderOffset += uint64(len(instr))
			c.sendPacket(spaceApp, frames)
		}
		data = EncodeH3Frame(data, H3FrameHeaders, block)
	} else {
		data = EncodeH3Frame(data, H3FrameHeaders, EncodeQPACKHeaders(respHeaders))
	}
	if !ctx.headOnly && ctx.respLen() > 0 {
		if ctx.bodyStr != "" {
			data = EncodeH3Frame(data, H3FrameData, []byte(ctx.bodyStr))
		} else {
			data = EncodeH3Frame(data, H3FrameData, ctx.respBody)
		}
	}
	if len(ctx.trailers) > 0 {
		var th [][2]string
		for k, vs := range ctx.trailers {
			for _, v := range vs {
				th = append(th, [2]string{strings.ToLower(k), v})
			}
		}
		data = EncodeH3Frame(data, H3FrameHeaders, EncodeQPACKHeaders(th))
	}
	putCtx(ctx)
	// Send as STREAM frames, chunked to packet size.
	offset := uint64(0)
	for len(data) > 0 {
		chunk := data
		if len(chunk) > 1000 {
			chunk = chunk[:1000]
		}
		fin := len(chunk) == len(data)
		frames := EncodeQUICFrame(nil, QUICFrame{
			Type: QUICFrameStreamBase, StreamID: st.id,
			Offset: offset, Data: chunk, Fin: fin,
		})
		c.sendPacket(spaceApp, frames)
		offset += uint64(len(chunk))
		data = data[len(chunk):]
	}
	if offset == 0 {
		frames := EncodeQUICFrame(nil, QUICFrame{
			Type: QUICFrameStreamBase, StreamID: st.id, Offset: 0, Fin: true,
		})
		c.sendPacket(spaceApp, frames)
	}
}

// ---- Retry address validation (RFC 9000 §8.1, RFC 9001 §5.8) ----

var (
	retryIntegrityKey   = []byte{0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x30, 0x6b, 0xbb, 0x6d, 0x54, 0xe3, 0x68, 0xc8, 0x4e}
	retryIntegrityNonce = []byte{0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb}
)

func (s *h3Server) retryToken(remote *net.UDPAddr, origDCID []byte) []byte {
	ts := make([]byte, 8)
	binary.BigEndian.PutUint64(ts, uint64(time.Now().Unix()))
	mac := hmac.New(sha256.New, s.retrySecret)
	mac.Write([]byte(remote.IP.String()))
	mac.Write(ts)
	mac.Write(origDCID)
	token := append([]byte{}, ts...)
	token = append(token, byte(len(origDCID)))
	token = append(token, origDCID...)
	token = append(token, mac.Sum(nil)...)
	return token
}

func (s *h3Server) validateRetryToken(remote *net.UDPAddr, token []byte) ([]byte, bool) {
	if len(token) < 8+1+32 {
		return nil, false
	}
	ts := token[:8]
	if time.Now().Unix()-int64(binary.BigEndian.Uint64(ts)) > 120 {
		return nil, false
	}
	dcidLen := int(token[8])
	if len(token) != 8+1+dcidLen+32 {
		return nil, false
	}
	origDCID := token[9 : 9+dcidLen]
	mac := hmac.New(sha256.New, s.retrySecret)
	mac.Write([]byte(remote.IP.String()))
	mac.Write(ts)
	mac.Write(origDCID)
	if !hmac.Equal(mac.Sum(nil), token[9+dcidLen:]) {
		return nil, false
	}
	return append([]byte{}, origDCID...), true
}

func (s *h3Server) sendRetry(remote *net.UDPAddr, h *QUICLongHeader) {
	serverSCID := make([]byte, 8)
	_, _ = rand.Read(serverSCID)
	token := s.retryToken(remote, h.DCID)
	var pkt []byte
	pkt = append(pkt, 0xf0)
	pkt = binary.BigEndian.AppendUint32(pkt, 1)
	pkt = append(pkt, byte(len(h.SCID)))
	pkt = append(pkt, h.SCID...)
	pkt = append(pkt, byte(len(serverSCID)))
	pkt = append(pkt, serverSCID...)
	pkt = append(pkt, token...)
	// Integrity tag over pseudo-packet: ODCID len + ODCID + packet.
	pseudo := append([]byte{byte(len(h.DCID))}, h.DCID...)
	pseudo = append(pseudo, pkt...)
	block, err := aes.NewCipher(retryIntegrityKey)
	if err != nil {
		return
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return
	}
	tag := gcm.Seal(nil, retryIntegrityNonce, nil, pseudo)
	pkt = append(pkt, tag...)
	// Reply via connected socket trick is overkill for one packet;
	// WriteToUDP works on normal hosts.
	_, _ = s.udp.WriteToUDP(pkt, remote)
}

// sendQPACKInsertAck sends Insert Count Increment on decoder stream.
func (c *quicConnState) sendQPACKInsertAck() {
	inc := c.qpack.insertCount - c.qpackAckedInserts
	if inc <= 0 {
		return
	}
	c.qpackAckedInserts = c.qpack.insertCount
	instr := appendQPACKPrefixedInt(nil, 6, 0x00, uint64(inc))
	frames := EncodeQUICFrame(nil, QUICFrame{
		Type: QUICFrameStreamBase, StreamID: 11,
		Offset: c.qpackDecoderOffset, Data: instr,
	})
	c.qpackDecoderOffset += uint64(len(instr))
	c.sendPacket(spaceApp, frames)
}

// sendQPACKSectionAck sends Section Acknowledgment on decoder stream.
func (c *quicConnState) sendQPACKSectionAck(streamID uint64) {
	instr := appendQPACKPrefixedInt(nil, 7, 0x80, streamID)
	frames := EncodeQUICFrame(nil, QUICFrame{
		Type: QUICFrameStreamBase, StreamID: 11,
		Offset: c.qpackDecoderOffset, Data: instr,
	})
	c.qpackDecoderOffset += uint64(len(instr))
	c.sendPacket(spaceApp, frames)
}

// tlsConnectionState returns the QUIC/TLS 1.3 connection state for
// ctx.tlsState, so TLSState()/ClientCertificates() work over
// HTTP/3 exactly as over HTTP/1.1 and HTTP/2. Nil before the TLS
// connection exists.
func (c *quicConnState) tlsConnectionState() *tls.ConnectionState {
	if c.tlsConn == nil {
		return nil
	}
	st := c.tlsConn.ConnectionState()
	return &st
}
