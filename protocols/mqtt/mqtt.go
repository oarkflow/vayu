// Package mqtt is Vayu's MQTT broker adapter (3.1.1 + 5,
// persistent sessions, retained, QoS 0/1/2). It is independent of
// the vayu root package; the app pipeline hooks in via OnPublish.
package mqtt

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// ---- MQTT 3.1.1 broker ----
//
// Reliable subset, audited in v6.5.0: CONNECT-first validation with
// optional auth and last-will, wildcard topic filters (+ and #),
// multiple topics per SUBSCRIBE/UNSUBSCRIBE, retained messages,
// QoS 0/1/2 in both directions (inbound QoS 2 is delivered exactly
// once, on PUBREL; outbound QoS 2 completes PUBREC/PUBREL/PUBCOMP),
// per-client write locking, subscription cleanup on disconnect,
// keepalive enforcement, and a hard cap on packet size so a hostile
// remaining-length cannot force a giant allocation.
// Persistent sessions (clean-session=false: subscriptions and
// offline QoS 1/2 queue survive disconnect) and MQTT 5 (properties
// parsed/skipped, reason codes, assigned client ID) are supported.
// TLS termination: wrap the listener with tls.NewListener.

type Broker struct {
	// MaxClients caps accepted and handshaking client connections (default 1024).
	MaxClients int
	// MaxPacketBytes caps one MQTT packet (default 1 MiB).
	MaxPacketBytes int
	// MaxSessions and MaxSubscriptionsPerClient bound persistent broker state.
	// Defaults are 10000 sessions and 4096 subscriptions per client.
	MaxSessions               int
	MaxSubscriptionsPerClient int
	// MaxQueuedBytes bounds offline persistent-session deliveries (default 64 MiB).
	MaxQueuedBytes int64
	// Retained-state limits (defaults: 100000 messages and 64 MiB).
	MaxRetainedMessages int
	MaxRetainedBytes    int64
	// Anonymous clients are rejected unless explicitly enabled or Auth is set.
	AllowAnonymous bool
	// Auth, when set, must return true for the CONNECT to be accepted.
	// username is "" and password nil when the client sent neither.
	Auth func(clientID, username string, password []byte) bool

	// OnPublish, when set, is called for every publish (app pipeline hook).
	OnPublish func(msg Message, retain bool, src ClientInfo)

	// ACL, when set, authorizes every subscribe/publish/will by topic.
	// action is "subscribe", "publish" or "will"; topic is the filter
	// (subscribe) or topic name (publish/will). Returning false denies:
	// subscribe gets SUBACK failure 0x80, publish/will disconnects.
	// Nil ACL allows all topics (legacy behaviour) — set it (or
	// TopicPatternACL) whenever clients are not fully trusted: without
	// it any accepted client may subscribe "#" and publish anywhere.
	ACL func(info ClientInfo, action, topic string) bool

	mu            sync.Mutex
	clients       map[*client]bool
	active        int
	retained      map[string]Message
	retainedBytes int64
	queuedBytes   int64
	sessions      map[string]*session // persistent (clean-session=false)
}

// session is a persistent session: subscriptions plus offline
// QoS 1/2 messages queued while the client is disconnected.
type session struct {
	subs  map[string]byte
	queue []Message
}

// Message is one MQTT publish.
type Message struct {
	Topic   string
	Payload []byte
	QoS     byte
}

// ClientInfo identifies the publishing client for OnPublish.
type ClientInfo struct {
	ID       string
	Username string
	Remote   string
	// Authenticated is true only when Broker.Auth verified this
	// client's credentials. A merely non-empty username (anonymous
	// broker) is NOT authentication.
	Authenticated bool
}

// TopicPatternACL builds a Broker.ACL from per-username topic-filter
// patterns. rules maps username -> {"subscribe": {filters...},
// "publish": {filters...}}; "*" username is the fallback for unknown
// users. Deny by default: no matching pattern = denied. Will uses
// the publish patterns.
func TopicPatternACL(rules map[string]map[string][]string) func(ClientInfo, string, string) bool {
	return func(info ClientInfo, action, topic string) bool {
		if action == "will" {
			action = "publish"
		}
		for _, user := range []string{info.Username, "*"} {
			for _, pat := range rules[user][action] {
				if TopicMatch(pat, topic) {
					return true
				}
			}
		}
		return false
	}
}

type client struct {
	broker        *Broker
	conn          net.Conn
	wmu           sync.Mutex
	subsMu        sync.RWMutex
	id            string
	username      string
	authenticated bool
	subs          map[string]byte // filter -> granted QoS
	nextID        uint16
	qos2In        map[uint16]Message // awaiting PUBREL
	qos2Out       map[uint16]bool    // awaiting PUBREC/PUBCOMP
	keepAlive     time.Duration
	version       byte // 3, 4 (3.1.1) or 5
	clean         bool
	will          *Message
	willRetain    bool
	graceful      bool
}

func NewBroker() *Broker {
	return &Broker{clients: map[*client]bool{}, retained: map[string]Message{}, sessions: map[string]*session{}}
}

func (b *Broker) maxPacket() int {
	if b.MaxPacketBytes > 0 {
		return b.MaxPacketBytes
	}
	return 1 << 20
}

// Serve accepts MQTT connections on ln until it is closed.
func (b *Broker) Serve(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		limit := b.MaxClients
		if limit <= 0 {
			limit = 1024
		}
		b.mu.Lock()
		if b.active >= limit {
			b.mu.Unlock()
			_ = conn.Close()
			continue
		}
		b.active++
		b.mu.Unlock()
		c := &client{broker: b, conn: conn, subs: map[string]byte{},
			qos2In: map[uint16]Message{}, qos2Out: map[uint16]bool{}}
		go c.serve()
	}
}

var errProtocol = errors.New("vayu: mqtt protocol error")

func ReadPacket(r *bufio.Reader, max int) (byte, []byte, error) {
	header, err := r.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	length, mult := 0, 1
	for i := 0; ; i++ {
		if i == 4 {
			return 0, nil, errProtocol // remaining length is at most 4 bytes
		}
		d, err := r.ReadByte()
		if err != nil {
			return 0, nil, err
		}
		length += int(d&0x7f) * mult
		mult *= 128
		if d&0x80 == 0 {
			break
		}
	}
	if length > max {
		return 0, nil, errProtocol
	}
	payload := make([]byte, length)
	_, err = io.ReadFull(r, payload)
	return header, payload, err
}

func EncodePacket(header byte, payload []byte) []byte {
	buf := make([]byte, 0, len(payload)+5)
	buf = append(buf, header)
	for n := len(payload); ; {
		d := byte(n % 128)
		n /= 128
		if n > 0 {
			d |= 0x80
		}
		buf = append(buf, d)
		if n == 0 {
			break
		}
	}
	return append(buf, payload...)
}

func (c *client) write(header byte, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err := c.conn.Write(EncodePacket(header, payload))
	return err
}

// ReadString reads a length-prefixed MQTT string.
func ReadString(p []byte, pos *int) (string, bool) {
	if *pos+2 > len(p) {
		return "", false
	}
	n := int(p[*pos])<<8 | int(p[*pos+1])
	*pos += 2
	if *pos+n > len(p) {
		return "", false
	}
	s := string(p[*pos : *pos+n])
	*pos += n
	return s, true
}

// skipProperties skips an MQTT 5 property block (variable-byte
// length followed by that many bytes). Returns false if malformed.
func skipProperties(p []byte, pos *int) bool {
	length, mult := 0, 1
	for i := 0; ; i++ {
		if i == 4 || *pos >= len(p) {
			return false
		}
		d := p[*pos]
		*pos++
		length += int(d&0x7f) * mult
		mult *= 128
		if d&0x80 == 0 {
			break
		}
	}
	if *pos+length > len(p) {
		return false
	}
	*pos += length
	return true
}

func validTopicName(topic string) bool {
	return topic != "" && !strings.ContainsAny(topic, "+#\x00")
}

func ValidFilter(filter string) bool {
	if filter == "" || strings.Contains(filter, "\x00") {
		return false
	}
	levels := strings.Split(filter, "/")
	for i, lv := range levels {
		if strings.Contains(lv, "#") && (lv != "#" || i != len(levels)-1) {
			return false
		}
		if strings.Contains(lv, "+") && lv != "+" {
			return false
		}
	}
	return true
}

// TopicMatch reports whether a subscription filter matches a topic.
func TopicMatch(filter, topic string) bool {
	// Filters not starting with $ never match $-topics (MQTT-4.7.2-1).
	if strings.HasPrefix(topic, "$") && !strings.HasPrefix(filter, "$") {
		return false
	}
	fl, tl := strings.Split(filter, "/"), strings.Split(topic, "/")
	for i, lv := range fl {
		if lv == "#" {
			return true // matches this level and everything below, incl. parent
		}
		if i >= len(tl) {
			return false
		}
		if lv != "+" && lv != tl[i] {
			return false
		}
	}
	return len(fl) == len(tl)
}

func (c *client) serve() {
	b := c.broker
	defer func() {
		b.mu.Lock()
		b.active--
		delete(b.clients, c)
		if !c.clean && c.id != "" {
			// Persistent session: keep subscriptions for reconnect.
			if b.sessions == nil {
				b.sessions = map[string]*session{}
			}
			sess := b.sessions[c.id]
			if sess == nil {
				if len(b.sessions) < b.maxSessions() {
					sess = &session{}
					b.sessions[c.id] = sess
				}
			}
			if sess != nil {
				c.subsMu.RLock()
				sess.subs = map[string]byte{}
				for f, q := range c.subs {
					sess.subs[f] = q
				}
				c.subsMu.RUnlock()
			}
		}
		b.mu.Unlock()
		_ = c.conn.Close()
		if !c.graceful && c.will != nil {
			b.publishFrom(*c.will, c.willRetain, c)
		}
	}()
	r := bufio.NewReader(c.conn)
	connected := false
	for {
		if connected && c.keepAlive > 0 {
			_ = c.conn.SetReadDeadline(time.Now().Add(c.keepAlive*3/2 + time.Second))
		}
		header, payload, err := ReadPacket(r, b.maxPacket())
		if err != nil {
			return
		}
		typ, flags := header>>4, header&0x0f
		if !connected && typ != 1 {
			return // CONNECT must be first
		}
		switch typ {
		case 1: // CONNECT
			if connected || flags != 0 || !c.handleConnect(payload) {
				return
			}
			connected = true
			b.mu.Lock()
			b.clients[c] = true
			b.mu.Unlock()
		case 3: // PUBLISH
			if !c.handlePublish(flags, payload) {
				return
			}
		case 4, 7: // PUBACK / PUBCOMP: outbound delivery complete
			if len(payload) < 2 {
				return
			}
			c.wmu.Lock()
			delete(c.qos2Out, uint16(payload[0])<<8|uint16(payload[1]))
			c.wmu.Unlock()
		case 5: // PUBREC -> PUBREL
			if len(payload) < 2 {
				return
			}
			if c.version == 5 {
				_ = c.write(0x62, append(append([]byte{}, payload[:2]...), 0, 0))
			} else {
				_ = c.write(0x62, payload[:2])
			}
		case 6: // PUBREL: deliver stored QoS 2 message exactly once
			if flags != 0x2 || len(payload) < 2 {
				return
			}
			id := uint16(payload[0])<<8 | uint16(payload[1])
			if msg, ok := c.qos2In[id]; ok {
				delete(c.qos2In, id)
				b.publishFrom(msg, false, c) // retained already stored at PUBLISH
			}
			if c.version == 5 {
				_ = c.write(0x70, append(append([]byte{}, payload[:2]...), 0, 0))
			} else {
				_ = c.write(0x70, payload[:2]) // PUBCOMP (also for duplicates)
			}
		case 8: // SUBSCRIBE
			if flags != 0x2 || !c.handleSubscribe(payload) {
				return
			}
		case 10: // UNSUBSCRIBE
			if flags != 0x2 || len(payload) < 2 {
				return
			}
			pos := 2
			if c.version == 5 && !skipProperties(payload, &pos) {
				return
			}
			var reasons []byte
			c.subsMu.Lock()
			for pos < len(payload) {
				filter, ok := ReadString(payload, &pos)
				if !ok {
					c.subsMu.Unlock()
					return
				}
				delete(c.subs, filter)
				reasons = append(reasons, 0)
			}
			c.subsMu.Unlock()
			if c.version == 5 {
				_ = c.write(0xb0, append(append(append([]byte{}, payload[:2]...), 0), reasons...))
			} else {
				_ = c.write(0xb0, payload[:2])
			}
		case 12: // PINGREQ
			if flags != 0 || len(payload) != 0 {
				return
			}
			_ = c.write(0xd0, nil)
		case 14: // DISCONNECT
			c.graceful = true
			return
		default:
			return
		}
	}
}

func (c *client) handleConnect(p []byte) bool {
	pos := 0
	proto, ok := ReadString(p, &pos)
	if !ok || pos+4 > len(p) {
		return false
	}
	level, flags := p[pos], p[pos+1]
	keepAlive := int(p[pos+2])<<8 | int(p[pos+3])
	pos += 4
	if !((proto == "MQTT" && (level == 4 || level == 5)) || (proto == "MQIsdp" && level == 3)) {
		if level == 5 {
			_ = c.write(0x20, []byte{0, 0x84, 0}) // unsupported protocol version
		} else {
			_ = c.write(0x20, []byte{0, 1}) // unacceptable protocol version
		}
		return false
	}
	c.version = level
	c.clean = flags&0x02 != 0
	if flags&0x01 != 0 {
		return false // reserved flag
	}
	if level == 5 && !skipProperties(p, &pos) {
		return false
	}
	clientID, ok := ReadString(p, &pos)
	if !ok {
		return false
	}
	assignedID := false
	if clientID == "" {
		if level == 5 {
			// MQTT 5: server assigns a client ID.
			clientID = "vayu-" + randomHex()
			assignedID = true
		} else if flags&0x02 == 0 {
			_ = c.write(0x20, []byte{0, 2}) // identifier rejected
			return false
		}
	}
	c.id = clientID
	c.keepAlive = time.Duration(keepAlive) * time.Second
	if flags&0x04 != 0 { // last will
		willQoS := (flags >> 3) & 0x3
		if willQoS == 3 {
			return false
		}
		if level == 5 && !skipProperties(p, &pos) {
			return false
		}
		topic, ok1 := ReadString(p, &pos)
		msg, ok2 := ReadString(p, &pos)
		if !ok1 || !ok2 || !validTopicName(topic) {
			return false
		}
		c.will = &Message{Topic: topic, Payload: []byte(msg), QoS: willQoS}
		c.willRetain = flags&0x20 != 0
	}
	var username string
	var password []byte
	if flags&0x80 != 0 {
		u, ok := ReadString(p, &pos)
		if !ok {
			return false
		}
		username = u
		c.username = u
	}
	if flags&0x40 != 0 {
		pw, ok := ReadString(p, &pos)
		if !ok {
			return false
		}
		password = []byte(pw)
	}
	if c.broker.Auth == nil && !c.broker.AllowAnonymous {
		if level == 5 {
			_ = c.write(0x20, []byte{0, 0x87, 0}) // not authorized
		} else {
			_ = c.write(0x20, []byte{0, 5})
		}
		return false
	}
	if c.broker.Auth != nil && c.broker.Auth(clientID, username, password) {
		c.authenticated = true
	} else if c.broker.Auth != nil {
		if level == 5 {
			_ = c.write(0x20, []byte{0, 0x86, 0}) // bad user name or password
		} else {
			_ = c.write(0x20, []byte{0, 4})
		}
		return false
	}
	if c.will != nil && c.broker.ACL != nil && !c.broker.ACL(c.info(), "will", c.will.Topic) {
		return false
	}
	// Persistent session handling.
	sessionPresent := byte(0)
	var queued []Message
	c.broker.mu.Lock()
	if c.broker.sessions == nil {
		c.broker.sessions = map[string]*session{}
	}
	if c.clean {
		if sess := c.broker.sessions[clientID]; sess != nil {
			c.broker.queuedBytes -= queuedMessagesBytes(sess.queue)
		}
		delete(c.broker.sessions, clientID)
	} else if sess, exists := c.broker.sessions[clientID]; exists {
		sessionPresent = 1
		c.subsMu.Lock()
		for f, q := range sess.subs {
			c.subs[f] = q
		}
		c.subsMu.Unlock()
		queued = sess.queue
		c.broker.queuedBytes -= queuedMessagesBytes(queued)
		sess.queue = nil
	} else if len(c.broker.sessions) < c.broker.maxSessions() {
		c.broker.sessions[clientID] = &session{subs: map[string]byte{}}
	}
	// Take over any existing connection with the same client ID.
	if clientID != "" {
		for other := range c.broker.clients {
			if other != c && other.id == clientID {
				_ = other.conn.Close()
			}
		}
	}
	c.broker.mu.Unlock()
	if level == 5 {
		props := []byte{0}
		if assignedID {
			// Assigned Client Identifier property (0x12).
			props = []byte{byte(3 + len(clientID)), 0x12, byte(len(clientID) >> 8), byte(len(clientID))}
			props = append(props, clientID...)
		}
		if err := c.write(0x20, append([]byte{sessionPresent, 0}, props...)); err != nil {
			return false
		}
	} else if err := c.write(0x20, []byte{sessionPresent, 0}); err != nil {
		return false
	}
	// Deliver offline-queued messages after CONNACK.
	for _, msg := range queued {
		c.deliver(msg, false)
	}
	return true
}

func (b *Broker) maxSessions() int {
	if b.MaxSessions > 0 {
		return b.MaxSessions
	}
	return 10000
}

func (b *Broker) maxSubscriptionsPerClient() int {
	if b.MaxSubscriptionsPerClient > 0 {
		return b.MaxSubscriptionsPerClient
	}
	return 4096
}

func (b *Broker) maxQueuedBytes() int64 {
	if b.MaxQueuedBytes > 0 {
		return b.MaxQueuedBytes
	}
	return 64 << 20
}

func queuedMessagesBytes(messages []Message) int64 {
	var total int64
	for _, msg := range messages {
		total += int64(len(msg.Topic) + len(msg.Payload))
	}
	return total
}

func (c *client) info() ClientInfo {
	remote := ""
	if c.conn != nil && c.conn.RemoteAddr() != nil {
		remote = c.conn.RemoteAddr().String()
	}
	return ClientInfo{ID: c.id, Username: c.username, Remote: remote, Authenticated: c.authenticated}
}

func (c *client) handlePublish(flags byte, p []byte) bool {
	qos := (flags >> 1) & 0x3
	retain := flags&0x1 != 0
	if qos == 3 {
		return false
	}
	pos := 0
	topic, ok := ReadString(p, &pos)
	if !ok || !validTopicName(topic) {
		return false
	}
	var id uint16
	if qos > 0 {
		if pos+2 > len(p) {
			return false
		}
		id = uint16(p[pos])<<8 | uint16(p[pos+1])
		pos += 2
		if id == 0 {
			return false
		}
	}
	if c.version == 5 && !skipProperties(p, &pos) {
		return false
	}
	if c.broker.ACL != nil && !c.broker.ACL(c.info(), "publish", topic) {
		return false // denied publish disconnects (no silent fanout/retained)
	}
	msg := Message{Topic: topic, Payload: append([]byte{}, p[pos:]...), QoS: qos}
	switch qos {
	case 0:
		if !c.broker.publishFrom(msg, retain, c) {
			return false
		}
	case 1:
		if !c.broker.publishFrom(msg, retain, c) {
			return false
		}
		if c.version == 5 {
			_ = c.write(0x40, []byte{byte(id >> 8), byte(id), 0, 0})
		} else {
			_ = c.write(0x40, []byte{byte(id >> 8), byte(id)}) // PUBACK
		}
	case 2:
		if _, dup := c.qos2In[id]; !dup {
			if retain {
				if !c.broker.storeRetained(msg) {
					return false
				}
			}
			c.qos2In[id] = msg
		}
		if c.version == 5 {
			_ = c.write(0x50, []byte{byte(id >> 8), byte(id), 0, 0})
		} else {
			_ = c.write(0x50, []byte{byte(id >> 8), byte(id)}) // PUBREC
		}
	}
	return true
}

func (b *Broker) storeRetained(msg Message) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	old, exists := b.retained[msg.Topic]
	if len(msg.Payload) == 0 {
		if exists {
			delete(b.retained, msg.Topic)
			b.retainedBytes -= int64(len(old.Topic) + len(old.Payload))
		}
		return true
	}
	maxMessages := b.MaxRetainedMessages
	if maxMessages <= 0 {
		maxMessages = 100000
	}
	maxBytes := b.MaxRetainedBytes
	if maxBytes <= 0 {
		maxBytes = 64 << 20
	}
	newBytes := b.retainedBytes
	if exists {
		newBytes -= int64(len(old.Topic) + len(old.Payload))
	}
	newBytes += int64(len(msg.Topic) + len(msg.Payload))
	if (!exists && len(b.retained) >= maxMessages) || newBytes > maxBytes {
		return false
	}
	msg.Payload = append([]byte(nil), msg.Payload...)
	b.retained[msg.Topic] = msg
	b.retainedBytes = newBytes
	return true
}

// publish stores retained state (when asked) and fans out to every
// client with a matching filter, at min(publish, subscription) QoS.
func (b *Broker) publish(msg Message, retain bool) {
	b.publishFrom(msg, retain, nil)
}

func (b *Broker) publishFrom(msg Message, retain bool, src *client) bool {
	if retain {
		if !b.storeRetained(msg) {
			return false
		}
	}
	b.mu.Lock()
	targets := make([]*client, 0, len(b.clients))
	for c := range b.clients {
		targets = append(targets, c)
	}
	b.mu.Unlock()
	for _, c := range targets {
		c.deliver(msg, false)
	}
	// Offline persistent sessions: queue QoS>=1 for matching subs.
	if msg.QoS >= 1 {
		online := map[string]bool{}
		for _, c := range targets {
			online[c.id] = true
		}
		b.mu.Lock()
		for id, sess := range b.sessions {
			if online[id] {
				continue
			}
			for filter, q := range sess.subs {
				messageBytes := int64(len(msg.Topic) + len(msg.Payload))
				if q >= 1 && TopicMatch(filter, msg.Topic) && len(sess.queue) < 1000 &&
					b.queuedBytes+messageBytes <= b.maxQueuedBytes() {
					sess.queue = append(sess.queue, msg)
					b.queuedBytes += messageBytes
					break
				}
			}
		}
		b.mu.Unlock()
	}
	if b.OnPublish != nil {
		info := ClientInfo{}
		if src != nil {
			info = src.info()
			if src.conn != nil && src.conn.RemoteAddr() != nil {
				info.Remote = src.conn.RemoteAddr().String()
			}
		}
		b.OnPublish(msg, retain, info)
	}
	return true
}

func (c *client) deliver(msg Message, retained bool) {
	granted, matched := byte(0), false
	c.subsMu.RLock()
	for filter, q := range c.subs {
		if TopicMatch(filter, msg.Topic) {
			matched = true
			if q > granted {
				granted = q
			}
		}
	}
	c.subsMu.RUnlock()
	if !matched {
		return
	}
	qos := msg.QoS
	if granted < qos {
		qos = granted
	}
	header := byte(0x30) | qos<<1
	if retained {
		header |= 0x1
	}
	payload := make([]byte, 0, len(msg.Topic)+len(msg.Payload)+4)
	payload = append(payload, byte(len(msg.Topic)>>8), byte(len(msg.Topic)))
	payload = append(payload, msg.Topic...)
	if qos > 0 {
		c.wmu.Lock()
		c.nextID++
		if c.nextID == 0 {
			c.nextID = 1
		}
		id := c.nextID
		if qos == 2 {
			c.qos2Out[id] = true
		}
		c.wmu.Unlock()
		payload = append(payload, byte(id>>8), byte(id))
	}
	if c.version == 5 {
		payload = append(payload, 0) // properties length
	}
	payload = append(payload, msg.Payload...)
	_ = c.write(header, payload)
}

func (c *client) handleSubscribe(p []byte) bool {
	if len(p) < 2 {
		return false
	}
	id := p[:2]
	pos := 2
	if c.version == 5 && !skipProperties(p, &pos) {
		return false
	}
	var granted []byte
	type sub struct {
		filter string
		qos    byte
	}
	var subs []sub
	for pos < len(p) {
		filter, ok := ReadString(p, &pos)
		if !ok || pos >= len(p) {
			return false
		}
		reqQoS := p[pos] & 0x03
		pos++
		if reqQoS > 2 || !ValidFilter(filter) || (c.broker.ACL != nil && !c.broker.ACL(c.info(), "subscribe", filter)) {
			granted = append(granted, 0x80)
			continue
		}
		c.subsMu.Lock()
		_, exists := c.subs[filter]
		if !exists && len(c.subs) >= c.broker.maxSubscriptionsPerClient() {
			c.subsMu.Unlock()
			granted = append(granted, 0x80)
			continue
		}
		c.subs[filter] = reqQoS
		c.subsMu.Unlock()
		granted = append(granted, reqQoS)
		subs = append(subs, sub{filter, reqQoS})
	}
	if len(granted) == 0 {
		return false
	}
	suback := append([]byte{}, id...)
	if c.version == 5 {
		suback = append(suback, 0) // properties length
	}
	suback = append(suback, granted...)
	if err := c.write(0x90, suback); err != nil {
		return false
	}
	// Retained messages matching the new subscriptions.
	c.broker.mu.Lock()
	retained := make([]Message, 0, len(c.broker.retained))
	for _, msg := range c.broker.retained {
		retained = append(retained, msg)
	}
	c.broker.mu.Unlock()
	for _, msg := range retained {
		for _, s := range subs {
			if TopicMatch(s.filter, msg.Topic) {
				c.deliver(msg, true)
				break
			}
		}
	}
	return true
}

func randomHex() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
