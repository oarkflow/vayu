//go:build !vayu_lite

package vayu

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/vayu/protocols/coap"
	"github.com/oarkflow/vayu/protocols/mqtt"
)

func mqttClientConn(t *testing.T, addr, id string) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	payload := []byte{0, 4, 'M', 'Q', 'T', 'T', 4, 0x02, 0, 60, 0, byte(len(id))}
	payload = append(payload, id...)
	if _, err := conn.Write(mqtt.EncodePacket(0x10, payload)); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(conn)
	h, p, err := mqtt.ReadPacket(r, 1<<20)
	if err != nil || h != 0x20 || len(p) != 2 || p[1] != 0 {
		t.Fatalf("connack h=%x p=%v err=%v", h, p, err)
	}
	return conn, r
}

func mqttSubscribe(t *testing.T, conn net.Conn, r *bufio.Reader, filter string, qos byte) {
	t.Helper()
	payload := []byte{0, 1, 0, byte(len(filter))}
	payload = append(payload, filter...)
	payload = append(payload, qos)
	if _, err := conn.Write(mqtt.EncodePacket(0x82, payload)); err != nil {
		t.Fatal(err)
	}
	h, p, err := mqtt.ReadPacket(r, 1<<20)
	if err != nil || h != 0x90 || len(p) != 3 || p[2] != qos {
		t.Fatalf("suback h=%x p=%v err=%v", h, p, err)
	}
}

func TestMQTTWildcardQoSRetained(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	broker := NewMQTTBroker()
	broker.AllowAnonymous = true // protocol behavior test; production must configure Auth.
	go broker.Serve(ln)
	addr := ln.Addr().String()

	sub, sr := mqttClientConn(t, addr, "sub")
	defer sub.Close()
	mqttSubscribe(t, sub, sr, "sensors/+/temp", 1)
	mqttSubscribe(t, sub, sr, "alerts/#", 0)

	pub, pr := mqttClientConn(t, addr, "pub")
	defer pub.Close()
	topic := "sensors/kitchen/temp"
	payload := []byte{0, byte(len(topic))}
	payload = append(payload, topic...)
	payload = append(payload, 0, 7) // publisher packet id
	payload = append(payload, "21.5"...)
	_, _ = pub.Write(mqtt.EncodePacket(0x32, payload)) // QoS1
	h, _, err := mqtt.ReadPacket(pr, 1<<20)
	if err != nil || h != 0x40 {
		t.Fatalf("puback h=%x err=%v", h, err)
	}
	h, p, err := mqtt.ReadPacket(sr, 1<<20)
	if err != nil || h>>4 != 3 || (h>>1)&3 != 1 {
		t.Fatalf("deliver h=%x err=%v", h, err)
	}
	pos := 0
	gotTopic, ok := mqtt.ReadString(p, &pos)
	if !ok || gotTopic != topic || string(p[pos+2:]) != "21.5" {
		t.Fatalf("delivered topic=%q rest=%q", gotTopic, p[pos:])
	}
	// Retained publish; live delivery has retain=0, late subscriber
	// gets it with retain=1.
	topic2 := "alerts/fire"
	payload = []byte{0, byte(len(topic2))}
	payload = append(payload, topic2...)
	payload = append(payload, "evacuate"...)
	_, _ = pub.Write(mqtt.EncodePacket(0x31, payload))
	h, _, err = mqtt.ReadPacket(sr, 1<<20)
	if err != nil || h&0x1 != 0 {
		t.Fatalf("live retained-flag h=%x err=%v", h, err)
	}
	late, lr := mqttClientConn(t, addr, "late")
	defer late.Close()
	mqttSubscribe(t, late, lr, "alerts/#", 0)
	h, p, err = mqtt.ReadPacket(lr, 1<<20)
	if err != nil || h&0x1 == 0 || !bytes.HasSuffix(p, []byte("evacuate")) {
		t.Fatalf("retained delivery h=%x p=%q err=%v", h, p, err)
	}
	// Non-matching topic is not delivered (PINGRESP comes next).
	payload = []byte{0, 5}
	payload = append(payload, "other"...)
	payload = append(payload, "x"...)
	_, _ = pub.Write(mqtt.EncodePacket(0x30, payload))
	_, _ = sub.Write(mqtt.EncodePacket(0xc0, nil))
	h, _, err = mqtt.ReadPacket(sr, 1<<20)
	if err != nil || h != 0xd0 {
		t.Fatalf("expected PINGRESP next, got h=%x err=%v", h, err)
	}
}

func TestMQTTQoS2ExactlyOnceAndOversize(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	broker := NewMQTTBroker()
	broker.AllowAnonymous = true // protocol behavior test; production must configure Auth.
	broker.MaxPacketBytes = 1024
	go broker.Serve(ln)
	addr := ln.Addr().String()

	sub, sr := mqttClientConn(t, addr, "s2")
	defer sub.Close()
	mqttSubscribe(t, sub, sr, "q2", 2)
	pub, pr := mqttClientConn(t, addr, "p2")
	defer pub.Close()
	payload := []byte{0, 2, 'q', '2', 0, 9}
	payload = append(payload, "once"...)
	_, _ = pub.Write(mqtt.EncodePacket(0x34, payload)) // QoS2 publish
	h, _, err := mqtt.ReadPacket(pr, 1<<20)
	if err != nil || h != 0x50 {
		t.Fatalf("pubrec h=%x err=%v", h, err)
	}
	_, _ = pub.Write(mqtt.EncodePacket(0x3c, payload)) // duplicate
	_, _, _ = mqtt.ReadPacket(pr, 1<<20)
	_, _ = pub.Write(mqtt.EncodePacket(0x62, []byte{0, 9})) // PUBREL
	h, _, err = mqtt.ReadPacket(pr, 1<<20)
	if err != nil || h != 0x70 {
		t.Fatalf("pubcomp h=%x err=%v", h, err)
	}
	_, _ = pub.Write(mqtt.EncodePacket(0x62, []byte{0, 9})) // duplicate PUBREL
	_, _, _ = mqtt.ReadPacket(pr, 1<<20)
	h, p, err := mqtt.ReadPacket(sr, 1<<20)
	if err != nil || h>>4 != 3 || !bytes.HasSuffix(p, []byte("once")) {
		t.Fatalf("qos2 delivery h=%x p=%q err=%v", h, p, err)
	}
	// Oversize remaining-length: dropped without giant allocation.
	bad, _ := net.Dial("tcp", addr)
	defer bad.Close()
	_ = bad.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = bad.Write([]byte{0x30, 0xff, 0xff, 0xff, 0x7f})
	buf := make([]byte, 1)
	if _, err := bad.Read(buf); err == nil {
		t.Fatal("oversize packet not rejected")
	}
	// Publish before CONNECT is rejected.
	bad2, _ := net.Dial("tcp", addr)
	defer bad2.Close()
	_ = bad2.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = bad2.Write(mqtt.EncodePacket(0x30, []byte{0, 1, 'x', 'y'}))
	if _, err := bad2.Read(buf); err == nil {
		t.Fatal("publish before connect not rejected")
	}
}

func TestCoAPMultiSegmentTokenAndTypes(t *testing.T) {
	// CON GET, token "tk", Uri-Path sensors (delta 11), Uri-Path temp
	// (delta 0), Uri-Query unit=c (delta 4). Live UDP sendto is
	// blocked in this sandbox, so this tests parse + response bytes.
	req := []byte{0x42, 0x01, 0x12, 0x34, 't', 'k', 0xb7}
	req = append(req, "sensors"...)
	req = append(req, 0x04)
	req = append(req, "temp"...)
	req = append(req, 0x46)
	req = append(req, "unit=c"...)
	parsed, ok := coap.Parse(req)
	if !ok || parsed.Path != "/sensors/temp?unit=c" || string(parsed.Token) != "tk" {
		t.Fatalf("parse %+v ok=%v", parsed, ok)
	}
	resp := coap.Response(parsed, []byte(parsed.Path+"|"), coap.SuccessCode(parsed.Code))
	if resp[0] != 0x62 || resp[1] != 0x45 || resp[2] != 0x12 || resp[3] != 0x34 ||
		string(resp[4:6]) != "tk" || !bytes.HasSuffix(resp, []byte("/sensors/temp?unit=c|")) {
		t.Fatalf("bad coap resp %q", resp)
	}
	// NON POST with payload: answered NON, code 2.04.
	req = []byte{0x50, 0x02, 0x00, 0x01, 0xb1, 'x', 0xff}
	req = append(req, "hi"...)
	parsed, ok = coap.Parse(req)
	if !ok || parsed.Path != "/x" || string(parsed.Payload) != "hi" {
		t.Fatalf("parse NON %+v ok=%v", parsed, ok)
	}
	resp = coap.Response(parsed, []byte("/x|hi"), coap.SuccessCode(parsed.Code))
	if resp[0] != 0x50 || resp[1] != 0x44 || !bytes.HasSuffix(resp, []byte("/x|hi")) {
		t.Fatalf("bad coap NON resp %q", resp)
	}
	// Extended option length (13): 20-byte Uri-Path segment.
	long := strings.Repeat("a", 20)
	req = []byte{0x40, 0x01, 0x00, 0x02, 0xbd, 7}
	req = append(req, long...)
	parsed, ok = coap.Parse(req)
	if !ok || parsed.Path != "/"+long {
		t.Fatalf("parse extended %+v ok=%v", parsed, ok)
	}
	// Malformed: TKL 9, payload marker with no payload.
	if _, ok := coap.Parse([]byte{0x49, 0x01, 0, 1}); ok {
		t.Fatal("tkl 9 accepted")
	}
	if _, ok := coap.Parse([]byte{0x40, 0x01, 0, 1, 0xff}); ok {
		t.Fatal("empty payload marker accepted")
	}
}

func TestDoHPaddedAndValidation(t *testing.T) {
	app := New(Config{DisableStartupMessage: true})
	app.Get("/dns-query", app.DoHHandler(func(q []byte) []byte { return append([]byte{0xaa}, q...) }))
	app.Post("/dns-query", app.DoHHandler(func(q []byte) []byte { return q }))
	q := []byte{0, 1, 2, 3, 4}
	for _, enc := range []string{base64.RawURLEncoding.EncodeToString(q), base64.URLEncoding.EncodeToString(q)} {
		res := app.Test(TestRequest("GET", "/dns-query?dns="+enc))
		if res.Status != 200 || !bytes.HasSuffix(res.Body, q) {
			t.Fatalf("doh enc %q status %d body %v", enc, res.Status, res.Body)
		}
	}
	if res := app.Test(TestRequest("GET", "/dns-query")); res.Status != 400 {
		t.Fatalf("missing dns param status %d", res.Status)
	}
	if res := app.Test(TestRequest("POST", "/dns-query")); res.Status != 400 {
		t.Fatalf("empty doh post status %d", res.Status)
	}
	if res := app.Test(TestRequest("GET", "/dns-query?dns=!!!")); res.Status != 400 {
		t.Fatalf("bad dns param status %d", res.Status)
	}
}

func TestStreamEmptyWriteAndDoubleEnd(t *testing.T) {
	app := New(Config{Reactor: "goroutine", DisableStartupMessage: true})
	app.Get("/s", func(c Ctx) error {
		_ = c.WriteStream(nil) // must not terminate the response
		_ = c.WriteStream([]byte("hello"))
		_ = c.WriteStream([]byte{})
		_ = c.EndStream()
		_ = c.EndStream() // idempotent
		if err := c.WriteStream([]byte("late")); err == nil {
			t.Error("write after end accepted")
		}
		return nil
	})
	if err := app.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer app.Shutdown(nil)
	conn, err := net.Dial("tcp", app.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = conn.Write([]byte("GET /s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
	var all bytes.Buffer
	tmp := make([]byte, 1024)
	for {
		n, err := conn.Read(tmp)
		all.Write(tmp[:n])
		if err != nil {
			break
		}
	}
	body := all.String()
	if !strings.Contains(body, "5\r\nhello\r\n0\r\n\r\n") || strings.Count(body, "0\r\n\r\n") != 1 {
		t.Fatalf("bad streamed response %q", body)
	}
}

// --- MQTT 5 + persistent sessions (raw wire) ---

func mqttPacket(header byte, payload []byte) []byte {
	return mqtt.EncodePacket(header, payload)
}
func mqttStr(s string) []byte {
	return append([]byte{byte(len(s) >> 8), byte(len(s))}, s...)
}
func mqttReadRaw(t *testing.T, r *bufio.Reader) (byte, []byte) {
	t.Helper()
	h, p, err := mqtt.ReadPacket(r, 1<<20)
	if err != nil {
		t.Fatalf("read packet: %v", err)
	}
	return h, p
}

func TestMQTT5AndPersistentSession(t *testing.T) {
	broker := NewMQTTBroker()
	broker.AllowAnonymous = true // protocol behavior test; production must configure Auth.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go broker.Serve(ln)
	addr := ln.Addr().String()

	type mqttConn struct {
		net.Conn
		r *bufio.Reader
	}
	read := func(c mqttConn) (byte, []byte) {
		t.Helper()
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		return mqttReadRaw(t, c.r)
	}
	connect5 := func(clean bool) mqttConn {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		flags := byte(0)
		if clean {
			flags = 0x02
		}
		payload := mqttStr("MQTT")
		payload = append(payload, 5, flags, 0, 60, 0) // level, flags, keepalive, props len
		payload = append(payload, mqttStr("persist-1")...)
		if _, err := c.Write(mqttPacket(0x10, payload)); err != nil {
			t.Fatal(err)
		}
		mc := mqttConn{Conn: c, r: bufio.NewReader(c)}
		h, p := read(mc)
		if h != 0x20 || len(p) < 3 || p[1] != 0 {
			t.Fatalf("connack h=%#x p=%v", h, p)
		}
		return mc
	}

	// Session 1 (persistent): subscribe QoS1, disconnect.
	c1 := connect5(false)
	sub := []byte{0, 1, 0} // packet id, props len
	sub = append(sub, mqttStr("sensors/temp")...)
	sub = append(sub, 1) // QoS 1
	if _, err := c1.Write(mqttPacket(0x82, sub)); err != nil {
		t.Fatal(err)
	}
	h, p := read(c1)
	if h != 0x90 || len(p) != 4 || p[3] != 1 {
		t.Fatalf("suback h=%#x p=%v", h, p)
	}
	_, _ = c1.Write(mqttPacket(0xe0, []byte{0, 0})) // DISCONNECT v5
	c1.Close()
	time.Sleep(100 * time.Millisecond)

	// Publisher (v5, clean) sends QoS1 while subscriber offline.
	pubConn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	pub := mqttConn{Conn: pubConn, r: bufio.NewReader(pubConn)}
	payload := mqttStr("MQTT")
	payload = append(payload, 5, 0x02, 0, 60, 0)
	payload = append(payload, mqttStr("pub-1")...)
	_, _ = pub.Write(mqttPacket(0x10, payload))
	read(pub)
	pubMsg := mqttStr("sensors/temp")
	pubMsg = append(pubMsg, 0, 7, 0) // packet id, props len
	pubMsg = append(pubMsg, "21.5"...)
	_, _ = pub.Write(mqttPacket(0x32, pubMsg)) // PUBLISH QoS1
	h, p = read(pub)
	if h != 0x40 {
		t.Fatalf("puback h=%#x p=%v", h, p)
	}
	pub.Close()
	time.Sleep(100 * time.Millisecond)

	// Reconnect persistent: session present + queued message.
	c2 := connect5(false)
	defer c2.Close()
	h, p = read(c2)
	if h>>4 != 3 {
		t.Fatalf("expected queued PUBLISH, h=%#x p=%q", h, p)
	}
	if !bytes.Contains(p, []byte("21.5")) {
		t.Fatalf("queued payload missing: %q", p)
	}
}
