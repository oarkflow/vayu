package mqtt

import (
	"net"
	"testing"
	"time"
)

// packet builders minimal
func pkt(t byte, body []byte) []byte {
	out := []byte{t}
	n := len(body)
	for {
		d := byte(n % 128)
		n /= 128
		if n > 0 {
			d |= 0x80
		}
		out = append(out, d)
		if n == 0 {
			break
		}
	}
	return append(out, body...)
}
func mstr(s string) []byte { return append([]byte{byte(len(s) >> 8), byte(len(s))}, s...) }

func connect(t *testing.T, addr, id, user, pass string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	body := mstr("MQTT")
	body = append(body, 4, 0xC2, 0, 60) // user+pass+clean
	body = append(body, mstr(id)...)
	body = append(body, mstr(user)...)
	body = append(body, mstr(pass)...)
	if _, err := conn.Write(pkt(0x10, body)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(buf); err != nil {
		t.Fatalf("connack: %v", err)
	}
	if buf[3] != 0 {
		t.Fatalf("connack rc=%d", buf[3])
	}
	return conn
}

func TestMQTTTopicACLAndProvenance(t *testing.T) {
	b := NewBroker()
	b.Auth = func(id, user string, pass []byte) bool { return user == "dev" && string(pass) == "pw" }
	b.ACL = TopicPatternACL(map[string]map[string][]string{
		"dev": {"subscribe": {"sensors/#"}, "publish": {"sensors/+/temp"}},
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("listen: %v", err)
	}
	defer ln.Close()
	go b.Serve(ln)
	conn := connect(t, ln.Addr().String(), "c1", "dev", "pw")
	defer conn.Close()
	// subscribe allowed + denied in one packet
	body := []byte{0, 1}
	body = append(body, mstr("sensors/#")...)
	body = append(body, 0)
	body = append(body, mstr("#")...)
	body = append(body, 0)
	conn.Write(pkt(0x82, body))
	buf := make([]byte, 6)
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(buf); err != nil {
		t.Fatal(err)
	}
	if buf[4] != 0 || buf[5] != 0x80 {
		t.Fatalf("suback=%v want granted 0 then 0x80", buf)
	}
	// denied publish disconnects
	pub := append(mstr("admin/cmd"), []byte("x")...)
	conn.Write(pkt(0x30, pub))
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	one := make([]byte, 1)
	if _, err := conn.Read(one); err == nil {
		t.Fatal("denied publish did not disconnect")
	}
	// provenance: authenticated only via Auth
	if !b.ACL(ClientInfo{Username: "dev", Authenticated: true}, "publish", "sensors/a/temp") {
		t.Fatal("pattern ACL should allow")
	}
	if b.ACL(ClientInfo{Username: "dev"}, "subscribe", "#") {
		t.Fatal("pattern ACL must deny #")
	}
}
