//go:build !vayu_lite

package vayu

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/oarkflow/vayu/protocols/coap"
	"github.com/oarkflow/vayu/protocols/mqtt"
)

func TestMQTTDispatchIntoApp(t *testing.T) {
	app := New()
	got := make(chan string, 1)
	app.Use(func(next Handler) Handler {
		return func(c Ctx) error {
			c.SetExt("mw", true)
			return next(c)
		}
	})
	app.MQTTTopic("sensors/+/temp", func(c Ctx) error {
		if c.Protocol() != "mqtt" || c.Operation() != "PUBLISH" || c.Target() != "sensors/kitchen/temp" {
			t.Errorf("bad exchange: %s %s %s", c.Protocol(), c.Operation(), c.Target())
		}
		if c.Ext("mw") != true || c.Ext("mqtt.qos") != 1 {
			t.Errorf("middleware/ext not applied: %v %v", c.Ext("mw"), c.Ext("mqtt.qos"))
		}
		if c.Principal().ID != "device-user" {
			t.Errorf("principal = %+v", c.Principal())
		}
		got <- string(c.Body())
		return nil
	})
	_ = app.MQTTBroker() // binds OnPublish
	app.dispatchMQTT(mqtt.Message{Topic: "sensors/kitchen/temp", Payload: []byte("21.5"), QoS: 1},
		false, mqtt.ClientInfo{ID: "dev1", Username: "device-user", Remote: "127.0.0.1:1234"})
	select {
	case body := <-got:
		if body != "21.5" {
			t.Fatalf("body=%q", body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("mqtt handler not called")
	}
}

func TestCoAPDispatchIntoApp(t *testing.T) {
	app := New()
	app.CoAP("GET", "/temp", func(c Ctx) error {
		if c.Protocol() != "coap" {
			t.Errorf("protocol=%s", c.Protocol())
		}
		return c.SendString("21.5")
	})
	// CON GET, token "ab", Uri-Path "temp". (Live UDP is blocked in
	// this sandbox; parse + dispatch + response bytes are tested.)
	pkt := []byte{0x42, 0x01, 0x12, 0x34, 'a', 'b', 0xb4, 't', 'e', 'm', 'p'}
	req, ok := coap.Parse(pkt)
	if !ok {
		t.Fatal("parse failed")
	}
	body, code := app.coapDispatch(context.Background(), req, &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if code != 0x45 || string(body) != "21.5" {
		t.Fatalf("code=%#x body=%q", code, body)
	}
	resp := coap.Response(req, body, code)
	if resp[0] != 0x62 || resp[1] != 0x45 || !bytes.HasSuffix(resp, []byte("21.5")) {
		t.Fatalf("bad wire resp %q", resp)
	}
	// Unknown path maps to CoAP 4.04 through canonical errors.
	req2, _ := coap.Parse([]byte{0x40, 0x01, 0x00, 0x02, 0xb4, 'n', 'o', 'p', 'e'})
	if _, code := app.coapDispatch(context.Background(), req2, nil); code != 0x84 {
		t.Fatalf("404 coap code=%#x", code)
	}
}
