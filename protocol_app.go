//go:build !vayu_lite

package vayu

import (
	"context"
	"net"
	"strings"

	"github.com/oarkflow/vayu/protocols/coap"
	"github.com/oarkflow/vayu/protocols/mqtt"
)

// ---- MQTT / CoAP as kernel adapters ----
//
// MQTT publishes and CoAP requests now enter the same pipeline as
// HTTP: router, middleware, auth, canonical errors. The broker
// still fans out to subscribers and handles retained/QoS exactly
// as before; app dispatch is additional, not a replacement.

// MQTTTopic registers a handler for publishes matching an MQTT
// topic filter (+ and # wildcards). Inside the handler:
// c.Protocol()=="mqtt", c.Operation()=="PUBLISH",
// c.Target()==topic, c.Body()==payload, c.Principal() from the
// CONNECT credentials, c.Ext("mqtt.qos"/"mqtt.retain"/
// "mqtt.client_id") set. The same Handler can also be mounted on
// HTTP/gRPC routes.
func (a *App) MQTTTopic(filter string, h Handler) *App {
	a.mqttRoutes = append(a.mqttRoutes, mqttRoute{filter: filter, h: h})
	return a
}

// MQTTBroker returns the app-bound broker (created on first call),
// so broker.Auth / MaxPacketBytes can be configured before serving.
func (a *App) MQTTBroker() *MQTTBroker {
	if a.mqttBroker == nil {
		a.mqttBroker = NewMQTTBroker()
		a.mqttBroker.OnPublish = a.dispatchMQTT
	}
	return a.mqttBroker
}

// ServeMQTTListener serves MQTT on ln, dispatching publishes into
// the app pipeline. Blocks until ln is closed.
func (a *App) ServeMQTTListener(ln net.Listener) error {
	if err := a.startup(); err != nil {
		return err
	}
	return a.MQTTBroker().Serve(ln)
}

// ServeMQTT listens on addr (TCP) and serves MQTT. Blocks.
func (a *App) ServeMQTT(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return a.ServeMQTTListener(ln)
}

func (a *App) dispatchMQTT(msg mqtt.Message, retain bool, src mqtt.ClientInfo) {
	for _, rt := range a.mqttRoutes {
		if !mqtt.TopicMatch(rt.filter, msg.Topic) {
			continue
		}
		c := newCtx(a)
		c.protocol = "mqtt"
		c.method = "PUBLISH"
		c.operation = "PUBLISH"
		c.target = msg.Topic
		c.path = "/" + msg.Topic
		c.body = msg.Payload
		c.SetExt("mqtt.qos", int(msg.QoS))
		c.SetExt("mqtt.retain", retain)
		c.SetExt("mqtt.client_id", src.ID)
		if host, _, err := net.SplitHostPort(src.Remote); err == nil {
			c.remoteIP = host
		}
		id := src.Username
		if id == "" {
			id = src.ID
		}
		c.principal = Principal{ID: id, Name: src.Username, Authenticated: src.Username != ""}
		// Run the handler through global middleware + hooks, the
		// same chain HTTP routes get. Topic handlers are not in
		// the HTTP router, so dispatch() is bypassed deliberately.
		h := a.chain(rt.h, nil)
		if err := a.runHandler(c, h); err != nil {
			a.Logger().Warn("mqtt handler error", Map{
				"topic": msg.Topic, "error": err.Error(),
				"mqtt_reason": int(MQTTReasonFor(err)),
			})
		}
	}
}

// CoAP registers a CoAP handler as a normal route: the same
// handler serves CoAP (via ServeCoAPApp) and HTTP.
func (a *App) CoAP(method, path string, h Handler) *Route {
	return a.Method(strings.ToUpper(method), path, h)
}

// ServeCoAPApp serves CoAP on conn, dispatching each request
// through the app pipeline and mapping the reply status to a CoAP
// code (2.05/2.04/2.02 on success, canonical mapping on error).
func (a *App) ServeCoAPApp(ctx context.Context, conn *net.UDPConn) error {
	if err := a.startup(); err != nil {
		return err
	}
	return coap.ServeLoop(ctx, conn, func(req *coap.Request, addr *net.UDPAddr) ([]byte, byte) {
		return a.coapDispatch(ctx, req, addr)
	})
}

// ServeCoAPAddr listens on a UDP addr and serves CoAP. Blocks.
func (a *App) ServeCoAPAddr(ctx context.Context, addr string) error {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", ua)
	if err != nil {
		return err
	}
	defer conn.Close()
	return a.ServeCoAPApp(ctx, conn)
}

// coapDispatch is one CoAP request through the app pipeline
// (separated from the UDP loop so it is testable without sockets).
func (a *App) coapDispatch(ctx context.Context, req *coap.Request, addr *net.UDPAddr) ([]byte, byte) {
	method := map[byte]string{1: "GET", 2: "POST", 3: "PUT", 4: "DELETE"}[req.Code]
	if method == "" {
		return nil, 0x85 // 4.05 Method Not Allowed
	}
	remote := ""
	if addr != nil {
		remote = addr.IP.String()
	}
	resp := a.DispatchExchange(ctx, ExchangeRequest{
		Protocol: "coap", Operation: method, Target: req.Path,
		Body: req.Payload, RemoteIP: remote,
		Ext: map[string]any{"coap.token": req.Token, "coap.type": int(req.Type)},
	})
	if resp.Status >= 200 && resp.Status < 300 {
		return resp.Body, coap.SuccessCode(req.Code)
	}
	return resp.Body, CoAPCodeFor(Err(resp.Status, ""))
}

// ServeCoAPDTLSAddr serves CoAP over DTLS 1.2 PSK, dispatching
// through the app pipeline. Blocks.
func (a *App) ServeCoAPDTLSAddr(addr string, cfg DTLSConfig) error {
	if err := a.startup(); err != nil {
		return err
	}
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	defer pc.Close()
	return serveCoAPDTLS(pc, cfg, func(req *coap.Request, remote net.Addr) ([]byte, byte) {
		var ua *net.UDPAddr
		if u, ok := remote.(*net.UDPAddr); ok {
			ua = u
		}
		return a.coapDispatch(context.Background(), req, ua)
	})
}
