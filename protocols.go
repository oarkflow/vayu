//go:build !vayu_lite

package vayu

import (
	"context"
	"net"

	"github.com/oarkflow/vayu/protocols/coap"
	"github.com/oarkflow/vayu/protocols/mqtt"
)

// MQTT and CoAP adapters live in protocols/mqtt and protocols/coap
// subpackages (independent of the root package); these aliases and
// wrappers keep the vayu surface stable.

type MQTTBroker = mqtt.Broker
type MQTTMessage = mqtt.Message
type MQTTClientInfo = mqtt.ClientInfo

func NewMQTTBroker() *MQTTBroker { return mqtt.NewBroker() }

type CoAPHandler = coap.Handler
type CoAPRequest = coap.Request

// ServeCoAP serves CoAP requests on conn until it errors or is closed.
func ServeCoAP(conn *net.UDPConn, handler CoAPHandler) error {
	return coap.Serve(conn, handler)
}

// ServeCoAPContext is ServeCoAP that stops when ctx is cancelled.
func ServeCoAPContext(ctx context.Context, conn *net.UDPConn, handler CoAPHandler) error {
	return coap.ServeContext(ctx, conn, handler)
}
