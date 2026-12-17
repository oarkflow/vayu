# Protocols example

MQTT 3.1.1 broker, CoAP server, DNS-over-HTTPS handler and streaming
echo in one Vayu app.

Run: `go run ./examples/protocols`

- HTTP `:8086` — `POST /echo-stream` (stream read/write), `/dns-query` (DoH)
- MQTT `127.0.0.1:1883` — local anonymous demo with wildcard subscriptions (`sensors/+/temp`, `alerts/#`),
  retained messages, QoS 0/1/2
- CoAP UDP `:5683` — multi-segment Uri-Path, token echo, CON/NON

Test: `./test.sh` (HTTP stream + DoH via curl; MQTT/CoAP need a client
such as mosquitto_pub/sub or coap-client).
