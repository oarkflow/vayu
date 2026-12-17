# Exchange kernel example

One handler serves HTTP, MQTT and CoAP through the same pipeline:
named middleware with startup-validated ordering, canonical
Exchange (protocol/operation/target/principal), per-route
streaming upload, capability requirements checked at startup,
and the `DispatchExchange` custom-adapter SDK.

Run: `go run .` then `./test.sh`
Ports: HTTP :8080, local demo MQTT 127.0.0.1:1883, CoAP :5683/udp.
