#!/bin/sh
# External interop checks — run on real hardware (the build sandbox
# blocks UDP sendto, so these cannot run there).
set -e
echo "== HTTP/3 (curl with HTTP/3 support) =="
curl --http3-only -k https://localhost:8443/ || echo "curl lacks HTTP/3 or server not running"
echo "== DTLS-PSK CoAP (OpenSSL) =="
echo "start: app.ServeCoAPDTLSAddr(\":5684\", vayu.DTLSConfig{Identity:\"device-1\", Key:[]byte(\"0123456789abcdef\")})"
printf '' | openssl s_client -dtls1_2 -connect 127.0.0.1:5684 \
  -psk 30313233343536373839616263646566 -psk_identity device-1 \
  -cipher PSK-AES128-GCM-SHA256 || true
echo "== io_uring =="
echo "run any example with Config{Reactor: \"io_uring\"} on kernel >= 5.19"
echo "for multishot accept; older kernels fall back automatically."
