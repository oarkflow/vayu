#!/usr/bin/env bash
# Check HTTP plus raw TCP and UDP echo listeners with Python's stdlib sockets.
set -euo pipefail
source "$(dirname "$0")/../testlib.sh"
BASE=http://127.0.0.1:8085
require_command curl
require_command python3

http_check GET / 200 'tcp :9000, udp :9001'
python3 - <<'PY'
import socket

with socket.create_connection(("127.0.0.1", 9000), timeout=5) as tcp:
    tcp.settimeout(5)
    stream = tcp.makefile("rb")
    greeting = stream.readline().decode().strip()
    assert greeting == "hello from vayu tcp - send lines, I echo", repr(greeting)
    tcp.sendall(b"tcp-smoke\n")
    echo = stream.readline().decode().strip()
    assert echo == "echo: tcp-smoke", repr(echo)

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
    udp.settimeout(5)
    udp.sendto(b"udp-smoke", ("127.0.0.1", 9001))
    echo, _ = udp.recvfrom(1024)
    assert echo == b"echo: udp-smoke", repr(echo)

print("PASS TCP greeting/echo and UDP echo")
PY
echo 'TCP/UDP checks passed.'
