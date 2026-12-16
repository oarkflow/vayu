#!/usr/bin/env python3
"""stdlib-only WebSocket handshake, welcome-frame and echo smoke check."""
import base64
import os
import socket
import sys
from urllib.parse import urlparse

url = urlparse("http://" + sys.argv[1])
host = url.hostname or "127.0.0.1"
port = url.port or 80
sock = socket.create_connection((host, port), timeout=5)
sock.settimeout(5)
stream = sock.makefile("rwb", buffering=0)
key = base64.b64encode(os.urandom(16)).decode()
stream.write(
    f"GET /chat HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\n"
    f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
    "Sec-WebSocket-Version: 13\r\n\r\n".encode()
)
headers = []
while True:
    line = stream.readline()
    if not line:
        raise SystemExit("FAIL WebSocket: server closed during handshake")
    headers.append(line.decode("latin1").strip())
    if line == b"\r\n":
        break
if not headers[0].startswith("HTTP/1.1 101"):
    raise SystemExit("FAIL WebSocket handshake: " + " | ".join(headers))


def read_frame():
    first, second = stream.read(2)
    if not second:
        raise SystemExit("FAIL WebSocket: truncated frame")
    size = second & 0x7F
    if size == 126:
        size = int.from_bytes(stream.read(2), "big")
    elif size == 127:
        size = int.from_bytes(stream.read(8), "big")
    if second & 0x80:
        mask = stream.read(4)
        payload = bytearray(stream.read(size))
        for i in range(size):
            payload[i] ^= mask[i % 4]
    else:
        payload = bytearray(stream.read(size))
    return first & 0x0F, bytes(payload).decode()


kind, welcome = read_frame()
if kind != 1 or "welcome to vayu chat" not in welcome:
    raise SystemExit(f"FAIL WebSocket welcome frame: opcode={kind} payload={welcome!r}")
payload = b"vayu-smoke"
mask = os.urandom(4)
masked = bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))
stream.write(bytes((0x81, 0x80 | len(payload))) + mask + masked)
kind, echoed = read_frame()
if kind != 1 or echoed != payload.decode():
    raise SystemExit(f"FAIL WebSocket echo: opcode={kind} payload={echoed!r}")
print("PASS WebSocket /chat -> HTTP 101, welcome frame, echoed frame")
sock.close()
