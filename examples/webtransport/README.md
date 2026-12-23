# WebTransport echo

WebTransport over HTTP/3: datagrams plus client- and server-initiated
bidirectional/unidirectional streams, all on the same `App`.

```sh
openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 14 -nodes -subj /CN=localhost
go run ./examples/webtransport
```

The browser snippet is in `main.go`. The wire behavior (CONNECT, client and
server streams, datagrams, session end) is covered by
`TestWebTransportStreamsEndToEnd` in the repository root, which drives a real
QUIC handshake. Interop with browsers is not yet validated on a real host.

Limits: 64 server-opened streams per connection, 32 unaccepted client streams
per session, 1 MiB unread buffer per stream (excess aborts that stream).
