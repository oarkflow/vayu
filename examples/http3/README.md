# Example: http3

HTTP/3 / QUIC and HTTPS (HTTP/1.1 + HTTP/2) on the same app and handlers,
both on `:8443` (UDP for HTTP/3, TCP for HTTPS).

## Run

The server needs a TLS certificate in its working directory. Generate a
development one, then run from this directory:

```bash
cd examples/http3
openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 365 -nodes -subj /CN=localhost
go run .
```

## Test (curl)

`test.sh` speaks HTTP/3, so it needs a curl built with HTTP/3 (QUIC)
support — check with `curl -V | grep -i http3`. If your curl lacks it,
`test.sh` exits with code 2 and an explanatory message; the HTTPS side
can still be checked with plain curl:

```bash
./test.sh                                  # HTTP/3 GET + QUERY (needs HTTP/3 curl)
curl -k https://localhost:8443/            # same handler over HTTPS
curl --http3-only -k https://localhost:8443/   # HTTP/3, if supported
```
