# Example: production

Production wiring: graceful shutdown on SIGINT/SIGTERM, connection cap,
timeouts, admin API behind bearer auth, HTTP/1.1+2+3 on one app,
`/healthz` for load balancers.

Configuration is via environment, all honored: `VAYU_ADDR` (default
`:8443`, TCP + UDP), `TLS_CERT` (default `cert.pem`), `TLS_KEY`
(default `key.pem`), `ADMIN_TOKEN` (bearer token for `/admin`).
See [deploy/README.md](../../deploy/README.md) for Docker/systemd.

## Run

The server needs a TLS certificate. Generate a development one, then run
from this directory:

```bash
cd examples/production
openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 365 -nodes -subj /CN=localhost
ADMIN_TOKEN=change-me go run .
```

Without readable cert/key files the server exits immediately and prints
the openssl command above.

## Test (curl)
```bash
./test.sh   # HTTPS health/root + unauthenticated admin rejection
curl -k https://127.0.0.1:8443/healthz
```
