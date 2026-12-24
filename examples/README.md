# Example smoke tests

Each `test.sh` checks a running example server. Start the example in one
terminal using the `go run` command in that example's README, then run its
`./test.sh` from another terminal. Scripts use the example's actual default
port. Each script pins the address used by its matching example, so an exported
`BASE` variable cannot accidentally point it at a different server.

The shared `testlib.sh` helper fails on connection errors, unexpected HTTP
status codes, or missing response text. A successful script prints one `PASS`
per assertion and exits zero; the first failed assertion prints the actual
status/body and exits nonzero. These are smoke checks, not exhaustive tests.

| Example | Default address | Checks |
|---|---|---|
| `all-features` | `http://127.0.0.1:3000` | typed JSON route, auth rejection, error response, vector search, GraphQL, manifest, MCP, metrics, health, SDK and SBOM |
| `all-methods` | `http://127.0.0.1:8084` | GET, POST, PUT, PATCH, DELETE, QUERY, EXCHANGE, custom method and method catalog; CONNECT is a separate tunnel check |
| `api` | `http://127.0.0.1:8080` | health, typed route parameter, 404, create route, QUERY, EXCHANGE and OpenAPI |
| `auth` | `http://127.0.0.1:3000` | CSRF-backed registration, authenticated session, profile access, logout and access revocation |
| `automation` | `http://127.0.0.1:8086` | queue publish response, editor and execution list; consumer output appears in the server terminal |
| `chat` | `http://127.0.0.1:8082` | page, SSE tick and WebSocket handshake/welcome/echo; requires Python 3 |
| `client` | in-process | outbound `DoAll`, balancing and SSRF rejection against local test servers; no public network required |
| `env` | `http://127.0.0.1:3000` | configured greeting, rendered template and config endpoint; env file reload is manual |
| `dtls-cert` | `udp://127.0.0.1:5685` | CoAP over DTLS 1.2 with a certificate; `test.sh` verifies with OpenSSL |
| `webtransport` | `https://127.0.0.1:4433/wt` | WebTransport echo (streams + datagrams); needs `cert.pem`/`key.pem`; browser client in `main.go` |
| `gap-fixes` | `http://127.0.0.1:8087` | optional params, route constraints, custom 404/405 inside middleware, host allowlist, secure headers, handler timeout, hashed basic auth |
| `hardened` | `http://127.0.0.1:8090` | lean vs `-hardened` profile, per-limit overrides, opt-in `-metrics` |
| `http3` | `https://127.0.0.1:8443` | HTTP/3 GET and QUERY; requires generated `cert.pem`/`key.pem` and curl built with HTTP/3 support |
| `pages` | `http://127.0.0.1:8081` | rendered page and successful/invalid subscription submissions |
| `plugin` | `http://127.0.0.1:8080` | host route and plugin-installed route; response hook output appears in the server terminal |
| `production` | `https://127.0.0.1:8443` | HTTPS health/root and unauthenticated admin rejection; valid admin check runs when `ADMIN_TOKEN` is set |
| `signed-sessions` | `http://127.0.0.1:8088` | signature accept, replay, tamper and stale rejection (Go client mode); session absolute TTL |
| `tcp-udp` | `http://127.0.0.1:8085` | HTTP plus TCP greeting/echo and UDP echo; requires Python 3 |
| `webhooks` | `http://127.0.0.1:8089` | signed inbound webhooks (reject, accept, duplicate), subscription validation, outbound retry and dead-letter; run with `-allow-private` |
| `workflow` | `http://127.0.0.1:8083` | authorization rejection, successful DAG response, both JSON workflow branches and execution list |

`http3` and `production` need the development TLS certificate described in
their READMEs before starting the server. WebSocket/SSE, TCP/UDP and env reload
need protocol-specific clients or manual interaction; the scripts cover the
automated behavior listed above.
