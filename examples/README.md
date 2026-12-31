# Examples

There are 28 examples; every one has a `README.md` (run instructions) and
a `test.sh` (smoke checks). Most examples are part of the root module and
run from the repository root, e.g. `go run ./examples/api`, requiring
**Go 1.27+**.

Three examples are **nested Go modules** with third-party `oarkflow/*`
dependencies. They must be run from their own directory
(`cd examples/<name> && go run .`) and need a newer Go, set by their
dependencies:

| Nested example | Minimum Go | Why |
|---|---|---|
| `all-features` | 1.26.2 | `oarkflow/authz` |
| `enterprise` | 1.26.3 | `oarkflow/template` |
| `automation` | 1.27.4 | `oarkflow/broker` |

(`mw/authz` likewise needs Go 1.26.2+, and the `bench/` module
needs Go 1.27.4+ because of `oarkflow/fh`. Everything else — the root
module, CLI and the other 21 examples — builds with Go 1.27+.)

## Smoke tests

Each `test.sh` checks a running example server. Start the example in one
terminal using the `go run` command in that example's README, then run its
`./test.sh` from another terminal. Scripts use the example's actual default
port. Each script pins the address used by its matching example, so an exported
`BASE` variable cannot accidentally point it at a different server.
(The `cluster` example is a short program rather than a server, so its
`test.sh` runs it directly and asserts on its output.)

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
| `cluster` | exits on its own | lease acquisition, outbox processing and preferred-owner resolution, asserted from program output |
| `dtls-cert` | `udp://127.0.0.1:5685` | CoAP over DTLS 1.2 with a certificate; `test.sh` verifies with OpenSSL |
| `dtls-check` | `udp://127.0.0.1:5684` | CoAP over DTLS 1.2 with a pre-shared key; `test.sh` verifies the PSK handshake with OpenSSL |
| `enterprise` | `http://127.0.0.1:8080` | health, metrics, OpenAPI and unauthenticated admin/internal rejection |
| `env` | `http://127.0.0.1:3000` | configured greeting, rendered template and config endpoint; env file reload is manual |
| `exchange` | `http://127.0.0.1:8080` | one handler over HTTP/MQTT/CoAP: ingest echo, streaming upload byte count, retained route |
| `kavach` | `http://127.0.0.1:8091` | cap mint/pay/replay-denied, sealed amount, ledger head |
| `hardened` | `http://127.0.0.1:8090` | root route reports lean vs `-hardened` profile |
| `http3` | `https://127.0.0.1:8443` | HTTP/3 GET and QUERY; requires generated `cert.pem`/`key.pem` and curl built with HTTP/3 support |
| `pages` | `http://127.0.0.1:8081` | rendered page and successful/invalid subscription submissions |
| `plugin` | `http://127.0.0.1:8080` | host route and plugin-installed route; response hook output appears in the server terminal |
| `production` | `https://127.0.0.1:8443` | HTTPS health/root and unauthenticated admin rejection; valid admin check runs when `ADMIN_TOKEN` is set |
| `protocols` | `http://127.0.0.1:8086` | stream echo and DoH wire response; MQTT/CoAP client commands printed for manual checks |
| `security-wasm` | `http://127.0.0.1:8080` | health plus typed `/orders` success and 422 validation paths |
| `streaming-files` | `http://127.0.0.1:3000` | 1 MiB upload/download/stream byte-identical, Range/ETag/HEAD validators |
| `tcp-udp` | `http://127.0.0.1:8085` | HTTP plus TCP greeting/echo and UDP echo; requires Python 3 |
| `webtransport` | `https://127.0.0.1:4433/wt` | HTTP/3 endpoint reachability; needs `cert.pem`/`key.pem` and HTTP/3 curl; browser client in `main.go` |
| `workflow` | `http://127.0.0.1:8083` | authorization rejection, successful DAG response, both JSON workflow branches and execution list |

`http3`, `production` and `webtransport` need a development TLS
certificate before starting the server; the exact `openssl` command is in
each example's README. WebSocket/SSE, TCP/UDP and env reload need
protocol-specific clients or manual interaction; the scripts cover the
automated behavior listed above.
