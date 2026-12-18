# Security, WASM & Browser Client Example

Demonstrates end-to-end request/response security using the **same WebAssembly policy module** in both the browser (`WebAssembly.instantiateStreaming`) and the Vayu server (`vayu.WasmSecurity`), alongside typed generic handlers, flat structured logging, and production hardening.

## Features Demonstrated
- **Browser + Server WASM Security**:
  - Browser loads `/security.wasm` and runs `inspect_request` before `fetch` and `inspect_response` after `fetch`.
  - Server runs `vayu.WasmSecurity` in a fuel-budgeted, memory-capped sandbox with `BuiltinWAF` (path traversal, null-byte, CRLF header injection) and strict `SecurityHeaders` (`CSP`, `X-Content-Type-Options`, `X-Frame-Options`).
- **Typed Generic Handlers**: `vayu.HandlePost` with zero-boxing `vayu/json` (`UnmarshalTyped` / `MarshalAppendTyped`) and automatic `Validatable` (`422`) validation.
- **Flat Structured Logging & Error Framework**: `NewStructuredLoggerWithConfig` + `RequestLogger` (flat JSON, RFC3339 UTC, W3C `traceparent` correlation) and `EnvProduction` `ErrorOptions` with secret redaction and RFC 9457 `application/problem+json`.
- **Production Middlewares & Resource Guard**: `MaxInFlight`, `MaxGoroutines`, `MaxHeapBytes`, `Timeout`, `LoadShed`, `IPReputation`, `EarlyData`, `Decompress`, `WebhookVerify`, `ReplayGuard`, `MountPprof`.

## Run

```bash
go run ./examples/security-wasm
```

Open **http://localhost:8080** in your browser to use the interactive WASM Security Console.

## Endpoints & Manual Verification

```bash
# 1. Valid typed order (200 OK)
curl -i -X POST http://localhost:8080/orders \
  -H 'Content-Type: application/json' \
  -d '{"item":"keyboard","amount":149.5}'

# 2. Invalid order -> automatic Validatable 422 (RFC 9457 problem+json)
curl -i -X POST http://localhost:8080/orders \
  -H 'Accept: application/problem+json' \
  -H 'Content-Type: application/json' \
  -d '{"item":"","amount":-5}'

# 3. DELETE blocked by server WASM inspect_request (403 Forbidden)
curl -i -X DELETE http://localhost:8080/orders/1

# 4. Response leak blocked by server WASM inspect_response (403 Forbidden)
curl -i http://localhost:8080/leak

# 5. Path traversal blocked by BuiltinWAF (403 Forbidden)
curl -i --path-as-is http://localhost:8080/files/../etc/passwd

# 6. Health & pprof
curl -i http://localhost:8080/healthz
curl -i http://localhost:8080/debug/pprof/
```

## Test

```bash
go test -v -race ./examples/security-wasm/...
```
