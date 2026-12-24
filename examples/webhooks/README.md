# Example: webhooks

A webhook **server** (receiver) and **client** (sender) in one app.

**Receiver** `POST /hooks/inbound`
- 1 MiB body cap, per-IP rate limit
- HMAC `sha256=` over `<timestamp>.<body>`, 5 minute window, constant-time compare
- idempotent on `X-Webhook-ID` (duplicates get `200 duplicate`); IDs are only
  recorded after the signature verifies
- fast `202` ack, background processing; a full queue answers `503` so the
  sender retries

**Sender** `POST /api/subscriptions`, `POST /api/events`, `GET /api/deliveries`
- subscriber URLs validated: https only and no private/loopback/link-local
  addresses (SSRF guard); secrets must be 16+ chars
- `vayu.WebhookDispatcher`: signed, retried with exponential backoff on
  5xx/429/network errors, dead-lettered on other 4xx or exhausted retries,
  queue drained on graceful shutdown

## Run
```bash
cd examples/webhooks
go run . -allow-private     # demo: lets the app deliver to itself on loopback
```
Without `-allow-private` (the production default) loopback/private targets
are rejected with 422.

## Test
```bash
./test.sh
```

## Before real production use
- The idempotency set, subscription list and delivery log are in memory.
  Back them with a shared store (Redis/SQL) for multiple instances or restarts.
- Queued deliveries are lost on a crash; persist events (outbox) if that matters.
- The dispatcher dials the URL directly, so the validation here checks the
  hostname at registration time only. Re-resolve at delivery (or use an egress
  proxy) to stop DNS rebinding.
- `mw/webhook` signs the body only and is not compatible with the dispatcher's
  `timestamp.body` scheme; this example verifies with `vayu.VerifyWebhookPayload`.
- Load the secret from env/secret storage, not the `-secret` default.
