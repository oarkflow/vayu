# Kavach example — cap + seal + ledger end-to-end

```bash
go run ./examples/kavach        # 127.0.0.1:8091
./examples/kavach/test.sh       # mint -> pay -> replay denied -> ledger head
```

What it shows:

- `POST /mint` — demo-only cap minting (`invoice:pay`, tenant 42,
  invoice/991, max_amount 50000, max_uses 1, 60s). Real apps mint after
  authentication via `ExchangeIdentity`, never from an open endpoint.
- `POST /invoices/:id/pay` — guarded by `vayu.Require(CapSpec{...})`;
  no cap = 401, replayed cap = denied (max_uses spent).
- The invoice amount is stored **sealed** per tenant+subject
  (`SealFieldForSubject`, AES-256-GCM, AAD-bound) and opened in-handler.
- The handler attenuates the cap offline (narrower expiry/amount) for a
  downstream call; widening is unrepresentable.
- Cap mint/deny and the payment land in a signed Merkle transparency
  ledger; `GET /ledger/head` returns the signed tree head size/root.

Keys here are ephemeral demo keys; the in-memory keyring warns loudly.
Production: KMS/HSM keyring, Ed25519 cap issuer, persistent ledger path
with witnesses, TLS 1.3 security profile. See docs/STATUS.md for what
is implemented vs interface-only vs blocked on hardware/interop.
