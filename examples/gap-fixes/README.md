# Example: gap-fixes

Tour of the v7.2.0 additions (see `docs/FH_GAP_FIXES.md`):

- optional params (`/files/:name?`) and constraints (`<uint>`, `<alphanum>`,
  `<float>`, strict `<uuid>`, `<regex:...>`)
- `NotFoundHandler` / `MethodNotAllowedHandler` run inside global middleware
- `AllowedHosts` (with `*.example.test` wildcard) and `SecureByDefault`
- `HandlerTimeout` (504), `MaxHeaderCount`, `RequestHeadHandler`
- `Ctx.TLSState()` / `Ctx.ClientCertificates()` (nil/empty over plain HTTP)
- `mw.BasicAuth` with PBKDF2-hashed credentials plus `mw.PerIPRateLimit`

## Run
```bash
cd examples/gap-fixes
go run .
```

## Test (curl)
```bash
./test.sh
```
The `/secure` group allows 5 requests per minute per IP; the script uses 2.
