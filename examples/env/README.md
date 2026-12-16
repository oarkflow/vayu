# Example: .env config + reload + rendering

```go
app := vayu.New(vayu.Config{EnvFile: ".env", EnvReload: true})
```

- Loads `.env` initially; `app.Env("GREETING")`, `EnvInt/Bool/Duration`
- `EnvReload: true` watches `.env` — on change the **entire
  application reloads**: env re-parsed, config + rendering
  (VAYU_VIEWS_DIR/VAYU_LAYOUT) re-applied, OnConfigReload hooks
  fired, listener gracefully restarted on same address
- Invalid `.env` on reload: previous config kept, app stays up
- Parser: export, quotes, escapes, inline comments, ${VAR} interpolation

## Run
```bash
cd examples/env && cp .env.example .env && go run .
# edit .env GREETING, watch it reload, curl again
```

## Test
```bash
./test.sh
```
