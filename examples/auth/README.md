# Example: auth (session + cookie, hardened flag)

Proper authentication: register, login (lockout, CSRF, session
regeneration), remember-me encrypted cookie, protected page + API,
logout. Entire app secured with one flag:

```go
app := vayu.New(vayu.Config{
    Hardened: true, AuthSecret: "...",
})
```

Hardened = security headers, bot guard, per-IP rate limit, signed
HttpOnly session cookies, CSRF, **default-deny auth on every
endpoint** (session OR API key OR JWT), audit logging.

## Run
```bash
cd examples/auth && go run .
```

## Test (curl, cookie jar + CSRF)
```bash
./test.sh
```
