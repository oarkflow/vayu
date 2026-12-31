# Deploying the production example

`deploy/` packages `examples/production`: HTTPS (HTTP/1.1 + HTTP/2 over
TCP) and HTTP/3 (UDP) on one port, `/healthz`, and an authenticated
`/admin`. The app is configured entirely through the environment:

| Variable      | Default    | Meaning                                  |
|---------------|------------|------------------------------------------|
| `VAYU_ADDR`   | `:8443`    | listen address (TCP + UDP, same port)    |
| `TLS_CERT`    | `cert.pem` | TLS certificate file                     |
| `TLS_KEY`     | `key.pem`  | TLS private key file                     |
| `ADMIN_TOKEN` | *(unset)*  | bearer token required for `/admin`       |

The root module requires **Go 1.24+**; the Dockerfile builder image
(`golang:1.24-alpine`) matches `go.mod`.

## Certificates

The app refuses to start without readable TLS files and prints the
command to generate a development pair:

```bash
mkdir -p certs
openssl req -x509 -newkey rsa:2048 -keyout certs/key.pem -out certs/cert.pem \
  -days 365 -nodes -subj /CN=localhost
```

Use a real CA-issued certificate in production. Certificates are never
baked into the image; they are mounted at runtime.

## Docker

```bash
# from the repository root
docker build -f deploy/Dockerfile -t vayu-app .
docker run --rm -p 8443:8443 -p 8443:8443/udp \
  -v "$PWD/certs:/certs:ro" -e ADMIN_TOKEN=change-me vayu-app
curl -k https://127.0.0.1:8443/healthz
```

The image sets `VAYU_ADDR=:8443`, `TLS_CERT=/certs/cert.pem` and
`TLS_KEY=/certs/key.pem`, and exposes `8443/tcp` + `8443/udp`.

## systemd

```bash
go build -trimpath -ldflags="-s -w" -o app ./examples/production
sudo useradd --system --home /opt/vayu vayu   # if not present
sudo install -d -o vayu /opt/vayu
sudo install -o vayu app certs/cert.pem certs/key.pem /opt/vayu/
echo 'ADMIN_TOKEN=change-me' | sudo tee /opt/vayu/vayu.env >/dev/null
sudo cp deploy/vayu.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now vayu
curl -k https://127.0.0.1:8443/healthz
```

The unit sets the same `VAYU_ADDR`/`TLS_CERT`/`TLS_KEY` values and reads
secrets such as `ADMIN_TOKEN` from `/opt/vayu/vayu.env`.

## File config

`config.example.json` shows the equivalent settings for apps using
`vayu.LoadFileConfig` (address `:8443`, `tlsCert`/`tlsKey`,
`http3Addr`); environment variables override file values.
