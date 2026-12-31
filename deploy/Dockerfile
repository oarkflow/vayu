# Vayu app image (multi-stage, static binary, scratch runtime).
# Build from the repository root:  docker build -f deploy/Dockerfile -t vayu-app .
# The root module requires Go 1.24+ (see go.mod), matching the builder image.
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /app ./examples/production

FROM scratch
COPY --from=build /app /app
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
# HTTPS (TCP) and HTTP/3 (UDP) share one port; the app reads its listen
# address and TLS files from the environment. Certificates are NOT baked
# into the image: mount them read-only at /certs, e.g.
#   docker run -p 8443:8443 -p 8443:8443/udp \
#     -v "$PWD/certs:/certs:ro" -e ADMIN_TOKEN=... vayu-app
# where certs/ contains cert.pem and key.pem (see deploy/README.md).
EXPOSE 8443/tcp 8443/udp
ENV VAYU_ADDR=:8443 TLS_CERT=/certs/cert.pem TLS_KEY=/certs/key.pem HOME=/nonexistent
# Never run as root: numeric nobody uid/gid (scratch has no /etc/passwd).
# Port 8443 is unprivileged, so no capabilities are needed; run with
# --read-only --cap-drop=ALL --security-opt=no-new-privileges.
USER 65534:65534
ENTRYPOINT ["/app"]
