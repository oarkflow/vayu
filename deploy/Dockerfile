# Vayu app image (multi-stage, static binary, scratch runtime)
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /app ./examples/production

FROM scratch
COPY --from=build /app /app
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
EXPOSE 8080 8443/udp
ENV VAYU_ADDR=:8080
ENTRYPOINT ["/app"]
