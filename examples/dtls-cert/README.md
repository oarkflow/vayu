# Certificate DTLS (CoAP)

Serves CoAP over DTLS 1.2 with a server certificate
(`TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`, P-256). Many peers are served
concurrently; unauthenticated datagrams cost the server no state.

```sh
go run ./examples/dtls-cert          # writes ./dtls-cert.pem (refuses to
                                     # overwrite an existing file; set
                                     # DTLS_CERT_FORCE=1 to replace it)
./examples/dtls-cert/test.sh         # checks it with OpenSSL (independent implementation)
```

Manual check:

```sh
openssl s_client -dtls1_2 -connect 127.0.0.1:5685 -CAfile dtls-cert.pem \
  -verify_hostname localhost -cipher ECDHE-ECDSA-AES128-GCM-SHA256
```

A successful handshake reports `DTLSv1.2`, `ECDHE-ECDSA-AES128-GCM-SHA256`
and `Verification: OK`. Client certificates (mutual DTLS) and DTLS 1.3 are
not implemented; there is no plaintext fallback.
