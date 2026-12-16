# DTLS-PSK CoAP check

Start the server:

```sh
go run ./examples/dtls-check
```

Check the DTLS 1.2 PSK handshake from another terminal with OpenSSL:

```sh
openssl s_client -dtls1_2 -connect 127.0.0.1:5684 \
  -psk 30313233343536373839616263646566 \
  -psk_identity device-1 -cipher PSK-AES128-GCM-SHA256
```

The key is the hex encoding of `0123456789abcdef`. OpenSSL reports no peer
certificate because this example authenticates with a pre-shared key. A
successful handshake reports `DTLSv1.2` and `PSK-AES128-GCM-SHA256`.
