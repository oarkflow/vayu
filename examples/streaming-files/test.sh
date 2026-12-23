#!/bin/bash
set -e
head -c 1048576 /dev/urandom > /tmp/big.bin
curl -s -F file=@/tmp/big.bin http://127.0.0.1:3000/upload
echo
curl -s http://127.0.0.1:3000/download -o /tmp/dl.bin
cmp /tmp/big.bin /tmp/dl.bin && echo "download identical"
curl -s http://127.0.0.1:3000/stream -o /tmp/st.bin
cmp /tmp/big.bin /tmp/st.bin && echo "stream identical"

# Range requests, validators and HEAD on the download route.
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
[ "$(code -H 'Range: bytes=0-99' http://127.0.0.1:3000/download)" = 206 ] && echo "PASS range -> 206"
curl -s -H 'Range: bytes=100-199' http://127.0.0.1:3000/download -o /tmp/part.bin
cmp <(dd if=/tmp/big.bin bs=1 skip=100 count=100 2>/dev/null) /tmp/part.bin && echo "PASS range bytes identical"
[ "$(code -H 'Range: bytes=99999999-' http://127.0.0.1:3000/download)" = 416 ] && echo "PASS unsatisfiable -> 416"
ETAG=$(curl -sI http://127.0.0.1:3000/download | tr -d '\r' | awk -F': ' 'tolower($1)=="etag"{print $2}')
[ "$(code -H "If-None-Match: $ETAG" http://127.0.0.1:3000/download)" = 304 ] && echo "PASS If-None-Match -> 304"
[ "$(curl -sI http://127.0.0.1:3000/download | tr -d '\r' | awk -F': ' 'tolower($1)=="content-length"{print $2}')" = 1048576 ] && echo "PASS HEAD content-length"
