#!/bin/bash
set -euo pipefail
workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT
head -c 1048576 /dev/urandom > "$workdir/big.bin"
curl -s -F file=@"$workdir/big.bin" http://127.0.0.1:3000/upload
echo
curl -s http://127.0.0.1:3000/download -o "$workdir/dl.bin"
cmp "$workdir/big.bin" "$workdir/dl.bin" && echo "download identical"
curl -s http://127.0.0.1:3000/stream -o "$workdir/st.bin"
cmp "$workdir/big.bin" "$workdir/st.bin" && echo "stream identical"

# Range requests, validators and HEAD on the download route.
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
[ "$(code -H 'Range: bytes=0-99' http://127.0.0.1:3000/download)" = 206 ] && echo "PASS range -> 206"
curl -s -H 'Range: bytes=100-199' http://127.0.0.1:3000/download -o "$workdir/part.bin"
cmp <(dd if="$workdir/big.bin" bs=1 skip=100 count=100 2>/dev/null) "$workdir/part.bin" && echo "PASS range bytes identical"
[ "$(code -H 'Range: bytes=99999999-' http://127.0.0.1:3000/download)" = 416 ] && echo "PASS unsatisfiable -> 416"
ETAG=$(curl -sI http://127.0.0.1:3000/download | tr -d '\r' | awk -F': ' 'tolower($1)=="etag"{print $2}')
[ "$(code -H "If-None-Match: $ETAG" http://127.0.0.1:3000/download)" = 304 ] && echo "PASS If-None-Match -> 304"
[ "$(curl -sI http://127.0.0.1:3000/download | tr -d '\r' | awk -F': ' 'tolower($1)=="content-length"{print $2}')" = 1048576 ] && echo "PASS HEAD content-length"
