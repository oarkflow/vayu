#!/bin/bash
set -e
head -c 1048576 /dev/urandom > /tmp/big.bin
curl -s -F file=@/tmp/big.bin http://127.0.0.1:3000/upload
echo
curl -s http://127.0.0.1:3000/download -o /tmp/dl.bin
cmp /tmp/big.bin /tmp/dl.bin && echo "download identical"
curl -s http://127.0.0.1:3000/stream -o /tmp/st.bin
cmp /tmp/big.bin /tmp/st.bin && echo "stream identical"
