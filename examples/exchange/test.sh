#!/bin/sh
set -e
curl -s -X POST localhost:8080/sensors/temp -d '21.5'; echo
curl -s -X POST localhost:8080/upload --data-binary @main.go; echo
curl -s localhost:8080/retained; echo
