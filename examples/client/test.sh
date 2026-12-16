#!/usr/bin/env bash
# Deterministic local tests for client concurrency, balancing and SSRF guard.
set -euo pipefail
cd "$(dirname "$0")/../.."
go test ./examples/client -run '^TestExampleClientSmoke$' -count=1 -v
