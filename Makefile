.PHONY: test vet build bench examples examples-nested clean lite

test:
	go test ./...

vet:
	go vet ./...

build:
	go build ./...

bench:
	go test -run=NONE -bench=. -benchmem .
bench-compare:
	cd bench && ./run.sh

# All 21 root-module examples (Go 1.24+). The three nested-module
# examples have their own go.mod and higher Go minimums; see
# examples/README.md and the examples-nested target below.
ROOT_EXAMPLES := all-methods api auth chat client cluster dtls-cert dtls-check env exchange gap-fixes hardened http3 kavach pages plugin production protocols security-wasm signed-sessions streaming-files tcp-udp webhooks webtransport workflow

examples:
	@mkdir -p bin
	@for ex in $(ROOT_EXAMPLES); do \
		echo "build bin/$$ex"; \
		go build -o bin/$$ex ./examples/$$ex || exit 1; \
	done

# Nested-module examples: all-features (Go 1.26.2+), enterprise
# (Go 1.26.3+), automation (Go 1.27.4+).
examples-nested:
	@mkdir -p bin
	@for ex in all-features enterprise automation; do \
		echo "build bin/$$ex (nested module)"; \
		(cd examples/$$ex && go build -o ../../bin/$$ex .) || exit 1; \
	done

clean:
	rm -rf bin

lite:
	CGO_ENABLED=0 go build -tags vayu_lite -trimpath -ldflags="-s -w" ./...
	@echo "lite build: -tags vayu_lite, stripped, trimpath, CGO off"
