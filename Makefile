.PHONY: test vet build bench examples clean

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

examples:
	go build -o bin/api ./examples/api
	go build -o bin/pages ./examples/pages
	go build -o bin/chat ./examples/chat
	go build -o bin/workflow ./examples/workflow
	go build -o bin/all-methods ./examples/all-methods
	go build -o bin/tcp-udp ./examples/tcp-udp

clean:
	rm -rf bin

lite:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" ./...
	@echo "lite build: stripped, trimpath, CGO off"
