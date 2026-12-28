BINARY  := hlko-server
PKG     := ./cmd/hlko-server
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: all deps build test vet fmt dist install clean

all: fmt vet test build

# Adds the two dependencies that are not pinned in go.mod and writes go.sum.
deps:
	go get modernc.org/sqlite@latest github.com/skip2/go-qrcode@latest
	go mod tidy

# One static binary: bin/hlko-server
build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) $(PKG)

test:
	go test -race -count=1 ./...

vet:
	go vet ./...

fmt:
	gofmt -s -w .

# Static binaries for Linux servers.
dist:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-amd64 $(PKG)
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-arm64 $(PKG)

# Build, then install as a service that starts at boot.
install: build
	sudo ./bin/$(BINARY) --install

clean:
	rm -rf bin dist
