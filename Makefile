# Targets run with a local Go toolchain by default. Without Go installed, use
# the containerized variants, e.g. `make docker-test`.

BINARY  := pqproxy
PKG     := github.com/Dhiva-Labs/pq-tls-proxy
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X $(PKG)/internal/version.Version=$(VERSION)
GO      ?= go

GO_IMAGE := golang:1.25-bookworm
DOCKER_GO = docker run --rm -u $$(id -u):$$(id -g) -e HOME=/tmp -e GOCACHE=/src/.gocache \
	-v "$(CURDIR)":/src -w /src $(GO_IMAGE)

.PHONY: all build test race vet fmt fmt-check check clean docker-image \
	docker-build docker-test docker-check

all: check build

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/pqproxy

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w .

fmt-check:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

check: fmt-check vet race

clean:
	rm -rf bin dist .gocache

docker-image:
	docker build --build-arg VERSION=$(VERSION) -t $(BINARY):$(VERSION) .

docker-build:
	$(DOCKER_GO) sh -c 'CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/pqproxy'

docker-test:
	$(DOCKER_GO) go test -race ./...

docker-check:
	$(DOCKER_GO) sh -c 'test -z "$$(gofmt -l .)" && go vet ./... && go test -race ./...'
