VERSION ?= 0.0.0-dev
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS := -s -w -X servernest.io/agent/internal/version.Version=$(VERSION) -X servernest.io/agent/internal/version.Commit=$(COMMIT)

.PHONY: build test lint
build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/servernest-agent ./cmd/servernest-agent
# Random test order. A failure prints "-test.shuffle N"; rerun with -shuffle=N (docs/testing.md).
test:
	go test -race -shuffle=on ./...
lint:
	test -z "$$(gofmt -l .)" && go vet ./...
