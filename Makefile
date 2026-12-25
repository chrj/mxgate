BINARY_NAME=google-workspace-relay

.PHONY: build test lint

build:
	@go build -o bin/$(BINARY_NAME) ./cmd/$(BINARY_NAME)

test:
	@go test -race ./...

lint:
	@golangci-lint run ./...

