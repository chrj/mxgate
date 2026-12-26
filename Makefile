BINARY_NAME=mxgate

.PHONY: build test lint

build:
	@go build -o bin/$(BINARY_NAME) ./cmd/$(BINARY_NAME)

test:
	@go test -race ./...

lint:
	@golangci-lint run ./...

