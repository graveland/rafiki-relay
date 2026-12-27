.PHONY: check test lint
check: lint test

lint:
	golangci-lint run ./...

test:
	go test -race ./...
