GO ?= go
.PHONY: build test race vet check

build:
	mkdir -p bin
	CGO_ENABLED=1 $(GO) build -mod=readonly -trimpath -o ./bin/ ./cmd/hyperion-ims ./cmd/hyperion-ims-probe

vet:
	$(GO) vet -mod=readonly ./...

test:
	$(GO) test -mod=readonly -timeout 15m ./...

race:
	$(GO) test -mod=readonly -race -timeout 20m ./...

check: vet test build
	node --test internal/web/numbers.test.js
