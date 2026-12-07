BIN     := bin/lurelab
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test lint demo serve docker clean

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/lurelab

test:
	go test -race ./...

lint:
	golangci-lint run ./...

demo: build
	$(BIN) serve -demo -log testdata/sessions.jsonl

serve: build
	$(BIN) serve -demo

docker:
	docker build --build-arg VERSION=$(VERSION) -t lurelab:$(VERSION) .

clean:
	rm -rf bin dist
