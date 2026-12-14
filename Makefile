export GOCACHE ?= /tmp/riskctl-gocache

.PHONY: all build app test vet clean

all: build

build:
	go build -o bin/riskctl ./cmd/riskctl

app:
	./scripts/build-app.sh

test:
	go test -race -v ./...

vet:
	go vet ./...

clean:
	rm -rf bin/ dist/
