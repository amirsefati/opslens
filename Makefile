.PHONY: test build linux clean

test:
	go test ./...

build:
	mkdir -p bin
	go build -trimpath -o bin/opslens-server ./cmd/opslens-server
	go build -trimpath -o bin/opslens-agent ./cmd/opslens-agent
	go build -trimpath -o bin/opslensctl ./cmd/opslensctl

linux:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/opslens-server-linux-amd64 ./cmd/opslens-server
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/opslens-agent-linux-amd64 ./cmd/opslens-agent
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/opslensctl-linux-amd64 ./cmd/opslensctl

clean:
	rm -rf bin

