.PHONY: build test vet release clean

build:
	mkdir -p bin
	go build -trimpath -o bin/spug-agent ./cmd/spug-agent

vet:
	go vet ./...

test: vet
	go test -race -count=1 ./...

release:
	mkdir -p dist/downloads
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/downloads/spug-agent-linux-amd64 ./cmd/spug-agent
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/downloads/spug-agent-linux-arm64 ./cmd/spug-agent
	install -m 0755 agent/packaging/install.sh dist/downloads/install.sh
	cd dist/downloads && { \
		if command -v sha256sum >/dev/null 2>&1; then sum=sha256sum; else sum="shasum -a 256"; fi; \
		$$sum spug-agent-linux-amd64 spug-agent-linux-arm64 install.sh > SHA256SUMS; \
	}

clean:
	rm -rf bin dist
