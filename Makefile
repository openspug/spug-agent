.PHONY: build test vet release clean

VERSION ?= dev
DIST := dist/downloads
LDFLAGS := -s -w -buildid= -X main.Version=$(VERSION)
ARTIFACTS := spug-agent-linux-amd64 spug-agent-linux-arm64 install.sh spug-agent.service

build:
	mkdir -p bin
	go build -trimpath -ldflags="-X main.Version=$(VERSION)" -o bin/spug-agent ./cmd/spug-agent

vet:
	go vet ./...

test: vet
	go test -race -count=1 ./...
	sh -n agent/packaging/install.sh

release:
	mkdir -p "$(DIST)"
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags="$(LDFLAGS)" -o "$(DIST)/spug-agent-linux-amd64" ./cmd/spug-agent
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags="$(LDFLAGS)" -o "$(DIST)/spug-agent-linux-arm64" ./cmd/spug-agent
	install -m 0755 agent/packaging/install.sh "$(DIST)/install.sh"
	install -m 0644 agent/packaging/spug-agent.service "$(DIST)/spug-agent.service"
	awk '/^\[Unit\]$$/{unit=1} /^UNIT$$/{exit} unit' "$(DIST)/install.sh" | cmp - "$(DIST)/spug-agent.service"
	cd "$(DIST)" && { \
		if command -v sha256sum >/dev/null 2>&1; then sum=sha256sum; else sum="shasum -a 256"; fi; \
		$$sum $(ARTIFACTS) > SHA256SUMS; \
	}

clean:
	rm -rf bin dist
