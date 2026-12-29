.PHONY: build test vet release clean

VERSION ?= dev
DIST := dist/downloads
LDFLAGS := -s -w -buildid= -X main.Version=$(VERSION)
ARTIFACTS := spug-agent-linux-amd64 spug-agent-linux-arm64 spug-agent-helper-linux-amd64 spug-agent-helper-linux-arm64 install.sh spug-agent.service spug-agent-helper.service spug-agent-helper.socket

build:
	mkdir -p bin
	go build -trimpath -ldflags="-X main.Version=$(VERSION)" -o bin/spug-agent ./cmd/spug-agent
	go build -trimpath -o bin/spug-agent-helper ./cmd/spug-agent-helper

vet:
	go vet ./...

test: vet
	go test -race -count=1 ./...
	sh -n agent/packaging/install.sh

release:
	mkdir -p "$(DIST)"
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags="$(LDFLAGS)" -o "$(DIST)/spug-agent-linux-amd64" ./cmd/spug-agent
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags="$(LDFLAGS)" -o "$(DIST)/spug-agent-linux-arm64" ./cmd/spug-agent
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o "$(DIST)/spug-agent-helper-linux-amd64" ./cmd/spug-agent-helper
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o "$(DIST)/spug-agent-helper-linux-arm64" ./cmd/spug-agent-helper
	install -m 0755 agent/packaging/install.sh "$(DIST)/install.sh"
	install -m 0644 agent/packaging/spug-agent.service "$(DIST)/spug-agent.service"
	install -m 0644 agent/packaging/spug-agent-helper.service "$(DIST)/spug-agent-helper.service"
	install -m 0644 agent/packaging/spug-agent-helper.socket "$(DIST)/spug-agent-helper.socket"
	for u in spug-agent-helper.socket spug-agent-helper.service spug-agent.service; do \
		awk -v t="$$u" 'index($$0, t) && /<<.UNIT.$$/{u=1; next} u && /^UNIT$$/{exit} u' "$(DIST)/install.sh" | cmp - "$(DIST)/$$u"; \
	done
	cd "$(DIST)" && { \
		if command -v sha256sum >/dev/null 2>&1; then sum=sha256sum; else sum="shasum -a 256"; fi; \
		$$sum $(ARTIFACTS) > SHA256SUMS; \
	}

clean:
	rm -rf bin dist
