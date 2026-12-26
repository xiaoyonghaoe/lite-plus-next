.PHONY: test build build-panel build-agent build-ctl web-gen web-check cf-check verify clean

export CGO_ENABLED := 0
export GOPROXY := https://goproxy.cn,direct
AGENT_TAGS := with_utls,with_quic,with_gvisor
AGENT_LDFLAGS := -s -w -X github.com/sagernet/sing-box/constant.Version=1.14.3
APP_VERSION ?= $(shell git describe --tags --abbrev=0 2>/dev/null || echo 3.0.0)
APP_COMMIT ?= $(shell git rev-parse --short=7 HEAD 2>/dev/null || echo "")
PANEL_LDFLAGS := -s -w -X github.com/lite-plus/lite-plus-next/panel/internal/api.Version=$(APP_VERSION) -X github.com/lite-plus/lite-plus-next/panel/internal/api.Commit=$(APP_COMMIT)

test:
	CGO_ENABLED=0 go test -tags $(AGENT_TAGS) -v ./...

build:
	CGO_ENABLED=0 go build -tags $(AGENT_TAGS) ./...

build-bins:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="$(PANEL_LDFLAGS)" -o bin/lite-panel ./panel/cmd/lite-panel
	CGO_ENABLED=0 go build -trimpath -tags $(AGENT_TAGS) -ldflags="$(AGENT_LDFLAGS)" -o bin/lite-agent ./agent/cmd/lite-agent
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/lite-ctl ./cmd/lite-ctl

web-gen:
	cd web && npm run gen:api

web-check:
	cd web && npm run gen:api && npm run typecheck && npm run lint && npm run build

cf-check:
	cd cf-worker && npm run typecheck && npm test

verify: test build web-check cf-check

clean:
	rm -rf bin web/dist
