.PHONY: test build build-panel build-agent build-ctl web-gen web-check cf-check verify clean

export CGO_ENABLED := 0
export GOPROXY := https://goproxy.cn,direct

test:
	CGO_ENABLED=0 go test -v ./...

build:
	CGO_ENABLED=0 go build ./...

build-bins:
	mkdir -p bin
	CGO_ENABLED=0 go build -o bin/lite-panel ./panel/cmd/lite-panel
	CGO_ENABLED=0 go build -o bin/lite-agent ./agent/cmd/lite-agent
	CGO_ENABLED=0 go build -o bin/lite-ctl ./cmd/lite-ctl

web-gen:
	cd web && npm run gen:api

web-check:
	cd web && npm run gen:api && npm run typecheck && npm run lint && npm run build

cf-check:
	cd cf-worker && npm run typecheck && npm test

verify: test build web-check cf-check

clean:
	rm -rf bin web/dist
