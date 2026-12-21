SHELL := /bin/sh
BIN := dist/security-diff
GO ?= go

.PHONY: build mac demo test check vscode idea
build:
	mkdir -p dist
	CGO_ENABLED=0 $(GO) build -buildvcs=false -trimpath -ldflags='-s -w' -o $(BIN) ./cmd/security-diff
mac: build
	integrations/macos/build.sh dist
	integrations/macos/bundle.sh dist
demo: build
	mkdir -p prototype
	$(BIN) demo --report prototype/security-diff.html
test: build
	$(GO) test ./...
	$(GO) vet ./...
	python3 scripts/test-e2e.py
	python3 scripts/test-install.py
check: test demo
	python3 scripts/test-docs.py
	$(GO) test -race ./...
	node --test integrations/vscode/test/*.test.js
	node integrations/vscode/test/native.cjs $(BIN)
vscode: build
	python3 integrations/vscode/scripts/package.py
idea: build
	python3 integrations/idea/scripts/package.py --sdk "$(IDEA_SDK)" --smoke
