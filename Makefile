# keenetic-mcp: developer and CI entry points.
# Every gate here is also a CI gate; keep them in sync.

GO ?= go

# Pinned analyzers. A scanner upgrade changes what fails the build, so it is a
# reviewed change like any other. `make analyzers` installs them into GOBIN.
GOLANGCI_LINT_VERSION ?= v2.16.0
NILAWAY_VERSION       ?= v0.0.0-20261221134431-6d41588f8da1
GOVULNCHECK_VERSION   ?= v1.11.0
DEADCODE_VERSION      ?= v0.54.0

# Build-tagged files (*_windows.go, *_linux.go, *_darwin.go, the BSD and other
# fallbacks) are only analyzed under a matching GOOS, so a single-GOOS run
# silently skips the other platforms' credential stores. Check every one.
LINT_GOOS ?= linux windows darwin freebsd

.PHONY: all analyzers govulncheck-tool build test fmt-check vet lint nilaway \
        deadcode vulncheck tidy-check t0 verify release

all: build vet lint test ## Default: build + static gates + tests

analyzers: govulncheck-tool ## Install every pinned analyzer into GOBIN
	$(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
	$(GO) install go.uber.org/nilaway/cmd/nilaway@$(NILAWAY_VERSION)
	$(GO) install golang.org/x/tools/cmd/deadcode@$(DEADCODE_VERSION)

govulncheck-tool: ## Install the pinned govulncheck alone (the vulnerability job needs nothing else)
	$(GO) install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)

build: ## CGO-free build of everything
	CGO_ENABLED=0 $(GO) build ./...

test: ## Unit tests
	CGO_ENABLED=0 $(GO) test ./...

fmt-check: ## gofmt must be clean
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vet: ## go vet across every build-tag GOOS
	@set -e; for os in $(LINT_GOOS); do \
		echo ">> vet GOOS=$$os"; \
		GOOS=$$os $(GO) vet ./...; \
	done

lint: ## golangci-lint (v2) across every build-tag GOOS
	@set -e; for os in $(LINT_GOOS); do \
		echo ">> lint GOOS=$$os"; \
		GOOS=$$os golangci-lint run ./...; \
	done

# nilaway follows nil values across function boundaries, which no golangci-lint
# linter does. It runs per GOOS for the same reason lint does.
NILAWAY_FLAGS ?= -include-pkgs=github.com/baranovskis/keenetic-mcp -test=false

nilaway: ## Interprocedural nil-dereference analysis across every build-tag GOOS
	@set -e; for os in $(LINT_GOOS); do \
		echo ">> nilaway GOOS=$$os"; \
		GOOS=$$os nilaway $(NILAWAY_FLAGS) ./...; \
	done

deadcode: ## Fail on code no command or test reaches, on every build-tag GOOS (exceptions: tools/deadcode/allow.txt)
	LINT_GOOS="$(LINT_GOOS)" sh tools/deadcode/check.sh

vulncheck: ## Fail on any known vulnerability reachable from our code, on every build-tag GOOS
	@set -e; for os in $(LINT_GOOS); do \
		echo ">> govulncheck GOOS=$$os"; \
		GOOS=$$os govulncheck ./...; \
	done

tidy-check: ## go.mod and go.sum are tidy
	$(GO) mod tidy -diff

# T0 is the fast lane: a formatting, lint or unit-test slip fails here.
# Keeping it a make target keeps CI and local runs identical.
t0: fmt-check tidy-check vet lint nilaway deadcode test ## Fast lane: fmt, tidy, vet, lint, nilaway, dead code, tests

verify: t0 vulncheck ## Everything CI enforces

release: ## Release archives and SHA256SUMS into dist/, as the release workflow builds them (VERSION=v1.2.3)
	@test -n "$(VERSION)" || { echo "usage: make release VERSION=v1.2.3"; exit 2; }
	sh tools/release/build.sh "$(VERSION)"
