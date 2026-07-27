# Querycop (Community) developer Makefile.
#
# `make test` runs the host go test toolchain (fastest on Linux/macOS, but on
# Windows hosts with Defender Application Control / Smart App Control enabled,
# some packages cannot launch their generated *.test.exe and will fail with
# "An Application Control policy has blocked this file".
#
# `make test-docker` runs the same suite inside a golang:1.25.12 Linux container
# so it is unaffected by Windows endpoint security. This is what CI runs and
# what we recommend for Windows contributors.

GO_IMAGE       ?= golang:1.25.12
# ./... would pull in stray Go files vendored under unrelated tooling; scope to
# the actual source surface (cmd + pkg) everywhere for consistency with CI.
TEST_PACKAGES  ?= ./cmd/... ./pkg/...
TEST_TIMEOUT   ?= 120s
TEST_SKIP      ?= TestE2E_|TestTracker_StripeMock
GO_TEST_FLAGS  ?= -timeout $(TEST_TIMEOUT) -skip '$(TEST_SKIP)'

# Resolve the host path in a way Docker for Windows accepts even when invoked
# from MSYS / Git Bash. On non-Windows hosts `pwd` works as-is.
ifeq ($(OS),Windows_NT)
	HOST_PATH := $(shell cygpath -w "$(CURDIR)")
	# Avoid MSYS auto-converting Unix-style flags inside docker run.
	DOCKER_ENV := MSYS_NO_PATHCONV=1
else
	HOST_PATH := $(CURDIR)
	DOCKER_ENV :=
endif

.PHONY: help test test-docker test-race vet build lint fmt clean

help: ## このヘルプを表示
	@grep -E '^[a-zA-Z_-]+:.*?##' $(MAKEFILE_LIST) | awk -F':.*?## ' '{printf "  %-15s %s\n", $$1, $$2}'

test: ## ホストの Go ツールチェインで go test を実行 (Linux/macOS 推奨)
	go test $(GO_TEST_FLAGS) $(TEST_PACKAGES)

test-docker: ## Linux コンテナ内で go test を実行 (Windows AppControl 回避)
	$(DOCKER_ENV) docker run --rm \
		-v "$(HOST_PATH):/src" \
		-w /src \
		-e CGO_ENABLED=0 \
		$(GO_IMAGE) \
		go test $(GO_TEST_FLAGS) $(TEST_PACKAGES)

test-race: ## レース検出付きでテスト (CGO 必要、ホスト推奨)
	go test -race $(GO_TEST_FLAGS) ./pkg/proxy/... ./pkg/breakglass/... ./pkg/jit/... ./pkg/cluster/...

vet: ## go vet
	go vet ./cmd/... ./pkg/...

build: ## バイナリ 2 種をビルド (host)
	go build -o querycop ./cmd/querycop
	go build -o querycop-cli ./cmd/querycop-cli

lint: ## golangci-lint (要 install)
	golangci-lint run --timeout=5m $(TEST_PACKAGES)

fmt: ## gofmt -s -w .
	gofmt -s -w .

clean: ## バイナリ削除
	rm -f querycop querycop-cli gatekeeper gatekeeper-cli
