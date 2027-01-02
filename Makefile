# Developer and release helpers for Hysteria-R.
#
# Common targets:
#   make check           cargo fmt --check, clippy and release tests (matches CI)
#   make build           build the release binary
#   make package         package the host binary into target/dist/
#   make release-local   package, checksum and verify the host archive
#   make package-musl    build a static musl binary (Linux + musl-gcc) and package it
#   make runtime-smoke   run the self-contained client/server smoke test
#   make test-tooling    run the release-script self-tests
#   make docker          build the local Docker image (Dockerfile, from source)
#   make docs            build the VitePress documentation site (npm ci + docs:build)
#   make docs-dev        serve the documentation site locally
#
# Override variables on the command line, e.g.:
#   make package TARGET=linux-aarch64 OUT_DIR=target/dist VERSION=0.4.0
#   make release-local TARGET=linux-x86_64-musl MUSL=1
#
# Releasing: bump the version in Cargo.toml, run `cargo check` so Cargo.lock
# records the new version, commit both, then push a matching tag (for example
# v0.4.0). .github/workflows/release.yml validates the tag/lock pair, builds
# seven archives (Linux glibc + static musl for x86_64/aarch64, macOS
# x86_64/aarch64, Windows x86_64), publishes them with SHA256SUMS and pushes
# the multi-arch image ghcr.io/kaecho/hysteria-r.

CARGO ?= cargo
PYTHON ?= python3
DOCKER ?= docker
OUT_DIR ?= target/dist
VERSION ?= $(shell sed -n 's/^version = "\([^"]*\)"$$/\1/p' Cargo.toml | head -n 1)
MUSL ?= 0

UNAME_S := $(shell uname -s)
UNAME_M := $(shell uname -m)

ifeq ($(UNAME_S),Darwin)
HOST_OS := macos
else ifeq ($(UNAME_S),Linux)
HOST_OS := linux
else
HOST_OS := windows
endif

ifeq ($(UNAME_M),x86_64)
HOST_ARCH := x86_64
else ifeq ($(UNAME_M),amd64)
HOST_ARCH := x86_64
else
HOST_ARCH := aarch64
endif

TARGET ?= $(HOST_OS)-$(HOST_ARCH)
ifeq ($(HOST_OS),windows)
BINARY := hysteria-r.exe
else
BINARY := hysteria-r
endif
RELEASE_BINARY := target/release/$(BINARY)

# When MUSL=1, build and package the static musl variant for the host Linux
# architecture. The release workflow builds the same targets on Ubuntu 24.04
# runners with the distribution musl-gcc wrapper.
MUSL_TRIPLE := $(if $(filter x86_64,$(HOST_ARCH)),x86_64-unknown-linux-musl,aarch64-unknown-linux-musl)
MUSL_UPPER := $(shell echo "$(MUSL_TRIPLE)" | tr '[:lower:]-' '[:upper:]_')
ifeq ($(MUSL),1)
RELEASE_BINARY := target/$(MUSL_TRIPLE)/release/$(BINARY)
endif

.PHONY: help fmt clippy test test-network check build package package-musl checksums verify verify-all release-local release-local-musl runtime-smoke test-tooling docker docs docs-dev clean

help:
	@printf '%s\n' \
	  'Targets:' \
	  '  fmt                cargo fmt --check' \
	  '  clippy             cargo clippy --locked --all-targets -- -D warnings' \
	  '  test               cargo test --release --locked' \
	  '  test-network       weak-network benchmark (ignored test, about 1 minute)' \
	  '  runtime-smoke      self-contained client/server smoke with the built binary' \
	  '  test-tooling       release script self-tests (packaging/checksums/format checks)' \
	  '  check              fmt + clippy + test (same checks as CI)' \
	  '  build              cargo build --release --locked --bin hysteria-r' \
	  '  package            package host binary into $(OUT_DIR)/' \
	  '  package-musl       build + package static host musl binary into $(OUT_DIR)/' \
	  '  release-local      package + SHA256SUMS + verify host archive' \
	  '  release-local-musl package-musl + SHA256SUMS + verify static musl archive' \
	  '  verify-all         verify all seven release archives in $(OUT_DIR)/' \
	  '  docker             docker build -t hysteria-r:$(VERSION) .' \
	  '  docs               npm ci + VitePress build (docs/.vitepress/dist)' \
	  '  docs-dev           serve the VitePress docs locally' \
	  '  clean              remove Cargo build output, $(OUT_DIR)/ and docs build output'

fmt:
	$(CARGO) fmt --check

clippy:
	$(CARGO) clippy --locked --all-targets -- -D warnings

test:
	$(CARGO) test --release --locked

test-network:
	$(CARGO) test --release --locked --test network -- --ignored --nocapture

runtime-smoke: build
	$(PYTHON) scripts/runtime_smoke.py --binary "$(RELEASE_BINARY)" --version "$(VERSION)"

test-tooling:
	$(PYTHON) scripts/test_release_tooling.py

check: fmt clippy test

build:
ifeq ($(MUSL),1)
	@command -v musl-gcc >/dev/null 2>&1 || { echo "error: musl-gcc not found (install musl-tools)" >&2; exit 1; }
	CC_$(subst -,_,$(MUSL_TRIPLE))=musl-gcc CARGO_TARGET_$(MUSL_UPPER)_LINKER=musl-gcc \
	  $(CARGO) build --release --locked --bin hysteria-r --target $(MUSL_TRIPLE)
else
	$(CARGO) build --release --locked --bin hysteria-r
endif

package: build
	$(PYTHON) scripts/package_release.py \
	  --version "$(VERSION)" \
	  --target "$(TARGET)" \
	  --binary "$(RELEASE_BINARY)" \
	  --out-dir "$(OUT_DIR)"

package-musl:
	@[ "$(HOST_OS)" = "linux" ] || { echo "error: package-musl requires Linux" >&2; exit 1; }
	$(MAKE) package TARGET=linux-$(HOST_ARCH)-musl MUSL=1

checksums:
	$(PYTHON) scripts/release_checksums.py generate --dir "$(OUT_DIR)"

verify:
	$(PYTHON) scripts/verify_release.py --dir "$(OUT_DIR)" --version "$(VERSION)" --target "$(TARGET)" --run-native

verify-all:
	$(PYTHON) scripts/verify_release.py --dir "$(OUT_DIR)" --version "$(VERSION)"

release-local: package checksums verify

release-local-musl: package-musl
	$(PYTHON) scripts/release_checksums.py generate --dir "$(OUT_DIR)"
	$(PYTHON) scripts/verify_release.py \
	  --dir "$(OUT_DIR)" \
	  --version "$(VERSION)" \
	  --target "linux-$(HOST_ARCH)-musl" \
	  --run-native

docker:
	$(DOCKER) build -t "hysteria-r:$(VERSION)" .

docs:
	npm ci --no-audit --no-fund
	npm run docs:build

docs-dev:
	npm run docs:dev

clean:
	$(CARGO) clean
	rm -rf "$(OUT_DIR)" docs/.vitepress/dist docs/.vitepress/cache
