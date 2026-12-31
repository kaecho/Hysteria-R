# Developer and release helpers for Hysteria-R.
#
# Common targets:
#   make check          cargo fmt --check, clippy and release tests (matches CI)
#   make build          build the release binary
#   make package        package the host binary into target/dist/
#   make release-local  package, checksum and verify the host archive
#   make docker         build the local Docker image
#
# Override variables on the command line, e.g.:
#   make package TARGET=linux-aarch64 OUT_DIR=target/dist VERSION=0.3.0
#
# Releasing: bump the version in Cargo.toml, run `cargo check` so Cargo.lock
# records the new version, commit both, then push a matching tag (for example
# v0.3.0). .github/workflows/release.yml validates the tag/lock pair, builds
# all five platforms and publishes the archives plus SHA256SUMS.

CARGO ?= cargo
PYTHON ?= python3
DOCKER ?= docker
OUT_DIR ?= target/dist
VERSION ?= $(shell sed -n 's/^version = "\([^"]*\)"$$/\1/p' Cargo.toml | head -n 1)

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

.PHONY: help fmt clippy test test-network check build package checksums verify verify-all release-local docker clean

help:
	@printf '%s\n' \
	  'Targets:' \
	  '  fmt             cargo fmt --check' \
	  '  clippy          cargo clippy --locked --all-targets -- -D warnings' \
	  '  test            cargo test --release --locked' \
	  '  test-network    weak-network benchmark (ignored test, about 1 minute)' \
	  '  check           fmt + clippy + test (same checks as CI)' \
	  '  build           cargo build --release --locked --bin hysteria-r' \
	  '  package         package host binary into $(OUT_DIR)/' \
	  '  release-local   package + SHA256SUMS + verify host archive' \
	  '  verify-all      verify all five release archives in $(OUT_DIR)/' \
	  '  docker          docker build -t hysteria-r:$(VERSION) .' \
	  '  clean           remove Cargo build output and $(OUT_DIR)/'

fmt:
	$(CARGO) fmt --check

clippy:
	$(CARGO) clippy --locked --all-targets -- -D warnings

test:
	$(CARGO) test --release --locked

test-network:
	$(CARGO) test --release --locked --test network -- --ignored --nocapture

check: fmt clippy test

build:
	$(CARGO) build --release --locked --bin hysteria-r

package: build
	$(PYTHON) scripts/package_release.py \
	  --version "$(VERSION)" \
	  --target "$(TARGET)" \
	  --binary "$(RELEASE_BINARY)" \
	  --out-dir "$(OUT_DIR)"

checksums:
	$(PYTHON) scripts/release_checksums.py generate --dir "$(OUT_DIR)"

verify:
	$(PYTHON) scripts/verify_release.py --dir "$(OUT_DIR)" --version "$(VERSION)" --target "$(TARGET)" --run-native

verify-all:
	$(PYTHON) scripts/verify_release.py --dir "$(OUT_DIR)" --version "$(VERSION)"

release-local: package checksums verify

docker:
	$(DOCKER) build -t "hysteria-r:$(VERSION)" .

clean:
	$(CARGO) clean
	rm -rf "$(OUT_DIR)"
