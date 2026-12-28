#!/bin/sh
# Cross-compile static stripped appgated binaries for OpenWrt 23.05+ target architectures.
set -eu

AP_DIR=$(cd "$(dirname "$0")/.." && pwd)
OUT_DIR="$AP_DIR/bin"
mkdir -p "$OUT_DIR"

VERSION="${VERSION:-1.0.0}"
LDFLAGS="-s -w -X main.version=$VERSION"

cd "$AP_DIR"

echo "== Running Go unit tests"
go test ./...

build_target() {
	local name="$1" goos="$2" goarch="$3" extra_env="$4"
	echo "== Building $name ($goos/$goarch $extra_env)"
	env CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" $extra_env \
		go build -trimpath -ldflags="$LDFLAGS" -o "$OUT_DIR/appgated-linux-$name" ./cmd/appgated
}

build_target arm64  linux arm64  ""
build_target armv7  linux arm    "GOARM=7"
build_target mipsle linux mipsle "GOMIPS=softfloat"
build_target amd64  linux amd64  ""

echo "== Build artifacts in $OUT_DIR:"
ls -lh "$OUT_DIR"
