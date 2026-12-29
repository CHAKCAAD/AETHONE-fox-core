#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
#
# TEST-ONLY. Builds the HARNESS core (go build -tags foxharness) for one
# Android ABI, plus the loopback fake Mozilla (cmd/fakemozilla, static Linux
# binary that runs on the emulator/device shell), with a per-run test CA.
#
#   scripts/build-harness-android.sh <abi> <ca.pem> [cp-addr] [version]
#
# The CA is generated per run by `fakemozilla -gen DIR` (no CA key is kept).
# Output: dist-harness/<abi>/libfoxcore.so  (NOT a release artifact: never
# signed, attested, uploaded to a release or listed in a manifest; it reports
# capability "test_harness" and AETHONE refuses it in a non-debuggable build),
# dist-harness/<abi>/fakemozilla, and .sha256 files.
#
# Env: ANDROID_NDK_HOME (NDK r26d), FOX_API (default 24).
set -euo pipefail

ABI="${1:?abi}"
CA="${2:?ca.pem}"
CP="${3:-127.0.0.1:18443}"
VERSION="${4:-0.2.0-guardian.1}"
API="${FOX_API:-24}"
NDK="${ANDROID_NDK_HOME:?ANDROID_NDK_HOME not set}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

case "$ABI" in
  arm64-v8a) GOARCH=arm64; GOARM=;  TRIPLE=aarch64-linux-android ;;
  x86_64)    GOARCH=amd64; GOARM=;  TRIPLE=x86_64-linux-android ;;
  *) echo "harness ABIs: arm64-v8a | x86_64 (got $ABI)" >&2; exit 2 ;;
esac
case "$CP" in 127.0.0.1:*|\[::1\]:*) ;; *) echo "control-plane address must be loopback (got $CP)" >&2; exit 2 ;; esac
grep -q "BEGIN CERTIFICATE" "$CA" || { echo "$CA is not a PEM certificate" >&2; exit 2; }
if grep -q "PRIVATE KEY" "$CA"; then echo "$CA contains a private key: refusing to embed it" >&2; exit 2; fi

HOST_TAG=""
for t in linux-x86_64 darwin-x86_64; do [ -d "$NDK/toolchains/llvm/prebuilt/$t" ] && HOST_TAG=$t && break; done
[ -n "$HOST_TAG" ] || { echo "no NDK prebuilt toolchain for this host" >&2; exit 3; }
CC="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin/${TRIPLE}${API}-clang"
PAGE_FLAGS="-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384"
HARDEN="-Wl,-z,relro -Wl,-z,now -Wl,--build-id=none -Wl,-z,noexecstack -Wl,-soname,libfoxcore.so"
CA_B64="$(base64 -w0 "$CA")"

OUT="$ROOT/dist-harness/$ABI"
mkdir -p "$OUT"
cd "$ROOT"
env CGO_ENABLED=1 GOOS=android GOARCH="$GOARCH" GOARM="$GOARM" CC="$CC" CGO_CFLAGS="-O2 -fPIC" \
  go build -tags foxharness -trimpath -buildvcs=false -buildmode=c-shared \
  -ldflags "-s -w -buildid= -X github.com/CHAKCAAD/AETHONE-fox-core/internal/host.Version=$VERSION -X main.harnessCA=$CA_B64 -X main.harnessCP=$CP -extldflags '$PAGE_FLAGS $HARDEN'" \
  -o "$OUT/libfoxcore.so" ./cmd/libfoxcore
rm -f "$OUT/libfoxcore.h"
CGO_ENABLED=0 go run ./tools/elfcheck -abi "$ABI" "$OUT/libfoxcore.so"
# the harness marker must be in the harness build
grep -aq "test_harness" "$OUT/libfoxcore.so" || { echo "harness build lacks the test_harness marker" >&2; exit 1; }
# -R 0x4000: 16 KB segment rounding. A default (4 KB-rounded) static Linux Go
# binary dies with SIGSEGV (SEGV_ACCERR) in its first init on a 16 KB-page
# Android kernel (seen on the ps16k emulator image, run 52490962103; same
# cause as AETHONE's lyrebird "-R 0x4000" fix).
env CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" go build -trimpath -buildvcs=false -ldflags "-s -w -buildid= -R 0x4000" -o "$OUT/fakemozilla" ./cmd/fakemozilla
(cd "$OUT" && sha256sum libfoxcore.so fakemozilla | tee SHA256SUMS)
