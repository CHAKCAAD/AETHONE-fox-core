#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
#
# Build libfoxcore.so for one Android ABI (Go -buildmode=c-shared + JNI shim).
#
#   scripts/build-android.sh <arm64-v8a|armeabi-v7a|x86_64|x86> [version]
#
# x86 (32-bit) is EVALUATION ONLY: it builds and passes the ELF gate, but it
# is not in the release matrix nor in the manifest ABI allow-list.
#
# Env:
#   ANDROID_NDK_HOME  NDK root (CI pins r26d = 26.3.11579264)
#   FOX_API           target API level (default 24 = AETHONE minSdk)
#   FOX_CC_MODE       "ndk" (default; NDK prebuilt clang, linux-x86_64/darwin hosts)
#                     On a linux-aarch64 host the linux-x86_64 NDK prebuilts run
#                     through qemu-user + binfmt_misc (Debian qemu-user-binfmt).
#                     "sysroot" (system clang + lld against the NDK sysroot;
#                     used on hosts the NDK has no prebuilt toolchain for, e.g.
#                     linux-aarch64 sandboxes. Not the release path.)
#                     "zig" (ZIG=/path/to/zig, zig cc = clang+lld, against the
#                     NDK sysroot through a ZIG_LIBC file; for hosts with
#                     neither an NDK prebuilt nor a system clang. EVALUATION
#                     ONLY, not the release path.)
#
# Output: dist/<abi>/libfoxcore.so, then tools/elfcheck gates it (16 KB PT_LOAD
# alignment, no TEXTREL, DT_NEEDED allow-list, JNI exports).
set -euo pipefail

ABI="${1:?abi}"
VERSION="${2:-0.0.0-dev}"
API="${FOX_API:-24}"
MODE="${FOX_CC_MODE:-ndk}"
NDK="${ANDROID_NDK_HOME:?ANDROID_NDK_HOME not set}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

case "$ABI" in
  arm64-v8a)   GOARCH=arm64; GOARM=;  TRIPLE=aarch64-linux-android;    TRIPLE_LIB=aarch64-linux-android; ZIG_TARGET=aarch64-linux-android ;;
  armeabi-v7a) GOARCH=arm;   GOARM=7; TRIPLE=armv7a-linux-androideabi; TRIPLE_LIB=arm-linux-androideabi; ZIG_TARGET=arm-linux-androideabi ;;
  x86_64)      GOARCH=amd64; GOARM=;  TRIPLE=x86_64-linux-android;     TRIPLE_LIB=x86_64-linux-android;  ZIG_TARGET=x86_64-linux-android ;;
  x86)         GOARCH=386;   GOARM=;  TRIPLE=i686-linux-android;       TRIPLE_LIB=i686-linux-android;    ZIG_TARGET=x86-linux-android ;;
  *) echo "unknown ABI $ABI" >&2; exit 2 ;;
esac

PAGE_FLAGS="-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384"
HARDEN="-Wl,-z,relro -Wl,-z,now -Wl,--build-id=none -Wl,-z,noexecstack -Wl,-soname,libfoxcore.so"

if [ "$MODE" = "ndk" ]; then
  HOST_TAG=""
  for t in linux-x86_64 darwin-x86_64; do
    [ -d "$NDK/toolchains/llvm/prebuilt/$t" ] && HOST_TAG=$t && break
  done
  [ -n "$HOST_TAG" ] || { echo "no NDK prebuilt toolchain for this host; use FOX_CC_MODE=sysroot" >&2; exit 3; }
  CC="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin/${TRIPLE}${API}-clang"
  EXTRA_CFLAGS=""
  EXTRA_LDFLAGS=""
elif [ "$MODE" = "zig" ]; then
  ZIG="${ZIG:?ZIG=/path/to/zig}"
  SYSROOT="$(ls -d "$NDK"/toolchains/llvm/prebuilt/*/sysroot | head -1)"
  # A fixed path: the wrapper's path ends up in the build, and a random one
  # would break the byte-for-byte reproducibility check.
  WORK="$ROOT/out/zigcc-$ABI"
  mkdir -p "$WORK"
  LIBDIR="$SYSROOT/usr/lib/$TRIPLE_LIB/$API"
  printf 'include_dir=%s\nsys_include_dir=%s\ncrt_dir=%s\ncc_dir=%s\nmsvc_lib_dir=\nkernel32_lib_dir=\ndarwin_sdk_dir=\n' \
    "$SYSROOT/usr/include" "$SYSROOT/usr/include/$TRIPLE_LIB" "$LIBDIR" "$LIBDIR" > "$WORK/libc.txt"
  cat > "$WORK/cc" <<EOS
#!/bin/sh
ZIG_LIBC=$WORK/libc.txt exec "$ZIG" cc -target $ZIG_TARGET.$API -fno-sanitize=all -L$LIBDIR -L$SYSROOT/usr/lib/$TRIPLE_LIB "\$@"
EOS
  chmod +x "$WORK/cc"
  CC="$WORK/cc"
  EXTRA_CFLAGS=""
  # zig's driver does not apply Go's "-s" to the C objects' DWARF, whose
  # temp-dir paths would make the output differ from build to build.
  EXTRA_LDFLAGS="-Wl,--strip-debug"
else
  SYSROOT="$(ls -d "$NDK"/toolchains/llvm/prebuilt/*/sysroot | head -1)"
  RTDIR="$(ls -d "$NDK"/toolchains/llvm/prebuilt/*/lib/clang/*/lib/linux | head -1)"
  case "$ABI" in
    arm64-v8a) RT=aarch64 ;; armeabi-v7a) RT=arm ;; x86_64) RT=x86_64 ;; x86) RT=i686 ;;
  esac
  CC="clang"
  EXTRA_CFLAGS="--target=${TRIPLE}${API} --sysroot=$SYSROOT"
  EXTRA_LDFLAGS="--target=${TRIPLE}${API} --sysroot=$SYSROOT -fuse-ld=lld --rtlib=compiler-rt -resource-dir=$(dirname "$(dirname "$RTDIR")") -L$RTDIR"
  # The NDK's compiler-rt builtins (bionic does not ship libgcc).
  EXTRA_LDFLAGS="$EXTRA_LDFLAGS $RTDIR/libclang_rt.builtins-${RT}-android.a"
fi

OUT="$ROOT/dist/$ABI"
mkdir -p "$OUT"
cd "$ROOT"
export CGO_ENABLED=1 GOOS=android GOARCH GOARM CC
export CGO_CFLAGS="-O2 -fPIC $EXTRA_CFLAGS"
export CGO_LDFLAGS="$EXTRA_LDFLAGS"
go build -trimpath -buildvcs=false -buildmode=c-shared \
  -ldflags "-s -w -buildid= -X github.com/CHAKCAAD/AETHONE-fox-core/internal/host.Version=$VERSION -extldflags '$PAGE_FLAGS $HARDEN'" \
  -o "$OUT/libfoxcore.so" ./cmd/libfoxcore
rm -f "$OUT/libfoxcore.h"
env -u GOOS -u GOARCH -u GOARM -u CC -u CGO_CFLAGS -u CGO_LDFLAGS CGO_ENABLED=0 \
  go run ./tools/elfcheck -abi "$ABI" "$OUT/libfoxcore.so"
sha256sum "$OUT/libfoxcore.so" | tee "$OUT/libfoxcore.so.sha256"
