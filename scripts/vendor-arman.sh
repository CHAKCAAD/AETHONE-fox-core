#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
#
# Re-create third_party/arman/core from the pinned Arman VPN commit.
#
#   scripts/vendor-arman.sh <path-to-arman-vpn-client-git-checkout>
#
# Files are taken with `git show <commit>:<path>` (the commit's bytes, not the
# work tree). Only the packages the Guardian engine needs are copied; files
# for Windows and macOS are left out (the core targets Android/Linux only).
# Afterwards run `go run ./tools/upstreamcheck -write` to refresh UPSTREAM.json
# and re-apply the documented adaptations (see UPSTREAM.json "adaptations").
set -euo pipefail
SRC="${1:?path to arman-vpn-client checkout}"
COMMIT=dbceb19e266d6e771a42dd1f144bc6d3a4e39dcc
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DST="$ROOT/third_party/arman/core"
PKGS="firefoxtls securefile logx hellosplit egress resolver controlplane fxa accounts evasion netstate guardian routing serverlist proxy"
test "$(git -C "$SRC" rev-parse "$COMMIT^{commit}")" = "$COMMIT"
for p in $PKGS; do
  rm -f "$DST/internal/$p"/*.go
  mkdir -p "$DST/internal/$p"
  git -C "$SRC" ls-tree -r --name-only "$COMMIT" "core/internal/$p/" | while read -r f; do
    case "$f" in *_windows.go|*_windows_test.go|*_darwin.go|*_darwin_test.go) continue ;; esac
    # Imports internal/tun (TUN is not vendored: AETHONE's zeptun is the TUN).
    case "$f" in core/internal/proxy/socks_udp_test.go) continue ;; esac
    git -C "$SRC" show "$COMMIT:$f" > "$DST/${f#core/}"
  done
done
git -C "$SRC" show "$COMMIT:LICENSE" > "$DST/LICENSE"
echo "vendored $(find "$DST/internal" -name '*.go' | wc -l) files from $COMMIT"
