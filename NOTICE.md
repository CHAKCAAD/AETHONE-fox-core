# NOTICE — AETHONE Fox core

Copyright (C) 2026 CHAKCAAD and contributors.

This program is free software: you can redistribute it and/or modify it under
the terms of the GNU General Public License, version 3, as published by the
Free Software Foundation (see `LICENSE`). It is distributed WITHOUT ANY
WARRANTY.

## Unofficial — not Mozilla

This is an **unofficial** client. It is not made, endorsed, or supported by
Mozilla. "Firefox" and "Mozilla" are trademarks of the Mozilla Foundation and
are used here only to describe compatibility. Use only accounts you are
authorised to use and respect Mozilla's terms; Mozilla account verification
and service limits apply.

## Upstream

The Guardian engine is **Arman VPN client** code
(<https://github.com/armanlife/arman-vpn-client>), Copyright its authors,
GPL-3.0, pinned to tag v1.0.24, commit
`dbceb19e266d6e771a42dd1f144bc6d3a4e39dcc`, vendored under
`third_party/arman/core/` with upstream's `LICENSE`. 188 files are
byte-identical to upstream; 3 are modified and 3 added by AETHONE, each listed
with upstream and local SHA-256 and the reason in `UPSTREAM.json` (GPL-3.0
§5a). `third_party/arman/core/internal/proxy/aethone_memauth.go` follows the
approach of DicodePing's `apps/fox-helper/internal/proxy/dicode.go`
(<https://github.com/mcodersir/dicodePing>, GPL-3.0).

## Corresponding source

Each released binary (`libfoxcore-<version>-<abi>.so`) is built by
`.github/workflows/release-core.yml` from the commit recorded in the signed
manifest field `source.commit`. See `docs/corresponding-source.md`.

Third-party components: `THIRD_PARTY_NOTICES.md`.
