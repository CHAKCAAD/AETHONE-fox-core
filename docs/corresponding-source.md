# Corresponding source (GPL-3.0 §6) — obligations and how they are met

`libfoxcore.so` is object code of a GPL-3.0 work (this repository, including
the vendored Arman VPN code under `third_party/arman/core`, GPL-3.0). AETHONE (AGPL-3.0) downloads and loads it at
runtime; each part keeps its own license (GPLv3 §13 / AGPLv3 §13).

| Obligation | How it is met |
|---|---|
| Offer complete corresponding source for every conveyed binary (§6) | Binaries are conveyed from GitHub Releases of this repo. Each release carries `AETHONE-fox-core-<v>-source.tar.gz` (`git archive` of the exact commit) next to the binaries — "equivalent access from the same place" (§6d). The signed manifest records `source.repo` + `source.commit`. |
| Build scripts / "scripts used to control compilation" | `scripts/build-android.sh`, `tools/elfcheck`, `.github/workflows/release-core.yml`, pinned toolchain (Go 1.27.2, NDK r26d) are in the same commit. Builds are `-trimpath -buildid=` and the CI checks a second build is byte-identical. |
| Keep license + notices | `LICENSE`, `NOTICE.md`, `THIRD_PARTY_NOTICES.md`, `UPSTREAM.json`, `LICENSES/Go-LICENSE` are attached to every release; AETHONE shows them (and a link to the source) on the Fox "About core" screen (later milestone). |
| State modifications of upstream files (§5a) | `UPSTREAM.json` lists every vendored file with upstream and local sha256 and a status (`verbatim`/`modified`/`added`) with the reason for each change; `go run ./tools/upstreamcheck` (CI) fails on any drift. |
| No further restrictions (§10) / installation information (§6, "User Products") | The core is not locked: the manifest signature protects users against tampering in transit, it does not stop anyone from building and loading their own core in their own build of AETHONE (AETHONE is AGPL; its pinned keys are a source constant). Documented in AETHONE `docs/fox-provider.md`. |
| Source kept available ≥ 3 years / as long as binaries are offered | Releases are never deleted; revoked releases stay downloadable as source. |
| Upstream attribution | `NOTICE.md`; DicodePing is not an upstream (it vendors Arman). |
