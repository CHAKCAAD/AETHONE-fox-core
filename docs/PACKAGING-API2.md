# Packaging the core_api 2 (Guardian) core for AETHONE

Status: **proposal, nothing published.** No release, draft release or tag
exists for core_api 2. This document says how AETHONE's
`android/fox-core.lock` is produced for a core_api 2 build, what is already
verified, and what is still open.

## 1. What decides the bytes

`libfoxcore.so` is a pure function of:

| Input | Where it is pinned |
|---|---|
| Go source tree (this repo incl. `third_party/arman/core`) | the commit; `-trimpath -buildvcs=false` keep paths and VCS data out of the binary |
| Go 1.27.2, NDK r26d, API 24, `FOX_CC_MODE=ndk` | `.github/workflows/release-core.yml` `env:` |
| ABI | build matrix |
| **VERSION** | `-X …/internal/host.Version=$VERSION` in `scripts/build-android.sh` |

`VERSION` is the string the core reports: `FoxVersion()`
(`cmd/libfoxcore/main.go:26`) and `"version"` in every Status
(`internal/host/host.go:38`, `:248`). It is therefore what
`FoxBundledCore.EXPECTED_VERSION` in AETHONE must equal. The workflow stamps
`inputs.version` on `workflow_dispatch` and `0.0.0-ci.<run_number>` on push /
pull_request runs. **Two builds of the same commit with different VERSION
have different hashes**, so a PR-run artifact can only be released under the
exact `0.0.0-ci.N` string it was stamped with.

`core_api` is `const APILevel = 2` (`internal/host/host.go:41`).

Docs-only and workflow-only commits do not change the bytes (no VCS stamp),
which is what makes cross-commit reproduction checks possible.

## 2. Verified evidence (2026-12-26)

All from GitHub Actions run logs and the downloaded run artifacts, re-hashed
and ELF-parsed independently outside CI.

| Commit (tree) | Run | VERSION | ABI | sha256 of `libfoxcore.so` | bytes | 16 KB PT_LOAD | DT_NEEDED | in-job rebuild `cmp` |
|---|---|---|---|---|---|---|---|---|
| c2ce7a9 (931cb519) | 51992471381 | 0.0.0-ci.3 | arm64-v8a | `3c5f3bb4ff1f93748909c7cdbac40d2506993479288e1ce071f45aa123b40846` | 11620568 | yes (4/4, align 0x4000) | liblog, libdl, libc | identical |
| c2ce7a9 | 51992471381 | 0.0.0-ci.3 | armeabi-v7a | `be497d9a6473c369c3a37e22d9b393a0e9fe279c137a2523232d5592f9cf77bc` | 11647260 | yes | liblog, libdl, libc | identical |
| c2ce7a9 | 51992471381 | 0.0.0-ci.3 | x86_64 | `0461c4a771842c9a66c4c865b8ec0802d404288a94a5584acda0a50ece1587d1` | 12523768 | yes | liblog, libdl, libc | identical |
| b28d29c (86bda752) | 51985818247 | 0.0.0-ci.2 | arm64-v8a | `936d9aaea10387f8f7aff46a9eaec0315a5b15f4466e92a8d3b5f1cb89501e1b` | 11620600 | yes | liblog, libdl, libc | identical |
| b28d29c | 51985818247 | 0.0.0-ci.2 | armeabi-v7a | `75a603f0ce798d4fc1e4fa28bb3eb44fc1a1b36e22512e1523f7eb5f379162c5` | 11647276 | yes | liblog, libdl, libc | identical |
| b28d29c | 51985818247 | 0.0.0-ci.2 | x86_64 | `9749157c6f9f4d643cc855c2f4bc37ab5c31e7b178bad4cdca5fad1bae0923c0` | 12523864 | yes | liblog, libdl, libc | identical |

Notes:

* pull_request runs build `refs/pull/N/merge`. For both runs the merge
  commit's tree equals the PR head's tree (214ad1d ≙ c2ce7a9, 36ea8fa ≙
  b28d29c), so the head commit is a valid immutable source pin.
* c2ce7a9 and b28d29c differ in Go host code (`internal/host/host.go`) **and**
  in VERSION, so their hashes are expected to differ; they are not a
  reproducibility comparison.
* **Cross-run reproducibility: PASS.** `workflow_dispatch` run 51995219424
  (branch `m4.1-packaging` @ a9b0392: same Go tree as c2ce7a9, only YAML/docs
  changed; fresh runners; `version=0.0.0-ci.3`) produced byte-identical
  sha256 for all three ABIs to run 51992471381 above (its `fox-core-hashes`
  artifact). The PR run 51995209451 of the same tree, stamped
  `0.0.0-ci.4`, has identical sizes but different hashes (arm64
  `ee9bec4d…`, v7a `cb7adaa1…`, x86_64 `dd5036d1…`), which confirms
  that VERSION is the only difference.
* No TEXTREL in any of the six. Each binary contains exactly one version
  string (`0.0.0-ci.3` / `0.0.0-ci.2`).
* Size: ~11.6–12.5 MB per ABI (core_api 1 poc.2 was ~3.4–3.7 MB).

## 3. Proposed `android/fox-core.lock` (AETHONE)

Same format `scripts/stage-fox-core.sh` reads (`version=`, then
`<abi> <sha256> <size> <url>`; extra `key=value` lines are ignored by the
stager). Two forms:

**3a. Exactly the verified c2ce7a9 bytes** (only usable if a prerelease
`v0.0.0-ci.3` is created from c2ce7a9 with these files; EXPECTED_VERSION would
be `0.0.0-ci.3`):

```
version=0.0.0-ci.3
core_api=2
source_commit=c2ce7a99b4cad25ca81b5eae5dd41370ac62a61f
arm64-v8a 3c5f3bb4ff1f93748909c7cdbac40d2506993479288e1ce071f45aa123b40846 11620568 https://github.com/CHAKCAAD/AETHONE-fox-core/releases/download/v0.0.0-ci.3/libfoxcore-0.0.0-ci.3-arm64-v8a.so
armeabi-v7a be497d9a6473c369c3a37e22d9b393a0e9fe279c137a2523232d5592f9cf77bc 11647260 https://github.com/CHAKCAAD/AETHONE-fox-core/releases/download/v0.0.0-ci.3/libfoxcore-0.0.0-ci.3-armeabi-v7a.so
x86_64 0461c4a771842c9a66c4c865b8ec0802d404288a94a5584acda0a50ece1587d1 12523768 https://github.com/CHAKCAAD/AETHONE-fox-core/releases/download/v0.0.0-ci.3/libfoxcore-0.0.0-ci.3-x86_64.so
```

**3b. Recommended: a real release version** (e.g. `0.2.0-guardian.1`, the
maintainer's choice). Hashes do not exist until the dispatch in §4 step 2 is
run; take the lock verbatim from that run's `fox-core-hashes` artifact.

## 4. Pin / update procedure

1. Merge the core change; note the commit `C` (immutable, on a protected
   branch or tagged later at exactly `C`).
2. `workflow_dispatch` of `release-core` on `C` with `version=V`,
   `sign=false`, `publish=false` (`serial`/`min_app` are required inputs but
   unused when `sign=false`). The `hashes` job uploads `fox-core-hashes`:
   `SHA256SUMS` and `fox-core.lock.proposed` (version, core_api from
   `host.go`, `source_commit`, per-ABI sha256 + size + release URL), also in the
   run summary. It needs no environment and no secret.
3. Reproduce: dispatch again with the same `V` (any commit with the same Go
   tree). The proposed lock must be byte-identical apart from the comment
   lines. The build job already rebuilds each ABI with a clean Go cache and
   `cmp`s in-job; this step adds a cross-runner check.
4. A human creates the release `vV` (prerelease) at `C` and uploads exactly
   the run's `libfoxcore.so` files renamed `libfoxcore-V-<abi>.so`, plus
   `AETHONE-fox-core-V-source.tar.gz` (`git archive C`), `LICENSE`,
   `NOTICE.md`, `THIRD_PARTY_NOTICES.md`, `UPSTREAM.json` (GPL-3.0 §6, see
   `docs/corresponding-source.md`). Use tag `v$VERSION` exactly: the URL in the
   lock and the manifest job's `-base-url` both assume it (poc.2 deviated:
   tag `v0.1.0-poc.2`, version `0.1.0-poc`).
5. Verify the published assets: download each URL from the lock and check
   size + sha256 (that is what `scripts/stage-fox-core.sh <abi>` does).
6. AETHONE PR: replace `android/fox-core.lock`, set
   `FoxBundledCore.EXPECTED_VERSION = "V"`, run the stager + its self-test,
   then device acceptance. The lock and EXPECTED_VERSION change together.

When the signing keys exist (`keys/ACTIVE_KEY_ID`, `keys/*.pub.pem`,
environment `fox-manifest-signing`), step 2 with `sign=true` additionally
produces the signed `fox-manifest.json`; `publish=true` creates the draft.
Today `keys/` holds only `README.md`, so `sign=true` would fail.

## 5. How AETHONE CI can obtain the binaries

| Option | Auth for AETHONE CI | Lifetime | Visibility | Fit |
|---|---|---|---|---|
| **Public prerelease asset** (`releases/download/vV/…`) | none | permanent, immutable once published (asset can be deleted/replaced by a maintainer; the sha256 pin catches that) | public, anyone can download | matches today's stager allow-list and the GPL §6 "same place" source offer |
| Draft release asset | token with `contents:write` on fox-core (drafts are invisible to read-only/anonymous) | until published/deleted | private to maintainers | needs a cross-repo secret in AETHONE; draft URLs are not the public `/download/` URL, so the stager would need a different fetch path |
| Actions run artifact | token with `actions:read` (artifact zip download needs auth even on public repos) | 90 days here (expires 2027-03-26 for run 51992471381), then gone | readable by anyone with repo read; zipped | not reproducible build input after expiry; stager would need a new code path |
| Commit `.so` into AETHONE | none | permanent | public in AETHONE's history | +~36 MB per update in git history; GPL source offer must then be carried in AETHONE; reviewers cannot diff binaries |

**Recommendation:** public **prerelease** asset at tag `vV`, pinned by
sha256 + size in `fox-core.lock`, as with v0.1.0-poc.2. It needs no
cross-repo secret, is the path the stager already allows, and keeps the
binary next to its corresponding source. Publishing makes the core
downloadable by anyone; label it as a prerelease and not for production until
the signed manifest exists.

## 6. Known gaps

* The proposed lock depends on a release that does not exist yet.
* Cross-run reproducibility is proven for `0.0.0-ci.3` (§2). Re-run step 3
  for every new VERSION.
* The signed manifest is blocked on keys (see above).
