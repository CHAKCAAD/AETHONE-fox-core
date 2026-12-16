# Manifest signing keys — PUBLIC halves only

This directory holds only **public** keys. Private keys never enter git (CI
fails on any `PRIVATE KEY` PEM in the tree; `.gitignore` excludes `*.key.pem`).

Expected files (created by the owner before the first signed release):

| File | Meaning |
|---|---|
| `<key_id>.pub.pem` (×2) | SPKI PEM of the **active** and the **standby** ECDSA P-256 key. Both are pinned in AETHONE (`FoxPinnedKeys.kt`). |
| `ACTIVE_KEY_ID` | one line: the key id CI signs with (must match the secret `FOX_MANIFEST_SIGNING_KEY`). |
| `REVOKED_KEY_IDS` | one key id per line; copied into every manifest's `revoked_key_ids`. |

Key id = `fox-` + first 16 hex of SHA-256(SPKI DER); `foxsign pubinfo -pub X.pub.pem`
prints it plus the base64 SPKI to paste into the app.

## Generating production keys (offline machine)

```
go run ./tools/foxsign keygen -out /secure/offline/dir    # run twice: active + standby
go run ./tools/foxsign pubinfo -pub /secure/offline/dir/<id>.pub.pem
```
Store the **active** private PEM as environment secret `FOX_MANIFEST_SIGNING_KEY`
of environment `fox-manifest-signing` (required reviewers). Keep the **standby**
private PEM offline only (two encrypted copies). Commit both `.pub.pem` files.

## Rotation (planned)
1. Standby becomes active: replace the environment secret with the standby
   private key, change `ACTIVE_KEY_ID`, publish a release.
2. Generate a new standby, ship an AETHONE release that pins {active, new standby}.
3. Only after that app release is widespread may the old key be retired.

## Revocation (compromise)
1. Add the compromised id to `REVOKED_KEY_IDS`; sign the next release with the
   other pinned key (which must not be compromised). Every app that verifies that
   manifest persists the revocation and from then on rejects the revoked key, even
   for older manifests.
2. Ship an AETHONE release that removes the key from the pinned set and adds it to
   the compiled-in revocation list (covers devices that never saw the manifest).
3. Raise the serial; the app's anti-downgrade floor blocks replays of manifests
   signed earlier with the revoked key.
If **both** pinned keys are compromised, only an app release can recover.
