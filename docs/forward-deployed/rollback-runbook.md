# Hiram Operator Rollback & Recovery Runbook (`RELEASE` / `SITE`)

This runbook governs safe pre-upgrade snapshotting, atomic rollback, and read-only recovery of Hiram worker profiles (`cam`, `cam-v2`, `cam-verify`, `cam-verify-v2`, `orca`, `orca-verify`) and the unified gateway router (`router.db`).

## Non-Negotiable Safety Invariants

1. **Keep binary, journal, authority, pins, and archive together.** Never launch an older binary against a migrated SQLite journal (`PRAGMA application_id = 0x48524D4A` / `0x48524D47`, `PRAGMA user_version` read-only pre-check refuses newer versions fail-closed without mutating bytes).
2. **Never resubmit an observed key to a different authority.** Every key admitted under a newer authority remains anchored to that authority forever.
3. **Never use a non-atomic two-step `rename` for cutover or rollback.** Always exchange directories atomically with `renamex_np(RENAME_SWAP)` (macOS) or `renameat2(RENAME_EXCHANGE)` (Linux) so an old supervisor can never observe an empty path and initialize a second authority.
4. **Preserve displaced newer state read-only as `inactive-<id>`.** Keys committed after the snapshot stay readable via `Lookup` / `Get` without risking mutation or split-brain writes.

---

## 1. Pre-Upgrade Snapshot Procedure

Run for every active profile `$PROFILE` under `$HIRAM_HOME` before replacing binaries:

1. **Stop admission.**
   - Pause API/client intake (stop `hiram serve` or switch site entitlement to `recovery_only`, which refuses `Put` and `Submit` while keeping `Lookup`, `Get`, `Ack`, and `Cancel` available).
2. **Drain active work.**
   - Wait for all running and queued executions to reach a terminal state (`succeeded`, `failed`, or `cancelled`), then send `SIGTERM` to the profile worker so it drains cleanly.
   - Verify zero unfinished jobs:
     ```sh
     sqlite3 "file:$HIRAM_HOME/$PROFILE/data/journal.sqlite3?mode=ro" \
       "SELECT count(*) FROM jobs WHERE receipt IS NULL;"
     # Must return 0.
     ```
3. **Acquire exclusive locks (`LOCK_EX`).**
   - Verify no supervisor or child holds `worker.lock` or `active.lock` by acquiring non-blocking `LOCK_EX` on both files (if either fails with `EWOULDBLOCK`, a worker or escaping descendant is still alive — wait or fence before touching disk).
4. **Checkpoint WAL cleanly (`TRUNCATE`).**
   - While holding `LOCK_EX` on `data/worker.lock` and `data/active.lock`:
     ```sh
     sqlite3 "$HIRAM_HOME/$PROFILE/data/journal.sqlite3" \
       "PRAGMA wal_checkpoint(TRUNCATE); PRAGMA integrity_check; PRAGMA foreign_key_check;"
     ```
   - Confirm `journal.sqlite3-wal` is absent or `0` bytes and `integrity_check` returns `ok`.
5. **Capture immutable snapshot + `SHA256SUMS`.**
   - Copy the checkpointed profile directory, pinned binary, and pin manifest together into a private `0700` directory:
     ```sh
     SNAP="$HIRAM_HOME/.snapshots/<version>-$(date -u +%Y%m%dT%H%M%SZ)/$PROFILE"
     mkdir -p -m 0700 "$SNAP"
     cp -RP "$HIRAM_HOME/$PROFILE" "$SNAP/home"
     cp -p "$(which hiram)" "$SNAP/hiram.bin"
     (cd "$SNAP/home" && find . -type f ! -name 'journal.sqlite3-shm' ! -name 'SHA256SUMS' | LC_ALL=C sort | xargs shasum -a 256 > ../SHA256SUMS)
     (cd "$SNAP/home" && shasum -a 256 -c ../SHA256SUMS)
     ```
   - On Linux, substitute `sha256sum` for `shasum -a 256`. `fsync` the snapshot parent directory.

---

## 2. Atomic Rollback Procedure

Execute when an upgraded release fails site qualification, drifts pins, or must revert to the last verified snapshot `$SNAP`:

1. **Stop admission & drain the upgraded worker.**
   - Stop `hiram serve` and the upgraded `$PROFILE` worker (`SIGTERM`); verify `SELECT count(*) FROM jobs WHERE receipt IS NULL;` equals `0`.
2. **Acquire exclusive `LOCK_EX` on `data/worker.lock` and `data/active.lock`**, then run `PRAGMA wal_checkpoint(TRUNCATE)` on the upgraded journal so every newer committed receipt is flushed into `journal.sqlite3` before archival.
3. **Stage and verify the snapshot on the same filesystem.**
   - Copy `$SNAP/home` into `$HIRAM_HOME/.restore-$PROFILE` on the same mount as `$HIRAM_HOME/$PROFILE` and verify `(cd "$HIRAM_HOME/.restore-$PROFILE" && shasum -a 256 -c "$SNAP/SHA256SUMS")`.
4. **Atomically swap active and staged directories.**
   - **macOS (APFS / HFS+):** `renamex_np("$HIRAM_HOME/$PROFILE", "$HIRAM_HOME/.restore-$PROFILE", RENAME_SWAP)` followed by `fsync` on `$HIRAM_HOME`.
   - **Linux (ext4 / xfs / btrfs):** `renameat2(AT_FDCWD, "$HIRAM_HOME/$PROFILE", AT_FDCWD, "$HIRAM_HOME/.restore-$PROFILE", RENAME_EXCHANGE)` followed by `fsync` on `$HIRAM_HOME`.
   - Never substitute two `mv`/`rename` calls.
5. **Preserve the displaced newer directory read-only as `inactive-<id>`.**
   - Rename the displaced newer directory (`$HIRAM_HOME/.restore-$PROFILE`) to `$HIRAM_HOME/inactive-<utc-or-authority-id>` and lock it read-only:
     ```sh
     INACTIVE="$HIRAM_HOME/inactive-$(date -u +%Y%m%dT%H%M%SZ)"
     mv "$HIRAM_HOME/.restore-$PROFILE" "$INACTIVE"
     find "$INACTIVE" -type f -exec chmod 0400 {} +
     find "$INACTIVE" -type d -exec chmod 0500 {} +
     ```
   - Register `$INACTIVE` as a read-only recovery endpoint (`recovery_endpoints` in gateway / read-only reader) so any key admitted under the newer authority remains retrievable via `Lookup` and `Get`.
6. **Restore matching binary and pin environment.**
   - Install `$SNAP/hiram.bin` alongside the pre-upgrade pin environment (`HIRAM_CAM_*_SHA256` / `HIRAM_ORCA_*_SHA256`), then restart the pre-upgrade worker and gateway.

---

## 3. Emergency `recovery_only` Mode (Entitlement / Revocation / Clock-Rollback)

If offline P-256 verification of `enrollment.v1.json`, monotonic-epoch `revocation.v1.json`, or persisted `last_seen_utc` (`entitlement-state.v1.json`) detects an expired credential, tampered signature, revoked key/site, revocation-epoch downgrade, or backward clock jump:

- The runtime enters **`recovery_only`** mode fail-closed:
  - **`Put` and `Submit` are refused** with error code `recovery_only`.
  - **`Lookup`, `Get`, `Ack`, and `Cancel` remain permitted** so existing receipts and artifacts can always be audited, exported, and acknowledged without stranding evidence.
- Operators must resolve the underlying clock/enrollment/revocation defect and enroll a freshly signed `enrollment.v1.json` + monotonic `revocation.v1.json` before re-enabling admission.

---

## 4. Post-Rollback Verification Checklist

Run offline before re-opening admission:

```sh
python3 -B scripts/qualify-site.py --smoke
python3 -B scripts/gen-sbom.py --check-reproducible
hiram inventory --json
hiram cam inventory --json
```

Confirm:
- Active profile authority matches the pre-upgrade snapshot (`data/authority` + `SHA256SUMS`).
- Retained keys in the restored authority succeed on `Lookup` and `Get`.
- Newer keys committed before rollback remain readable from `inactive-<id>` (`Lookup` / `Get`) and reject any write attempt (`PermissionError` / read-only).
- `run.json` from `scripts/qualify-site.py` records `summary.verdict == "pass"` and zero unexpected failures.
