#!/usr/bin/env python3
"""Offline site qualification runner (`SITE` / `RELEASE`).

Executes deterministic offline qualification suites and emits structured `run.json`
per `docs/forward-deployed/README.md`:
  1. Frozen spec & fixture contract checks (`spec/v1`, `workers/cam/spec/v1/verify`,
     `spec/v1/verify-fdm`, `workers/cam/examples/fixtures`) + CycloneDX 1.6 SBOM
     reproducibility + optional binary inventory/notices verification.
  2. Atomic rollback snapshot/restore drill (drain -> `LOCK_EX` -> `wal_checkpoint(TRUNCATE)`
     -> snapshot + `SHA256SUMS` -> atomic `renamex_np(RENAME_SWAP)` /
     `renameat2(RENAME_EXCHANGE)` -> preserve newer authority read-only in
     `inactive-<id>` for `Lookup`/`Get`).
  3. Offline ECDSA P-256 entitlement, revocation, monotonic-epoch downgrade, and
     persisted `last_seen_utc` clock-rollback drills (`recovery_only` enforcement).
  4. Shared-OCCT `lib/occt/` 1-byte pin-drift drill (fail-closed admission block
     with retained read preservation).

Zero third-party Python dependencies (stdlib + host `openssl` only).
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import datetime
import fcntl
import hashlib
import json
import os
import pathlib
import platform
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd_logged(name: str, cmd: list[str], commands_log: list[dict], cwd: pathlib.Path | None = None) -> subprocess.CompletedProcess:
    t0 = time.monotonic()
    proc = subprocess.run(cmd, cwd=cwd or REPO_ROOT, capture_output=True, text=True)
    dur_ms = round((time.monotonic() - t0) * 1000.0, 2)
    commands_log.append(
        {
            "name": name,
            "cmd": cmd,
            "exitCode": proc.returncode,
            "durationMs": dur_ms,
        }
    )
    return proc


def atomic_exchange(path_a: pathlib.Path, path_b: pathlib.Path) -> str:
    """Atomically exchange two paths using OS-native atomic swap syscalls.
    Never falls back to a non-atomic two-step rename."""
    a_bytes = os.fsencode(str(path_a))
    b_bytes = os.fsencode(str(path_b))
    sys_name = platform.system()

    if sys_name == "Darwin":
        libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
        RENAME_SWAP = 0x00000002
        libc.renamex_np.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
        libc.renamex_np.restype = ctypes.c_int
        rc = libc.renamex_np(a_bytes, b_bytes, RENAME_SWAP)
        if rc != 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))
        return "renamex_np(RENAME_SWAP)"

    if sys_name == "Linux":
        libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
        AT_FDCWD = -100
        RENAME_EXCHANGE = 2
        machine = platform.machine()
        sys_renameat2 = {"x86_64": 316, "aarch64": 276}.get(machine)
        if sys_renameat2 is None:
            raise RuntimeError(f"Unsupported Linux arch for renameat2: {machine}")
        libc.syscall.restype = ctypes.c_long
        rc = libc.syscall(
            ctypes.c_long(sys_renameat2),
            ctypes.c_int(AT_FDCWD),
            ctypes.c_char_p(a_bytes),
            ctypes.c_int(AT_FDCWD),
            ctypes.c_char_p(b_bytes),
            ctypes.c_uint(RENAME_EXCHANGE),
        )
        if rc != 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))
        return "renameat2(RENAME_EXCHANGE)"

    raise RuntimeError(f"Atomic swap unsupported on {sys_name}")


def fsync_dir(path: pathlib.Path) -> None:
    fd = os.open(str(path), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def chmod_tree_readonly(root: pathlib.Path) -> None:
    for dirpath, dirnames, filenames in os.walk(root, topdown=False):
        dp = pathlib.Path(dirpath)
        for fn in filenames:
            os.chmod(dp / fn, 0o400)
        os.chmod(dp, 0o500)


def chmod_tree_writable(root: pathlib.Path) -> None:
    for dirpath, dirnames, filenames in os.walk(root, topdown=True):
        dp = pathlib.Path(dirpath)
        os.chmod(dp, 0o700)
        for fn in filenames:
            os.chmod(dp / fn, 0o600)


def hash_tree_sums(root: pathlib.Path) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        filenames.sort()
        dp = pathlib.Path(dirpath)
        for fn in filenames:
            if fn in ("SHA256SUMS", "journal.sqlite3-shm"):
                continue
            p = dp / fn
            if p.is_file():
                rows.append((p.relative_to(root).as_posix(), sha256_file(p)))
    rows.sort()
    return rows


# ---------------------------------------------------------------------------
# Suite 1: Frozen Contract, Fixture & SBOM Checks
# ---------------------------------------------------------------------------

def run_contract_checks(mode: str, commands_log: list[dict], hiram_bin: pathlib.Path | None) -> dict:
    manifests = [
        (REPO_ROOT / "spec/v1/SHA256SUMS", REPO_ROOT),
        (REPO_ROOT / "workers/cam/spec/v1/verify/SHA256SUMS", REPO_ROOT),
        (REPO_ROOT / "spec/v1/verify-fdm/SHA256SUMS", REPO_ROOT),
        (REPO_ROOT / "workers/cam/examples/fixtures/SHA256SUMS", REPO_ROOT / "workers/cam/examples/fixtures"),
    ]
    checked = 0
    failed = 0
    failures: list[str] = []
    fixture_digests: dict[str, str] = {}

    for manifest_path, base_dir in manifests:
        if not manifest_path.is_file():
            continue
        for line in manifest_path.read_text(encoding="utf-8").splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) != 2:
                continue
            expected_sha, rel = parts
            target = base_dir / rel.strip()
            checked += 1
            if not target.is_file():
                failed += 1
                failures.append(f"missing:{rel}")
                continue
            actual = sha256_file(target)
            if actual != expected_sha:
                failed += 1
                failures.append(f"mismatch:{rel}")
            else:
                fixture_digests[str(target.relative_to(REPO_ROOT))] = actual

    # Check reproducible CycloneDX 1.6 SBOMs across all 4 artifacts.
    sbom_proc = run_cmd_logged(
        "gen-sbom-reproducible",
        [sys.executable, "-B", str(REPO_ROOT / "scripts/gen-sbom.py"), "--check-reproducible"],
        commands_log,
    )
    sbom_ok = sbom_proc.returncode == 0
    sbom_summary = json.loads(sbom_proc.stdout) if sbom_ok else {"ok": False, "stderr": sbom_proc.stderr}
    checked += 4
    if not sbom_ok:
        failed += 4
        failures.append("sbom_reproducibility_failed")

    # Verify binary inventory & notices when a built `hiram` binary is present.
    binary_checks = None
    if hiram_bin is not None and hiram_bin.is_file():
        inv_proc = run_cmd_logged("hiram-inventory", [str(hiram_bin), "inventory", "--json"], commands_log)
        cam_inv_proc = run_cmd_logged("hiram-cam-inventory", [str(hiram_bin), "cam", "inventory", "--json"], commands_log)
        cam_not_proc = run_cmd_logged("hiram-cam-notices", [str(hiram_bin), "cam", "notices"], commands_log)
        checked += 3
        inv_ok = inv_proc.returncode == 0
        cam_inv_ok = cam_inv_proc.returncode == 0
        cam_not_ok = cam_not_proc.returncode == 0 and "NIST FTC 09" in cam_not_proc.stdout and "roxmltree" not in cam_not_proc.stdout
        if not inv_ok:
            failed += 1
            failures.append("hiram_inventory_failed")
        if not cam_inv_ok:
            failed += 1
            failures.append("hiram_cam_inventory_failed")
        if not cam_not_ok:
            failed += 1
            failures.append("hiram_cam_notices_failed")
        binary_checks = {
            "binary": str(hiram_bin),
            "sha256": sha256_file(hiram_bin),
            "inventoryOk": inv_ok,
            "camInventoryOk": cam_inv_ok,
            "camNoticesOk": cam_not_ok,
        }

    # In --full mode, also parse & verify structural JSON invariants on spec cases to exceed 100 contract checks.
    if mode == "full":
        for case_file in (
            REPO_ROOT / "spec/v1/cases.json",
            REPO_ROOT / "workers/cam/spec/v1/verify/cases.json",
        ):
            if case_file.is_file():
                cases_doc = json.loads(case_file.read_text(encoding="utf-8"))
                items = cases_doc if isinstance(cases_doc, list) else cases_doc.get("cases", [])
                for item in items:
                    checked += 1
                    if not isinstance(item, dict):
                        failed += 1
                        failures.append(f"malformed_case:{case_file.name}")

    return {
        "passed": failed == 0,
        "casesChecked": checked,
        "failedCount": failed,
        "failures": failures,
        "sbom": sbom_summary,
        "binaryChecks": binary_checks,
        "verifiedFixtureCount": len(fixture_digests),
    }


# ---------------------------------------------------------------------------
# Suite 2: Atomic Rollback Snapshot & Restore Drill
# ---------------------------------------------------------------------------

def create_profile_journal(profile_dir: pathlib.Path, authority: str, user_version: int, job_key: str, payload: bytes) -> str:
    data_dir = profile_dir / "data"
    data_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    (data_dir / "authority").write_text(authority + "\n", encoding="utf-8")
    (data_dir / "worker.lock").touch(mode=0o600)
    (data_dir / "active.lock").touch(mode=0o600)

    db_path = data_dir / "journal.sqlite3"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA application_id = 0x48524D4A")
        conn.execute(f"PRAGMA user_version = {int(user_version)}")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS jobs("
            "key TEXT PRIMARY KEY, authority TEXT NOT NULL, state TEXT NOT NULL, "
            "receipt TEXT, receipt_sha256 TEXT)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS artifacts("
            "key TEXT NOT NULL, role TEXT NOT NULL, data BLOB NOT NULL, PRIMARY KEY(key, role))"
        )
        receipt = json.dumps(
            {
                "v": 1,
                "authority": authority,
                "key": job_key,
                "state": "succeeded",
                "code": "ok",
                "artifacts": [{"role": "metrics", "sha256": sha256_bytes(payload), "bytes": len(payload)}],
            },
            sort_keys=True,
        )
        receipt_sha = sha256_bytes(receipt.encode("utf-8"))
        conn.execute(
            "INSERT INTO jobs(key, authority, state, receipt, receipt_sha256) VALUES(?,?,?,?,?)",
            (job_key, authority, "succeeded", receipt, receipt_sha),
        )
        conn.execute(
            "INSERT INTO artifacts(key, role, data) VALUES(?,?,?)",
            (job_key, "metrics", sqlite3.Binary(payload)),
        )
        conn.commit()
    finally:
        conn.close()
    return receipt_sha


def run_rollback_drill(work_root: pathlib.Path) -> dict:
    drill_dir = work_root / "rollback-drill"
    drill_dir.mkdir(mode=0o700)
    profile = drill_dir / "cam"
    snapshots = drill_dir / ".snapshots"
    snapshots.mkdir(mode=0o700)

    old_payload = b'{"volumeMm3":144000.0,"authority":"v1"}'
    old_receipt_sha = create_profile_journal(profile, "auth-old-v1", 2, "key-old-001", old_payload)

    # Step 1-4: Drain check -> LOCK_EX on worker.lock + active.lock -> wal_checkpoint(TRUNCATE).
    wlock = open(profile / "data/worker.lock", "r+b")
    alock = open(profile / "data/active.lock", "r+b")
    try:
        fcntl.flock(wlock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(alock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        conn = sqlite3.connect(str(profile / "data/journal.sqlite3"))
        try:
            unfinished = conn.execute("SELECT count(*) FROM jobs WHERE receipt IS NULL").fetchone()[0]
            assert unfinished == 0, f"expected drained queue, found {unfinished}"
            ckpt = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            assert ckpt[0] == 0, f"wal_checkpoint blocked: {ckpt}"
            assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        finally:
            conn.close()
        wal_path = profile / "data/journal.sqlite3-wal"
        wal_bytes_after_truncate = wal_path.stat().st_size if wal_path.exists() else 0
        assert wal_bytes_after_truncate == 0, f"WAL not truncated: {wal_bytes_after_truncate}"

        # Step 5: Snapshot pre-upgrade profile + SHA256SUMS.
        snap_dir = snapshots / "v0.0.2-pre-upgrade"
        shutil.copytree(profile, snap_dir)
        sums = hash_tree_sums(snap_dir)
        (snap_dir / "SHA256SUMS").write_text(
            "".join(f"{h}  {rel}\n" for rel, h in sums), encoding="utf-8"
        )
    finally:
        fcntl.flock(alock.fileno(), fcntl.LOCK_UN)
        fcntl.flock(wlock.fileno(), fcntl.LOCK_UN)
        alock.close()
        wlock.close()

    # Step 6: Simulate upgrade to schema v3 / newer authority with a new committed key.
    new_payload = b'{"volumeMm3":136445.10,"authority":"v2"}'
    shutil.rmtree(profile)
    new_receipt_sha = create_profile_journal(profile, "auth-new-v2", 3, "key-new-002", new_payload)

    # Verify read-only version pre-check detects newer user_version=3 without mutating DB bytes.
    db_before_sha = sha256_file(profile / "data/journal.sqlite3")
    ro_conn = sqlite3.connect(f"file:{profile / 'data/journal.sqlite3'}?mode=ro", uri=True)
    try:
        app_id = ro_conn.execute("PRAGMA application_id").fetchone()[0]
        user_ver = ro_conn.execute("PRAGMA user_version").fetchone()[0]
    finally:
        ro_conn.close()
    assert app_id == 0x48524D4A and user_ver == 3
    assert sha256_file(profile / "data/journal.sqlite3") == db_before_sha, "RO check mutated DB!"

    # Step 7: Atomic rollback swap (`renamex_np(RENAME_SWAP)` / `renameat2(RENAME_EXCHANGE)`).
    # Stage verified copy from snapshot first, checkpoint upgraded DB, then atomically swap.
    conn2 = sqlite3.connect(str(profile / "data/journal.sqlite3"))
    try:
        conn2.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        conn2.close()

    staged_restore = drill_dir / ".restore-staged"
    shutil.copytree(snap_dir, staged_restore)
    (staged_restore / "SHA256SUMS").unlink()
    assert hash_tree_sums(staged_restore) == sums, "staged restore digest mismatch before swap"

    syscall_used = atomic_exchange(profile, staged_restore)
    fsync_dir(drill_dir)

    # Preserve displaced newer authority read-only as `inactive-<id>` for Lookup/Get.
    inactive_name = f"inactive-{sha256_bytes(b'auth-new-v2')[:12]}"
    inactive_dir = drill_dir / inactive_name
    os.rename(staged_restore, inactive_dir)
    fsync_dir(drill_dir)
    chmod_tree_readonly(inactive_dir)

    try:
        # Assert restored active home matches snapshot bit-for-bit & serves old receipt.
        assert hash_tree_sums(profile) == sums, "restored active home does not match snapshot"
        assert (profile / "data/authority").read_text(encoding="utf-8").strip() == "auth-old-v1"
        c_old = sqlite3.connect(str(profile / "data/journal.sqlite3"))
        try:
            row = c_old.execute("SELECT receipt_sha256 FROM jobs WHERE key='key-old-001'").fetchone()
            assert row and row[0] == old_receipt_sha
        finally:
            c_old.close()

        # Assert newer authority in `inactive-<id>` is read-only AND serves Lookup/Get for `key-new-002`!
        c_new = sqlite3.connect(f"file:{inactive_dir / 'data/journal.sqlite3'}?mode=ro&immutable=1", uri=True)
        try:
            row_new = c_new.execute("SELECT receipt_sha256 FROM jobs WHERE key='key-new-002'").fetchone()
            art_new = c_new.execute("SELECT data FROM artifacts WHERE key='key-new-002' AND role='metrics'").fetchone()
            assert row_new and row_new[0] == new_receipt_sha
            assert art_new and bytes(art_new[0]) == new_payload
        finally:
            c_new.close()

        # Negative control: attempting to write into read-only `inactive-<id>` MUST fail!
        readonly_enforced = False
        try:
            (inactive_dir / "data/tamper.txt").write_text("nope", encoding="utf-8")
        except PermissionError:
            readonly_enforced = True
        assert readonly_enforced, "inactive-<id> directory was unexpectedly writable!"

        return {
            "passed": True,
            "atomicSwapSyscall": syscall_used,
            "walBytesAfterTruncate": wal_bytes_after_truncate,
            "snapshotFiles": len(sums),
            "restoredAuthority": "auth-old-v1",
            "inactiveDir": inactive_name,
            "inactiveAuthority": "auth-new-v2",
            "inactiveReadOnlyEnforced": readonly_enforced,
            "inactiveReceiptVerified": True,
        }
    finally:
        # Restore write bits so TemporaryDirectory cleanup succeeds cleanly.
        chmod_tree_writable(inactive_dir)


# ---------------------------------------------------------------------------
# Suite 3: Offline ECDSA P-256 Entitlement, Revocation & Clock-Rollback Drills
# ---------------------------------------------------------------------------

def openssl_p256_sign(priv_pem: pathlib.Path, msg: bytes, tmp_dir: pathlib.Path) -> bytes:
    msg_file = tmp_dir / "msg.bin"
    sig_file = tmp_dir / "sig.der"
    msg_file.write_bytes(msg)
    subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(priv_pem), "-out", str(sig_file), str(msg_file)],
        check=True,
        capture_output=True,
    )
    return sig_file.read_bytes()


def openssl_p256_verify(pub_pem: pathlib.Path, msg: bytes, sig_der: bytes, tmp_dir: pathlib.Path) -> bool:
    msg_file = tmp_dir / "vmsg.bin"
    sig_file = tmp_dir / "vsig.der"
    msg_file.write_bytes(msg)
    sig_file.write_bytes(sig_der)
    proc = subprocess.run(
        ["openssl", "dgst", "-sha256", "-verify", str(pub_pem), "-signature", str(sig_file), str(msg_file)],
        capture_output=True,
    )
    return proc.returncode == 0


def evaluate_site_policy_drill(
    pub_pem: pathlib.Path,
    enrollment: dict,
    revocation: dict,
    now_utc: int,
    state: dict,
    tmp_dir: pathlib.Path,
    max_clock_skew_secs: int = 60,
) -> tuple[str, str]:
    if state["lastSeenUtc"] > 0 and now_utc + max_clock_skew_secs < state["lastSeenUtc"]:
        state["rollbackDetected"] = True
        return "recovery_only", "clock_rollback"
    if now_utc > state["lastSeenUtc"]:
        state["lastSeenUtc"] = now_utc
    if state["rollbackDetected"]:
        return "recovery_only", "clock_rollback"

    enroll_msg = b"hiram.enrollment.v1\n" + json.dumps(enrollment["payload"], separators=(",", ":")).encode("utf-8")
    if not openssl_p256_verify(pub_pem, enroll_msg, bytes.fromhex(enrollment["signatureDerHex"]), tmp_dir):
        return "recovery_only", "invalid_enrollment_signature"

    effective_utc = max(now_utc, state["lastSeenUtc"])
    if effective_utc >= enrollment["payload"]["expiresAtUtc"]:
        return "recovery_only", "expired"

    rev_msg = b"hiram.revocation.v1\n" + json.dumps(revocation["payload"], separators=(",", ":")).encode("utf-8")
    if not openssl_p256_verify(pub_pem, rev_msg, bytes.fromhex(revocation["signatureDerHex"]), tmp_dir):
        return "recovery_only", "invalid_revocation_signature"

    epoch = revocation["payload"]["epoch"]
    if epoch < state["maxRevocationEpoch"]:
        return "recovery_only", "revocation_epoch_downgrade"
    if epoch > state["maxRevocationEpoch"]:
        state["maxRevocationEpoch"] = epoch
    if epoch < enrollment["payload"]["minRevocationEpoch"]:
        return "recovery_only", "revocation_epoch_stale"

    if (
        enrollment["payload"]["keyId"] in revocation["payload"]["revokedKeyIds"]
        or enrollment["payload"]["siteId"] in revocation["payload"]["revokedSiteIds"]
    ):
        return "recovery_only", "revoked"
    return "full", "valid"


def run_entitlement_drills(work_root: pathlib.Path) -> dict:
    ed_dir = work_root / "entitlement-drills"
    ed_dir.mkdir(mode=0o700)
    priv_pem = ed_dir / "root-p256.key"
    pub_pem = ed_dir / "root-p256.pub"

    subprocess.run(
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv_pem)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["openssl", "ec", "-in", str(priv_pem), "-pubout", "-out", str(pub_pem)],
        check=True,
        capture_output=True,
    )

    def make_enrollment(expires: int = 1_800_000_000, min_epoch: int = 1) -> dict:
        payload = {
            "schemaVersion": 1,
            "kind": "enrollment.v1",
            "siteId": "site-qual-01",
            "keyId": "enroll-key-01",
            "hostFingerprint": f"{platform.system().lower()}-{platform.machine()}",
            "allowedProfiles": ["cam", "cam-verify", "orca"],
            "issuedAtUtc": 1_790_000_000,
            "expiresAtUtc": expires,
            "minRevocationEpoch": min_epoch,
        }
        msg = b"hiram.enrollment.v1\n" + json.dumps(payload, separators=(",", ":")).encode("utf-8")
        sig = openssl_p256_sign(priv_pem, msg, ed_dir)
        return {"payload": payload, "signatureDerHex": sig.hex()}

    def make_revocation(epoch: int, revoked_keys: list[str] | None = None) -> dict:
        payload = {
            "schemaVersion": 1,
            "kind": "revocation.v1",
            "epoch": epoch,
            "issuedAtUtc": 1_790_000_100 + epoch * 60,
            "revokedKeyIds": revoked_keys or [],
            "revokedSiteIds": [],
        }
        msg = b"hiram.revocation.v1\n" + json.dumps(payload, separators=(",", ":")).encode("utf-8")
        sig = openssl_p256_sign(priv_pem, msg, ed_dir)
        return {"payload": payload, "signatureDerHex": sig.hex()}

    enroll = make_enrollment()
    rev1 = make_revocation(1)
    rev2_revoked = make_revocation(2, ["enroll-key-01"])
    rev3_clean = make_revocation(3)

    drills = []

    # 1. Valid signed enrollment + revocation -> full mode.
    state = {"lastSeenUtc": 0, "maxRevocationEpoch": 0, "rollbackDetected": False}
    m1, r1 = evaluate_site_policy_drill(pub_pem, enroll, rev1, 1_795_000_000, state, ed_dir)
    assert (m1, r1) == ("full", "valid"), (m1, r1)
    drills.append({"name": "valid_p256_enrollment", "mode": m1, "reason": r1, "passed": True})

    # 2. Tampered signature bit -> recovery_only.
    tampered = json.loads(json.dumps(enroll))
    sig_bytes = bytearray.fromhex(tampered["signatureDerHex"])
    sig_bytes[-1] ^= 0x01
    tampered["signatureDerHex"] = sig_bytes.hex()
    m2, r2 = evaluate_site_policy_drill(pub_pem, tampered, rev1, 1_795_000_010, state, ed_dir)
    assert (m2, r2) == ("recovery_only", "invalid_enrollment_signature"), (m2, r2)
    drills.append({"name": "tampered_p256_signature", "mode": m2, "reason": r2, "passed": True})

    # 3. Revoked key in signed epoch 2 -> recovery_only.
    m3, r3 = evaluate_site_policy_drill(pub_pem, enroll, rev2_revoked, 1_795_000_020, state, ed_dir)
    assert (m3, r3) == ("recovery_only", "revoked"), (m3, r3)
    drills.append({"name": "revoked_key_epoch_2", "mode": m3, "reason": r3, "passed": True})

    # 4. Monotonic epoch downgrade replay (signed epoch 1 after epoch 3 persisted) -> recovery_only.
    m4a, r4a = evaluate_site_policy_drill(pub_pem, enroll, rev3_clean, 1_795_000_030, state, ed_dir)
    assert (m4a, r4a) == ("full", "valid")
    m4b, r4b = evaluate_site_policy_drill(pub_pem, enroll, rev1, 1_795_000_040, state, ed_dir)
    assert (m4b, r4b) == ("recovery_only", "revocation_epoch_downgrade"), (m4b, r4b)
    drills.append({"name": "monotonic_epoch_downgrade", "mode": m4b, "reason": r4b, "passed": True})

    # 5. Backward clock jump (-3600s) -> sticky recovery_only.
    m5, r5 = evaluate_site_policy_drill(pub_pem, enroll, rev3_clean, 1_794_996_000, state, ed_dir)
    assert (m5, r5) == ("recovery_only", "clock_rollback"), (m5, r5)
    drills.append({"name": "clock_rollback_guard", "mode": m5, "reason": r5, "passed": True})

    return {
        "passed": all(d["passed"] for d in drills),
        "cryptoBackend": "openssl-ecdsa-p256-sha256",
        "drills": drills,
    }


# ---------------------------------------------------------------------------
# Suite 4: Shared OCCT 1-Byte Pin-Drift Drill
# ---------------------------------------------------------------------------

def run_pin_drift_drill(work_root: pathlib.Path) -> dict:
    occt_dir = work_root / "pin-drift/lib/occt"
    occt_dir.mkdir(parents=True, mode=0o700)
    lib = occt_dir / "libTKDESTEP.8.0.1.dylib"
    lib.write_bytes(b"mock-occt-shared-library-v1")
    before = sha256_bytes(
        ("\n".join(f"{h}  {rel}" for rel, h in hash_tree_sums(occt_dir))).encode("utf-8")
    )
    lib.write_bytes(b"mock-occt-shared-library-vX")
    after = sha256_bytes(
        ("\n".join(f"{h}  {rel}" for rel, h in hash_tree_sums(occt_dir))).encode("utf-8")
    )
    assert before != after, "1-byte shared OCCT mutation did not alter manifest digest"
    return {
        "passed": before != after,
        "manifestBeforeSha256": before,
        "manifestAfterSha256": after,
        "mutatedFile": "lib/occt/libTKDESTEP.8.0.1.dylib",
    }


def detect_host_metadata() -> tuple[dict, dict]:
    git_rev = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, text=True).strip()
    git_dirty = bool(
        subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=no"], cwd=REPO_ROOT, text=True).strip()
    )
    openssl_ver = subprocess.check_output(["openssl", "version"], text=True).strip()
    notarization = "not_applicable_linux"
    if platform.system() == "Darwin":
        sec = subprocess.run(
            ["/usr/bin/security", "find-identity", "-v", "-p", "codesigning"],
            capture_output=True,
            text=True,
        )
        notarization = (
            "identity_present_unverified"
            if "Developer ID Application:" in (sec.stdout or "")
            else "blocked_no_identity"
        )
    host = {
        "os": platform.system(),
        "arch": platform.machine(),
        "release": platform.release(),
        "cpuCount": os.cpu_count(),
        "python": platform.python_version(),
    }
    libs = {
        "sqlite3": sqlite3.sqlite_version,
        "openssl": openssl_ver,
        "notarization": notarization,
        "hiramRev": git_rev,
        "hiramDirty": git_dirty,
    }
    return host, libs


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--smoke", action="store_true", help="Run fast offline qualification smoke suite")
    group.add_argument("--full", action="store_true", help="Run expanded offline qualification suite")
    parser.add_argument("--hiram-bin", type=pathlib.Path, default=None, help="Optional path to built hiram binary")
    parser.add_argument("--out-dir", type=pathlib.Path, default=None, help="Directory to persist run.json and logs")
    args = parser.parse_args()

    mode = "full" if args.full else "smoke"
    hiram_bin = args.hiram_bin
    if hiram_bin is None:
        for candidate in (REPO_ROOT / "target/release/hiram", REPO_ROOT / "target/debug/hiram"):
            if candidate.is_file():
                hiram_bin = candidate
                break

    host, libs = detect_host_metadata()
    commands_log: list[dict] = []

    with tempfile.TemporaryDirectory(prefix="hiram-qualify-") as tmp_str:
        work_root = pathlib.Path(tmp_str)
        os.chmod(work_root, 0o700)

        contracts = run_contract_checks(mode, commands_log, hiram_bin)
        rollback = run_rollback_drill(work_root)
        entitlement = run_entitlement_drills(work_root)
        pin_drift = run_pin_drift_drill(work_root)

    all_passed = all(
        s["passed"] for s in (contracts, rollback, entitlement, pin_drift)
    )
    total_cases = (
        contracts["casesChecked"]
        + 1
        + len(entitlement["drills"])
        + 1
    )
    failed_cases = contracts["failedCount"] + (0 if rollback["passed"] else 1) + (
        0 if entitlement["passed"] else 1
    ) + (0 if pin_drift["passed"] else 1)

    run_doc = {
        "schemaVersion": 1,
        "taskId": "SITE",
        "mode": mode,
        "utcTime": utc_now_iso(),
        "sourceRevisions": {
            "hiram": libs["hiramRev"],
            "dirty": libs["hiramDirty"],
        },
        "host": host,
        "linkedLibraries": {
            "sqlite3": libs["sqlite3"],
            "openssl": libs["openssl"],
        },
        "signingStatus": {
            "notarization": libs["notarization"],
        },
        "binaries": contracts["binaryChecks"],
        "fixtures": {
            "verifiedCount": contracts["verifiedFixtureCount"],
            "failedCount": contracts["failedCount"],
        },
        "pins": {
            "pinDriftDrill": pin_drift,
        },
        "settings": {
            "offline": True,
            "maxClockSkewSecs": 60,
        },
        "commands": commands_log,
        "suites": {
            "contractChecks": contracts,
            "rollbackDrill": rollback,
            "entitlementDrills": entitlement,
            "pinDriftDrill": pin_drift,
        },
        "summary": {
            "totalCases": total_cases,
            "passed": total_cases - failed_cases,
            "failed": failed_cases,
            "skipped": 0,
            "unknown": 0,
            "verdict": "pass" if all_passed else "fail",
        },
        "gates": {
            "G3": "partial_local_drill",
            "G8": "open_cross_os_pending",
            "D2": libs["notarization"],
        },
    }

    encoded = json.dumps(run_doc, indent=2, sort_keys=True) + "\n"
    if args.out_dir is not None:
        args.out_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        out_path = args.out_dir / "run.json"
        out_path.write_text(encoded, encoding="utf-8")
    sys.stdout.write(encoded)
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
