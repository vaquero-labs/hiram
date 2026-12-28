//! Offline ECDSA P-256 site entitlement verification, monotonic revocation epoch
//! enforcement, and persisted `last_seen_utc` clock-rollback detection (`SITE`).
//!
//! Zero third-party Rust crates:
//! - macOS: `Security.framework` (`SecKeyCreateWithData` + `SecKeyVerifySignature`
//!   with `kSecKeyAlgorithmECDSASignatureMessageX962SHA256`)
//! - Linux: OpenSSL `libcrypto` (`d2i_PUBKEY` + `EVP_DigestVerify*` with `EVP_sha256`)
//! - Windows: `bcrypt.dll` (`BCryptImportKeyPair` + `BCryptVerifySignature`)
//! - Portable pure-Rust NIST P-256 (`secp256r1`) verifier as pre-check & fallback.
//!
//! Any expired, revoked, invalid-signature, downgraded-epoch, or clock-rollback
//! condition enters **`AccessMode::RecoveryOnly`**: new admissions (`Put` / `Submit`)
//! are refused fail-closed with `"recovery_only"`, while `Lookup` / `Get` / `Ack` /
//! `Cancel` remain permitted so retained evidence is never stranded.

use crate::protocol::Op;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

pub const ENROLLMENT_SCHEMA_VERSION: u32 = 1;
pub const ENROLLMENT_KIND: &str = "enrollment.v1";
pub const REVOCATION_SCHEMA_VERSION: u32 = 1;
pub const REVOCATION_KIND: &str = "revocation.v1";
pub const GUARD_STATE_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_MAX_CLOCK_SKEW_SECS: u64 = 60;

const ENROLLMENT_DOMAIN: &[u8] = b"hiram.enrollment.v1\n";
const REVOCATION_DOMAIN: &[u8] = b"hiram.revocation.v1\n";

/// P-256 SubjectPublicKeyInfo (SPKI) ASN.1 DER prefix for a 65-byte uncompressed SEC1 point.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// Site access mode produced by entitlement & clock-rollback evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessMode {
    /// Normal operation: admission and evidence retrieval both permitted.
    Full,
    /// Fail-closed recovery mode: refuses `Put` and `Submit` (`"recovery_only"`),
    /// while preserving `Lookup`, `Get`, `Ack`, and `Cancel` for retained evidence.
    RecoveryOnly,
}

/// Abstract worker operation checked against an `EntitlementDecision`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardedOp {
    Put,
    Submit,
    Lookup,
    Get,
    Ack,
    Cancel,
}

impl AccessMode {
    pub fn check_op(self, op: GuardedOp) -> crate::Result<()> {
        match (self, op) {
            (Self::Full, _) => Ok(()),
            (Self::RecoveryOnly, GuardedOp::Put | GuardedOp::Submit) => Err("recovery_only"),
            (
                Self::RecoveryOnly,
                GuardedOp::Lookup | GuardedOp::Get | GuardedOp::Ack | GuardedOp::Cancel,
            ) => Ok(()),
        }
    }

    pub fn check_protocol_op(self, op: &Op) -> crate::Result<()> {
        let mapped = match op {
            Op::Capabilities => return Ok(()),
            Op::Put(..) => GuardedOp::Put,
            Op::Submit(..) => GuardedOp::Submit,
            Op::Lookup(..) => GuardedOp::Lookup,
            Op::Get(..) => GuardedOp::Get,
            Op::Ack(..) => GuardedOp::Ack,
            Op::Cancel(..) => GuardedOp::Cancel,
        };
        self.check_op(mapped)
    }
}

/// Structured reason explaining why a site is in `Full` or `RecoveryOnly` mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntitlementReason {
    Valid,
    MissingEnrollment,
    InvalidEnrollment,
    InvalidEnrollmentSignature,
    NotYetValid,
    Expired,
    InvalidRevocation,
    InvalidRevocationSignature,
    RevocationEpochStale,
    RevocationEpochDowngrade,
    Revoked,
    ClockRollback,
    CorruptGuardState,
}

impl EntitlementReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::MissingEnrollment => "missing_enrollment",
            Self::InvalidEnrollment => "invalid_enrollment",
            Self::InvalidEnrollmentSignature => "invalid_enrollment_signature",
            Self::NotYetValid => "not_yet_valid",
            Self::Expired => "expired",
            Self::InvalidRevocation => "invalid_revocation",
            Self::InvalidRevocationSignature => "invalid_revocation_signature",
            Self::RevocationEpochStale => "revocation_epoch_stale",
            Self::RevocationEpochDowngrade => "revocation_epoch_downgrade",
            Self::Revoked => "revoked",
            Self::ClockRollback => "clock_rollback",
            Self::CorruptGuardState => "corrupt_guard_state",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnrollmentPayloadV1 {
    pub schema_version: u32,
    pub kind: String,
    pub site_id: String,
    pub key_id: String,
    pub host_fingerprint: String,
    pub allowed_profiles: Vec<String>,
    pub issued_at_utc: u64,
    pub expires_at_utc: u64,
    pub min_revocation_epoch: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedEnrollmentV1 {
    pub payload: EnrollmentPayloadV1,
    /// Lowercase hex ASN.1 X9.62 DER ECDSA P-256 SHA-256 signature over
    /// `canonical_enrollment_signing_bytes(&payload)`.
    pub signature_der_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevocationPayloadV1 {
    pub schema_version: u32,
    pub kind: String,
    pub epoch: u64,
    pub issued_at_utc: u64,
    #[serde(default)]
    pub revoked_key_ids: Vec<String>,
    #[serde(default)]
    pub revoked_site_ids: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedRevocationV1 {
    pub payload: RevocationPayloadV1,
    /// Lowercase hex ASN.1 X9.62 DER ECDSA P-256 SHA-256 signature over
    /// `canonical_revocation_signing_bytes(&payload)`.
    pub signature_der_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key_id: Option<String>,
}

/// Persisted monotonic high-water marks for clock-rollback and revocation-epoch
/// downgrade detection (`entitlement-state.v1.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EntitlementGuardState {
    pub schema_version: u32,
    pub last_seen_utc: u64,
    pub max_revocation_epoch: u64,
    #[serde(default)]
    pub rollback_detected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reason: Option<String>,
}

impl Default for EntitlementGuardState {
    fn default() -> Self {
        Self {
            schema_version: GUARD_STATE_SCHEMA_VERSION,
            last_seen_utc: 0,
            max_revocation_epoch: 0,
            rollback_detected: false,
            last_reason: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntitlementDecision {
    pub mode: AccessMode,
    pub reason: EntitlementReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    pub revocation_epoch: u64,
    pub last_seen_utc: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_utc: Option<u64>,
}

impl EntitlementDecision {
    pub fn is_recovery_only(&self) -> bool {
        self.mode == AccessMode::RecoveryOnly
    }

    pub fn check_op(&self, op: GuardedOp) -> crate::Result<()> {
        self.mode.check_op(op)
    }

    pub fn check_protocol_op(&self, op: &Op) -> crate::Result<()> {
        self.mode.check_protocol_op(op)
    }
}

/// Domain-separated canonical signing bytes for `enrollment.v1.json`.
pub fn canonical_enrollment_signing_bytes(payload: &EnrollmentPayloadV1) -> crate::Result<Vec<u8>> {
    let json = serde_json::to_vec(payload).map_err(|_| "bad_request")?;
    let mut out = Vec::with_capacity(ENROLLMENT_DOMAIN.len() + json.len());
    out.extend_from_slice(ENROLLMENT_DOMAIN);
    out.extend_from_slice(&json);
    Ok(out)
}

/// Domain-separated canonical signing bytes for `revocation.v1.json`.
pub fn canonical_revocation_signing_bytes(payload: &RevocationPayloadV1) -> crate::Result<Vec<u8>> {
    let json = serde_json::to_vec(payload).map_err(|_| "bad_request")?;
    let mut out = Vec::with_capacity(REVOCATION_DOMAIN.len() + json.len());
    out.extend_from_slice(REVOCATION_DOMAIN);
    out.extend_from_slice(&json);
    Ok(out)
}

fn validate_enrollment_payload(p: &EnrollmentPayloadV1) -> bool {
    p.schema_version == ENROLLMENT_SCHEMA_VERSION
        && p.kind == ENROLLMENT_KIND
        && !p.site_id.trim().is_empty()
        && !p.key_id.trim().is_empty()
        && !p.host_fingerprint.trim().is_empty()
        && !p.allowed_profiles.is_empty()
        && p.allowed_profiles.iter().all(|s| !s.trim().is_empty())
        && p.expires_at_utc > p.issued_at_utc
}

fn validate_revocation_payload(p: &RevocationPayloadV1) -> bool {
    p.schema_version == REVOCATION_SCHEMA_VERSION && p.kind == REVOCATION_KIND
}

/// Evaluate an enrollment + optional revocation list against a trusted P-256 root
/// public key, current UTC wall clock, and persisted monotonic guard state.
///
/// Updates `state` in place (advancing `last_seen_utc` and `max_revocation_epoch`
/// strictly monotonically, and latching `rollback_detected` if a backward clock
/// jump or revocation epoch downgrade is observed).
pub fn evaluate_entitlement(
    enrollment_json: Option<&[u8]>,
    revocation_json: Option<&[u8]>,
    trusted_pubkey_hex: &str,
    now_utc: u64,
    max_clock_skew_secs: u64,
    state: &mut EntitlementGuardState,
) -> EntitlementDecision {
    let make_decision = |mode: AccessMode,
                             reason: EntitlementReason,
                             site_id: Option<String>,
                             key_id: Option<String>,
                             expires_at_utc: Option<u64>,
                             state: &mut EntitlementGuardState| {
        state.last_reason = Some(reason.as_str().to_owned());
        EntitlementDecision {
            mode,
            reason,
            site_id,
            key_id,
            revocation_epoch: state.max_revocation_epoch,
            last_seen_utc: state.last_seen_utc,
            expires_at_utc,
        }
    };

    // 1. Persisted clock-rollback check runs first so rolling the clock backward
    //    always traps into recovery_only and can never un-expire an enrollment.
    if state.last_seen_utc > 0 && now_utc.saturating_add(max_clock_skew_secs) < state.last_seen_utc
    {
        state.rollback_detected = true;
        return make_decision(
            AccessMode::RecoveryOnly,
            EntitlementReason::ClockRollback,
            None,
            None,
            None,
            state,
        );
    }
    if now_utc > state.last_seen_utc {
        state.last_seen_utc = now_utc;
    }
    if state.rollback_detected {
        return make_decision(
            AccessMode::RecoveryOnly,
            EntitlementReason::ClockRollback,
            None,
            None,
            None,
            state,
        );
    }

    // 2. Parse and verify signed enrollment.v1.json.
    let Some(raw_enrollment) = enrollment_json else {
        return make_decision(
            AccessMode::RecoveryOnly,
            EntitlementReason::MissingEnrollment,
            None,
            None,
            None,
            state,
        );
    };
    let Ok(enrollment) = serde_json::from_slice::<SignedEnrollmentV1>(raw_enrollment) else {
        return make_decision(
            AccessMode::RecoveryOnly,
            EntitlementReason::InvalidEnrollment,
            None,
            None,
            None,
            state,
        );
    };
    if !validate_enrollment_payload(&enrollment.payload) {
        return make_decision(
            AccessMode::RecoveryOnly,
            EntitlementReason::InvalidEnrollment,
            Some(enrollment.payload.site_id),
            Some(enrollment.payload.key_id),
            Some(enrollment.payload.expires_at_utc),
            state,
        );
    }
    let site_id = Some(enrollment.payload.site_id.clone());
    let key_id = Some(enrollment.payload.key_id.clone());
    let expires_at = Some(enrollment.payload.expires_at_utc);

    let Ok(enroll_msg) = canonical_enrollment_signing_bytes(&enrollment.payload) else {
        return make_decision(
            AccessMode::RecoveryOnly,
            EntitlementReason::InvalidEnrollment,
            site_id,
            key_id,
            expires_at,
            state,
        );
    };
    if verify_p256_ecdsa_sha256(trusted_pubkey_hex, &enroll_msg, &enrollment.signature_der_hex)
        .is_err()
    {
        return make_decision(
            AccessMode::RecoveryOnly,
            EntitlementReason::InvalidEnrollmentSignature,
            site_id,
            key_id,
            expires_at,
            state,
        );
    }

    // 3. Evaluate temporal validity against effective monotonic UTC time.
    let effective_utc = now_utc.max(state.last_seen_utc);
    if effective_utc < enrollment.payload.issued_at_utc {
        return make_decision(
            AccessMode::RecoveryOnly,
            EntitlementReason::NotYetValid,
            site_id,
            key_id,
            expires_at,
            state,
        );
    }
    if effective_utc >= enrollment.payload.expires_at_utc {
        return make_decision(
            AccessMode::RecoveryOnly,
            EntitlementReason::Expired,
            site_id,
            key_id,
            expires_at,
            state,
        );
    }

    // 4. Verify optional/required revocation.v1.json and enforce monotonic epochs.
    if let Some(raw_revocation) = revocation_json {
        let Ok(revocation) = serde_json::from_slice::<SignedRevocationV1>(raw_revocation) else {
            return make_decision(
                AccessMode::RecoveryOnly,
                EntitlementReason::InvalidRevocation,
                site_id,
                key_id,
                expires_at,
                state,
            );
        };
        if !validate_revocation_payload(&revocation.payload) {
            return make_decision(
                AccessMode::RecoveryOnly,
                EntitlementReason::InvalidRevocation,
                site_id,
                key_id,
                expires_at,
                state,
            );
        }
        let Ok(rev_msg) = canonical_revocation_signing_bytes(&revocation.payload) else {
            return make_decision(
                AccessMode::RecoveryOnly,
                EntitlementReason::InvalidRevocation,
                site_id,
                key_id,
                expires_at,
                state,
            );
        };
        if verify_p256_ecdsa_sha256(trusted_pubkey_hex, &rev_msg, &revocation.signature_der_hex)
            .is_err()
        {
            return make_decision(
                AccessMode::RecoveryOnly,
                EntitlementReason::InvalidRevocationSignature,
                site_id,
                key_id,
                expires_at,
                state,
            );
        }
        if revocation.payload.epoch < state.max_revocation_epoch {
            return make_decision(
                AccessMode::RecoveryOnly,
                EntitlementReason::RevocationEpochDowngrade,
                site_id,
                key_id,
                expires_at,
                state,
            );
        }
        if revocation.payload.epoch > state.max_revocation_epoch {
            state.max_revocation_epoch = revocation.payload.epoch;
        }
        if revocation.payload.epoch < enrollment.payload.min_revocation_epoch {
            return make_decision(
                AccessMode::RecoveryOnly,
                EntitlementReason::RevocationEpochStale,
                site_id,
                key_id,
                expires_at,
                state,
            );
        }
        if revocation
            .payload
            .revoked_key_ids
            .iter()
            .any(|id| id == &enrollment.payload.key_id)
            || revocation
                .payload
                .revoked_site_ids
                .iter()
                .any(|id| id == &enrollment.payload.site_id)
        {
            return make_decision(
                AccessMode::RecoveryOnly,
                EntitlementReason::Revoked,
                site_id,
                key_id,
                expires_at,
                state,
            );
        }
    } else if enrollment.payload.min_revocation_epoch > 0 || state.max_revocation_epoch > 0 {
        return make_decision(
            AccessMode::RecoveryOnly,
            EntitlementReason::RevocationEpochStale,
            site_id,
            key_id,
            expires_at,
            state,
        );
    }

    make_decision(
        AccessMode::Full,
        EntitlementReason::Valid,
        site_id,
        key_id,
        expires_at,
        state,
    )
}

/// Load `entitlement-state.v1.json` from `state_dir`. Missing file returns a fresh
/// default state; corrupt JSON fails closed with `Err("corrupt_entitlement_state")`.
pub fn load_guard_state(state_dir: &Path) -> crate::Result<EntitlementGuardState> {
    let path = state_dir.join("entitlement-state.v1.json");
    if !path.try_exists().map_err(|_| "corrupt_entitlement_state")? {
        return Ok(EntitlementGuardState::default());
    }
    let bytes = fs::read(&path).map_err(|_| "corrupt_entitlement_state")?;
    let state: EntitlementGuardState =
        serde_json::from_slice(&bytes).map_err(|_| "corrupt_entitlement_state")?;
    if state.schema_version != GUARD_STATE_SCHEMA_VERSION {
        return Err("corrupt_entitlement_state");
    }
    Ok(state)
}

/// Atomically persist `entitlement-state.v1.json` (`0o600`, `sync_all`, rename, dir sync).
pub fn save_guard_state(state_dir: &Path, state: &EntitlementGuardState) -> crate::Result<()> {
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;

    let bytes = serde_json::to_vec_pretty(state).map_err(|_| "storage_pressure")?;
    let tmp = state_dir.join(format!(
        ".entitlement-state.{}.tmp",
        super::random_id().map_err(|_| "storage_pressure")?
    ));
    let mut opts = File::options();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts.open(&tmp).map_err(|_| "storage_pressure")?;
    file.write_all(&bytes).map_err(|_| "storage_pressure")?;
    file.write_all(b"\n").map_err(|_| "storage_pressure")?;
    file.sync_all().map_err(|_| "storage_pressure")?;
    drop(file);
    fs::rename(&tmp, state_dir.join("entitlement-state.v1.json"))
        .map_err(|_| "storage_pressure")?;
    if let Ok(dir) = File::open(state_dir) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// File-backed site entitlement evaluation with atomic persistence of `last_seen_utc`
/// and `max_revocation_epoch`. Always fails closed to `AccessMode::RecoveryOnly` on
/// any corrupt state, missing/invalid enrollment, revocation, or clock rollback.
pub fn evaluate_site_dir(
    state_dir: &Path,
    enrollment_path: &Path,
    revocation_path: Option<&Path>,
    trusted_pubkey_hex: &str,
    now_utc: u64,
    max_clock_skew_secs: u64,
) -> EntitlementDecision {
    let mut state = match load_guard_state(state_dir) {
        Ok(s) => s,
        Err(_) => {
            return EntitlementDecision {
                mode: AccessMode::RecoveryOnly,
                reason: EntitlementReason::CorruptGuardState,
                site_id: None,
                key_id: None,
                revocation_epoch: 0,
                last_seen_utc: 0,
                expires_at_utc: None,
            };
        }
    };
    let enrollment_bytes = fs::read(enrollment_path).ok();
    let revocation_bytes = revocation_path.and_then(|p| fs::read(p).ok());
    let decision = evaluate_entitlement(
        enrollment_bytes.as_deref(),
        revocation_bytes.as_deref(),
        trusted_pubkey_hex,
        now_utc,
        max_clock_skew_secs,
        &mut state,
    );
    let _ = save_guard_state(state_dir, &state);
    decision
}

// ---------------------------------------------------------------------------
// Hex, ASN.1 X9.62 DER & SEC1 P-256 Parsing
// ---------------------------------------------------------------------------

fn decode_hex(s: &str) -> crate::Result<Vec<u8>> {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.len() % 2 != 0 {
        return Err("invalid_signature");
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let bytes = trimmed.as_bytes();
    for &[hi_b, lo_b] in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> crate::Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("invalid_signature"),
    }
}

/// Parse a P-256 public key from either:
/// - 65-byte uncompressed SEC1 hex (`04 || X(32) || Y(32)`), OR
/// - 91-byte P-256 SubjectPublicKeyInfo (SPKI) ASN.1 DER hex.
///
/// Validates that `(X, Y)` lies strictly on NIST P-256 (`secp256r1`).
fn parse_p256_public_key_uncompressed(pubkey_hex: &str) -> crate::Result<[u8; 65]> {
    let raw = decode_hex(pubkey_hex)?;
    let sec1: &[u8] = if raw.len() == 65 && raw[0] == 0x04 {
        &raw
    } else if raw.len() == 91 && raw[..26] == P256_SPKI_PREFIX && raw[26] == 0x04 {
        &raw[26..]
    } else {
        return Err("invalid_signature");
    };
    let mut out = [0u8; 65];
    out.copy_from_slice(sec1);
    p256::validate_public_key(&out)?;
    Ok(out)
}

/// Strictly parse an ASN.1 X9.62 DER ECDSA signature `SEQUENCE { INTEGER r, INTEGER s }`
/// into 32-byte big-endian `(r, s)` scalars in `[1, n-1]`. Rejects trailing garbage,
/// indefinite lengths, non-minimal integer encodings, and out-of-range scalars.
fn parse_der_ecdsa_rs(der: &[u8]) -> crate::Result<([u8; 32], [u8; 32])> {
    if der.len() < 8 || der.len() > 74 || der[0] != 0x30 {
        return Err("invalid_signature");
    }
    let seq_len = der[1] as usize;
    if seq_len >= 0x80 || 2 + seq_len != der.len() {
        return Err("invalid_signature");
    }
    let (r, next) = parse_der_int_32(der, 2)?;
    let (s, end) = parse_der_int_32(der, next)?;
    if end != der.len() {
        return Err("invalid_signature");
    }
    if !p256::scalar_in_range(&r) || !p256::scalar_in_range(&s) {
        return Err("invalid_signature");
    }
    Ok((r, s))
}

fn parse_der_int_32(der: &[u8], pos: usize) -> crate::Result<([u8; 32], usize)> {
    if pos + 2 > der.len() || der[pos] != 0x02 {
        return Err("invalid_signature");
    }
    let len = der[pos + 1] as usize;
    if len == 0 || len >= 0x80 || pos + 2 + len > der.len() {
        return Err("invalid_signature");
    }
    let slice = &der[pos + 2..pos + 2 + len];
    // Reject negative integers (MSB set) and redundant leading zero bytes.
    if slice[0] & 0x80 != 0 {
        return Err("invalid_signature");
    }
    let stripped = if slice[0] == 0x00 {
        if slice.len() == 1 || (slice[1] & 0x80 == 0) {
            return Err("invalid_signature");
        }
        &slice[1..]
    } else {
        slice
    };
    if stripped.is_empty() || stripped.len() > 32 {
        return Err("invalid_signature");
    }
    let mut out = [0u8; 32];
    out[32 - stripped.len()..].copy_from_slice(stripped);
    Ok((out, pos + 2 + len))
}

// ---------------------------------------------------------------------------
// OS-Native ECDSA P-256 SHA-256 Verification (0 External Rust Crates)
// ---------------------------------------------------------------------------

/// Verify an offline ECDSA P-256 SHA-256 signature (`sig_der_hex`: ASN.1 X9.62 DER hex)
/// over `message` against `pubkey_hex` (65-byte uncompressed SEC1 hex or 91-byte SPKI DER hex).
pub fn verify_p256_ecdsa_sha256(
    pubkey_hex: &str,
    message: &[u8],
    sig_der_hex: &str,
) -> crate::Result<()> {
    let pubkey = parse_p256_public_key_uncompressed(pubkey_hex)?;
    let sig_der = decode_hex(sig_der_hex)?;
    let (r, s) = parse_der_ecdsa_rs(&sig_der)?;

    #[cfg(target_os = "macos")]
    {
        macos_sec_verify(&pubkey, message, &sig_der)?;
        let _ = (&r, &s);
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        linux_libcrypto_verify(&pubkey, message, &sig_der)?;
        let _ = (&r, &s);
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        windows_bcrypt_verify(&pubkey, message, &r, &s)?;
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        p256::verify_ecdsa_sha256(&pubkey, message, &r, &s)
    }
}

#[cfg(target_os = "macos")]
fn macos_sec_verify(pubkey_65: &[u8; 65], message: &[u8], sig_der: &[u8]) -> crate::Result<()> {
    use std::ffi::c_void;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFDataCreate(allocator: *const c_void, bytes: *const u8, length: isize) -> *const c_void;
        fn CFNumberCreate(
            allocator: *const c_void,
            the_type: isize,
            value_ptr: *const c_void,
        ) -> *const c_void;
        fn CFDictionaryCreate(
            allocator: *const c_void,
            keys: *const *const c_void,
            values: *const *const c_void,
            num_values: isize,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> *const c_void;
        fn CFRelease(cf: *const c_void);
        static kCFTypeDictionaryKeyCallBacks: u8;
        static kCFTypeDictionaryValueCallBacks: u8;
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecAttrKeyType: *const c_void;
        static kSecAttrKeyTypeECSECPrimeRandom: *const c_void;
        static kSecAttrKeyClass: *const c_void;
        static kSecAttrKeyClassPublic: *const c_void;
        static kSecAttrKeySizeInBits: *const c_void;
        static kSecKeyAlgorithmECDSASignatureMessageX962SHA256: *const c_void;

        fn SecKeyCreateWithData(
            key_data: *const c_void,
            attributes: *const c_void,
            error: *mut *const c_void,
        ) -> *const c_void;
        fn SecKeyVerifySignature(
            key: *const c_void,
            algorithm: *const c_void,
            signed_data: *const c_void,
            signature: *const c_void,
            error: *mut *const c_void,
        ) -> u8;
    }

    struct CfGuard(*const c_void);
    impl Drop for CfGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned CoreFoundation object created with Create rule.
                unsafe { CFRelease(self.0) };
            }
        }
    }

    const K_CF_NUMBER_SINT32_TYPE: isize = 3;
    let key_bits: i32 = 256;

    // SAFETY: All CF objects follow the Create rule and are released via CfGuard.
    unsafe {
        let key_data = CfGuard(CFDataCreate(
            std::ptr::null(),
            pubkey_65.as_ptr(),
            pubkey_65.len() as isize,
        ));
        let bits_num = CfGuard(CFNumberCreate(
            std::ptr::null(),
            K_CF_NUMBER_SINT32_TYPE,
            (&key_bits as *const i32).cast(),
        ));
        if key_data.0.is_null() || bits_num.0.is_null() {
            return Err("invalid_signature");
        }
        let keys = [kSecAttrKeyType, kSecAttrKeyClass, kSecAttrKeySizeInBits];
        let vals = [kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClassPublic, bits_num.0];
        let attrs = CfGuard(CFDictionaryCreate(
            std::ptr::null(),
            keys.as_ptr(),
            vals.as_ptr(),
            3,
            (&raw const kCFTypeDictionaryKeyCallBacks).cast(),
            (&raw const kCFTypeDictionaryValueCallBacks).cast(),
        ));
        if attrs.0.is_null() {
            return Err("invalid_signature");
        }
        let mut err_ref: *const c_void = std::ptr::null();
        let sec_key = CfGuard(SecKeyCreateWithData(key_data.0, attrs.0, &mut err_ref));
        let _err_guard = CfGuard(err_ref);
        if sec_key.0.is_null() {
            return Err("invalid_signature");
        }

        let msg_data = CfGuard(CFDataCreate(
            std::ptr::null(),
            message.as_ptr(),
            message.len() as isize,
        ));
        let sig_data = CfGuard(CFDataCreate(
            std::ptr::null(),
            sig_der.as_ptr(),
            sig_der.len() as isize,
        ));
        if msg_data.0.is_null() || sig_data.0.is_null() {
            return Err("invalid_signature");
        }

        let mut verify_err: *const c_void = std::ptr::null();
        let ok = SecKeyVerifySignature(
            sec_key.0,
            kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
            msg_data.0,
            sig_data.0,
            &mut verify_err,
        );
        let _verify_err_guard = CfGuard(verify_err);
        if ok != 0 { Ok(()) } else { Err("invalid_signature") }
    }
}

#[cfg(target_os = "linux")]
fn linux_libcrypto_verify(pubkey_65: &[u8; 65], message: &[u8], sig_der: &[u8]) -> crate::Result<()> {
    use std::ffi::c_void;

    #[link(name = "crypto")]
    unsafe extern "C" {
        fn d2i_PUBKEY(
            a: *mut *mut c_void,
            pp: *mut *const u8,
            length: libc::c_long,
        ) -> *mut c_void;
        fn EVP_PKEY_free(pkey: *mut c_void);
        fn EVP_MD_CTX_new() -> *mut c_void;
        fn EVP_MD_CTX_free(ctx: *mut c_void);
        fn EVP_sha256() -> *const c_void;
        fn EVP_DigestVerifyInit(
            ctx: *mut c_void,
            pctx: *mut *mut c_void,
            md: *const c_void,
            e: *mut c_void,
            pkey: *mut c_void,
        ) -> libc::c_int;
        fn EVP_DigestVerifyUpdate(ctx: *mut c_void, d: *const c_void, cnt: usize) -> libc::c_int;
        fn EVP_DigestVerifyFinal(ctx: *mut c_void, sig: *const u8, siglen: usize) -> libc::c_int;
    }

    struct PkeyGuard(*mut c_void);
    impl Drop for PkeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `d2i_PUBKEY`.
                unsafe { EVP_PKEY_free(self.0) };
            }
        }
    }
    struct CtxGuard(*mut c_void);
    impl Drop for CtxGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `EVP_MD_CTX_new`.
                unsafe { EVP_MD_CTX_free(self.0) };
            }
        }
    }

    let mut spki = [0u8; 91];
    spki[..26].copy_from_slice(&P256_SPKI_PREFIX);
    spki[26..].copy_from_slice(pubkey_65);
    let mut ptr = spki.as_ptr();

    // SAFETY: OpenSSL objects are checked for null and freed via RAII guards.
    unsafe {
        let pkey = PkeyGuard(d2i_PUBKEY(std::ptr::null_mut(), &mut ptr, spki.len() as libc::c_long));
        if pkey.0.is_null() {
            return Err("invalid_signature");
        }
        let ctx = CtxGuard(EVP_MD_CTX_new());
        if ctx.0.is_null() {
            return Err("invalid_signature");
        }
        if EVP_DigestVerifyInit(ctx.0, std::ptr::null_mut(), EVP_sha256(), std::ptr::null_mut(), pkey.0)
            != 1
        {
            return Err("invalid_signature");
        }
        if EVP_DigestVerifyUpdate(ctx.0, message.as_ptr().cast(), message.len()) != 1 {
            return Err("invalid_signature");
        }
        if EVP_DigestVerifyFinal(ctx.0, sig_der.as_ptr(), sig_der.len()) == 1 {
            Ok(())
        } else {
            Err("invalid_signature")
        }
    }
}

#[cfg(target_os = "windows")]
fn windows_bcrypt_verify(
    pubkey_65: &[u8; 65],
    message: &[u8],
    r: &[u8; 32],
    s: &[u8; 32],
) -> crate::Result<()> {
    use std::ffi::c_void;

    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptOpenAlgorithmProvider(
            ph_algorithm: *mut *mut c_void,
            psz_alg_id: *const u16,
            psz_implementation: *const u16,
            dw_flags: u32,
        ) -> i32;
        fn BCryptCloseAlgorithmProvider(h_algorithm: *mut c_void, dw_flags: u32) -> i32;
        fn BCryptHash(
            h_algorithm: *mut c_void,
            pb_secret: *const u8,
            cb_secret: u32,
            pb_input: *const u8,
            cb_input: u32,
            pb_output: *mut u8,
            cb_output: u32,
        ) -> i32;
        fn BCryptImportKeyPair(
            h_algorithm: *mut c_void,
            h_import_key: *mut c_void,
            psz_blob_type: *const u16,
            ph_key: *mut *mut c_void,
            pb_input: *const u8,
            cb_input: u32,
            dw_flags: u32,
        ) -> i32;
        fn BCryptDestroyKey(h_key: *mut c_void) -> i32;
        fn BCryptVerifySignature(
            h_key: *mut c_void,
            p_padding_info: *const c_void,
            pb_hash: *const u8,
            cb_hash: u32,
            pb_signature: *const u8,
            cb_signature: u32,
            dw_flags: u32,
        ) -> i32;
    }

    const BCRYPT_ECDSA_PUBLIC_P256_MAGIC: u32 = 0x3153_4345;
    let alg_sha256: Vec<u16> = "SHA256\0".encode_utf16().collect();
    let alg_ecdsa: Vec<u16> = "ECDSA_P256\0".encode_utf16().collect();
    let blob_type: Vec<u16> = "ECCPUBLICBLOB\0".encode_utf16().collect();

    let mut blob = [0u8; 8 + 64];
    blob[0..4].copy_from_slice(&BCRYPT_ECDSA_PUBLIC_P256_MAGIC.to_le_bytes());
    blob[4..8].copy_from_slice(&32u32.to_le_bytes());
    blob[8..72].copy_from_slice(&pubkey_65[1..65]);

    let mut sig_p1363 = [0u8; 64];
    sig_p1363[..32].copy_from_slice(r);
    sig_p1363[32..].copy_from_slice(s);

    // SAFETY: All BCrypt handles are checked for NTSTATUS == 0 and closed before returning.
    unsafe {
        let mut h_sha: *mut c_void = std::ptr::null_mut();
        if BCryptOpenAlgorithmProvider(&mut h_sha, alg_sha256.as_ptr(), std::ptr::null(), 0) != 0 {
            return Err("invalid_signature");
        }
        let mut digest = [0u8; 32];
        let hash_rc = BCryptHash(
            h_sha,
            std::ptr::null(),
            0,
            message.as_ptr(),
            message.len().try_into().map_err(|_| "invalid_signature")?,
            digest.as_mut_ptr(),
            32,
        );
        let _ = BCryptCloseAlgorithmProvider(h_sha, 0);
        if hash_rc != 0 {
            return Err("invalid_signature");
        }

        let mut h_ecdsa: *mut c_void = std::ptr::null_mut();
        if BCryptOpenAlgorithmProvider(&mut h_ecdsa, alg_ecdsa.as_ptr(), std::ptr::null(), 0) != 0 {
            return Err("invalid_signature");
        }
        let mut h_key: *mut c_void = std::ptr::null_mut();
        let imp_rc = BCryptImportKeyPair(
            h_ecdsa,
            std::ptr::null_mut(),
            blob_type.as_ptr(),
            &mut h_key,
            blob.as_ptr(),
            blob.len() as u32,
            0,
        );
        if imp_rc != 0 {
            let _ = BCryptCloseAlgorithmProvider(h_ecdsa, 0);
            return Err("invalid_signature");
        }
        let ver_rc = BCryptVerifySignature(
            h_key,
            std::ptr::null(),
            digest.as_ptr(),
            32,
            sig_p1363.as_ptr(),
            64,
            0,
        );
        let _ = BCryptDestroyKey(h_key);
        let _ = BCryptCloseAlgorithmProvider(h_ecdsa, 0);
        if ver_rc == 0 { Ok(()) } else { Err("invalid_signature") }
    }
}

// ---------------------------------------------------------------------------
// Portable Pure-Rust NIST P-256 (`secp256r1`) Curve Math
// (Public-key curve validation, cross-target fallback verifier, & test signer)
// ---------------------------------------------------------------------------

mod p256 {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct U256(pub [u64; 4]); // little-endian limbs

    pub const ZERO: U256 = U256([0, 0, 0, 0]);
    pub const ONE: U256 = U256([1, 0, 0, 0]);

    /// Field prime p = 2^256 - 2^224 + 2^192 + 2^96 - 1
    pub const P: U256 = U256([
        0xffff_ffff_ffff_ffff,
        0x0000_0000_ffff_ffff,
        0x0000_0000_0000_0000,
        0xffff_ffff_0000_0001,
    ]);

    /// Curve order n
    pub const N: U256 = U256([
        0xf3b9_cac2_fc63_2551,
        0xbce6_faad_a717_9e84,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_0000_0000,
    ]);

    /// Curve parameter b
    pub const B: U256 = U256([
        0x3bce_3c3e_27d2_604b,
        0x651d_06b0_cc53_b0f6,
        0xb3eb_bd55_7698_86bc,
        0x5ac6_35d8_aa3a_93e7,
    ]);

    /// Base point G = (GX, GY)
    pub const GX: U256 = U256([
        0xf4a1_3945_d898_c296,
        0x7703_7d81_2deb_33a0,
        0xf8bc_e6e5_63a4_40f2,
        0x6b17_d1f2_e12c_4247,
    ]);
    pub const GY: U256 = U256([
        0xcbb6_4068_37bf_51f5,
        0x2bce_3357_6b31_5ece,
        0x8ee7_eb4a_7c0f_9e16,
        0x4fe3_42e2_fe1a_7f9b,
    ]);

    impl U256 {
        pub fn from_be_bytes(bytes: &[u8; 32]) -> Self {
            Self([
                u64::from_be_bytes(bytes[24..32].try_into().unwrap()),
                u64::from_be_bytes(bytes[16..24].try_into().unwrap()),
                u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
                u64::from_be_bytes(bytes[0..8].try_into().unwrap()),
            ])
        }

        #[cfg(test)]
        pub fn to_be_bytes(self) -> [u8; 32] {
            let mut out = [0u8; 32];
            out[0..8].copy_from_slice(&self.0[3].to_be_bytes());
            out[8..16].copy_from_slice(&self.0[2].to_be_bytes());
            out[16..24].copy_from_slice(&self.0[1].to_be_bytes());
            out[24..32].copy_from_slice(&self.0[0].to_be_bytes());
            out
        }

        pub fn is_zero(self) -> bool {
            self.0 == [0, 0, 0, 0]
        }

        pub fn lt(self, other: Self) -> bool {
            for i in (0..4).rev() {
                if self.0[i] != other.0[i] {
                    return self.0[i] < other.0[i];
                }
            }
            false
        }

        pub fn ge(self, other: Self) -> bool {
            !self.lt(other)
        }

        pub fn bit(self, idx: usize) -> bool {
            ((self.0[idx / 64] >> (idx % 64)) & 1) != 0
        }
    }

    fn adc(a: U256, b: U256) -> (U256, bool) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let sum = a.0[i] as u128 + b.0[i] as u128 + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        (U256(out), carry != 0)
    }

    fn sbb(a: U256, b: U256) -> (U256, bool) {
        let mut out = [0u64; 4];
        let mut borrow = 0i128;
        for i in 0..4 {
            let diff = a.0[i] as i128 - b.0[i] as i128 - borrow;
            if diff < 0 {
                out[i] = (diff + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                out[i] = diff as u64;
                borrow = 0;
            }
        }
        (U256(out), borrow != 0)
    }

    pub fn add_mod(a: U256, b: U256, m: U256) -> U256 {
        let (sum, carry) = adc(a, b);
        if carry || sum.ge(m) {
            sbb(sum, m).0
        } else {
            sum
        }
    }

    pub fn sub_mod(a: U256, b: U256, m: U256) -> U256 {
        let (diff, borrow) = sbb(a, b);
        if borrow { adc(diff, m).0 } else { diff }
    }

    pub fn mul_mod(a: U256, b: U256, m: U256) -> U256 {
        let mut res = ZERO;
        let mut base = if a.ge(m) { sbb(a, m).0 } else { a };
        for i in 0..256 {
            if b.bit(i) {
                res = add_mod(res, base, m);
            }
            base = add_mod(base, base, m);
        }
        res
    }

    pub fn pow_mod(mut base: U256, exp: U256, m: U256) -> U256 {
        let mut res = ONE;
        for i in 0..256 {
            if exp.bit(i) {
                res = mul_mod(res, base, m);
            }
            base = mul_mod(base, base, m);
        }
        res
    }

    /// Modular inverse for prime modulus `m` via Fermat's little theorem (`a^(m-2) mod m`).
    pub fn inv_mod(a: U256, m: U256) -> U256 {
        let exp = sbb(m, U256([2, 0, 0, 0])).0;
        pow_mod(a, exp, m)
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Point {
        Infinity,
        Affine(U256, U256),
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Jacobian {
        x: U256,
        y: U256,
        z: U256,
    }

    impl Jacobian {
        const INFINITY: Self = Self { x: ZERO, y: ONE, z: ZERO };

        fn is_infinity(self) -> bool {
            self.z.is_zero()
        }

        fn to_affine(self) -> Point {
            if self.is_infinity() {
                return Point::Infinity;
            }
            let z_inv = inv_mod(self.z, P);
            let z_inv2 = mul_mod(z_inv, z_inv, P);
            let z_inv3 = mul_mod(z_inv2, z_inv, P);
            Point::Affine(mul_mod(self.x, z_inv2, P), mul_mod(self.y, z_inv3, P))
        }
    }

    fn jac_double(p1: Jacobian) -> Jacobian {
        if p1.is_infinity() || p1.y.is_zero() {
            return Jacobian::INFINITY;
        }
        let delta = mul_mod(p1.z, p1.z, P);
        let gamma = mul_mod(p1.y, p1.y, P);
        let beta = mul_mod(p1.x, gamma, P);
        let x_minus_d = sub_mod(p1.x, delta, P);
        let x_plus_d = add_mod(p1.x, delta, P);
        let prod = mul_mod(x_minus_d, x_plus_d, P);
        let alpha = add_mod(add_mod(prod, prod, P), prod, P);

        let beta2 = add_mod(beta, beta, P);
        let beta4 = add_mod(beta2, beta2, P);
        let beta8 = add_mod(beta4, beta4, P);
        let x3 = sub_mod(mul_mod(alpha, alpha, P), beta8, P);

        let y_plus_z = add_mod(p1.y, p1.z, P);
        let z3 = sub_mod(sub_mod(mul_mod(y_plus_z, y_plus_z, P), gamma, P), delta, P);

        let gamma2 = mul_mod(gamma, gamma, P);
        let gamma4 = add_mod(gamma2, gamma2, P);
        let gamma8 = add_mod(add_mod(gamma4, gamma4, P), add_mod(gamma4, gamma4, P), P);
        let y3 = sub_mod(mul_mod(alpha, sub_mod(beta4, x3, P), P), gamma8, P);

        Jacobian { x: x3, y: y3, z: z3 }
    }

    fn jac_add_affine(p1: Jacobian, x2: U256, y2: U256) -> Jacobian {
        if p1.is_infinity() {
            return Jacobian { x: x2, y: y2, z: ONE };
        }
        let z1z1 = mul_mod(p1.z, p1.z, P);
        let u2 = mul_mod(x2, z1z1, P);
        let s2 = mul_mod(y2, mul_mod(p1.z, z1z1, P), P);
        let h = sub_mod(u2, p1.x, P);
        let r = sub_mod(s2, p1.y, P);
        if h.is_zero() {
            if r.is_zero() {
                return jac_double(p1);
            }
            return Jacobian::INFINITY;
        }
        let hh = mul_mod(h, h, P);
        let hhh = mul_mod(h, hh, P);
        let v = mul_mod(p1.x, hh, P);
        let two_v = add_mod(v, v, P);
        let x3 = sub_mod(sub_mod(mul_mod(r, r, P), hhh, P), two_v, P);
        let y3 = sub_mod(mul_mod(r, sub_mod(v, x3, P), P), mul_mod(p1.y, hhh, P), P);
        let z3 = mul_mod(p1.z, h, P);
        Jacobian { x: x3, y: y3, z: z3 }
    }

    pub fn point_add(p1: Point, p2: Point) -> Point {
        match (p1, p2) {
            (Point::Infinity, q) => q,
            (p, Point::Infinity) => p,
            (Point::Affine(x1, y1), Point::Affine(x2, y2)) => {
                jac_add_affine(Jacobian { x: x1, y: y1, z: ONE }, x2, y2).to_affine()
            }
        }
    }

    pub fn scalar_mul(k: U256, pt: Point) -> Point {
        let Point::Affine(px, py) = pt else {
            return Point::Infinity;
        };
        let mut acc = Jacobian::INFINITY;
        for i in (0..256).rev() {
            acc = jac_double(acc);
            if k.bit(i) {
                acc = jac_add_affine(acc, px, py);
            }
        }
        acc.to_affine()
    }

    pub fn scalar_in_range(bytes: &[u8; 32]) -> bool {
        let v = U256::from_be_bytes(bytes);
        !v.is_zero() && v.lt(N)
    }

    /// Validate that a 65-byte uncompressed SEC1 point `(0x04 || x || y)` lies on NIST P-256.
    pub fn validate_public_key(sec1: &[u8; 65]) -> crate::Result<Point> {
        if sec1[0] != 0x04 {
            return Err("invalid_signature");
        }
        let x = U256::from_be_bytes(sec1[1..33].try_into().unwrap());
        let y = U256::from_be_bytes(sec1[33..65].try_into().unwrap());
        if x.ge(P) || y.ge(P) {
            return Err("invalid_signature");
        }
        let lhs = mul_mod(y, y, P);
        let x2 = mul_mod(x, x, P);
        let x3 = mul_mod(x2, x, P);
        let three_x = add_mod(add_mod(x, x, P), x, P);
        let rhs = add_mod(sub_mod(x3, three_x, P), B, P);
        if lhs != rhs {
            return Err("invalid_signature");
        }
        Ok(Point::Affine(x, y))
    }

    /// Pure-Rust ECDSA P-256 SHA-256 verification (used as cross-target fallback &
    /// deterministic cross-check in unit tests).
    #[allow(dead_code)]
    pub fn verify_ecdsa_sha256(
        pubkey_65: &[u8; 65],
        message: &[u8],
        r_bytes: &[u8; 32],
        s_bytes: &[u8; 32],
    ) -> crate::Result<()> {
        let q = validate_public_key(pubkey_65)?;
        let r = U256::from_be_bytes(r_bytes);
        let s = U256::from_be_bytes(s_bytes);
        if r.is_zero() || r.ge(N) || s.is_zero() || s.ge(N) {
            return Err("invalid_signature");
        }
        let digest_hex = crate::platform::sha256(message);
        let digest = super::decode_hex(&digest_hex)?;
        let z_raw = U256::from_be_bytes(digest.as_slice().try_into().unwrap());
        let z = if z_raw.ge(N) { sbb(z_raw, N).0 } else { z_raw };

        let w = inv_mod(s, N);
        let u1 = mul_mod(z, w, N);
        let u2 = mul_mod(r, w, N);
        let p1 = scalar_mul(u1, Point::Affine(GX, GY));
        let p2 = scalar_mul(u2, q);
        let Point::Affine(x1, _) = point_add(p1, p2) else {
            return Err("invalid_signature");
        };
        let v = if x1.ge(N) { sbb(x1, N).0 } else { x1 };
        if v == r { Ok(()) } else { Err("invalid_signature") }
    }

    #[cfg(test)]
    pub fn pubkey_from_secret(d_bytes: &[u8; 32]) -> String {
        let d = U256::from_be_bytes(d_bytes);
        let Point::Affine(x, y) = scalar_mul(d, Point::Affine(GX, GY)) else {
            panic!("invalid test private key");
        };
        let mut out = [0u8; 65];
        out[0] = 0x04;
        out[1..33].copy_from_slice(&x.to_be_bytes());
        out[33..65].copy_from_slice(&y.to_be_bytes());
        crate::platform::hex(&out)
    }

    #[cfg(test)]
    fn encode_der_int(val: &[u8; 32]) -> Vec<u8> {
        let mut first = 0usize;
        while first < 31 && val[first] == 0 {
            first += 1;
        }
        let slice = &val[first..];
        let mut out = Vec::with_capacity(slice.len() + 3);
        out.push(0x02);
        if slice[0] & 0x80 != 0 {
            out.push((slice.len() + 1) as u8);
            out.push(0x00);
        } else {
            out.push(slice.len() as u8);
        }
        out.extend_from_slice(slice);
        out
    }

    /// Deterministic ECDSA P-256 SHA-256 test signer (produces valid ASN.1 X9.62 DER
    /// verified against real OS `Security.framework` / `libcrypto` / `BCrypt`).
    #[cfg(test)]
    pub fn sign_ecdsa_sha256_der_hex(d_bytes: &[u8; 32], message: &[u8]) -> String {
        let d = U256::from_be_bytes(d_bytes);
        let digest_hex = crate::platform::sha256(message);
        let digest = super::decode_hex(&digest_hex).unwrap();
        let z_raw = U256::from_be_bytes(digest.as_slice().try_into().unwrap());
        let z = if z_raw.ge(N) { sbb(z_raw, N).0 } else { z_raw };

        // Derive deterministic nonce k from SHA-256(d || z || counter) in [1, n-1].
        let mut counter = 0u32;
        loop {
            let mut seed = Vec::with_capacity(68);
            seed.extend_from_slice(d_bytes);
            seed.extend_from_slice(&digest);
            seed.extend_from_slice(&counter.to_be_bytes());
            let k_hex = crate::platform::sha256(&seed);
            let k_bytes = super::decode_hex(&k_hex).unwrap();
            let k = U256::from_be_bytes(k_bytes.as_slice().try_into().unwrap());
            counter += 1;
            if k.is_zero() || k.ge(N) {
                continue;
            }
            let Point::Affine(rx, _) = scalar_mul(k, Point::Affine(GX, GY)) else {
                continue;
            };
            let r = if rx.ge(N) { sbb(rx, N).0 } else { rx };
            if r.is_zero() {
                continue;
            }
            let k_inv = inv_mod(k, N);
            let s = mul_mod(k_inv, add_mod(z, mul_mod(r, d, N), N), N);
            if s.is_zero() {
                continue;
            }
            let r_der = encode_der_int(&r.to_be_bytes());
            let s_der = encode_der_int(&s.to_be_bytes());
            let mut der = Vec::with_capacity(2 + r_der.len() + s_der.len());
            der.push(0x30);
            der.push((r_der.len() + s_der.len()) as u8);
            der.extend_from_slice(&r_der);
            der.extend_from_slice(&s_der);
            return crate::platform::hex(&der);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Labels, Put};

    const TEST_ROOT_SECRET: [u8; 32] = [
        0x4b, 0x19, 0x82, 0xc4, 0x7a, 0x0e, 0x55, 0x31, 0x9d, 0x42, 0x6f, 0x10, 0x88, 0x73, 0xa5,
        0x2e, 0x11, 0x60, 0x49, 0xbf, 0xcd, 0x07, 0x3a, 0x91, 0xe2, 0x58, 0x76, 0xc0, 0x24, 0x8b,
        0x3f, 0x51,
    ];

    fn sample_enrollment(expires_at_utc: u64, min_revocation_epoch: u64) -> EnrollmentPayloadV1 {
        EnrollmentPayloadV1 {
            schema_version: ENROLLMENT_SCHEMA_VERSION,
            kind: ENROLLMENT_KIND.to_owned(),
            site_id: "plant-austin-01".to_owned(),
            key_id: "enroll-key-2026-q4".to_owned(),
            host_fingerprint: "darwin-arm64-site-01".to_owned(),
            allowed_profiles: vec!["cam".into(), "cam-verify".into(), "orca".into()],
            issued_at_utc: 1_790_000_000,
            expires_at_utc,
            min_revocation_epoch,
        }
    }

    fn sign_enrollment(payload: EnrollmentPayloadV1) -> Vec<u8> {
        let msg = canonical_enrollment_signing_bytes(&payload).unwrap();
        let sig = p256::sign_ecdsa_sha256_der_hex(&TEST_ROOT_SECRET, &msg);
        serde_json::to_vec(&SignedEnrollmentV1 {
            payload,
            signature_der_hex: sig,
            signer_key_id: Some("root-ca-2026".into()),
        })
        .unwrap()
    }

    fn sign_revocation(
        epoch: u64,
        revoked_keys: &[&str],
        revoked_sites: &[&str],
    ) -> Vec<u8> {
        let payload = RevocationPayloadV1 {
            schema_version: REVOCATION_SCHEMA_VERSION,
            kind: REVOCATION_KIND.to_owned(),
            epoch,
            issued_at_utc: 1_790_000_100 + epoch * 60,
            revoked_key_ids: revoked_keys.iter().map(|s| (*s).to_owned()).collect(),
            revoked_site_ids: revoked_sites.iter().map(|s| (*s).to_owned()).collect(),
        };
        let msg = canonical_revocation_signing_bytes(&payload).unwrap();
        let sig = p256::sign_ecdsa_sha256_der_hex(&TEST_ROOT_SECRET, &msg);
        serde_json::to_vec(&SignedRevocationV1 {
            payload,
            signature_der_hex: sig,
            signer_key_id: Some("root-ca-2026".into()),
        })
        .unwrap()
    }

    fn assert_recovery_only_ops(decision: &EntitlementDecision) {
        assert_eq!(decision.mode, AccessMode::RecoveryOnly);
        assert!(decision.is_recovery_only());
        // Refuses Put and Submit fail-closed:
        assert_eq!(decision.check_op(GuardedOp::Put), Err("recovery_only"));
        assert_eq!(decision.check_op(GuardedOp::Submit), Err("recovery_only"));
        let dummy_put = Op::Put(
            Put { kind: "step".into(), bytes: 4, sha256: "a".repeat(64) },
            b"test".to_vec(),
        );
        let dummy_submit = Op::Submit("k1".into(), "b".repeat(64), Labels::default());
        assert_eq!(decision.check_protocol_op(&dummy_put), Err("recovery_only"));
        assert_eq!(decision.check_protocol_op(&dummy_submit), Err("recovery_only"));

        // Preserves Lookup, Get, Ack, Cancel so retained evidence is never stranded:
        for op in [GuardedOp::Lookup, GuardedOp::Get, GuardedOp::Ack, GuardedOp::Cancel] {
            assert_eq!(decision.check_op(op), Ok(()));
        }
        assert_eq!(decision.check_protocol_op(&Op::Lookup("k1".into())), Ok(()));
        assert_eq!(
            decision.check_protocol_op(&Op::Get("k1".into(), "c".repeat(64), "receipt".into())),
            Ok(())
        );
        assert_eq!(decision.check_protocol_op(&Op::Ack("k1".into(), "c".repeat(64))), Ok(()));
        assert_eq!(decision.check_protocol_op(&Op::Cancel("k1".into(), "b".repeat(64))), Ok(()));
    }

    #[test]
    fn valid_enrollment_and_spki_key_pass_os_native_and_pure_rust_ecdsa() {
        let pubkey_hex = p256::pubkey_from_secret(&TEST_ROOT_SECRET);
        let mut spki_hex = crate::platform::hex(&P256_SPKI_PREFIX);
        spki_hex.push_str(&pubkey_hex);

        let enroll_bytes = sign_enrollment(sample_enrollment(1_800_000_000, 1));
        let rev_bytes = sign_revocation(1, &["other-key"], &[]);
        let mut state = EntitlementGuardState::default();

        // Verify with uncompressed SEC1 hex via OS-native Security.framework / libcrypto / BCrypt.
        let decision = evaluate_entitlement(
            Some(&enroll_bytes),
            Some(&rev_bytes),
            &pubkey_hex,
            1_795_000_000,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
            &mut state,
        );
        assert_eq!(decision.mode, AccessMode::Full);
        assert_eq!(decision.reason, EntitlementReason::Valid);
        assert_eq!(decision.revocation_epoch, 1);
        assert_eq!(decision.last_seen_utc, 1_795_000_000);
        for op in [
            GuardedOp::Put,
            GuardedOp::Submit,
            GuardedOp::Lookup,
            GuardedOp::Get,
            GuardedOp::Ack,
            GuardedOp::Cancel,
        ] {
            assert_eq!(decision.check_op(op), Ok(()));
        }

        // Verify SPKI DER hex form and pure-Rust cross-check agree identically.
        let parsed: SignedEnrollmentV1 = serde_json::from_slice(&enroll_bytes).unwrap();
        let msg = canonical_enrollment_signing_bytes(&parsed.payload).unwrap();
        verify_p256_ecdsa_sha256(&spki_hex, &msg, &parsed.signature_der_hex).unwrap();
        let pk65 = parse_p256_public_key_uncompressed(&spki_hex).unwrap();
        let der = decode_hex(&parsed.signature_der_hex).unwrap();
        let (r, s) = parse_der_ecdsa_rs(&der).unwrap();
        p256::verify_ecdsa_sha256(&pk65, &msg, &r, &s).unwrap();
    }

    #[test]
    fn tampered_signature_or_payload_enters_recovery_only() {
        let pubkey_hex = p256::pubkey_from_secret(&TEST_ROOT_SECRET);
        let enroll_bytes = sign_enrollment(sample_enrollment(1_800_000_000, 1));
        let rev_bytes = sign_revocation(1, &[], &[]);

        // 1. Flip 1 bit in ECDSA DER signature.
        let mut tampered_sig: SignedEnrollmentV1 = serde_json::from_slice(&enroll_bytes).unwrap();
        let mut raw_sig = decode_hex(&tampered_sig.signature_der_hex).unwrap();
        let last = raw_sig.len() - 1;
        raw_sig[last] ^= 0x01;
        tampered_sig.signature_der_hex = crate::platform::hex(&raw_sig);
        let tampered_sig_bytes = serde_json::to_vec(&tampered_sig).unwrap();

        let mut state = EntitlementGuardState::default();
        let dec = evaluate_entitlement(
            Some(&tampered_sig_bytes),
            Some(&rev_bytes),
            &pubkey_hex,
            1_795_000_000,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
            &mut state,
        );
        assert_eq!(dec.reason, EntitlementReason::InvalidEnrollmentSignature);
        assert_recovery_only_ops(&dec);

        // 2. Extend expiresAtUtc in payload without re-signing.
        let mut tampered_payload: SignedEnrollmentV1 = serde_json::from_slice(&enroll_bytes).unwrap();
        tampered_payload.payload.expires_at_utc += 86_400;
        let tampered_payload_bytes = serde_json::to_vec(&tampered_payload).unwrap();
        let dec2 = evaluate_entitlement(
            Some(&tampered_payload_bytes),
            Some(&rev_bytes),
            &pubkey_hex,
            1_795_000_000,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
            &mut state,
        );
        assert_eq!(dec2.reason, EntitlementReason::InvalidEnrollmentSignature);
        assert_recovery_only_ops(&dec2);

        // 3. Domain separation: signing revocation bytes cannot verify as enrollment.
        let mut bad_rev: SignedRevocationV1 = serde_json::from_slice(&rev_bytes).unwrap();
        bad_rev.payload.epoch += 1;
        let bad_rev_bytes = serde_json::to_vec(&bad_rev).unwrap();
        let dec3 = evaluate_entitlement(
            Some(&enroll_bytes),
            Some(&bad_rev_bytes),
            &pubkey_hex,
            1_795_000_000,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
            &mut state,
        );
        assert_eq!(dec3.reason, EntitlementReason::InvalidRevocationSignature);
        assert_eq!(state.max_revocation_epoch, 0, "invalid revocation must not advance epoch");
        assert_recovery_only_ops(&dec3);
    }

    #[test]
    fn revoked_key_revoked_site_and_expired_enrollment_enter_recovery_only() {
        let pubkey_hex = p256::pubkey_from_secret(&TEST_ROOT_SECRET);
        let enroll_bytes = sign_enrollment(sample_enrollment(1_800_000_000, 1));

        // 1. Revoked key_id.
        let rev_key = sign_revocation(2, &["enroll-key-2026-q4"], &[]);
        let mut state = EntitlementGuardState::default();
        let d1 = evaluate_entitlement(
            Some(&enroll_bytes),
            Some(&rev_key),
            &pubkey_hex,
            1_795_000_000,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
            &mut state,
        );
        assert_eq!(d1.reason, EntitlementReason::Revoked);
        assert_eq!(state.max_revocation_epoch, 2);
        assert_recovery_only_ops(&d1);

        // 2. Revoked site_id.
        let rev_site = sign_revocation(3, &[], &["plant-austin-01"]);
        let d2 = evaluate_entitlement(
            Some(&enroll_bytes),
            Some(&rev_site),
            &pubkey_hex,
            1_795_000_010,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
            &mut state,
        );
        assert_eq!(d2.reason, EntitlementReason::Revoked);
        assert_recovery_only_ops(&d2);

        // 3. Expired enrollment.
        let rev_clean = sign_revocation(4, &[], &[]);
        let d3 = evaluate_entitlement(
            Some(&enroll_bytes),
            Some(&rev_clean),
            &pubkey_hex,
            1_800_000_000, // == expires_at_utc
            DEFAULT_MAX_CLOCK_SKEW_SECS,
            &mut state,
        );
        assert_eq!(d3.reason, EntitlementReason::Expired);
        assert_recovery_only_ops(&d3);
    }

    #[test]
    fn monotonic_epoch_downgrade_attack_enters_recovery_only() {
        let pubkey_hex = p256::pubkey_from_secret(&TEST_ROOT_SECRET);
        let enroll_bytes = sign_enrollment(sample_enrollment(1_800_000_000, 2));
        let rev_epoch_5 = sign_revocation(5, &[], &[]);
        let rev_epoch_4_old = sign_revocation(4, &[], &[]);
        let rev_epoch_1_stale = sign_revocation(1, &[], &[]);

        // First advance to signed epoch 5 -> Full access.
        let mut state = EntitlementGuardState::default();
        let ok = evaluate_entitlement(
            Some(&enroll_bytes),
            Some(&rev_epoch_5),
            &pubkey_hex,
            1_795_000_000,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
            &mut state,
        );
        assert_eq!(ok.mode, AccessMode::Full);
        assert_eq!(state.max_revocation_epoch, 5);

        // Attacker replays a valid, legitimately signed older epoch 4 revocation list
        // (e.g. from before a key was revoked at epoch 5) -> MUST fail closed to recovery_only!
        let downgraded = evaluate_entitlement(
            Some(&enroll_bytes),
            Some(&rev_epoch_4_old),
            &pubkey_hex,
            1_795_000_100,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
            &mut state,
        );
        assert_eq!(downgraded.reason, EntitlementReason::RevocationEpochDowngrade);
        assert_eq!(state.max_revocation_epoch, 5);
        assert_recovery_only_ops(&downgraded);

        // Fresh state with revocation epoch below enrollment.min_revocation_epoch -> stale.
        let mut fresh_state = EntitlementGuardState::default();
        let stale = evaluate_entitlement(
            Some(&enroll_bytes),
            Some(&rev_epoch_1_stale),
            &pubkey_hex,
            1_795_000_000,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
            &mut fresh_state,
        );
        assert_eq!(stale.reason, EntitlementReason::RevocationEpochStale);
        assert_recovery_only_ops(&stale);
    }

    #[test]
    fn backward_clock_jump_persisted_on_disk_enters_recovery_only() {
        let dir = crate::platform::Scratch::new(&std::env::temp_dir()).unwrap();
        let pubkey_hex = p256::pubkey_from_secret(&TEST_ROOT_SECRET);
        let enroll_path = dir.path().join("enrollment.v1.json");
        let rev_path = dir.path().join("revocation.v1.json");
        fs::write(&enroll_path, sign_enrollment(sample_enrollment(1_800_000_000, 1))).unwrap();
        fs::write(&rev_path, sign_revocation(1, &[], &[])).unwrap();

        // Step 1: Normal run at T = 1_795_000_000 persists last_seen_utc.
        let d1 = evaluate_site_dir(
            dir.path(),
            &enroll_path,
            Some(&rev_path),
            &pubkey_hex,
            1_795_000_000,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
        );
        assert_eq!(d1.mode, AccessMode::Full);
        let saved = load_guard_state(dir.path()).unwrap();
        assert_eq!(saved.last_seen_utc, 1_795_000_000);
        assert_eq!(saved.max_revocation_epoch, 1);
        assert!(!saved.rollback_detected);

        // Step 2: Minor within-skew step (-30s <= 60s skew) does NOT trip rollback and
        // preserves monotonic high-water mark `last_seen_utc`.
        let d2 = evaluate_site_dir(
            dir.path(),
            &enroll_path,
            Some(&rev_path),
            &pubkey_hex,
            1_794_999_970,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
        );
        assert_eq!(d2.mode, AccessMode::Full);
        assert_eq!(load_guard_state(dir.path()).unwrap().last_seen_utc, 1_795_000_000);

        // Step 3: Backward clock jump (-3600s) trips ClockRollback -> recovery_only!
        let d3 = evaluate_site_dir(
            dir.path(),
            &enroll_path,
            Some(&rev_path),
            &pubkey_hex,
            1_794_996_400,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
        );
        assert_eq!(d3.reason, EntitlementReason::ClockRollback);
        assert_recovery_only_ops(&d3);
        assert!(load_guard_state(dir.path()).unwrap().rollback_detected);

        // Step 4: Sticky rollback stays in recovery_only even if wall clock later moves forward.
        let d4 = evaluate_site_dir(
            dir.path(),
            &enroll_path,
            Some(&rev_path),
            &pubkey_hex,
            1_795_001_000,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
        );
        assert_eq!(d4.reason, EntitlementReason::ClockRollback);
        assert_recovery_only_ops(&d4);
    }
}
