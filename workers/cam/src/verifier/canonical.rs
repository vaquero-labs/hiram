//! CPU-authored canonical verification content (`verify.canonical.v2`) and separated
//! execution telemetry sidecar (`verify.telemetry.v2`) resolving the `G9` cross-GPU
//! parity contract:
//!
//! - `verificationContentSha256` is computed exclusively over `verify.canonical.v2`
//!   (lexicographically sorted JSON keys, `-0.0 -> +0.0`, deterministically sorted
//!   checks and witnesses, ZERO job IDs / timestamps / pins / backend / device strings).
//! - Backend, device, driver, binary-archive cache hit, command-buffer timing, VRAM
//!   peaks, and adversarial fallback counters live strictly in `verify.telemetry.v2`.

use super::dialect::ModelVerifyReport;
use super::model::MeshContactWitness;
use crate::{VerifyCheckResult, VerifyVerdict};
use hiram_runtime::{Result, sha256};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Schema version for `verify.canonical.v2` and `verify.telemetry.v2`.
pub const VERIFY_CANONICAL_V2_SCHEMA: u32 = 2;
pub const VERIFY_CANONICAL_V2_KIND: &str = "verify.canonical.v2";
pub const VERIFY_TELEMETRY_V2_KIND: &str = "verify.telemetry.v2";

/// Keys strictly forbidden anywhere inside `verify.canonical.v2` so per-job metadata,
/// host timestamps, build pins, or GPU backend details can NEVER leak into
/// `verificationContentSha256`.
const FORBIDDEN_CANONICAL_KEYS: &[&str] = &[
    "authority",
    "backend",
    "binaryArchiveHit",
    "commandBufferCount",
    "deviceName",
    "deviceRegistryId",
    "driverVersion",
    "elapsedMs",
    "execution",
    "fallbackDeviceErrors",
    "fallbackDroppedSlots",
    "fallbackForgedNormals",
    "fallbackForgedStockCuts",
    "fallbackRingOverflows",
    "finishedAt",
    "jobId",
    "key",
    "maxCommandBufferMs",
    "osVersion",
    "pins",
    "receiptSha256",
    "startedAt",
    "telemetry",
    "timestamp",
    "vramBudgetBytes",
    "vramPeakBytes",
    "workerSha256",
];

/// Normalize an IEEE-754 `f64` for canonical serialization: reject NaN/Inf fail-closed
/// and fold `-0.0` -> `+0.0`.
#[inline]
pub fn canonical_f64(value: f64) -> Result<f64> {
    if !value.is_finite() {
        return Err("invalid_output");
    }
    Ok(if value == 0.0 { 0.0 } else { value })
}

#[inline]
fn canonical_vec3(v: [f64; 3]) -> Result<[f64; 3]> {
    Ok([canonical_f64(v[0])?, canonical_f64(v[1])?, canonical_f64(v[2])?])
}

/// Deterministic canonical representation of one verification check.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CanonicalCheckResult {
    pub id: String,
    pub status: VerifyVerdict,
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_start: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_end: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measured: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub units: Option<String>,
    pub reason: String,
}

impl CanonicalCheckResult {
    pub fn from_check(c: &VerifyCheckResult) -> Result<Self> {
        Ok(Self {
            id: c.id.clone(),
            status: c.status,
            required: c.required,
            line_start: c.line_start,
            line_end: c.line_end,
            measured: c.measured.map(canonical_f64).transpose()?,
            limit: c.limit.map(canonical_f64).transpose()?,
            units: c.units.clone(),
            reason: c.reason.clone(),
        })
    }
}

/// Deterministic canonical witness entry (sorted deterministically across backends).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CanonicalWitness {
    pub kind: String,
    pub t: f64,
    pub tip_setup_mm: [f64; 3],
    pub contact_setup_mm: [f64; 3],
    pub interior_point_setup_mm: [f64; 3],
    pub face_id: u32,
    pub tri_id: u32,
    pub lo_mm: f64,
    pub hi_mm: f64,
    pub eps_chord_mm: f64,
    pub component: String,
}

impl CanonicalWitness {
    pub fn from_mesh_witness(w: &MeshContactWitness) -> Result<Self> {
        Ok(Self {
            kind: "material_gouge".to_owned(),
            t: canonical_f64(w.t)?,
            tip_setup_mm: canonical_vec3(w.tip_setup_mm)?,
            contact_setup_mm: canonical_vec3(w.contact_setup_mm)?,
            interior_point_setup_mm: canonical_vec3(w.interior_point_setup_mm)?,
            face_id: w.face_id,
            tri_id: w.tri_id,
            lo_mm: canonical_f64(w.lo_mm)?,
            hi_mm: canonical_f64(w.hi_mm)?,
            eps_chord_mm: canonical_f64(w.eps_chord_mm)?,
            component: w.component.clone(),
        })
    }
}

/// Input digests bound into `verify.canonical.v2` (ZERO pins/job IDs/timestamps).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalInputs {
    pub program_sha256: String,
    pub context_sha256: String,
    pub mesh_sha256: Option<String>,
    pub policy_sha256: Option<String>,
    pub reference_sha256: Option<String>,
}

/// CPU-authored `verify.canonical.v2` payload whose canonical JSON SHA-256 is
/// `verificationContentSha256` (100% bit-identical across CPU, Apple Metal,
/// NVIDIA Vulkan, and AMD Vulkan).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyCanonicalV2 {
    pub schema_version: u32,
    pub kind: String,
    pub program_sha256: String,
    pub context_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_sha256: Option<String>,
    pub ir_version: u32,
    pub dialect: String,
    pub policy_version: u32,
    pub verdict: VerifyVerdict,
    pub checks: Vec<CanonicalCheckResult>,
    pub witnesses: Vec<CanonicalWitness>,
    pub dexel_checked: bool,
    pub model_checked: bool,
    pub authorizes_production: bool,
}

fn verdict_rank(v: VerifyVerdict) -> u8 {
    match v {
        VerifyVerdict::Fail => 0,
        VerifyVerdict::Unknown => 1,
        VerifyVerdict::Pass => 2,
    }
}

impl VerifyCanonicalV2 {
    /// Author `verify.canonical.v2` from a CPU-certified `ModelVerifyReport` and input digests.
    pub fn from_report(inputs: &CanonicalInputs, report: &ModelVerifyReport) -> Result<Self> {
        let mut checks = Vec::with_capacity(report.checks.len());
        for c in &report.checks {
            checks.push(CanonicalCheckResult::from_check(c)?);
        }
        checks.sort_by(|a, b| {
            a.id.cmp(&b.id)
                .then_with(|| a.line_start.cmp(&b.line_start))
                .then_with(|| a.line_end.cmp(&b.line_end))
                .then_with(|| verdict_rank(a.status).cmp(&verdict_rank(b.status)))
                .then_with(|| a.reason.cmp(&b.reason))
        });

        let mut witnesses = Vec::new();
        if let Some(w) = &report.material_witness {
            witnesses.push(CanonicalWitness::from_mesh_witness(w)?);
        }
        witnesses.sort_by(|a, b| {
            a.kind
                .cmp(&b.kind)
                .then_with(|| a.face_id.cmp(&b.face_id))
                .then_with(|| a.tri_id.cmp(&b.tri_id))
                .then_with(|| a.component.cmp(&b.component))
                .then_with(|| a.t.total_cmp(&b.t))
                .then_with(|| a.tip_setup_mm[0].total_cmp(&b.tip_setup_mm[0]))
                .then_with(|| a.tip_setup_mm[1].total_cmp(&b.tip_setup_mm[1]))
                .then_with(|| a.tip_setup_mm[2].total_cmp(&b.tip_setup_mm[2]))
        });

        // Recompute verdict strictly from checks so canonical output is self-consistent.
        let verdict = if checks.iter().any(|c| c.status == VerifyVerdict::Fail) {
            VerifyVerdict::Fail
        } else if checks.iter().any(|c| c.status == VerifyVerdict::Unknown) {
            VerifyVerdict::Unknown
        } else {
            VerifyVerdict::Pass
        };

        Ok(Self {
            schema_version: VERIFY_CANONICAL_V2_SCHEMA,
            kind: VERIFY_CANONICAL_V2_KIND.to_owned(),
            program_sha256: inputs.program_sha256.clone(),
            context_sha256: inputs.context_sha256.clone(),
            mesh_sha256: inputs.mesh_sha256.clone(),
            policy_sha256: inputs.policy_sha256.clone(),
            reference_sha256: inputs.reference_sha256.clone(),
            ir_version: report.ir_version,
            dialect: report.dialect.as_str().to_owned(),
            policy_version: report.policy_version,
            verdict,
            checks,
            witnesses,
            dexel_checked: report.dexel_checked,
            model_checked: report.model_checked,
            authorizes_production: false,
        })
    }

    /// Serialize to compact, recursively key-sorted UTF-8 JSON bytes with `-0.0 -> +0.0`
    /// normalization and zero forbidden non-canonical keys.
    pub fn to_canonical_json_bytes(&self) -> Result<Vec<u8>> {
        let val = serde_json::to_value(self).map_err(|_| "invalid_output")?;
        validate_no_non_canonical_keys(&val)?;
        canonical_json_bytes(&val)
    }

    /// Compute `verificationContentSha256` over the canonical UTF-8 JSON bytes.
    pub fn verification_content_sha256(&self) -> Result<String> {
        Ok(sha256(&self.to_canonical_json_bytes()?))
    }
}

/// Recursively verify no forbidden per-job / backend / timing keys appear in a canonical tree.
pub fn validate_no_non_canonical_keys(value: &Value) -> Result<()> {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if FORBIDDEN_CANONICAL_KEYS.contains(&k.as_str()) {
                    return Err("non_canonical_key_present");
                }
                validate_no_non_canonical_keys(v)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                validate_no_non_canonical_keys(item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Recursively canonicalize JSON: lexicographically sort all object keys, reject non-finite
/// numbers, and normalize `-0.0 -> +0.0`.
pub fn canonicalize_json(value: &Value) -> Result<Value> {
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(value.clone()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(Value::Number(i.into()))
            } else if let Some(u) = n.as_u64() {
                Ok(Value::Number(u.into()))
            } else if let Some(f) = n.as_f64() {
                let c = canonical_f64(f)?;
                serde_json::Number::from_f64(c)
                    .map(Value::Number)
                    .ok_or("invalid_output")
            } else {
                Err("invalid_output")
            }
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(canonicalize_json(item)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let mut sorted: BTreeMap<&str, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.as_str(), canonicalize_json(v)?);
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.to_owned(), v);
            }
            Ok(Value::Object(out))
        }
    }
}

/// Serialize a JSON value into compact, key-sorted canonical UTF-8 bytes.
pub fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>> {
    let canon = canonicalize_json(value)?;
    serde_json::to_vec(&canon).map_err(|_| "invalid_output")
}

/// Execution telemetry sidecar (`verify.telemetry.v2`) strictly separated from
/// `verify.canonical.v2` / `verificationContentSha256`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifyTelemetryV2 {
    pub schema_version: u32,
    pub kind: String,
    pub backend: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_registry_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_version: Option<String>,
    pub os_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_archive_hit: Option<bool>,
    pub elapsed_ms: u64,
    pub max_command_buffer_ms: u64,
    pub command_buffer_count: u32,
    pub vram_budget_bytes: u64,
    pub vram_peak_bytes: u64,
    pub z_band_count: u32,
    pub coarse_tiles_total: u32,
    pub coarse_tiles_active: u32,
    pub fine_tiles_scheduled: u32,
    pub tasks_total: u32,
    pub tasks_coalesced: u32,
    pub tasks_excluded_verified: u32,
    pub tasks_candidate_rechecked: u32,
    pub fallback_dropped_slots: u32,
    pub fallback_forged_normals: u32,
    pub fallback_forged_stock_cuts: u32,
    pub fallback_ring_overflows: u32,
    pub fallback_device_errors: u32,
    pub verification_content_sha256: String,
}

impl VerifyTelemetryV2 {
    pub fn cpu_reference(elapsed_ms: u64, verification_content_sha256: String) -> Self {
        Self {
            schema_version: VERIFY_CANONICAL_V2_SCHEMA,
            kind: VERIFY_TELEMETRY_V2_KIND.to_owned(),
            backend: "cpu-reference".to_owned(),
            device_name: None,
            device_registry_id: None,
            driver_version: None,
            os_version: format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH),
            binary_archive_hit: None,
            elapsed_ms,
            max_command_buffer_ms: 0,
            command_buffer_count: 0,
            vram_budget_bytes: 0,
            vram_peak_bytes: 0,
            z_band_count: 0,
            coarse_tiles_total: 0,
            coarse_tiles_active: 0,
            fine_tiles_scheduled: 0,
            tasks_total: 0,
            tasks_coalesced: 0,
            tasks_excluded_verified: 0,
            tasks_candidate_rechecked: 0,
            fallback_dropped_slots: 0,
            fallback_forged_normals: 0,
            fallback_forged_stock_cuts: 0,
            fallback_ring_overflows: 0,
            fallback_device_errors: 0,
            verification_content_sha256,
        }
    }
}

/// Complete paired output separating canonical verification content from execution telemetry.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifyArtifactBundleV2 {
    pub canonical: VerifyCanonicalV2,
    pub canonical_bytes: Vec<u8>,
    pub verification_content_sha256: String,
    pub telemetry: VerifyTelemetryV2,
}
