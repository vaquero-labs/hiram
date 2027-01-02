// SPDX-License-Identifier: AGPL-3.0-only
//! Full `wit/hiram.wit` (`hiram:toolchain@1.1.0`) Host Resource State Machine &
//! Guest Conformance Runtime (`review.md` Priority 4, `G13`).
//!
//! Enforces every WIT contract invariant:
//! - Resource handle allocation & isolation for all 5 WIT resources:
//!   `client`, `operation`, `receipt`, `byte-stream`, `event-stream`.
//! - **Drop Invariant**: dropping ANY resource handle releases ONLY local guest
//!   handle table state; it NEVER cancels a running/queued durable operation and
//!   NEVER ACKs a terminal operation.
//! - Explicit `cancel()` vs `drop`, explicit `ack(receipt_sha256)` vs `drop`.
//! - Stale/dropped/revoked handle rejection (`ErrorCode::BadReference` / `Forbidden`).
//! - Capability-gated method calls (per-principal `allowed_profiles`, live revocation).
//! - Reconnect by external key via fresh `connect()` + `open_operation(key)`.
//! - Exact 30-variant `ErrorCode` vocabulary aligned 1-to-1 with `wit/hiram.wit`.

use std::collections::{BTreeMap, BTreeSet};

use hiram_verify_kernel::{
    CanonJson, FdmPhysicsOptions, FdmPolicy, KernelBudget, MachineProfile, NcContext,
    TrapInjection, Verdict, parse_json, sha256_hex,
};

use crate::config::WasmSandboxConfig;
use crate::kernel_runner::KernelSandbox;

// ---------------------------------------------------------------------------
// 1. 1-to-1 `wit/hiram.wit` (`hiram:toolchain@1.1.0`) Types
// ---------------------------------------------------------------------------

/// All 30 canonical error codes declared in `wit/hiram.wit::types::error-code`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ErrorCode {
    BadRequest,
    BadDensity,
    BadPolicy,
    InvalidGeometry,
    PreviewOnlyModel,
    StaleGeometry,
    OpenMeshGap,
    InvalidMesh,
    InvalidArchive,
    Unauthorized,
    Forbidden,
    NotFound,
    KeyConflict,
    UnsupportedFormatPair,
    UnsupportedCapability,
    UnapprovedInput,
    BadContext,
    BadReference,
    BadReceipt,
    NotReady,
    ReceiptMismatch,
    DigestMismatch,
    Expired,
    IntegrityHold,
    ProfileUnavailable,
    StoragePressure,
    Busy,
    Unavailable,
    Transport,
    Timeout,
}

impl ErrorCode {
    /// Complete ordered list of all 30 WIT error codes (for 1-to-1 structural verification).
    pub const ALL: [Self; 30] = [
        Self::BadRequest,
        Self::BadDensity,
        Self::BadPolicy,
        Self::InvalidGeometry,
        Self::PreviewOnlyModel,
        Self::StaleGeometry,
        Self::OpenMeshGap,
        Self::InvalidMesh,
        Self::InvalidArchive,
        Self::Unauthorized,
        Self::Forbidden,
        Self::NotFound,
        Self::KeyConflict,
        Self::UnsupportedFormatPair,
        Self::UnsupportedCapability,
        Self::UnapprovedInput,
        Self::BadContext,
        Self::BadReference,
        Self::BadReceipt,
        Self::NotReady,
        Self::ReceiptMismatch,
        Self::DigestMismatch,
        Self::Expired,
        Self::IntegrityHold,
        Self::ProfileUnavailable,
        Self::StoragePressure,
        Self::Busy,
        Self::Unavailable,
        Self::Transport,
        Self::Timeout,
    ];

    pub const fn wit_name(self) -> &'static str {
        match self {
            Self::BadRequest => "bad-request",
            Self::BadDensity => "bad-density",
            Self::BadPolicy => "bad-policy",
            Self::InvalidGeometry => "invalid-geometry",
            Self::PreviewOnlyModel => "preview-only-model",
            Self::StaleGeometry => "stale-geometry",
            Self::OpenMeshGap => "open-mesh-gap",
            Self::InvalidMesh => "invalid-mesh",
            Self::InvalidArchive => "invalid-archive",
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not-found",
            Self::KeyConflict => "key-conflict",
            Self::UnsupportedFormatPair => "unsupported-format-pair",
            Self::UnsupportedCapability => "unsupported-capability",
            Self::UnapprovedInput => "unapproved-input",
            Self::BadContext => "bad-context",
            Self::BadReference => "bad-reference",
            Self::BadReceipt => "bad-receipt",
            Self::NotReady => "not-ready",
            Self::ReceiptMismatch => "receipt-mismatch",
            Self::DigestMismatch => "digest-mismatch",
            Self::Expired => "expired",
            Self::IntegrityHold => "integrity-hold",
            Self::ProfileUnavailable => "profile-unavailable",
            Self::StoragePressure => "storage-pressure",
            Self::Busy => "busy",
            Self::Unavailable => "unavailable",
            Self::Transport => "transport",
            Self::Timeout => "timeout",
        }
    }

    pub const fn http_status(self) -> u16 {
        match self {
            Self::BadRequest
            | Self::BadDensity
            | Self::BadPolicy
            | Self::BadContext
            | Self::BadReference
            | Self::BadReceipt
            | Self::UnsupportedFormatPair
            | Self::UnsupportedCapability => 400,
            Self::Unauthorized => 401,
            Self::Forbidden => 403,
            Self::NotFound => 404,
            Self::KeyConflict
            | Self::NotReady
            | Self::ReceiptMismatch
            | Self::DigestMismatch
            | Self::IntegrityHold => 409,
            Self::Expired => 410,
            Self::InvalidGeometry
            | Self::PreviewOnlyModel
            | Self::StaleGeometry
            | Self::OpenMeshGap
            | Self::InvalidMesh
            | Self::InvalidArchive
            | Self::UnapprovedInput => 422,
            Self::Busy => 429,
            Self::StoragePressure => 507,
            Self::ProfileUnavailable | Self::Unavailable => 503,
            Self::Transport => 502,
            Self::Timeout => 504,
        }
    }

    pub const fn retryable(self) -> bool {
        matches!(
            self,
            Self::NotReady
                | Self::ProfileUnavailable
                | Self::StoragePressure
                | Self::Busy
                | Self::Unavailable
                | Self::Transport
                | Self::Timeout
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiError {
    pub code: ErrorCode,
    pub http_status: u16,
    pub retryable: bool,
    pub message: String,
}

impl ApiError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            http_status: code.http_status(),
            retryable: code.retryable(),
            message: message.into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationStatus {
    PendingAdmission,
    Queued,
    Running,
    Cancelling,
    Succeeded,
    Failed,
    Cancelled,
    IntegrityHold,
}

impl OperationStatus {
    pub const ALL: [Self; 8] = [
        Self::PendingAdmission,
        Self::Queued,
        Self::Running,
        Self::Cancelling,
        Self::Succeeded,
        Self::Failed,
        Self::Cancelled,
        Self::IntegrityHold,
    ];

    pub const fn wit_name(self) -> &'static str {
        match self {
            Self::PendingAdmission => "pending-admission",
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Cancelling => "cancelling",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::IntegrityHold => "integrity-hold",
        }
    }

    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Cancelled)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceDescriptor {
    pub kind: String,
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactDescriptor {
    pub role: String,
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormatPair {
    pub source: String,
    pub target: String,
    pub fidelity_class: String,
    pub units: String,
    pub coordinate_convention: String,
    pub known_losses: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileCapability {
    pub profile: String,
    pub ready: bool,
    pub authority: Option<String>,
    pub blocked: Option<String>,
    pub job_kinds: Vec<String>,
    pub pins_json: Option<String>,
    pub limits_json: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdvertisedOperation {
    pub id: String,
    pub method: String,
    pub path: String,
    pub group: String,
    pub profile: String,
    pub job_kind: Option<String>,
    pub ready: bool,
    pub requires_idempotency_key: bool,
    pub input_formats: Vec<String>,
    pub output_formats: Vec<String>,
    pub required_roles: Vec<String>,
    pub units: Option<String>,
    pub max_input_bytes: u64,
    pub max_output_bytes: u64,
    pub fidelity_class: String,
    pub format_pairs: Vec<FormatPair>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnavailableOperation {
    pub id: String,
    pub method: String,
    pub path: String,
    pub available: bool,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capabilities {
    pub api_version: String,
    pub principal: String,
    pub open_api_v31_url: String,
    pub open_api_v32_url: String,
    pub profiles: Vec<ProfileCapability>,
    pub operations: Vec<AdvertisedOperation>,
    pub unavailable_operations: Vec<UnavailableOperation>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LabelEntry {
    pub key: String,
    pub value: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Labels {
    pub tags: Vec<String>,
    pub metadata: Vec<LabelEntry>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct OccurrenceDensity {
    pub occurrence_id: u32,
    pub density_g_per_mm3: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct UniformDensity {
    pub density_g_per_mm3: f64,
    pub source: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PerOccurrenceDensity {
    pub occurrences: Vec<OccurrenceDensity>,
    pub source: String,
}

#[derive(Clone, Debug, PartialEq)]
pub enum DensitySpec {
    Uniform(UniformDensity),
    PerOccurrence(PerOccurrenceDensity),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileAnalyzeRequest {
    pub key: String,
    pub step_bytes: Vec<u8>,
    pub source_format: String,
    pub labels: Labels,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileMeasureRequest {
    pub key: String,
    pub step_bytes: Vec<u8>,
    pub source_format: String,
    pub output_unit: Option<String>,
    pub labels: Labels,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FileMassRequest {
    pub key: String,
    pub step_bytes: Vec<u8>,
    pub source_format: String,
    pub density_spec: DensitySpec,
    pub coincident_policy: String,
    pub labels: Labels,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FileCenterOfMassRequest {
    pub key: String,
    pub step_bytes: Vec<u8>,
    pub source_format: String,
    pub density_spec: DensitySpec,
    pub coincident_policy: String,
    pub labels: Labels,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileConvertRequest {
    pub key: String,
    pub source_format: String,
    pub target_format: String,
    pub step_bytes: Option<Vec<u8>>,
    pub source_analysis_key: Option<String>,
    pub policy: String,
    pub labels: Labels,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CamVerifyRequest {
    pub key: String,
    pub program_bytes: Vec<u8>,
    pub context_bytes: Vec<u8>,
    pub reference_bytes: Option<Vec<u8>>,
    pub labels: Labels,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CamVerifyV2Request {
    pub key: String,
    pub program_bytes: Vec<u8>,
    pub context_bytes: Vec<u8>,
    pub controller_dialect: Option<String>,
    pub controller_policy_json: Option<String>,
    pub mesh_bytes: Option<Vec<u8>>,
    pub face_map_bytes: Option<Vec<u8>>,
    pub model_reference_json: Option<String>,
    pub dexel_pitch_mm: Option<f64>,
    pub reference_bytes: Option<Vec<u8>>,
    pub labels: Labels,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FdmSliceRequest {
    pub key: String,
    pub project_bytes: Vec<u8>,
    pub plate: u8,
    pub plan_sha256: String,
    pub labels: Labels,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FdmVerifyRequest {
    pub key: String,
    pub gcode_bytes: Option<Vec<u8>>,
    pub package_bytes: Option<Vec<u8>>,
    pub reference_bytes: Option<Vec<u8>>,
    pub policy_json: Option<String>,
    pub dialect: Option<String>,
    pub slice_receipt_sha256: Option<String>,
    pub expected_gcode_sha256: Option<String>,
    pub expected_effective_settings_sha256: Option<String>,
    pub labels: Labels,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FdmVerifyV2Request {
    pub key: String,
    pub gcode_bytes: Option<Vec<u8>>,
    pub package_bytes: Option<Vec<u8>>,
    pub bgcode_bytes: Option<Vec<u8>>,
    pub cad_spec_json: Option<String>,
    pub reference_bytes: Option<Vec<u8>>,
    pub policy_json: Option<String>,
    pub dialect: Option<String>,
    pub machine_profile: Option<String>,
    pub strict_flow: Option<bool>,
    pub treat_thermal_warnings_as_fail: Option<bool>,
    pub slice_receipt_sha256: Option<String>,
    pub expected_gcode_sha256: Option<String>,
    pub expected_effective_settings_sha256: Option<String>,
    pub labels: Labels,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationSnapshot {
    pub key: String,
    pub operation: String,
    pub profile: String,
    pub authority: String,
    pub worker_key: String,
    pub job_id: Option<String>,
    pub manifest_sha256: String,
    pub status: OperationStatus,
    pub worker_state: Option<String>,
    pub revision: u64,
    pub execution: u32,
    pub code: Option<String>,
    pub availability: Option<String>,
    pub receipt_sha256: Option<String>,
    pub pins_json: String,
    pub options_json: String,
    pub inputs: Vec<SourceDescriptor>,
    pub artifacts: Vec<ArtifactDescriptor>,
    pub projection_json: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationEvent {
    pub id: String,
    pub event: String,
    pub data_json: String,
}

// ---------------------------------------------------------------------------
// 2. Opaque Component Resource Handles (Guest-Side Tokens)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientHandle(pub u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperationHandle(pub u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReceiptHandle(pub u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ByteStreamHandle(pub u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EventStreamHandle(pub u32);

// ---------------------------------------------------------------------------
// 3. Host Resource State Machine (`WitHostRuntime`)
// ---------------------------------------------------------------------------

/// Capability policy granted to one authenticated guest principal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrincipalCapabilities {
    pub principal: String,
    pub allowed_profiles: BTreeSet<String>,
    pub revoked: bool,
}

#[derive(Clone, Debug)]
struct DurableOperation {
    key: String,
    operation: String,
    profile: String,
    authority: String,
    worker_key: String,
    job_id: String,
    manifest_sha256: String,
    status: OperationStatus,
    revision: u64,
    execution: u32,
    receipt_bytes: Option<Vec<u8>>,
    receipt_sha256: Option<String>,
    inputs: Vec<SourceDescriptor>,
    artifacts: BTreeMap<String, Vec<u8>>,
    artifact_descriptors: Vec<ArtifactDescriptor>,
    projection_json: Option<String>,
    acknowledged: bool,
    acknowledged_receipt_sha256: Option<String>,
    events: Vec<OperationEvent>,
}

#[derive(Clone, Debug)]
struct ClientEntry {
    principal: String,
    live: bool,
}

#[derive(Clone, Debug)]
struct OperationEntry {
    principal: String,
    key: String,
    live: bool,
}

#[derive(Clone, Debug)]
struct ReceiptEntry {
    principal: String,
    key: String,
    receipt_sha256: String,
    raw_bytes: Vec<u8>,
    artifacts: Vec<ArtifactDescriptor>,
    live: bool,
}

#[derive(Clone, Debug)]
struct ByteStreamEntry {
    principal: String,
    key: String,
    role: String,
    expected_sha256: String,
    data: Vec<u8>,
    cursor: usize,
    live: bool,
}

#[derive(Clone, Debug)]
struct EventStreamEntry {
    principal: String,
    key: String,
    last_event_id: Option<String>,
    next_index: usize,
    live: bool,
}

/// Host-side durable authority + component resource handle table for `hiram:toolchain@1.1.0`.
pub struct WitHostRuntime {
    sandbox: KernelSandbox,
    principals: BTreeMap<String, PrincipalCapabilities>,
    profile_ready: BTreeMap<String, bool>,
    durable_ops: BTreeMap<(String, String), DurableOperation>,
    next_handle: u32,
    next_job_seq: u64,
    clients: BTreeMap<u32, ClientEntry>,
    operations: BTreeMap<u32, OperationEntry>,
    receipts: BTreeMap<u32, ReceiptEntry>,
    byte_streams: BTreeMap<u32, ByteStreamEntry>,
    event_streams: BTreeMap<u32, EventStreamEntry>,
}

impl WitHostRuntime {
    pub fn new(config: WasmSandboxConfig) -> Self {
        let sandbox = KernelSandbox::new(config).expect("valid sandbox config");
        let profile_ready = BTreeMap::from([
            ("cam".to_string(), true),
            ("cam-v2".to_string(), true),
            ("cam-verify".to_string(), true),
            ("cam-verify-v2".to_string(), true),
            ("orca".to_string(), true),
            ("orca-verify".to_string(), true),
            ("orca-verify-v2".to_string(), true),
        ]);
        Self {
            sandbox,
            principals: BTreeMap::new(),
            profile_ready,
            durable_ops: BTreeMap::new(),
            next_handle: 1,
            next_job_seq: 1,
            clients: BTreeMap::new(),
            operations: BTreeMap::new(),
            receipts: BTreeMap::new(),
            byte_streams: BTreeMap::new(),
            event_streams: BTreeMap::new(),
        }
    }

    pub fn register_principal(
        &mut self,
        principal: impl Into<String>,
        allowed_profiles: impl IntoIterator<Item = &'static str>,
    ) {
        let name = principal.into();
        self.principals.insert(
            name.clone(),
            PrincipalCapabilities {
                principal: name,
                allowed_profiles: allowed_profiles.into_iter().map(ToString::to_string).collect(),
                revoked: false,
            },
        );
    }

    /// Dynamically revoke one profile capability from a principal (live re-check on existing handles).
    pub fn revoke_profile_access(&mut self, principal: &str, profile: &str) {
        if let Some(p) = self.principals.get_mut(principal) {
            p.allowed_profiles.remove(profile);
        }
    }

    /// Dynamically revoke an entire principal's credentials.
    pub fn revoke_principal(&mut self, principal: &str) {
        if let Some(p) = self.principals.get_mut(principal) {
            p.revoked = true;
        }
    }

    /// Toggle profile availability (for `ProfileUnavailable` 503 testing).
    pub fn set_profile_ready(&mut self, profile: &str, ready: bool) {
        self.profile_ready.insert(profile.to_string(), ready);
    }

    /// Corrupt one stored artifact byte in-place to verify `byte-stream` `DigestMismatch` checking.
    pub fn tamper_stored_artifact(&mut self, principal: &str, key: &str, role: &str) {
        if let Some(op) = self
            .durable_ops
            .get_mut(&(principal.to_string(), key.to_string()))
            && let Some(bytes) = op.artifacts.get_mut(role)
            && let Some(first) = bytes.first_mut()
        {
            *first ^= 0xff;
        }
    }

    /// Inspect durable operation state directly (test oracle helper — never exposed to guests).
    pub fn inspect_durable_state(&self, principal: &str, key: &str) -> Option<(OperationStatus, bool, u64)> {
        self.durable_ops
            .get(&(principal.to_string(), key.to_string()))
            .map(|op| (op.status, op.acknowledged, op.revision))
    }

    /// Count currently live (undropped) handles across all 5 WIT resource tables.
    pub fn live_handle_counts(&self) -> (usize, usize, usize, usize, usize) {
        (
            self.clients.values().filter(|e| e.live).count(),
            self.operations.values().filter(|e| e.live).count(),
            self.receipts.values().filter(|e| e.live).count(),
            self.byte_streams.values().filter(|e| e.live).count(),
            self.event_streams.values().filter(|e| e.live).count(),
        )
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_handle;
        self.next_handle = self.next_handle.wrapping_add(1);
        id
    }

    fn validate_identifier(key: &str) -> Result<(), ApiError> {
        let ok = (1..=96).contains(&key.len())
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        if !ok {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                format!("invalid identifier '{key}'"),
            ));
        }
        Ok(())
    }

    fn validate_sha256_hex(field: &str, value: &str) -> Result<(), ApiError> {
        let ok = value.len() == 64
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !ok {
            return Err(ApiError::new(
                ErrorCode::BadPolicy,
                format!("{field} must be a 64-char lowercase hex SHA-256 digest"),
            ));
        }
        Ok(())
    }

    fn resolve_machine_profile(name: &str) -> Result<MachineProfile, ApiError> {
        match name {
            "bambu_a1_mini" => Ok(MachineProfile::bambu_a1_mini()),
            "bambu_p1s" => Ok(MachineProfile::bambu_p1s()),
            "voron_24_klipper" => Ok(MachineProfile::voron_24_klipper()),
            "prusa_mk4" => Ok(MachineProfile::prusa_mk4()),
            "elegoo_cc2_cosmos" => Ok(MachineProfile::elegoo_cc2_cosmos()),
            other => Err(ApiError::new(
                ErrorCode::BadPolicy,
                format!("unknown machine_profile '{other}'"),
            )),
        }
    }

    fn check_principal(&self, principal: &str) -> Result<&PrincipalCapabilities, ApiError> {
        let p = self.principals.get(principal).ok_or_else(|| {
            ApiError::new(ErrorCode::Unauthorized, "unknown principal credentials")
        })?;
        if p.revoked {
            return Err(ApiError::new(
                ErrorCode::Unauthorized,
                "principal credentials revoked",
            ));
        }
        Ok(p)
    }

    fn check_profile_access(&self, principal: &str, profile: &str) -> Result<(), ApiError> {
        let p = self.check_principal(principal)?;
        if !p.allowed_profiles.contains(profile) {
            return Err(ApiError::new(
                ErrorCode::Forbidden,
                format!("principal '{principal}' lacks capability for profile '{profile}'"),
            ));
        }
        Ok(())
    }

    fn check_profile_ready(&self, profile: &str) -> Result<(), ApiError> {
        if !self.profile_ready.get(profile).copied().unwrap_or(false) {
            return Err(ApiError::new(
                ErrorCode::ProfileUnavailable,
                format!("profile '{profile}' is unavailable"),
            ));
        }
        Ok(())
    }

    fn resolve_client(&self, handle: ClientHandle) -> Result<&ClientEntry, ApiError> {
        let entry = self.clients.get(&handle.0).ok_or_else(|| {
            ApiError::new(ErrorCode::BadReference, "unknown client resource handle")
        })?;
        if !entry.live {
            return Err(ApiError::new(
                ErrorCode::BadReference,
                "stale client resource handle (already dropped)",
            ));
        }
        let _ = self.check_principal(&entry.principal)?;
        Ok(entry)
    }

    fn resolve_operation(&self, handle: OperationHandle) -> Result<(&str, &str), ApiError> {
        let entry = self.operations.get(&handle.0).ok_or_else(|| {
            ApiError::new(ErrorCode::BadReference, "unknown operation resource handle")
        })?;
        if !entry.live {
            return Err(ApiError::new(
                ErrorCode::BadReference,
                "stale operation resource handle (already dropped)",
            ));
        }
        let op = self
            .durable_ops
            .get(&(entry.principal.clone(), entry.key.clone()))
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::IntegrityHold,
                    "previously observed durable operation vanished",
                )
            })?;
        self.check_profile_access(&entry.principal, &op.profile)?;
        Ok((entry.principal.as_str(), entry.key.as_str()))
    }

    // ---- `jobs::connect` & `client` resource methods ----

    /// `jobs::connect() -> result<client, api-error>`
    pub fn connect(&mut self, principal: &str) -> Result<ClientHandle, ApiError> {
        let _ = self.check_principal(principal)?;
        let id = self.alloc_id();
        self.clients.insert(
            id,
            ClientEntry {
                principal: principal.to_string(),
                live: true,
            },
        );
        Ok(ClientHandle(id))
    }

    /// `client::get-capabilities() -> result<capabilities, api-error>`
    pub fn client_get_capabilities(&self, client: ClientHandle) -> Result<Capabilities, ApiError> {
        let principal = self.resolve_client(client)?.principal.clone();
        let pol = self.check_principal(&principal)?;
        let profiles = self
            .profile_ready
            .iter()
            .filter(|(prof, _)| pol.allowed_profiles.contains(*prof))
            .map(|(prof, &ready)| ProfileCapability {
                profile: prof.clone(),
                ready,
                authority: Some(format!("auth-{prof}")),
                blocked: if ready { None } else { Some("profile_unavailable".to_string()) },
                job_kinds: vec![format!("{prof}.v1")],
                pins_json: Some("{}".to_string()),
                limits_json: Some("{}".to_string()),
            })
            .collect();
        Ok(Capabilities {
            api_version: "1.1.0".to_string(),
            principal,
            open_api_v31_url: "/openapi-3.1.json".to_string(),
            open_api_v32_url: "/openapi.json".to_string(),
            profiles,
            operations: Vec::new(),
            unavailable_operations: Vec::new(),
        })
    }

    /// `client::open-operation(key) -> result<operation, api-error>` (reconnect by external key!).
    pub fn client_open_operation(
        &mut self,
        client: ClientHandle,
        key: &str,
    ) -> Result<OperationHandle, ApiError> {
        Self::validate_identifier(key)?;
        let principal = self.resolve_client(client)?.principal.clone();
        let op = self
            .durable_ops
            .get(&(principal.clone(), key.to_string()))
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::NotFound,
                    format!("operation key '{key}' not found for principal '{principal}'"),
                )
            })?;
        self.check_profile_access(&principal, &op.profile)?;
        let id = self.alloc_id();
        self.operations.insert(
            id,
            OperationEntry {
                principal,
                key: key.to_string(),
                live: true,
            },
        );
        Ok(OperationHandle(id))
    }

    /// Submit a durable queued/running job without immediately completing it (so tests can
    /// drop `operation`/`event-stream`/`client` mid-flight and prove drop != cancel!).
    pub fn client_submit_pending_file_analyze(
        &mut self,
        client: ClientHandle,
        req: FileAnalyzeRequest,
    ) -> Result<OperationHandle, ApiError> {
        Self::validate_identifier(&req.key)?;
        let principal = self.resolve_client(client)?.principal.clone();
        self.check_profile_access(&principal, "cam")?;
        self.check_profile_ready("cam")?;
        if req.step_bytes.is_empty() {
            return Err(ApiError::new(
                ErrorCode::InvalidGeometry,
                "empty STEP payload",
            ));
        }
        let step_sha = sha256_hex(&req.step_bytes);
        let manifest_sha = sha256_hex(
            format!("file.analyze|{}|{}|{}", req.source_format, step_sha, req.step_bytes.len())
                .as_bytes(),
        );
        let inputs = vec![SourceDescriptor {
            kind: "step".to_string(),
            sha256: step_sha,
            bytes: req.step_bytes.len() as u64,
        }];
        self.admit_or_reattach(
            &principal,
            &req.key,
            "file.analyze",
            "cam",
            &manifest_sha,
            inputs,
            OperationStatus::Running,
            None,
            BTreeMap::new(),
            None,
        )
    }

    /// `client::file-mass(req)` exercising `BadDensity` (400) & `InvalidGeometry` (422) mapping.
    pub fn client_file_mass(
        &mut self,
        client: ClientHandle,
        req: FileMassRequest,
    ) -> Result<OperationHandle, ApiError> {
        Self::validate_identifier(&req.key)?;
        let principal = self.resolve_client(client)?.principal.clone();
        self.check_profile_access(&principal, "cam-v2")?;
        self.check_profile_ready("cam-v2")?;
        match &req.density_spec {
            DensitySpec::Uniform(u) => {
                if !u.density_g_per_mm3.is_finite() || u.density_g_per_mm3 <= 0.0 {
                    return Err(ApiError::new(
                        ErrorCode::BadDensity,
                        "density_g_per_mm3 must be strictly positive",
                    ));
                }
            }
            DensitySpec::PerOccurrence(po) => {
                if po.occurrences.is_empty()
                    || po
                        .occurrences
                        .iter()
                        .any(|o| !o.density_g_per_mm3.is_finite() || o.density_g_per_mm3 <= 0.0)
                {
                    return Err(ApiError::new(
                        ErrorCode::BadDensity,
                        "per-occurrence densities must be non-empty and strictly positive",
                    ));
                }
            }
        }
        if req.step_bytes.starts_with(b"OPEN_SHELL") || req.step_bytes.is_empty() {
            return Err(ApiError::new(
                ErrorCode::InvalidGeometry,
                "open shell geometry cannot produce certified mass",
            ));
        }
        let step_sha = sha256_hex(&req.step_bytes);
        let manifest_sha = sha256_hex(format!("file.mass|{step_sha}").as_bytes());
        let report = br#"{"massGrams":27.0,"solidClosed":true}"#.to_vec();
        let artifacts = BTreeMap::from([("report".to_string(), report)]);
        self.admit_or_reattach(
            &principal,
            &req.key,
            "file.mass",
            "cam-v2",
            &manifest_sha,
            vec![SourceDescriptor {
                kind: "step".to_string(),
                sha256: step_sha,
                bytes: req.step_bytes.len() as u64,
            }],
            OperationStatus::Succeeded,
            Some(r#"{"massGrams":27.0}"#.to_string()),
            artifacts,
            None,
        )
    }

    /// `client::cam-verify(req)` executing the REAL `hiram-verify-kernel` NC verifier!
    pub fn client_cam_verify(
        &mut self,
        client: ClientHandle,
        req: CamVerifyRequest,
    ) -> Result<OperationHandle, ApiError> {
        Self::validate_identifier(&req.key)?;
        let principal = self.resolve_client(client)?.principal.clone();
        self.check_profile_access(&principal, "cam-verify")?;
        self.check_profile_ready("cam-verify")?;

        let prog_str = std::str::from_utf8(&req.program_bytes)
            .map_err(|_| ApiError::new(ErrorCode::BadRequest, "NC program must be UTF-8"))?;
        let mut parse_budget = KernelBudget::standard();
        let ctx = NcContext::from_json_bytes(&req.context_bytes, &mut parse_budget)
            .map_err(|e| ApiError::new(ErrorCode::BadContext, format!("invalid NC context: {e}")))?;

        let prog_sha = sha256_hex(&req.program_bytes);
        let ctx_sha = sha256_hex(&req.context_bytes);
        let manifest_sha = sha256_hex(format!("cam.verify|{prog_sha}|{ctx_sha}").as_bytes());

        let run = self.sandbox.run_nc(prog_str, &ctx, TrapInjection::None);
        let findings_json = format!(
            r#"{{"verdict":"{}","authorizesProduction":false,"verificationContentSha256":"{}"}}"#,
            run.verdict.as_str(),
            run.report.verification_content_sha256
        );
        let artifacts = BTreeMap::from([("findings".to_string(), findings_json.as_bytes().to_vec())]);
        self.admit_or_reattach(
            &principal,
            &req.key,
            "cam.verify",
            "cam-verify",
            &manifest_sha,
            vec![
                SourceDescriptor {
                    kind: "program".to_string(),
                    sha256: prog_sha,
                    bytes: req.program_bytes.len() as u64,
                },
                SourceDescriptor {
                    kind: "context".to_string(),
                    sha256: ctx_sha,
                    bytes: req.context_bytes.len() as u64,
                },
            ],
            OperationStatus::Succeeded,
            Some(findings_json),
            artifacts,
            Some(run.verdict),
        )
    }

    /// `client::fdm-verify(req)` executing the REAL `hiram-verify-kernel` FDM verifier!
    pub fn client_fdm_verify(
        &mut self,
        client: ClientHandle,
        req: FdmVerifyRequest,
    ) -> Result<OperationHandle, ApiError> {
        Self::validate_identifier(&req.key)?;
        let principal = self.resolve_client(client)?.principal.clone();
        self.check_profile_access(&principal, "orca-verify")?;
        self.check_profile_ready("orca-verify")?;

        let gcode_bytes = req
            .gcode_bytes
            .as_deref()
            .ok_or_else(|| ApiError::new(ErrorCode::BadRequest, "gcode_bytes required"))?;
        let gcode_str = std::str::from_utf8(gcode_bytes)
            .map_err(|_| ApiError::new(ErrorCode::BadRequest, "G-code must be UTF-8"))?;
        let policy = match req.policy_json.as_deref() {
            Some(js) => FdmPolicy::from_json_bytes(js.as_bytes(), &mut KernelBudget::standard())
                .map_err(|e| ApiError::new(ErrorCode::BadPolicy, format!("invalid policy: {e}")))?,
            None => FdmPolicy::a1_mini_pla_annulus_fixture(),
        };

        let g_sha = sha256_hex(gcode_bytes);
        if let Some(exp) = req.expected_gcode_sha256.as_deref()
            && exp != g_sha
        {
            return Err(ApiError::new(
                ErrorCode::DigestMismatch,
                "expected_gcode_sha256 mismatch",
            ));
        }
        let manifest_sha = sha256_hex(format!("fdm.verify|{g_sha}").as_bytes());
        let run = self.sandbox.run_fdm(gcode_str, &policy, None, TrapInjection::None);
        let findings_json = format!(
            r#"{{"verdict":"{}","authorizesProduction":false,"verificationContentSha256":"{}"}}"#,
            run.verdict.as_str(),
            run.report.verification_content_sha256
        );
        let artifacts = BTreeMap::from([("findings".to_string(), findings_json.as_bytes().to_vec())]);
        self.admit_or_reattach(
            &principal,
            &req.key,
            "fdm.verify",
            "orca-verify",
            &manifest_sha,
            vec![SourceDescriptor {
                kind: "gcode".to_string(),
                sha256: g_sha,
                bytes: gcode_bytes.len() as u64,
            }],
            OperationStatus::Succeeded,
            Some(findings_json),
            artifacts,
            Some(run.verdict),
        )
    }

    /// `client::fdm-verify-v2(req)` executing BOTH `hiram-verify-kernel` FDM v1
    /// modal/deposition checks AND `verify_fdm_physics` v2 physics/dialect audit!
    pub fn client_fdm_verify_v2(
        &mut self,
        client: ClientHandle,
        req: FdmVerifyV2Request,
    ) -> Result<OperationHandle, ApiError> {
        Self::validate_identifier(&req.key)?;
        let principal = self.resolve_client(client)?.principal.clone();
        self.check_profile_access(&principal, "orca-verify-v2")?;
        self.check_profile_ready("orca-verify-v2")?;

        // Strict 3-way XOR across gcode_bytes, package_bytes, and bgcode_bytes.
        let primary_count = usize::from(req.gcode_bytes.is_some())
            + usize::from(req.package_bytes.is_some())
            + usize::from(req.bgcode_bytes.is_some());
        if primary_count != 1 {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "specify exactly one of gcode_bytes, package_bytes, or bgcode_bytes",
            ));
        }

        if let Some(ref d) = req.dialect
            && !matches!(d.as_str(), "marlin" | "klipper")
        {
            return Err(ApiError::new(
                ErrorCode::BadPolicy,
                format!("unsupported FDM dialect '{d}' (expected 'marlin' or 'klipper')"),
            ));
        }

        let machine = match req.machine_profile.as_deref() {
            Some(name) => Self::resolve_machine_profile(name)?,
            None => MachineProfile::bambu_a1_mini(),
        };

        let policy = match req.policy_json.as_deref() {
            Some(js) => FdmPolicy::from_json_bytes(js.as_bytes(), &mut KernelBudget::standard())
                .map_err(|e| ApiError::new(ErrorCode::BadPolicy, format!("invalid policy: {e}")))?,
            None => FdmPolicy::a1_mini_pla_annulus_fixture(),
        };

        if let Some(ref cs) = req.cad_spec_json {
            let mut parse_budget = KernelBudget::standard();
            let parsed = parse_json(cs.as_bytes(), &mut parse_budget).map_err(|e| {
                ApiError::new(ErrorCode::BadRequest, format!("invalid cad_spec_json: {e}"))
            })?;
            if !matches!(parsed, CanonJson::Object(_)) {
                return Err(ApiError::new(
                    ErrorCode::BadRequest,
                    "cad_spec_json must be a JSON object",
                ));
            }
        }

        if let Some(ref h) = req.slice_receipt_sha256 {
            Self::validate_sha256_hex("slice_receipt_sha256", h)?;
            if req.expected_gcode_sha256.is_none()
                && req.expected_effective_settings_sha256.is_none()
            {
                return Err(ApiError::new(
                    ErrorCode::BadPolicy,
                    "slice_receipt_sha256 requires expected_gcode_sha256 or expected_effective_settings_sha256",
                ));
            }
        }
        if let Some(ref h) = req.expected_gcode_sha256 {
            Self::validate_sha256_hex("expected_gcode_sha256", h)?;
        }
        if let Some(ref h) = req.expected_effective_settings_sha256 {
            Self::validate_sha256_hex("expected_effective_settings_sha256", h)?;
        }

        if let Some(ref pkg) = req.package_bytes {
            if pkg.is_empty() {
                return Err(ApiError::new(ErrorCode::BadRequest, "package_bytes must be non-empty"));
            }
            return Err(ApiError::new(
                ErrorCode::UnsupportedCapability,
                "3MF package decoding requires out-of-process worker profile orca-verify-v2",
            ));
        }
        if let Some(ref bg) = req.bgcode_bytes {
            if bg.is_empty() {
                return Err(ApiError::new(ErrorCode::BadRequest, "bgcode_bytes must be non-empty"));
            }
            return Err(ApiError::new(
                ErrorCode::UnsupportedCapability,
                "bgcode decoding requires out-of-process worker profile orca-verify-v2",
            ));
        }

        let gcode_bytes = req.gcode_bytes.as_deref().unwrap();
        if gcode_bytes.is_empty() {
            return Err(ApiError::new(ErrorCode::BadRequest, "gcode_bytes must be non-empty"));
        }
        let gcode_str = std::str::from_utf8(gcode_bytes)
            .map_err(|_| ApiError::new(ErrorCode::BadRequest, "G-code must be UTF-8"))?;
        let g_sha = sha256_hex(gcode_bytes);
        if let Some(exp) = req.expected_gcode_sha256.as_deref()
            && exp != g_sha
        {
            return Err(ApiError::new(
                ErrorCode::DigestMismatch,
                "expected_gcode_sha256 mismatch",
            ));
        }

        let mut physics_opts = FdmPhysicsOptions::default();
        if let Some(sf) = req.strict_flow {
            physics_opts.strict_hiram_flow_error = sf;
        }
        if let Some(tw) = req.treat_thermal_warnings_as_fail {
            physics_opts.treat_thermal_warnings_as_fail = tw;
        }

        let manifest_sha = sha256_hex(
            format!(
                "fdm.verify.v2|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                g_sha,
                req.policy_json.as_deref().unwrap_or(""),
                req.cad_spec_json.as_deref().unwrap_or(""),
                req.dialect.as_deref().unwrap_or(""),
                req.machine_profile.as_deref().unwrap_or(""),
                physics_opts.strict_hiram_flow_error,
                physics_opts.treat_thermal_warnings_as_fail,
                req.slice_receipt_sha256.as_deref().unwrap_or(""),
                req.expected_gcode_sha256.as_deref().unwrap_or(""),
                req.expected_effective_settings_sha256.as_deref().unwrap_or(""),
            )
            .as_bytes(),
        );

        let fdm_run = self.sandbox.run_fdm(gcode_str, &policy, None, TrapInjection::None);
        let gcode_lines: Vec<&str> = gcode_str.lines().collect();
        let phys_run = self.sandbox.run_fdm_physics(
            &[],
            Some(&machine),
            Some(&gcode_lines),
            physics_opts,
            TrapInjection::None,
        );

        // Conservative fail-closed verdict merge: Fail > Unknown > Pass.
        let combined_verdict = match (fdm_run.verdict, phys_run.verdict) {
            (Verdict::Fail, _) | (_, Verdict::Fail) => Verdict::Fail,
            (Verdict::Unknown, _) | (_, Verdict::Unknown) => Verdict::Unknown,
            (Verdict::Pass, Verdict::Pass) => Verdict::Pass,
        };

        let phys_error_codes: Vec<String> = phys_run
            .report
            .errors
            .iter()
            .map(|e| format!(r#""{}""#, e.code))
            .collect();
        let findings_json = format!(
            r#"{{"schemaVersion":2,"verdict":"{}","authorizesProduction":false,"measuredTemperatureKnown":false,"physicalDepositionKnown":false,"physicsErrorCodes":[{}],"v1ContentSha256":"{}","physicsContentSha256":"{}"}}"#,
            combined_verdict.as_str(),
            phys_error_codes.join(","),
            fdm_run.report.verification_content_sha256,
            phys_run.report.verification_content_sha256,
        );
        let canonical_json = format!(
            r#"{{"schemaVersion":2,"kind":"verify-fdm.canonical.v2","verdict":"{}","machineProfile":"{}","strictFlow":{},"treatThermalWarningsAsFail":{},"authorizesProduction":false,"measuredTemperatureKnown":false,"physicalDepositionKnown":false,"verificationContentSha256":"{}"}}"#,
            combined_verdict.as_str(),
            req.machine_profile.as_deref().unwrap_or("bambu_a1_mini"),
            physics_opts.strict_hiram_flow_error,
            physics_opts.treat_thermal_warnings_as_fail,
            phys_run.report.verification_content_sha256,
        );
        let telemetry_json = format!(
            r#"{{"schemaVersion":2,"kind":"verify-fdm.telemetry.v2","fuelConsumed":{},"peakMemoryBytes":{}}}"#,
            phys_run.report.fuel_consumed, phys_run.report.peak_memory_bytes,
        );

        let mut inputs = vec![SourceDescriptor {
            kind: "gcode".to_string(),
            sha256: g_sha,
            bytes: gcode_bytes.len() as u64,
        }];
        if let Some(ref cs) = req.cad_spec_json {
            inputs.push(SourceDescriptor {
                kind: "cad_spec".to_string(),
                sha256: sha256_hex(cs.as_bytes()),
                bytes: cs.len() as u64,
            });
        }
        if let Some(ref r) = req.reference_bytes {
            inputs.push(SourceDescriptor {
                kind: "reference".to_string(),
                sha256: sha256_hex(r),
                bytes: r.len() as u64,
            });
        }

        let artifacts = BTreeMap::from([
            ("findings".to_string(), findings_json.as_bytes().to_vec()),
            ("canonical".to_string(), canonical_json.as_bytes().to_vec()),
            ("telemetry".to_string(), telemetry_json.as_bytes().to_vec()),
        ]);
        self.admit_or_reattach(
            &principal,
            &req.key,
            "fdm.verify.v2",
            "orca-verify-v2",
            &manifest_sha,
            inputs,
            OperationStatus::Succeeded,
            Some(findings_json),
            artifacts,
            Some(combined_verdict),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn admit_or_reattach(
        &mut self,
        principal: &str,
        key: &str,
        operation: &str,
        profile: &str,
        manifest_sha256: &str,
        inputs: Vec<SourceDescriptor>,
        initial_status: OperationStatus,
        projection_json: Option<String>,
        artifacts: BTreeMap<String, Vec<u8>>,
        _verdict: Option<Verdict>,
    ) -> Result<OperationHandle, ApiError> {
        let store_key = (principal.to_string(), key.to_string());
        if let Some(existing) = self.durable_ops.get(&store_key) {
            if existing.manifest_sha256 != manifest_sha256 || existing.operation != operation {
                return Err(ApiError::new(
                    ErrorCode::KeyConflict,
                    format!("key '{key}' already bound to a different operation or manifest"),
                ));
            }
            let id = self.alloc_id();
            self.operations.insert(
                id,
                OperationEntry {
                    principal: principal.to_string(),
                    key: key.to_string(),
                    live: true,
                },
            );
            return Ok(OperationHandle(id));
        }

        let job_seq = self.next_job_seq;
        self.next_job_seq += 1;
        let job_id = format!("job-{job_seq:06}");
        let authority = format!("auth-{profile}");
        let worker_key = format!("wk-{key}");

        let artifact_descriptors: Vec<ArtifactDescriptor> = artifacts
            .iter()
            .map(|(role, bytes)| ArtifactDescriptor {
                role: role.clone(),
                sha256: sha256_hex(bytes),
                bytes: bytes.len() as u64,
            })
            .collect();

        let (receipt_bytes, receipt_sha256) = if initial_status.is_terminal() {
            let raw = format!(
                r#"{{"authority":"{authority}","jobId":"{job_id}","key":"{key}","manifestSha256":"{manifest_sha256}","status":"{}"}}"#,
                initial_status.wit_name()
            )
            .into_bytes();
            let sha = sha256_hex(&raw);
            (Some(raw), Some(sha))
        } else {
            (None, None)
        };

        let rev = 1u64;
        let init_event = OperationEvent {
            id: format!("{key}:{rev}"),
            event: "operation.snapshot".to_string(),
            data_json: format!(
                r#"{{"key":"{key}","status":"{}","revision":{rev}}}"#,
                initial_status.wit_name()
            ),
        };

        self.durable_ops.insert(
            store_key,
            DurableOperation {
                key: key.to_string(),
                operation: operation.to_string(),
                profile: profile.to_string(),
                authority,
                worker_key,
                job_id,
                manifest_sha256: manifest_sha256.to_string(),
                status: initial_status,
                revision: rev,
                execution: 1,
                receipt_bytes,
                receipt_sha256,
                inputs,
                artifacts,
                artifact_descriptors,
                projection_json,
                acknowledged: false,
                acknowledged_receipt_sha256: None,
                events: vec![init_event],
            },
        );

        let id = self.alloc_id();
        self.operations.insert(
            id,
            OperationEntry {
                principal: principal.to_string(),
                key: key.to_string(),
                live: true,
            },
        );
        Ok(OperationHandle(id))
    }

    /// Host-side completion transition for an asynchronous running job (simulates worker finish).
    pub fn complete_running_operation(
        &mut self,
        principal: &str,
        key: &str,
        artifacts: BTreeMap<String, Vec<u8>>,
    ) -> Result<String, ApiError> {
        let op = self
            .durable_ops
            .get_mut(&(principal.to_string(), key.to_string()))
            .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "operation not found"))?;
        if op.status.is_terminal() {
            return Err(ApiError::new(ErrorCode::BadRequest, "operation already terminal"));
        }
        op.status = OperationStatus::Succeeded;
        op.revision += 1;
        op.artifact_descriptors = artifacts
            .iter()
            .map(|(role, bytes)| ArtifactDescriptor {
                role: role.clone(),
                sha256: sha256_hex(bytes),
                bytes: bytes.len() as u64,
            })
            .collect();
        op.artifacts = artifacts;
        let raw = format!(
            r#"{{"authority":"{}","jobId":"{}","key":"{}","manifestSha256":"{}","status":"succeeded"}}"#,
            op.authority, op.job_id, op.key, op.manifest_sha256
        )
        .into_bytes();
        let sha = sha256_hex(&raw);
        op.receipt_bytes = Some(raw);
        op.receipt_sha256 = Some(sha.clone());
        op.events.push(OperationEvent {
            id: format!("{}:{}", op.key, op.revision),
            event: "operation.snapshot".to_string(),
            data_json: format!(
                r#"{{"key":"{}","status":"succeeded","revision":{}}}"#,
                op.key, op.revision
            ),
        });
        Ok(sha)
    }

    // ---- `operation` resource methods ----

    pub fn operation_key(&self, handle: OperationHandle) -> Result<String, ApiError> {
        let (_, key) = self.resolve_operation(handle)?;
        Ok(key.to_string())
    }

    pub fn operation_id(&self, handle: OperationHandle) -> Result<String, ApiError> {
        let (p, k) = self.resolve_operation(handle)?;
        Ok(self.durable_ops[&(p.to_string(), k.to_string())].operation.clone())
    }

    pub fn operation_authority(&self, handle: OperationHandle) -> Result<String, ApiError> {
        let (p, k) = self.resolve_operation(handle)?;
        Ok(self.durable_ops[&(p.to_string(), k.to_string())].authority.clone())
    }

    /// `operation::lookup() -> result<operation-snapshot, api-error>`
    pub fn operation_lookup(&self, handle: OperationHandle) -> Result<OperationSnapshot, ApiError> {
        let (p, k) = self.resolve_operation(handle)?;
        let op = &self.durable_ops[&(p.to_string(), k.to_string())];
        Ok(snapshot_from(op))
    }

    /// `operation::cancel() -> result<operation-snapshot, api-error>` (EXPLICIT cancel only!)
    pub fn operation_cancel(
        &mut self,
        handle: OperationHandle,
    ) -> Result<OperationSnapshot, ApiError> {
        let (p, k) = {
            let (p, k) = self.resolve_operation(handle)?;
            (p.to_string(), k.to_string())
        };
        let op = self.durable_ops.get_mut(&(p, k)).unwrap();
        if !op.status.is_terminal() {
            op.status = OperationStatus::Cancelled;
            op.revision += 1;
            let raw = format!(
                r#"{{"authority":"{}","jobId":"{}","key":"{}","status":"cancelled"}}"#,
                op.authority, op.job_id, op.key
            )
            .into_bytes();
            let sha = sha256_hex(&raw);
            op.receipt_bytes = Some(raw);
            op.receipt_sha256 = Some(sha);
            op.events.push(OperationEvent {
                id: format!("{}:{}", op.key, op.revision),
                event: "operation.snapshot".to_string(),
                data_json: format!(
                    r#"{{"key":"{}","status":"cancelled","revision":{}}}"#,
                    op.key, op.revision
                ),
            });
        }
        Ok(snapshot_from(op))
    }

    /// `operation::get-receipt() -> result<receipt, api-error>`
    pub fn operation_get_receipt(
        &mut self,
        handle: OperationHandle,
    ) -> Result<ReceiptHandle, ApiError> {
        let (p, k) = {
            let (p, k) = self.resolve_operation(handle)?;
            (p.to_string(), k.to_string())
        };
        let op = &self.durable_ops[&(p.clone(), k.clone())];
        let (raw, sha) = match (&op.receipt_bytes, &op.receipt_sha256) {
            (Some(r), Some(s)) => (r.clone(), s.clone()),
            _ => {
                return Err(ApiError::new(
                    ErrorCode::NotReady,
                    "operation has not reached a terminal state yet",
                ));
            }
        };
        let arts = op.artifact_descriptors.clone();
        let id = self.alloc_id();
        self.receipts.insert(
            id,
            ReceiptEntry {
                principal: p,
                key: k,
                receipt_sha256: sha,
                raw_bytes: raw,
                artifacts: arts,
                live: true,
            },
        );
        Ok(ReceiptHandle(id))
    }

    /// `operation::read-artifact(role) -> result<byte-stream, api-error>`
    pub fn operation_read_artifact(
        &mut self,
        handle: OperationHandle,
        role: &str,
    ) -> Result<ByteStreamHandle, ApiError> {
        let (p, k) = {
            let (p, k) = self.resolve_operation(handle)?;
            (p.to_string(), k.to_string())
        };
        self.open_artifact_stream(&p, &k, role)
    }

    fn open_artifact_stream(
        &mut self,
        principal: &str,
        key: &str,
        role: &str,
    ) -> Result<ByteStreamHandle, ApiError> {
        let op = self
            .durable_ops
            .get(&(principal.to_string(), key.to_string()))
            .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "operation not found"))?;
        self.check_profile_access(principal, &op.profile)?;
        let desc = op
            .artifact_descriptors
            .iter()
            .find(|d| d.role == role)
            .ok_or_else(|| ApiError::new(ErrorCode::NotFound, format!("artifact role '{role}' not found")))?;
        let data = op
            .artifacts
            .get(role)
            .cloned()
            .ok_or_else(|| ApiError::new(ErrorCode::Expired, "artifact bytes expired"))?;
        let expected_sha256 = desc.sha256.clone();
        let id = self.alloc_id();
        self.byte_streams.insert(
            id,
            ByteStreamEntry {
                principal: principal.to_string(),
                key: key.to_string(),
                role: role.to_string(),
                expected_sha256,
                data,
                cursor: 0,
                live: true,
            },
        );
        Ok(ByteStreamHandle(id))
    }

    /// `operation::ack(receipt-sha256) -> result<operation-snapshot, api-error>` (EXPLICIT ACK only!)
    pub fn operation_ack(
        &mut self,
        handle: OperationHandle,
        receipt_sha256: &str,
    ) -> Result<OperationSnapshot, ApiError> {
        let (p, k) = {
            let (p, k) = self.resolve_operation(handle)?;
            (p.to_string(), k.to_string())
        };
        let op = self.durable_ops.get_mut(&(p, k)).unwrap();
        let Some(actual) = op.receipt_sha256.as_deref() else {
            return Err(ApiError::new(
                ErrorCode::NotReady,
                "cannot ack non-terminal operation",
            ));
        };
        if actual != receipt_sha256 {
            return Err(ApiError::new(
                ErrorCode::ReceiptMismatch,
                format!("ack digest mismatch: got {receipt_sha256}, expected {actual}"),
            ));
        }
        if let Some(prev) = op.acknowledged_receipt_sha256.as_deref()
            && prev != receipt_sha256
        {
            return Err(ApiError::new(
                ErrorCode::ReceiptMismatch,
                "conflicting ack digest",
            ));
        }
        op.acknowledged = true;
        op.acknowledged_receipt_sha256 = Some(receipt_sha256.to_string());
        Ok(snapshot_from(op))
    }

    /// `operation::watch-events(last-event-id) -> result<event-stream, api-error>`
    pub fn operation_watch_events(
        &mut self,
        handle: OperationHandle,
        last_event_id: Option<String>,
    ) -> Result<EventStreamHandle, ApiError> {
        let (p, k) = {
            let (p, k) = self.resolve_operation(handle)?;
            (p.to_string(), k.to_string())
        };
        let op = &self.durable_ops[&(p.clone(), k.clone())];
        let next_index = match last_event_id.as_deref() {
            None => 0,
            Some(eid) => op
                .events
                .iter()
                .position(|e| e.id == eid)
                .map_or(0, |pos| pos + 1),
        };
        let id = self.alloc_id();
        self.event_streams.insert(
            id,
            EventStreamEntry {
                principal: p,
                key: k,
                last_event_id,
                next_index,
                live: true,
            },
        );
        Ok(EventStreamHandle(id))
    }

    // ---- `receipt` resource methods ----

    fn resolve_receipt(&self, handle: ReceiptHandle) -> Result<&ReceiptEntry, ApiError> {
        let r = self.receipts.get(&handle.0).ok_or_else(|| {
            ApiError::new(ErrorCode::BadReference, "unknown receipt resource handle")
        })?;
        if !r.live {
            return Err(ApiError::new(
                ErrorCode::BadReference,
                "stale receipt resource handle (already dropped)",
            ));
        }
        if let Some(op) = self.durable_ops.get(&(r.principal.clone(), r.key.clone())) {
            self.check_profile_access(&r.principal, &op.profile)?;
        }
        Ok(r)
    }

    pub fn receipt_sha256(&self, handle: ReceiptHandle) -> Result<String, ApiError> {
        Ok(self.resolve_receipt(handle)?.receipt_sha256.clone())
    }

    pub fn receipt_raw_bytes(&self, handle: ReceiptHandle) -> Result<Vec<u8>, ApiError> {
        Ok(self.resolve_receipt(handle)?.raw_bytes.clone())
    }

    pub fn receipt_artifacts(&self, handle: ReceiptHandle) -> Result<Vec<ArtifactDescriptor>, ApiError> {
        Ok(self.resolve_receipt(handle)?.artifacts.clone())
    }

    pub fn receipt_open_role(
        &mut self,
        handle: ReceiptHandle,
        role: &str,
    ) -> Result<ByteStreamHandle, ApiError> {
        let (p, k) = {
            let r = self.resolve_receipt(handle)?;
            (r.principal.clone(), r.key.clone())
        };
        self.open_artifact_stream(&p, &k, role)
    }

    // ---- `byte-stream` resource methods ----

    fn resolve_byte_stream_mut(&mut self, handle: ByteStreamHandle) -> Result<&mut ByteStreamEntry, ApiError> {
        let (principal, key) = {
            let bs = self.byte_streams.get(&handle.0).ok_or_else(|| {
                ApiError::new(ErrorCode::BadReference, "unknown byte-stream handle")
            })?;
            if !bs.live {
                return Err(ApiError::new(
                    ErrorCode::BadReference,
                    "stale byte-stream handle (already dropped)",
                ));
            }
            (bs.principal.clone(), bs.key.clone())
        };
        if let Some(op) = self.durable_ops.get(&(principal.clone(), key)) {
            self.check_profile_access(&principal, &op.profile)?;
        }
        Ok(self.byte_streams.get_mut(&handle.0).unwrap())
    }

    pub fn byte_stream_total_bytes(&mut self, handle: ByteStreamHandle) -> Result<u64, ApiError> {
        Ok(self.resolve_byte_stream_mut(handle)?.data.len() as u64)
    }

    pub fn byte_stream_expected_sha256(&mut self, handle: ByteStreamHandle) -> Result<String, ApiError> {
        Ok(self.resolve_byte_stream_mut(handle)?.expected_sha256.clone())
    }

    pub fn byte_stream_is_eof(&mut self, handle: ByteStreamHandle) -> Result<bool, ApiError> {
        let bs = self.resolve_byte_stream_mut(handle)?;
        Ok(bs.cursor >= bs.data.len())
    }

    /// Read next chunk from verified `byte-stream`; verifies full SHA-256 on EOF!
    pub fn byte_stream_read_chunk(
        &mut self,
        handle: ByteStreamHandle,
        max_bytes: u32,
    ) -> Result<Vec<u8>, ApiError> {
        if max_bytes == 0 {
            return Err(ApiError::new(ErrorCode::BadRequest, "max_bytes must be > 0"));
        }
        let bs = self.resolve_byte_stream_mut(handle)?;
        if bs.cursor >= bs.data.len() {
            return Ok(Vec::new());
        }
        let end = (bs.cursor + max_bytes as usize).min(bs.data.len());
        let chunk = bs.data[bs.cursor..end].to_vec();
        bs.cursor = end;
        if bs.cursor >= bs.data.len() {
            let actual = sha256_hex(&bs.data);
            if actual != bs.expected_sha256 {
                return Err(ApiError::new(
                    ErrorCode::DigestMismatch,
                    format!(
                        "verified byte-stream digest mismatch for role '{}': got {actual}, expected {}",
                        bs.role, bs.expected_sha256
                    ),
                ));
            }
        }
        Ok(chunk)
    }

    // ---- `event-stream` resource methods ----

    pub fn event_stream_last_event_id(
        &self,
        handle: EventStreamHandle,
    ) -> Result<Option<String>, ApiError> {
        let es = self.event_streams.get(&handle.0).ok_or_else(|| {
            ApiError::new(ErrorCode::BadReference, "unknown event-stream handle")
        })?;
        if !es.live {
            return Err(ApiError::new(
                ErrorCode::BadReference,
                "stale event-stream handle (already dropped)",
            ));
        }
        Ok(es.last_event_id.clone())
    }

    pub fn event_stream_next_event(
        &mut self,
        handle: EventStreamHandle,
        _timeout_ms: u64,
    ) -> Result<Option<OperationEvent>, ApiError> {
        let (p, k, idx) = {
            let es = self.event_streams.get(&handle.0).ok_or_else(|| {
                ApiError::new(ErrorCode::BadReference, "unknown event-stream handle")
            })?;
            if !es.live {
                return Err(ApiError::new(
                    ErrorCode::BadReference,
                    "stale event-stream handle (already dropped)",
                ));
            }
            (es.principal.clone(), es.key.clone(), es.next_index)
        };
        let op = self
            .durable_ops
            .get(&(p.clone(), k))
            .ok_or_else(|| ApiError::new(ErrorCode::IntegrityHold, "operation vanished"))?;
        self.check_profile_access(&p, &op.profile)?;
        if let Some(ev) = op.events.get(idx).cloned() {
            let es = self.event_streams.get_mut(&handle.0).unwrap();
            es.next_index = idx + 1;
            es.last_event_id = Some(ev.id.clone());
            Ok(Some(ev))
        } else {
            Ok(None)
        }
    }

    // ---- Resource Drops (NEVER Cancel or ACK Durable Operations!) ----

    /// Drop `client` handle: releases ONLY local handle table slot. NEVER cancels or ACKs jobs.
    pub fn drop_client(&mut self, handle: ClientHandle) -> Result<(), ApiError> {
        let entry = self.clients.get_mut(&handle.0).ok_or_else(|| {
            ApiError::new(ErrorCode::BadReference, "unknown client handle on drop")
        })?;
        if !entry.live {
            return Err(ApiError::new(
                ErrorCode::BadReference,
                "double-drop of client handle",
            ));
        }
        entry.live = false;
        Ok(())
    }

    /// Drop `operation` handle: releases ONLY local handle slot. NEVER cancels or ACKs durable job!
    pub fn drop_operation(&mut self, handle: OperationHandle) -> Result<(), ApiError> {
        let entry = self.operations.get_mut(&handle.0).ok_or_else(|| {
            ApiError::new(ErrorCode::BadReference, "unknown operation handle on drop")
        })?;
        if !entry.live {
            return Err(ApiError::new(
                ErrorCode::BadReference,
                "double-drop of operation handle",
            ));
        }
        entry.live = false;
        Ok(())
    }

    /// Drop `receipt` handle: releases ONLY local handle slot. NEVER ACKs durable job!
    pub fn drop_receipt(&mut self, handle: ReceiptHandle) -> Result<(), ApiError> {
        let entry = self.receipts.get_mut(&handle.0).ok_or_else(|| {
            ApiError::new(ErrorCode::BadReference, "unknown receipt handle on drop")
        })?;
        if !entry.live {
            return Err(ApiError::new(
                ErrorCode::BadReference,
                "double-drop of receipt handle",
            ));
        }
        entry.live = false;
        Ok(())
    }

    /// Drop `byte-stream` handle: releases ONLY local buffer slot. NEVER cancels or ACKs job!
    pub fn drop_byte_stream(&mut self, handle: ByteStreamHandle) -> Result<(), ApiError> {
        let entry = self.byte_streams.get_mut(&handle.0).ok_or_else(|| {
            ApiError::new(ErrorCode::BadReference, "unknown byte-stream handle on drop")
        })?;
        if !entry.live {
            return Err(ApiError::new(
                ErrorCode::BadReference,
                "double-drop of byte-stream handle",
            ));
        }
        entry.live = false;
        entry.data.clear();
        Ok(())
    }

    /// Drop `event-stream` handle: closes observation ONLY. NEVER cancels or ACKs job!
    pub fn drop_event_stream(&mut self, handle: EventStreamHandle) -> Result<(), ApiError> {
        let entry = self.event_streams.get_mut(&handle.0).ok_or_else(|| {
            ApiError::new(ErrorCode::BadReference, "unknown event-stream handle on drop")
        })?;
        if !entry.live {
            return Err(ApiError::new(
                ErrorCode::BadReference,
                "double-drop of event-stream handle",
            ));
        }
        entry.live = false;
        Ok(())
    }
}

fn snapshot_from(op: &DurableOperation) -> OperationSnapshot {
    OperationSnapshot {
        key: op.key.clone(),
        operation: op.operation.clone(),
        profile: op.profile.clone(),
        authority: op.authority.clone(),
        worker_key: op.worker_key.clone(),
        job_id: Some(op.job_id.clone()),
        manifest_sha256: op.manifest_sha256.clone(),
        status: op.status,
        worker_state: Some(op.status.wit_name().to_string()),
        revision: op.revision,
        execution: op.execution,
        code: None,
        availability: Some(if op.acknowledged {
            "acknowledged".to_string()
        } else {
            "retained".to_string()
        }),
        receipt_sha256: op.receipt_sha256.clone(),
        pins_json: "{}".to_string(),
        options_json: "{}".to_string(),
        inputs: op.inputs.clone(),
        artifacts: op.artifact_descriptors.clone(),
        projection_json: op.projection_json.clone(),
    }
}
