//! Core gateway service orchestrating authentication, principal scoping,
//! durable `(principal, external_key)` reservation, worker dispatch, receipt verification,
//! projections, and explicit archival ACK.
use crate::router::{
    Binding, NewReservation, ReserveOutcome, RouteError, RouteStore, canonical_json,
    compute_request_fingerprint, derive_worker_key,
};
use crate::schema::API_VERSION;
use crate::worker::{WorkerError, WorkerTransport};
use hiram_wire::{
    ANALYZE, AdvertisedOperation, AnalysisPins, AnyManifest, ApiErrorDetail, ApiErrorResponse,
    Artifact, AsyncOperationResponse, CAM_MAX_INPUT, CATALOG, CamManifest, CapabilitiesResponse,
    ConvertProjection, Labels, OperationLinks, ProfileCapability, SLICE, SLICE_MAX_INPUT,
    SliceManifest, SlicePins, SourceDescriptor, SurfaceAreaProjection, VERIFY, VerifyContext,
    VerifyPins, VerifyReference, VolumeProjection, Wire, catalog, digest, identifier, sha256_hex,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};

#[derive(Clone, Debug)]
pub struct PrincipalPolicy {
    pub name: String,
    pub token: String,
    pub allowed_profiles: BTreeSet<String>,
}

impl PrincipalPolicy {
    pub fn allows(&self, profile: &str) -> bool {
        profile == "gateway" || self.allowed_profiles.contains(profile)
    }
}

#[derive(Clone, Debug, Default)]
pub struct GatewayConfig {
    pub principals: Vec<PrincipalPolicy>,
    /// Active profile name (`cam`, `cam-verify`, `orca`) -> Unix socket path or endpoint identifier.
    pub profile_endpoints: BTreeMap<String, String>,
    /// Optional explicit recovery overrides (`authority` -> endpoint) for retired workers.
    pub recovery_endpoints: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub struct ServiceError {
    pub status: u16,
    pub code: String,
    pub message: String,
    pub retryable: bool,
}

impl ServiceError {
    pub fn new(status: u16, code: impl Into<String>, message: impl Into<String>, retryable: bool) -> Self {
        Self { status, code: code.into(), message: message.into(), retryable }
    }

    pub fn to_response(&self) -> ApiErrorResponse {
        ApiErrorResponse {
            error: ApiErrorDetail {
                code: self.code.clone(),
                message: self.message.clone(),
                retryable: self.retryable,
                status: self.status,
            },
        }
    }
}

impl From<RouteError> for ServiceError {
    fn from(err: RouteError) -> Self {
        match err {
            RouteError::StaleObservation => Self::new(
                503,
                "unavailable",
                "a newer revision was observed, retry lookup",
                true,
            ),
            RouteError::BadKey => Self::new(400, "bad_request", "invalid operation key", false),
            RouteError::Conflict(msg) => Self::new(409, "key_conflict", msg, false),
            RouteError::Forbidden => Self::new(403, "forbidden", "cross-principal access denied", false),
            RouteError::NotFound => Self::new(404, "not_found", "operation key not found", false),
            RouteError::IntegrityHold(msg) => Self::new(409, "integrity_hold", msg, false),
            RouteError::Storage(msg) => Self::new(503, "storage_pressure", msg, true),
        }
    }
}

impl From<WorkerError> for ServiceError {
    fn from(err: WorkerError) -> Self {
        match err {
            WorkerError::Unavailable(msg) => Self::new(503, "unavailable", msg, true),
            WorkerError::Unauthorized => Self::new(502, "unauthorized", "worker peer UID mismatch", false),
            WorkerError::BadFrame => Self::new(502, "bad_frame", "malformed worker response", false),
            WorkerError::DigestMismatch => {
                Self::new(502, "digest_mismatch", "worker payload SHA-256 mismatch", false)
            }
            WorkerError::Remote { code, retryable } => {
                let status = match code.as_str() {
                    "bad_request" | "bad_manifest" | "bad_project" | "bad_context"
                    | "bad_reference" | "unapproved_input" => 400,
                    "key_conflict" | "receipt_mismatch" => 409,
                    "unknown_key" => 404,
                    "expired" => 410,
                    "unsupported_capability" => 422,
                    "busy" | "storage_pressure" | "unavailable" | "engine_unavailable" => 503,
                    _ => 502,
                };
                Self::new(status, code.clone(), format!("worker rejected request: {code}"), retryable)
            }
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn wire_for_profile(profile: &str) -> Wire {
    match profile {
        "cam" => ANALYZE,
        "cam-verify" => VERIFY,
        "orca" => SLICE,
        _ => ANALYZE,
    }
}

#[derive(Clone, Debug)]
pub struct RawDownload {
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub content_type: String,
    pub authority: String,
    pub receipt_sha256: String,
    pub role: String,
}

#[derive(Clone, Debug)]
pub struct SubmitResult {
    pub http_status: u16,
    pub operation: AsyncOperationResponse,
}

pub struct GatewayService {
    store: RouteStore,
    transport: Arc<dyn WorkerTransport>,
    config: RwLock<GatewayConfig>,
}

impl GatewayService {
    pub fn new(
        store: RouteStore,
        transport: Arc<dyn WorkerTransport>,
        config: GatewayConfig,
    ) -> Self {
        Self { store, transport, config: RwLock::new(config) }
    }

    /// Hot-swap active profile endpoint (e.g. during upgrades/rotation) while retaining
    /// recovery access to prior authorities stored in SQLite bindings.
    pub fn set_profile_endpoint(&self, profile: impl Into<String>, endpoint: impl Into<String>) {
        self.config
            .write()
            .unwrap()
            .profile_endpoints
            .insert(profile.into(), endpoint.into());
    }

    pub fn remove_profile_endpoint(&self, profile: &str) {
        self.config.write().unwrap().profile_endpoints.remove(profile);
    }

    pub fn register_recovery_endpoint(
        &self,
        authority: impl Into<String>,
        endpoint: impl Into<String>,
    ) {
        self.config
            .write()
            .unwrap()
            .recovery_endpoints
            .insert(authority.into(), endpoint.into());
    }

    pub fn authenticate(&self, auth_header: Option<&str>) -> Result<PrincipalPolicy, ServiceError> {
        let Some(raw) = auth_header else {
            return Err(ServiceError::new(
                401,
                "unauthorized",
                "missing Authorization: Bearer token",
                false,
            ));
        };
        let Some(token) = raw.strip_prefix("Bearer ") else {
            return Err(ServiceError::new(
                401,
                "unauthorized",
                "Authorization header must use Bearer scheme",
                false,
            ));
        };
        let cfg = self.config.read().unwrap();
        let mut matched: Option<PrincipalPolicy> = None;
        for p in &cfg.principals {
            if constant_time_eq(p.token.as_bytes(), token.as_bytes()) {
                matched = Some(p.clone());
            }
        }
        matched.ok_or_else(|| {
            ServiceError::new(401, "unauthorized", "invalid Bearer token", false)
        })
    }

    fn resolve_binding_endpoint(&self, binding: &Binding) -> String {
        let cfg = self.config.read().unwrap();
        if let Some(override_ep) = cfg.recovery_endpoints.get(&binding.authority) {
            return override_ep.clone();
        }
        binding.worker_endpoint.clone()
    }

    fn active_endpoint(&self, profile: &str) -> Result<String, ServiceError> {
        self.config
            .read()
            .unwrap()
            .profile_endpoints
            .get(profile)
            .cloned()
            .ok_or_else(|| {
                ServiceError::new(
                    503,
                    "profile_unavailable",
                    format!("worker profile `{profile}` is not configured"),
                    true,
                )
            })
    }

    pub fn capabilities(&self, principal: &PrincipalPolicy) -> CapabilitiesResponse {
        let cfg = self.config.read().unwrap().clone();
        let mut profiles = BTreeMap::new();
        for profile in ["cam", "cam-verify", "orca"] {
            if !principal.allows(profile) {
                continue;
            }
            let wire = wire_for_profile(profile);
            let default_kinds: Vec<String> = match profile {
                "cam" => vec!["analyze.v1".into()],
                "cam-verify" => vec!["verify.v1".into()],
                "orca" => vec!["slice.v1".into()],
                _ => vec![],
            };
            let cap = if let Some(endpoint) = cfg.profile_endpoints.get(profile) {
                match self.transport.capabilities(endpoint, wire) {
                    Ok(v) => ProfileCapability {
                        profile: profile.to_string(),
                        ready: v["ready"].as_bool().unwrap_or(false),
                        authority: v["authority"].as_str().map(ToOwned::to_owned),
                        blocked: v["blocked"].as_str().map(ToOwned::to_owned),
                        job_kinds: v["jobKinds"]
                            .as_array()
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|x| x.as_str().map(ToOwned::to_owned))
                                    .collect()
                            })
                            .unwrap_or(default_kinds),
                        pins: v.get("pins").filter(|p| !p.is_null()).cloned(),
                        limits: v.get("limits").filter(|l| !l.is_null()).cloned(),
                    },
                    Err(e) => ProfileCapability {
                        profile: profile.to_string(),
                        ready: false,
                        authority: None,
                        blocked: Some(e.to_string()),
                        job_kinds: default_kinds,
                        pins: None,
                        limits: None,
                    },
                }
            } else {
                ProfileCapability {
                    profile: profile.to_string(),
                    ready: false,
                    authority: None,
                    blocked: Some("unconfigured".into()),
                    job_kinds: default_kinds,
                    pins: None,
                    limits: None,
                }
            };
            profiles.insert(profile.to_string(), cap);
        }

        let mut operations = Vec::new();
        for op in CATALOG {
            if !principal.allows(op.profile) {
                continue;
            }
            let ready = if op.profile == "gateway" {
                true
            } else {
                profiles.get(op.profile).is_some_and(|p| p.ready)
            };
            let format_pairs = if op.id == "file.convert" {
                vec![catalog::step_to_glb_pair()]
            } else {
                vec![]
            };
            operations.push(AdvertisedOperation {
                id: op.id.to_string(),
                method: op.method.to_string(),
                path: op.path.to_string(),
                group: op.group.as_str().to_string(),
                profile: op.profile.to_string(),
                job_kind: op.job_kind.map(ToOwned::to_owned),
                ready,
                requires_idempotency_key: op.requires_idempotency_key,
                input_formats: op.input_formats.iter().map(|s| (*s).to_string()).collect(),
                output_formats: op.output_formats.iter().map(|s| (*s).to_string()).collect(),
                required_roles: op.required_roles.iter().map(|s| (*s).to_string()).collect(),
                units: op.units.map(ToOwned::to_owned),
                max_input_bytes: op.max_input_bytes,
                max_output_bytes: op.max_output_bytes,
                fidelity_class: op.fidelity_class.to_string(),
                format_pairs,
            });
        }

        CapabilitiesResponse {
            api_version: API_VERSION.to_string(),
            principal: principal.name.clone(),
            open_api_31_url: "/openapi.json".to_string(),
            open_api_32_url: "/openapi-3.2.json".to_string(),
            profiles,
            operations,
            unavailable_operations: catalog::unavailable_operations(),
        }
    }

    fn require_profile_access(
        &self,
        principal: &PrincipalPolicy,
        profile: &str,
    ) -> Result<(), ServiceError> {
        if !principal.allows(profile) {
            return Err(ServiceError::new(
                403,
                "forbidden",
                format!("principal `{}` is not authorized for profile `{profile}`", principal.name),
                false,
            ));
        }
        Ok(())
    }

    fn require_key(key: Option<&str>) -> Result<&str, ServiceError> {
        let Some(k) = key else {
            return Err(ServiceError::new(
                400,
                "bad_request",
                "Idempotency-Key header is required",
                false,
            ));
        };
        if !identifier(k) {
            return Err(ServiceError::new(
                400,
                "bad_request",
                "Idempotency-Key must be 1..=96 ASCII [A-Za-z0-9_-]",
                false,
            ));
        }
        Ok(k)
    }

    pub fn submit_file_analyze(
        &self,
        principal: &PrincipalPolicy,
        external_key: Option<&str>,
        step_bytes: Vec<u8>,
        source_format: &str,
        client_pins: Option<AnalysisPins>,
        labels: Labels,
    ) -> Result<SubmitResult, ServiceError> {
        if source_format != "step" {
            return Err(ServiceError::new(
                422,
                "unsupported_format_pair",
                format!("unsupported source format `{source_format}` (expected `step`)"),
                false,
            ));
        }
        let options = json!({"sourceFormat": "step"});
        self.submit_analyze_backed(
            principal,
            external_key,
            "file.analyze",
            options,
            step_bytes,
            client_pins,
            labels,
        )
    }

    pub fn submit_file_volume(
        &self,
        principal: &PrincipalPolicy,
        external_key: Option<&str>,
        step_bytes: Vec<u8>,
        source_format: &str,
        output_unit: Option<&str>,
        client_pins: Option<AnalysisPins>,
        labels: Labels,
    ) -> Result<SubmitResult, ServiceError> {
        if source_format != "step" {
            return Err(ServiceError::new(
                422,
                "unsupported_format_pair",
                format!("unsupported source format `{source_format}`"),
                false,
            ));
        }
        let unit = output_unit.unwrap_or("mm3");
        if unit != "mm3" {
            return Err(ServiceError::new(
                400,
                "bad_request",
                "volume outputUnit must be `mm3`",
                false,
            ));
        }
        let options = json!({"sourceFormat": "step", "outputUnit": unit});
        self.submit_analyze_backed(
            principal,
            external_key,
            "file.volume",
            options,
            step_bytes,
            client_pins,
            labels,
        )
    }

    pub fn submit_file_surface_area(
        &self,
        principal: &PrincipalPolicy,
        external_key: Option<&str>,
        step_bytes: Vec<u8>,
        source_format: &str,
        output_unit: Option<&str>,
        client_pins: Option<AnalysisPins>,
        labels: Labels,
    ) -> Result<SubmitResult, ServiceError> {
        if source_format != "step" {
            return Err(ServiceError::new(
                422,
                "unsupported_format_pair",
                format!("unsupported source format `{source_format}`"),
                false,
            ));
        }
        let unit = output_unit.unwrap_or("mm2");
        if unit != "mm2" {
            return Err(ServiceError::new(
                400,
                "bad_request",
                "surface-area outputUnit must be `mm2`",
                false,
            ));
        }
        let options = json!({"sourceFormat": "step", "outputUnit": unit});
        self.submit_analyze_backed(
            principal,
            external_key,
            "file.surface_area",
            options,
            step_bytes,
            client_pins,
            labels,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn submit_file_convert(
        &self,
        principal: &PrincipalPolicy,
        external_key: Option<&str>,
        source_format: &str,
        target_format: &str,
        policy: &str,
        step_bytes: Option<Vec<u8>>,
        source_analysis_key: Option<&str>,
        client_pins: Option<AnalysisPins>,
        labels: Labels,
    ) -> Result<SubmitResult, ServiceError> {
        self.require_profile_access(principal, "cam")?;
        let key = Self::require_key(external_key)?;
        labels.check().map_err(|e| ServiceError::new(400, e, "invalid labels", false))?;

        if source_format != "step" || target_format != "glb" {
            return Err(ServiceError::new(
                422,
                "unsupported_format_pair",
                format!(
                    "unsupported conversion pair `{source_format}` -> `{target_format}` (only `step` -> `glb` preview is qualified)"
                ),
                false,
            ));
        }
        if policy != "preview-v1" {
            return Err(ServiceError::new(
                400,
                "bad_request",
                format!("unsupported convert policy `{policy}` (expected `preview-v1`)"),
                false,
            ));
        }

        // Reuse existing completed analysis receipt when `sourceAnalysisKey` is specified.
        if let Some(src_key) = source_analysis_key {
            if step_bytes.is_some() {
                return Err(ServiceError::new(
                    400,
                    "bad_request",
                    "specify either stepBase64 or sourceAnalysisKey, not both",
                    false,
                ));
            }
            let src_binding = self.authorized_binding(principal, src_key)?;
            let src_root = self.effective_worker_binding(&src_binding)?;
            if src_root.profile != "cam" {
                return Err(ServiceError::new(
                    400,
                    "bad_request",
                    "sourceAnalysisKey does not belong to a STEP analysis profile",
                    false,
                ));
            }
            if let Some(pins) = &client_pins
                && serde_json::to_value(pins).unwrap() != src_root.parsed_pins()
            {
                return Err(ServiceError::new(
                    409,
                    "key_conflict",
                    "requested pins differ from sourceAnalysisKey",
                    false,
                ));
            }
            let src_op = self.lookup_binding(&src_root)?;
            if src_op.status != "succeeded"
                || src_op.receipt_sha256.is_none()
                || src_op.availability.as_deref() == Some("expired")
            {
                return Err(ServiceError::new(
                    409,
                    "not_ready",
                    "sourceAnalysisKey is not in a verified succeeded state",
                    false,
                ));
            }
            let options = json!({
                "sourceFormat": "step",
                "targetFormat": "glb",
                "policy": policy,
                "sourceAnalysisKey": src_root.external_key
            });
            let norm_opts = canonical_json(&options);
            let src_descs = src_root.source_descriptors.clone();
            let fp = compute_request_fingerprint("file.convert", &norm_opts, &src_descs, None);

            // Reuse-only reservation shares the source analysis's worker key via `reused_from_key`,
            // while still enforcing unique `(authority, worker_key)` in SQLite by storing a distinct
            // logical alias key and resolving worker lookups through `reused_from_key`.
            let alias_worker_key = derive_worker_key(&principal.name, key);
            let req = NewReservation {
                principal: principal.name.clone(),
                external_key: key.to_string(),
                operation: "file.convert".to_string(),
                normalized_options: norm_opts,
                source_descriptors: src_descs,
                request_fingerprint: fp,
                profile: "cam".to_string(),
                authority: src_root.authority.clone(),
                worker_endpoint: src_root.worker_endpoint.clone(),
                worker_key: alias_worker_key,
                pins_json: src_root.pins_json.clone(),
                manifest_sha256: src_root.manifest_sha256.clone(),
                manifest_bytes: src_root.manifest_bytes.clone(),
                admission_state: "admitted".to_string(),
                observed: true,
                last_revision: src_op.revision,
                last_job_id: src_op.job_id.clone(),
                last_receipt_sha256: src_op.receipt_sha256.clone(),
                last_snapshot_json: None,
                reused_from_key: Some(src_root.external_key),
            };
            let binding = match self.store.reserve_or_get(&req)? {
                ReserveOutcome::Reserved(b) | ReserveOutcome::Existing(b) => b,
            };
            let op = self.lookup_binding(&binding)?;
            return Ok(SubmitResult { http_status: 200, operation: op });
        }

        let Some(bytes) = step_bytes else {
            return Err(ServiceError::new(
                400,
                "bad_request",
                "either STEP bytes or sourceAnalysisKey is required",
                false,
            ));
        };
        let options = json!({
            "sourceFormat": "step",
            "targetFormat": "glb",
            "policy": policy
        });
        self.submit_analyze_backed(
            principal,
            external_key,
            "file.convert",
            options,
            bytes,
            client_pins,
            labels,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_analyze_backed(
        &self,
        principal: &PrincipalPolicy,
        external_key: Option<&str>,
        operation: &str,
        options: Value,
        step_bytes: Vec<u8>,
        client_pins: Option<AnalysisPins>,
        labels: Labels,
    ) -> Result<SubmitResult, ServiceError> {
        self.require_profile_access(principal, "cam")?;
        let key = Self::require_key(external_key)?;
        labels.check().map_err(|e| ServiceError::new(400, e, "invalid labels", false))?;
        if step_bytes.is_empty() || step_bytes.len() > CAM_MAX_INPUT {
            return Err(ServiceError::new(
                400,
                "bad_request",
                "STEP payload must be between 1 byte and 64 MiB",
                false,
            ));
        }
        if let Some(p) = &client_pins
            && !p.valid()
        {
            return Err(ServiceError::new(400, "bad_request", "invalid AnalysisPins digest", false));
        }

        let step_sha = sha256_hex(&step_bytes);
        let descriptors = vec![SourceDescriptor {
            kind: "step".into(),
            sha256: step_sha.clone(),
            bytes: step_bytes.len(),
        }];
        let norm_opts = canonical_json(&options);
        let src_descs = canonical_json(&serde_json::to_value(&descriptors).unwrap());
        let client_pins_canon = client_pins
            .as_ref()
            .map(|p| canonical_json(&serde_json::to_value(p).unwrap()));
        let fp = compute_request_fingerprint(
            operation,
            &norm_opts,
            &src_descs,
            client_pins_canon.as_deref(),
        );

        let uploads = vec![("step", step_sha.clone(), step_bytes)];

        // Fast-path existing binding BEFORE probing active endpoint so retries survive
        // worker upgrades, rotations, or active profile outages!
        if let Some(existing) = self.store.find_owned(&principal.name, key)? {
            return self.reconcile_existing(
                &existing, operation, &norm_opts, &src_descs, &fp, uploads, &labels,
            );
        }

        // Fresh reservation: fetch current active worker authority & enrolled pins.
        let endpoint = self.active_endpoint("cam")?;
        let caps = self.transport.capabilities(&endpoint, ANALYZE)?;
        let authority = caps["authority"]
            .as_str()
            .filter(|a| identifier(a))
            .ok_or_else(|| ServiceError::new(503, "unavailable", "worker missing authority", true))?
            .to_string();
        let pins: AnalysisPins = if let Some(p) = client_pins {
            p
        } else {
            serde_json::from_value(caps["pins"].clone()).map_err(|_| {
                ServiceError::new(
                    503,
                    "profile_unavailable",
                    "CAM worker is not ready or has no enrolled pins",
                    true,
                )
            })?
        };
        let manifest_val = json!({
            "kind": "analyze.v1",
            "pins": pins,
            "step": { "sha256": step_sha, "bytes": uploads[0].2.len() }
        });
        let manifest_bytes = serde_json::to_vec(&manifest_val).unwrap();
        CamManifest::parse(&manifest_bytes)
            .map_err(|e| ServiceError::new(400, e, "invalid generated analyze.v1 manifest", false))?;

        let reservation = NewReservation {
            principal: principal.name.clone(),
            external_key: key.to_string(),
            operation: operation.to_string(),
            normalized_options: norm_opts,
            source_descriptors: src_descs,
            request_fingerprint: fp,
            profile: "cam".to_string(),
            authority,
            worker_endpoint: endpoint,
            worker_key: derive_worker_key(&principal.name, key),
            pins_json: canonical_json(&serde_json::to_value(&pins).unwrap()),
            manifest_sha256: sha256_hex(&manifest_bytes),
            manifest_bytes,
            admission_state: "pending_admission".to_string(),
            observed: false,
            last_revision: 0,
            last_job_id: None,
            last_receipt_sha256: None,
            last_snapshot_json: None,
            reused_from_key: None,
        };

        let binding = match self.store.reserve_or_get(&reservation)? {
            ReserveOutcome::Reserved(b) | ReserveOutcome::Existing(b) => b,
        };
        self.dispatch_or_reconcile(&binding, uploads, &labels)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn submit_cam_verify(
        &self,
        principal: &PrincipalPolicy,
        external_key: Option<&str>,
        program_bytes: Vec<u8>,
        context_bytes: Vec<u8>,
        reference_bytes: Option<Vec<u8>>,
        client_pins: Option<VerifyPins>,
        labels: Labels,
    ) -> Result<SubmitResult, ServiceError> {
        self.require_profile_access(principal, "cam-verify")?;
        let key = Self::require_key(external_key)?;
        labels.check().map_err(|e| ServiceError::new(400, e, "invalid labels", false))?;
        if program_bytes.is_empty() || std::str::from_utf8(&program_bytes).is_err() {
            return Err(ServiceError::new(
                400,
                "bad_request",
                "NC program must be non-empty UTF-8",
                false,
            ));
        }
        VerifyContext::parse(&context_bytes)
            .map_err(|e| ServiceError::new(400, e, "invalid verify-context.v1", false))?;
        if let Some(ref_b) = &reference_bytes {
            VerifyReference::parse(ref_b)
                .map_err(|e| ServiceError::new(400, e, "invalid verify-reference.v1", false))?;
        }
        let mut sizes = vec![program_bytes.len(), context_bytes.len()];
        if let Some(r) = &reference_bytes {
            sizes.push(r.len());
        }
        hiram_wire::checked_aggregate_bytes(&sizes, CAM_MAX_INPUT)
            .map_err(|e| ServiceError::new(400, e, "verify inputs exceed 64 MiB limit", false))?;
        if let Some(p) = &client_pins
            && !p.valid()
        {
            return Err(ServiceError::new(400, "bad_request", "invalid VerifyPins digest", false));
        }

        let prog_sha = sha256_hex(&program_bytes);
        let ctx_sha = sha256_hex(&context_bytes);
        let mut descriptors = vec![
            SourceDescriptor {
                kind: "program".into(),
                sha256: prog_sha.clone(),
                bytes: program_bytes.len(),
            },
            SourceDescriptor {
                kind: "context".into(),
                sha256: ctx_sha.clone(),
                bytes: context_bytes.len(),
            },
        ];
        let mut uploads = vec![
            ("program", prog_sha.clone(), program_bytes),
            ("context", ctx_sha.clone(), context_bytes),
        ];
        let ref_desc = if let Some(ref_b) = reference_bytes {
            let rsha = sha256_hex(&ref_b);
            let rlen = ref_b.len();
            descriptors.push(SourceDescriptor {
                kind: "reference".into(),
                sha256: rsha.clone(),
                bytes: rlen,
            });
            uploads.push(("reference", rsha.clone(), ref_b));
            Some((rsha, rlen))
        } else {
            None
        };

        let options = json!({"kind": "verify.v1"});
        let norm_opts = canonical_json(&options);
        let src_descs = canonical_json(&serde_json::to_value(&descriptors).unwrap());
        let client_pins_canon = client_pins
            .as_ref()
            .map(|p| canonical_json(&serde_json::to_value(p).unwrap()));
        let fp = compute_request_fingerprint(
            "cam.verify",
            &norm_opts,
            &src_descs,
            client_pins_canon.as_deref(),
        );

        if let Some(existing) = self.store.find_owned(&principal.name, key)? {
            return self.reconcile_existing(
                &existing,
                "cam.verify",
                &norm_opts,
                &src_descs,
                &fp,
                uploads,
                &labels,
            );
        }

        let endpoint = self.active_endpoint("cam-verify")?;
        let caps = self.transport.capabilities(&endpoint, VERIFY)?;
        let authority = caps["authority"]
            .as_str()
            .filter(|a| identifier(a))
            .ok_or_else(|| ServiceError::new(503, "unavailable", "worker missing authority", true))?
            .to_string();
        let pins: VerifyPins = if let Some(p) = client_pins {
            p
        } else {
            serde_json::from_value(caps["pins"].clone()).map_err(|_| {
                ServiceError::new(
                    503,
                    "profile_unavailable",
                    "CAM verify worker is not ready or has no enrolled pins",
                    true,
                )
            })?
        };
        let mut manifest_val = json!({
            "kind": "verify.v1",
            "pins": pins,
            "program": { "sha256": prog_sha, "bytes": uploads[0].2.len() },
            "context": { "sha256": ctx_sha, "bytes": uploads[1].2.len() }
        });
        if let Some((rsha, rlen)) = ref_desc {
            manifest_val["reference"] = json!({ "sha256": rsha, "bytes": rlen });
        }
        let manifest_bytes = serde_json::to_vec(&manifest_val).unwrap();
        CamManifest::parse(&manifest_bytes)
            .map_err(|e| ServiceError::new(400, e, "invalid generated verify.v1 manifest", false))?;

        let reservation = NewReservation {
            principal: principal.name.clone(),
            external_key: key.to_string(),
            operation: "cam.verify".to_string(),
            normalized_options: norm_opts,
            source_descriptors: src_descs,
            request_fingerprint: fp,
            profile: "cam-verify".to_string(),
            authority,
            worker_endpoint: endpoint,
            worker_key: derive_worker_key(&principal.name, key),
            pins_json: canonical_json(&serde_json::to_value(&pins).unwrap()),
            manifest_sha256: sha256_hex(&manifest_bytes),
            manifest_bytes,
            admission_state: "pending_admission".to_string(),
            observed: false,
            last_revision: 0,
            last_job_id: None,
            last_receipt_sha256: None,
            last_snapshot_json: None,
            reused_from_key: None,
        };

        let binding = match self.store.reserve_or_get(&reservation)? {
            ReserveOutcome::Reserved(b) | ReserveOutcome::Existing(b) => b,
        };
        self.dispatch_or_reconcile(&binding, uploads, &labels)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn submit_fdm_slice(
        &self,
        principal: &PrincipalPolicy,
        external_key: Option<&str>,
        project_bytes: Vec<u8>,
        plate: u8,
        plan_sha256: &str,
        client_pins: Option<SlicePins>,
        labels: Labels,
    ) -> Result<SubmitResult, ServiceError> {
        self.require_profile_access(principal, "orca")?;
        let key = Self::require_key(external_key)?;
        labels.check().map_err(|e| ServiceError::new(400, e, "invalid labels", false))?;
        if plate != 1 {
            return Err(ServiceError::new(400, "bad_request", "plate must equal 1 for slice.v1", false));
        }
        if !digest(plan_sha256) {
            return Err(ServiceError::new(400, "bad_request", "invalid planSha256 digest", false));
        }
        if project_bytes.is_empty() || project_bytes.len() > SLICE_MAX_INPUT {
            return Err(ServiceError::new(
                400,
                "bad_request",
                "3MF project payload must be between 1 byte and 4 MiB",
                false,
            ));
        }
        if let Some(p) = &client_pins
            && !p.valid()
        {
            return Err(ServiceError::new(400, "bad_request", "invalid SlicePins digest", false));
        }

        let proj_sha = sha256_hex(&project_bytes);
        let descriptors = vec![SourceDescriptor {
            kind: "project".into(),
            sha256: proj_sha.clone(),
            bytes: project_bytes.len(),
        }];
        let options = json!({"plate": plate, "planSha256": plan_sha256});
        let norm_opts = canonical_json(&options);
        let src_descs = canonical_json(&serde_json::to_value(&descriptors).unwrap());
        let client_pins_canon = client_pins
            .as_ref()
            .map(|p| canonical_json(&serde_json::to_value(p).unwrap()));
        let fp = compute_request_fingerprint(
            "fdm.slice",
            &norm_opts,
            &src_descs,
            client_pins_canon.as_deref(),
        );
        let uploads = vec![("project", proj_sha.clone(), project_bytes)];

        if let Some(existing) = self.store.find_owned(&principal.name, key)? {
            return self.reconcile_existing(
                &existing,
                "fdm.slice",
                &norm_opts,
                &src_descs,
                &fp,
                uploads,
                &labels,
            );
        }

        let endpoint = self.active_endpoint("orca")?;
        let caps = self.transport.capabilities(&endpoint, SLICE)?;
        let authority = caps["authority"]
            .as_str()
            .filter(|a| identifier(a))
            .ok_or_else(|| ServiceError::new(503, "unavailable", "worker missing authority", true))?
            .to_string();
        let pins: SlicePins = if let Some(p) = client_pins {
            p
        } else {
            serde_json::from_value(caps["pins"].clone()).map_err(|_| {
                ServiceError::new(
                    503,
                    "profile_unavailable",
                    "Orca worker is not ready or has no enrolled pins",
                    true,
                )
            })?
        };
        let manifest_val = json!({
            "kind": "slice.v1",
            "workerSha256": pins.worker_sha256,
            "packSha256": pins.pack_sha256,
            "profilesSha256": pins.profiles_sha256,
            "planSha256": plan_sha256,
            "project": { "sha256": proj_sha, "bytes": uploads[0].2.len() },
            "plate": plate
        });
        let manifest_bytes = serde_json::to_vec(&manifest_val).unwrap();
        SliceManifest::parse(&manifest_bytes)
            .map_err(|e| ServiceError::new(400, e, "invalid generated slice.v1 manifest", false))?;

        let reservation = NewReservation {
            principal: principal.name.clone(),
            external_key: key.to_string(),
            operation: "fdm.slice".to_string(),
            normalized_options: norm_opts,
            source_descriptors: src_descs,
            request_fingerprint: fp,
            profile: "orca".to_string(),
            authority,
            worker_endpoint: endpoint,
            worker_key: derive_worker_key(&principal.name, key),
            pins_json: canonical_json(&serde_json::to_value(&pins).unwrap()),
            manifest_sha256: sha256_hex(&manifest_bytes),
            manifest_bytes,
            admission_state: "pending_admission".to_string(),
            observed: false,
            last_revision: 0,
            last_job_id: None,
            last_receipt_sha256: None,
            last_snapshot_json: None,
            reused_from_key: None,
        };

        let binding = match self.store.reserve_or_get(&reservation)? {
            ReserveOutcome::Reserved(b) | ReserveOutcome::Existing(b) => b,
        };
        self.dispatch_or_reconcile(&binding, uploads, &labels)
    }

    #[allow(clippy::too_many_arguments)]
    fn reconcile_existing(
        &self,
        existing: &Binding,
        operation: &str,
        norm_opts: &str,
        src_descs: &str,
        fp: &str,
        uploads: Vec<(&str, String, Vec<u8>)>,
        labels: &Labels,
    ) -> Result<SubmitResult, ServiceError> {
        if existing.operation != operation
            || existing.normalized_options != norm_opts
            || existing.source_descriptors != src_descs
            || existing.request_fingerprint != fp
        {
            return Err(ServiceError::new(
                409,
                "key_conflict",
                format!(
                    "key `{}` is already bound to `{}` with different request parameters",
                    existing.external_key, existing.operation
                ),
                false,
            ));
        }
        self.dispatch_or_reconcile(existing, uploads, labels)
    }

    fn ensure_not_held(binding: &Binding) -> Result<(), ServiceError> {
        if binding.admission_state == "integrity_hold" {
            return Err(ServiceError::new(
                409,
                "integrity_hold",
                "binding is held after unexpected loss of previously observed worker state",
                false,
            ));
        }
        Ok(())
    }

    fn dispatch_or_reconcile(
        &self,
        binding: &Binding,
        uploads: Vec<(&str, String, Vec<u8>)>,
        labels: &Labels,
    ) -> Result<SubmitResult, ServiceError> {
        Self::ensure_not_held(binding)?;
        let endpoint = self.resolve_binding_endpoint(binding);
        let wire = wire_for_profile(&binding.profile);

        // Step 1: Always reconcile against the binding's ORIGINAL authority first.
        match self.transport.call(
            &endpoint,
            wire,
            &binding.authority,
            "lookup",
            json!({ "key": binding.worker_key }),
            Vec::new(),
        ) {
            Ok((snap, _)) => {
                let op = self.record_and_project(binding, &snap)?;
                let status = if op.receipt_sha256.is_some() {
                    200
                } else {
                    202
                };
                return Ok(SubmitResult {
                    http_status: status,
                    operation: op,
                });
            }
            Err(WorkerError::Remote { code, .. }) if code == "unknown_key" => {
                if binding.observed {
                    let msg = format!(
                        "previously observed key `{}` vanished from authority `{}`",
                        binding.external_key, binding.authority
                    );
                    self.store.mark_integrity_hold(
                        &binding.principal,
                        &binding.external_key,
                        &msg,
                    )?;
                    return Err(ServiceError::new(409, "integrity_hold", msg, false));
                }
            }
            Err(e) => return Err(e.into()),
        }

        // Step 2: Unobserved reservation -> stage inputs and exact frozen manifest bytes.
        for (kind, sha, bytes) in uploads {
            let desc = json!({ "kind": kind, "sha256": sha, "bytes": bytes.len() });
            self.transport
                .call(&endpoint, wire, &binding.authority, "put", desc, bytes)?;
        }
        let manifest_desc = json!({
            "kind": "manifest",
            "sha256": binding.manifest_sha256,
            "bytes": binding.manifest_bytes.len()
        });
        self.transport.call(
            &endpoint,
            wire,
            &binding.authority,
            "put",
            manifest_desc,
            binding.manifest_bytes.clone(),
        )?;

        // Step 3: Submit using the frozen worker_key and manifest_sha256.
        let mut submit_body = json!({
            "key": binding.worker_key,
            "manifestSha256": binding.manifest_sha256
        });
        if !labels.tags.is_empty() {
            submit_body["tags"] = json!(labels.tags);
        }
        if !labels.metadata.is_empty() {
            submit_body["metadata"] = json!(labels.metadata);
        }
        let (snap, _) = self.transport.call(
            &endpoint,
            wire,
            &binding.authority,
            "submit",
            submit_body,
            Vec::new(),
        )?;
        let op = self.record_and_project(binding, &snap)?;
        let status = if op.receipt_sha256.is_some() {
            200
        } else {
            202
        };
        Ok(SubmitResult {
            http_status: status,
            operation: op,
        })
    }

    fn authorized_binding(
        &self,
        principal: &PrincipalPolicy,
        key: &str,
    ) -> Result<Binding, ServiceError> {
        let binding = self.store.get_for_principal(&principal.name, key)?;
        self.require_profile_access(principal, &binding.profile)?;
        Self::ensure_not_held(&binding)?;
        Ok(binding)
    }

    pub fn lookup_operation(
        &self,
        principal: &PrincipalPolicy,
        external_key: &str,
    ) -> Result<AsyncOperationResponse, ServiceError> {
        let binding = self.authorized_binding(principal, external_key)?;
        self.lookup_binding(&binding)
    }

    fn effective_worker_binding(&self, binding: &Binding) -> Result<Binding, ServiceError> {
        if let Some(src_key) = &binding.reused_from_key {
            let source = self.store.get_for_principal(&binding.principal, src_key)?;
            Self::ensure_not_held(&source)?;
            Ok(source)
        } else {
            Ok(binding.clone())
        }
    }

    fn lookup_binding(&self, binding: &Binding) -> Result<AsyncOperationResponse, ServiceError> {
        if binding.admission_state == "integrity_hold" {
            return Err(ServiceError::new(
                409,
                "integrity_hold",
                "binding is held after unexpected loss of previously observed worker state",
                false,
            ));
        }
        let target = self.effective_worker_binding(binding)?;
        let endpoint = self.resolve_binding_endpoint(&target);
        let wire = wire_for_profile(&target.profile);
        match self.transport.call(
            &endpoint,
            wire,
            &target.authority,
            "lookup",
            json!({ "key": target.worker_key }),
            Vec::new(),
        ) {
            Ok((snap, _)) => self.record_and_project(binding, &snap),
            Err(WorkerError::Remote { code, .. }) if code == "unknown_key" => {
                if binding.observed || target.observed {
                    let msg = format!(
                        "previously observed key `{}` vanished from authority `{}`",
                        binding.external_key, target.authority
                    );
                    self.store.mark_integrity_hold(
                        &binding.principal,
                        &binding.external_key,
                        &msg,
                    )?;
                    return Err(ServiceError::new(409, "integrity_hold", msg, false));
                }
                Ok(self.pending_response(binding))
            }
            Err(e) => Err(e.into()),
        }
    }

    pub fn cancel_operation(
        &self,
        principal: &PrincipalPolicy,
        external_key: &str,
    ) -> Result<AsyncOperationResponse, ServiceError> {
        let binding = self.authorized_binding(principal, external_key)?;
        if binding.reused_from_key.is_some() {
            return Err(ServiceError::new(
                409,
                "key_conflict",
                "cannot cancel a convert view bound to a reused completed analysis",
                false,
            ));
        }
        let endpoint = self.resolve_binding_endpoint(&binding);
        let wire = wire_for_profile(&binding.profile);
        if binding.observed {
            match self.transport.call(
                &endpoint,
                wire,
                &binding.authority,
                "lookup",
                json!({ "key": binding.worker_key }),
                Vec::new(),
            ) {
                Ok((snap, _)) => self.observe(&binding, &binding, &snap)?,
                Err(WorkerError::Remote { code, .. }) if code == "unknown_key" => {
                    let msg = format!(
                        "previously observed key `{}` vanished from authority `{}` before cancel",
                        binding.external_key, binding.authority
                    );
                    self.store.mark_integrity_hold(
                        &binding.principal,
                        &binding.external_key,
                        &msg,
                    )?;
                    return Err(ServiceError::new(409, "integrity_hold", msg, false));
                }
                Err(e) => return Err(e.into()),
            }
        }
        let (snap, _) = self.transport.call(
            &endpoint,
            wire,
            &binding.authority,
            "cancel",
            json!({
                "key": binding.worker_key,
                "manifestSha256": binding.manifest_sha256
            }),
            Vec::new(),
        )?;
        self.record_and_project(&binding, &snap)
    }

    pub fn get_receipt(
        &self,
        principal: &PrincipalPolicy,
        external_key: &str,
    ) -> Result<RawDownload, ServiceError> {
        let binding = self.authorized_binding(principal, external_key)?;
        let target = self.effective_worker_binding(&binding)?;
        let endpoint = self.resolve_binding_endpoint(&target);
        let wire = wire_for_profile(&target.profile);
        let (snap, _) = match self.transport.call(
            &endpoint,
            wire,
            &target.authority,
            "lookup",
            json!({ "key": target.worker_key }),
            Vec::new(),
        ) {
            Ok(v) => v,
            Err(WorkerError::Remote { code, .. })
                if code == "unknown_key" && (binding.observed || target.observed) =>
            {
                let msg = format!(
                    "previously observed key `{}` vanished from authority `{}` during receipt fetch",
                    binding.external_key, target.authority
                );
                self.store.mark_integrity_hold(
                    &binding.principal,
                    &binding.external_key,
                    &msg,
                )?;
                return Err(ServiceError::new(409, "integrity_hold", msg, false));
            }
            Err(e) => return Err(e.into()),
        };
        // Validate terminal bytes before making their digest durable. A pending
        // job still counts as observed, even when this request returns not_ready.
        if snap["receiptSha256"].is_null() {
            self.observe(&binding, &target, &snap)?;
            return Err(ServiceError::new(
                409,
                "not_ready",
                "operation has no terminal receipt yet",
                true,
            ));
        }
        let receipt = self.fetch_receipt(&target, &snap)?;
        self.observe(&binding, &target, &snap)?;
        Ok(receipt)
    }

    fn fetch_receipt(&self, target: &Binding, snap: &Value) -> Result<RawDownload, ServiceError> {
        let endpoint = self.resolve_binding_endpoint(target);
        let wire = wire_for_profile(&target.profile);
        let receipt_sha = snap["receiptSha256"].as_str().ok_or_else(|| {
            ServiceError::new(409, "not_ready", "operation has no terminal receipt yet", true)
        })?;
        let (_, receipt_bytes) = self.transport.call(
            &endpoint,
            wire,
            &target.authority,
            "get",
            json!({
                "key": target.worker_key,
                "receiptSha256": receipt_sha,
                "role": "receipt"
            }),
            Vec::new(),
        )?;
        if sha256_hex(&receipt_bytes) != receipt_sha {
            return Err(ServiceError::new(
                502,
                "digest_mismatch",
                "receipt bytes do not match snapshot receiptSha256",
                false,
            ));
        }
        let manifest = AnyManifest::parse(&target.manifest_bytes)
            .map_err(|e| ServiceError::new(500, e, "corrupt bound manifest", false))?;
        manifest
            .verify_terminal(&receipt_bytes, snap)
            .map_err(|e| ServiceError::new(502, e, "receipt failed contract verification", false))?;
        Ok(RawDownload {
            sha256: receipt_sha.to_string(),
            bytes: receipt_bytes,
            content_type: "application/json".to_string(),
            authority: target.authority.clone(),
            receipt_sha256: receipt_sha.to_string(),
            role: "receipt".to_string(),
        })
    }

    pub fn get_artifact(
        &self,
        principal: &PrincipalPolicy,
        external_key: &str,
        role: &str,
    ) -> Result<RawDownload, ServiceError> {
        let binding = self.authorized_binding(principal, external_key)?;
        let target = self.effective_worker_binding(&binding)?;
        let wire = wire_for_profile(&target.profile);
        if !wire.roles.contains(&role) {
            return Err(ServiceError::new(
                400,
                "bad_request",
                format!("role `{role}` is not valid for profile `{}`", target.profile),
                false,
            ));
        }
        // Verify receipt first so we check exact expected artifact digest and byte length.
        let receipt = self.get_receipt(principal, external_key)?;
        let receipt_json: Value = serde_json::from_slice(&receipt.bytes)
            .map_err(|_| ServiceError::new(502, "bad_receipt", "invalid receipt JSON", false))?;
        let artifacts: Vec<Artifact> = serde_json::from_value(receipt_json["artifacts"].clone())
            .map_err(|_| ServiceError::new(502, "bad_receipt", "invalid receipt artifacts", false))?;
        let expected = artifacts
            .iter()
            .find(|a| a.role == role)
            .ok_or_else(|| ServiceError::new(404, "not_found", "role missing from receipt", false))?;

        let bytes = self.fetch_role(&target, &receipt.receipt_sha256, expected)?;
        let content_type = match role {
            "glb" => "model/gltf-binary",
            "metrics" | "features" | "face_map" | "findings" | "coverage" | "motion" | "report" => {
                "application/json"
            }
            _ => "application/octet-stream",
        };
        Ok(RawDownload {
            bytes,
            sha256: expected.sha256.clone(),
            content_type: content_type.to_string(),
            authority: target.authority,
            receipt_sha256: receipt.receipt_sha256,
            role: role.to_string(),
        })
    }

    pub fn ack_operation(
        &self,
        principal: &PrincipalPolicy,
        external_key: &str,
        receipt_sha256: &str,
    ) -> Result<AsyncOperationResponse, ServiceError> {
        if !digest(receipt_sha256) {
            return Err(ServiceError::new(
                400,
                "bad_request",
                "receiptSha256 must be a valid 64-hex SHA-256 digest",
                false,
            ));
        }
        let binding = self.authorized_binding(principal, external_key)?;
        let target = self.effective_worker_binding(&binding)?;
        if target
            .last_receipt_sha256
            .as_deref()
            .is_some_and(|h| h != receipt_sha256)
        {
            return Err(ServiceError::new(
                409,
                "receipt_mismatch",
                "receipt differs from the recorded digest",
                false,
            ));
        }
        let endpoint = self.resolve_binding_endpoint(&target);
        let wire = wire_for_profile(&target.profile);
        let (snap, _) = match self.transport.call(
            &endpoint,
            wire,
            &target.authority,
            "ack",
            json!({
                "key": target.worker_key,
                "receiptSha256": receipt_sha256
            }),
            Vec::new(),
        ) {
            Ok(v) => v,
            Err(WorkerError::Remote { code, .. })
                if code == "unknown_key" && (binding.observed || target.observed) =>
            {
                let msg = format!(
                    "previously observed key `{}` vanished from authority `{}` during ack",
                    binding.external_key, target.authority
                );
                self.store.mark_integrity_hold(
                    &binding.principal,
                    &binding.external_key,
                    &msg,
                )?;
                return Err(ServiceError::new(409, "integrity_hold", msg, false));
            }
            Err(e) => return Err(e.into()),
        };
        self.record_and_project(&binding, &snap)
    }

    fn links_for(external_key: &str, roles: &[&str]) -> OperationLinks {
        let mut artifact_hrefs = BTreeMap::new();
        for role in roles {
            artifact_hrefs.insert(
                (*role).to_string(),
                format!("/v1/async/operations/{external_key}/artifacts/{role}"),
            );
        }
        OperationLinks {
            self_href: format!("/v1/async/operations/{external_key}"),
            receipt_href: format!("/v1/async/operations/{external_key}/receipt"),
            cancel_href: format!("/v1/async/operations/{external_key}/cancel"),
            ack_href: format!("/v1/async/operations/{external_key}/ack"),
            events_href: format!("/v1/async/operations/{external_key}/events"),
            artifact_hrefs,
        }
    }

    fn pending_response(&self, binding: &Binding) -> AsyncOperationResponse {
        let wire = wire_for_profile(&binding.profile);
        AsyncOperationResponse {
            key: binding.external_key.clone(),
            operation: binding.operation.clone(),
            profile: binding.profile.clone(),
            authority: binding.authority.clone(),
            worker_key: binding.worker_key.clone(),
            job_id: binding.last_job_id.clone(),
            manifest_sha256: binding.manifest_sha256.clone(),
            status: "pending_admission".to_string(),
            worker_state: None,
            revision: binding.last_revision,
            execution: 0,
            code: None,
            availability: None,
            receipt_sha256: None,
            pins: binding.parsed_pins(),
            options: binding.parsed_options(),
            inputs: binding.parsed_inputs(),
            artifacts: Vec::new(),
            projection: None,
            links: Self::links_for(&binding.external_key, wire.roles),
        }
    }

    fn observe(
        &self,
        binding: &Binding,
        target: &Binding,
        snap: &Value,
    ) -> Result<(), ServiceError> {
        let terminal = matches!(
            snap["state"].as_str(),
            Some("succeeded" | "failed" | "cancelled")
        );
        if snap["authority"] != target.authority
            || snap["key"] != target.worker_key
            || snap["manifestSha256"] != target.manifest_sha256
            || !snap["revision"].as_i64().is_some_and(|r| r > 0)
            || !snap["jobId"].as_str().is_some_and(identifier)
            || !snap["execution"]
                .as_u64()
                .is_some_and(|n| u32::try_from(n).is_ok())
            || (!terminal
                && !matches!(
                    snap["state"].as_str(),
                    Some("queued" | "running" | "cancelling")
                ))
            || (terminal && !snap["receiptSha256"].as_str().is_some_and(digest))
            || (!terminal && !snap["receiptSha256"].is_null())
        {
            let reason = "worker snapshot disagrees with the reserved operation";
            self.store
                .mark_integrity_hold(&target.principal, &target.external_key, reason)?;
            return Err(ServiceError::new(409, "integrity_hold", reason, false));
        }
        self.store.record_observation(target, snap)?;
        if binding.reused_from_key.is_some() {
            self.store.record_observation(binding, snap)?;
        }
        Ok(())
    }

    fn record_and_project(
        &self,
        binding: &Binding,
        snap: &Value,
    ) -> Result<AsyncOperationResponse, ServiceError> {
        let state = snap["state"].as_str().unwrap_or("queued").to_string();
        let revision = snap["revision"].as_u64().unwrap_or(0);
        let execution = snap["execution"].as_u64().unwrap_or(0) as u32;
        let job_id = snap["jobId"].as_str().map(ToOwned::to_owned);
        let code = snap["code"].as_str().map(ToOwned::to_owned);
        let availability = snap["availability"].as_str().map(ToOwned::to_owned);
        let receipt_sha256 = snap["receiptSha256"].as_str().map(ToOwned::to_owned);
        let target = self.effective_worker_binding(binding)?;
        self.observe(binding, &target, snap)?;
        let wire = wire_for_profile(&target.profile);
        let mut artifacts = Vec::new();
        let mut projection = None;
        if state == "succeeded" {
            let receipt = self.fetch_receipt(&target, snap)?;
            let receipt_json: Value = serde_json::from_slice(&receipt.bytes).map_err(|_| {
                ServiceError::new(502, "bad_receipt", "invalid receipt JSON", false)
            })?;
            artifacts =
                serde_json::from_value(receipt_json["artifacts"].clone()).map_err(|_| {
                    ServiceError::new(502, "bad_receipt", "invalid receipt artifacts", false)
                })?;
            if availability.as_deref() != Some("expired") {
                projection =
                    Some(self.build_projection(binding, &target, &receipt.sha256, &artifacts)?);
            }
        }

        let pins = target.parsed_pins();
        Ok(AsyncOperationResponse {
            key: binding.external_key.clone(),
            operation: binding.operation.clone(),
            profile: binding.profile.clone(),
            authority: target.authority,
            worker_key: target.worker_key,
            job_id,
            manifest_sha256: target.manifest_sha256,
            status: state.clone(),
            worker_state: Some(state),
            revision,
            execution,
            code,
            availability,
            receipt_sha256,
            pins,
            options: binding.parsed_options(),
            inputs: binding.parsed_inputs(),
            artifacts,
            projection,
            links: Self::links_for(&binding.external_key, wire.roles),
        })
    }

    fn fetch_role(
        &self,
        target: &Binding,
        receipt_sha: &str,
        expected: &Artifact,
    ) -> Result<Vec<u8>, ServiceError> {
        let endpoint = self.resolve_binding_endpoint(target);
        let wire = wire_for_profile(&target.profile);
        let (_, bytes) = self.transport.call(
            &endpoint,
            wire,
            &target.authority,
            "get",
            json!({
                "key": target.worker_key,
                "receiptSha256": receipt_sha,
                "role": expected.role
            }),
            Vec::new(),
        )?;
        if bytes.len() != expected.bytes || sha256_hex(&bytes) != expected.sha256 {
            return Err(ServiceError::new(
                502,
                "digest_mismatch",
                "artifact bytes do not match receipt descriptor",
                false,
            ));
        }
        Ok(bytes)
    }

    fn fetch_verified_role_json(
        &self,
        target: &Binding,
        receipt_sha: &str,
        artifacts: &[Artifact],
        role: &str,
    ) -> Result<(Artifact, Value), ServiceError> {
        let desc = artifacts
            .iter()
            .find(|a| a.role == role)
            .ok_or_else(invalid_output)?;
        let bytes = self.fetch_role(target, receipt_sha, desc)?;
        let val = serde_json::from_slice::<Value>(&bytes).map_err(|_| invalid_output())?;
        let inputs = target.parsed_inputs();
        let input = |kind: &str| {
            inputs
                .iter()
                .find(|d| d.kind == kind)
                .map(|d| d.sha256.as_str())
        };
        let matches_input =
            |kind: &str, field: &str| input(kind).is_some_and(|hash| val[field] == hash);
        match role {
            "metrics" => {
                let bounds = val["boundsMm"].as_array().ok_or_else(invalid_output)?;
                if !matches_input("step", "stepSha256")
                    || val["units"] != "mm"
                    || bounds.len() != 6
                    || !bounds.iter().all(Value::is_number)
                {
                    return Err(invalid_output());
                }
            }
            "findings" | "coverage" => {
                if val["schemaVersion"] != 1
                    || val["kind"] != format!("verify.{role}.v1")
                    || val["pins"] != target.parsed_pins()
                    || !matches_input("program", "programSha256")
                    || !matches_input("context", "contextSha256")
                {
                    return Err(invalid_output());
                }
                if role == "findings"
                    && (val["referenceSha256"].as_str() != input("reference")
                        || !matches!(
                            val["verdict"].as_str().ok_or_else(invalid_output)?,
                            "pass" | "fail" | "unknown"
                        ))
                {
                    return Err(invalid_output());
                }
            }
            _ => return Err(invalid_output()),
        }
        Ok((desc.clone(), val))
    }

    fn build_projection(
        &self,
        binding: &Binding,
        target: &Binding,
        receipt_sha: &str,
        artifacts: &[Artifact],
    ) -> Result<Value, ServiceError> {
        match binding.operation.as_str() {
            "file.volume" => {
                let (desc, metrics) =
                    self.fetch_verified_role_json(target, receipt_sha, artifacts, "metrics")?;
                let proj = VolumeProjection {
                    kind: "volume".into(),
                    volume_mm3: metrics["volumeMm3"].as_f64().ok_or_else(invalid_output)?,
                    units: "mm3".into(),
                    source_unit: metrics["sourceUnit"]
                        .as_str()
                        .ok_or_else(invalid_output)?
                        .to_string(),
                    step_sha256: metrics["stepSha256"]
                        .as_str()
                        .ok_or_else(invalid_output)?
                        .to_string(),
                    metrics_role_sha256: desc.sha256,
                    receipt_sha256: receipt_sha.to_string(),
                    bounds_mm: metrics["boundsMm"]
                        .as_array()
                        .ok_or_else(invalid_output)?
                        .iter()
                        .filter_map(Value::as_f64)
                        .collect(),
                    solid_occurrences: metrics["solidOccurrences"]
                        .as_u64()
                        .ok_or_else(invalid_output)?,
                    faces: metrics["faces"].as_u64().ok_or_else(invalid_output)?,
                    triangles: metrics["triangles"].as_u64().ok_or_else(invalid_output)?,
                    fidelity_class: "brep_integration".into(),
                };
                serde_json::to_value(proj).map_err(|_| invalid_output())
            }
            "file.surface_area" => {
                let (desc, metrics) =
                    self.fetch_verified_role_json(target, receipt_sha, artifacts, "metrics")?;
                let proj = SurfaceAreaProjection {
                    kind: "surface_area".into(),
                    area_mm2: metrics["areaMm2"].as_f64().ok_or_else(invalid_output)?,
                    units: "mm2".into(),
                    source_unit: metrics["sourceUnit"]
                        .as_str()
                        .ok_or_else(invalid_output)?
                        .to_string(),
                    step_sha256: metrics["stepSha256"]
                        .as_str()
                        .ok_or_else(invalid_output)?
                        .to_string(),
                    metrics_role_sha256: desc.sha256,
                    receipt_sha256: receipt_sha.to_string(),
                    bounds_mm: metrics["boundsMm"]
                        .as_array()
                        .ok_or_else(invalid_output)?
                        .iter()
                        .filter_map(Value::as_f64)
                        .collect(),
                    solid_occurrences: metrics["solidOccurrences"]
                        .as_u64()
                        .ok_or_else(invalid_output)?,
                    faces: metrics["faces"].as_u64().ok_or_else(invalid_output)?,
                    triangles: metrics["triangles"].as_u64().ok_or_else(invalid_output)?,
                    fidelity_class: "brep_integration".into(),
                };
                serde_json::to_value(proj).map_err(|_| invalid_output())
            }
            "file.convert" => {
                let glb = artifacts
                    .iter()
                    .find(|a| a.role == "glb")
                    .ok_or_else(invalid_output)?;
                let face_map = artifacts
                    .iter()
                    .find(|a| a.role == "face_map")
                    .ok_or_else(invalid_output)?;
                let step_sha = binding
                    .parsed_inputs()
                    .into_iter()
                    .find(|d| d.kind == "step")
                    .map(|d| d.sha256)
                    .ok_or_else(invalid_output)?;
                let proj = ConvertProjection {
                    kind: "convert".into(),
                    source_format: "step".into(),
                    target_format: "glb".into(),
                    source_sha256: step_sha,
                    glb_sha256: glb.sha256.clone(),
                    glb_bytes: glb.bytes,
                    face_map_sha256: face_map.sha256.clone(),
                    face_map_bytes: face_map.bytes,
                    receipt_sha256: receipt_sha.to_string(),
                    units: "m".into(),
                    coordinate_convention: "[x, z, -y] / 1000 from mm".into(),
                    writer: "Hiram CAM".into(),
                    fidelity_class: "preview_tessellation".into(),
                    known_losses: catalog::STEP_TO_GLB_LOSSES
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect(),
                    reused_from_key: binding.reused_from_key.clone(),
                };
                serde_json::to_value(proj).map_err(|_| invalid_output())
            }
            "file.analyze" => {
                let (desc, metrics) =
                    self.fetch_verified_role_json(target, receipt_sha, artifacts, "metrics")?;
                Ok(json!({
                    "kind": "analyze",
                    "metricsRoleSha256": desc.sha256,
                    "receiptSha256": receipt_sha,
                    "metrics": metrics
                }))
            }
            "cam.verify" => {
                let (f_desc, findings) =
                    self.fetch_verified_role_json(target, receipt_sha, artifacts, "findings")?;
                let (c_desc, coverage) =
                    self.fetch_verified_role_json(target, receipt_sha, artifacts, "coverage")?;
                let m_desc = artifacts
                    .iter()
                    .find(|a| a.role == "motion")
                    .ok_or_else(invalid_output)?;
                Ok(json!({
                    "kind": "cam_verify",
                    "verdict": findings["verdict"],
                    "findingsRoleSha256": f_desc.sha256,
                    "coverageRoleSha256": c_desc.sha256,
                    "motionRoleSha256": m_desc.sha256,
                    "receiptSha256": receipt_sha,
                    "requiredChecks": coverage["requiredChecks"],
                    "evaluatedChecks": coverage["evaluatedChecks"],
                    "unavailableChecks": coverage["unavailableChecks"],
                    "authorizesProduction": false
                }))
            }
            "fdm.slice" => {
                let pkg = artifacts
                    .iter()
                    .find(|a| a.role == "sliced_package")
                    .ok_or_else(invalid_output)?;
                let rep = artifacts
                    .iter()
                    .find(|a| a.role == "report")
                    .ok_or_else(invalid_output)?;
                Ok(json!({
                    "kind": "fdm_slice",
                    "slicedPackageSha256": pkg.sha256,
                    "slicedPackageBytes": pkg.bytes,
                    "reportSha256": rep.sha256,
                    "reportBytes": rep.bytes,
                    "receiptSha256": receipt_sha,
                    "independentVerificationIncluded": false
                }))
            }
            _ => Err(invalid_output()),
        }
    }
}

fn invalid_output() -> ServiceError {
    ServiceError::new(
        502,
        "invalid_output",
        "result is incomplete or disagrees with the submitted inputs",
        false,
    )
}
