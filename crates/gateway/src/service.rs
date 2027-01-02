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
    ANALYZE, ANALYZE_V2, AdvertisedOperation, AnalysisPins, AnalysisV2Pins, AnalyzeV2Policy,
    AnyManifest, ApiErrorDetail, ApiErrorResponse, Artifact, AsyncOperationResponse,
    CAM_MAX_INPUT, CATALOG, CamManifest, CamVerifyV2Projection, CapabilitiesResponse,
    CenterOfMassProjection, ConvertProjection, DensitySpecDto, FdmVerifyProjection,
    FdmVerifyV2Projection, Labels, MassProjection, OccurrenceMassDto, OperationLinks,
    ProfileCapability, SLICE, SLICE_MAX_INPUT, SliceManifest, SlicePins, SourceDescriptor,
    SurfaceAreaProjection, VERIFY, VERIFY_FDM, VERIFY_FDM_MAX_INPUT, VERIFY_FDM_V2, VERIFY_V2,
    VerifyContext, VerifyFdmManifest, VerifyFdmPins, VerifyFdmV2Manifest, VerifyFdmV2Pins,
    VerifyPins, VerifyReference, VerifyV2Pins, VerifyV2Policy, VolumeProjection, Wire, catalog,
    digest, identifier, sha256_hex,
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
            RouteError::UnsupportedRouter(msg) => {
                Self::new(503, "unsupported_router", msg, false)
            }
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
                    | "bad_reference" | "bad_policy" | "bad_density" | "unapproved_input" => 400,
                    "key_conflict" | "receipt_mismatch" => 409,
                    "unknown_key" => 404,
                    "expired" => 410,
                    "unsupported_capability"
                    | "invalid_geometry"
                    | "preview_only_model"
                    | "stale_model_lineage"
                    | "stale_geometry"
                    | "open_mesh"
                    | "open_mesh_gap"
                    | "invalid_mesh"
                    | "invalid_mesh_orientation"
                    | "degenerate_triangle"
                    | "invalid_model_reference"
                    | "digest_mismatch"
                    | "invalid_archive" => 422,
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
        "cam-v2" => ANALYZE_V2,
        "cam-verify" => VERIFY,
        "cam-verify-v2" => VERIFY_V2,
        "orca" => SLICE,
        "orca-verify" => VERIFY_FDM,
        "orca-verify-v2" => VERIFY_FDM_V2,
        _ => ANALYZE,
    }
}

pub const ALL_PROFILES: &[&str] = &[
    "cam",
    "cam-v2",
    "cam-verify",
    "cam-verify-v2",
    "orca",
    "orca-verify",
    "orca-verify-v2",
];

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
        for &profile in ALL_PROFILES {
            if !principal.allows(profile) {
                continue;
            }
            let wire = wire_for_profile(profile);
            let default_kinds: Vec<String> = match profile {
                "cam" => vec!["analyze.v1".into()],
                "cam-v2" => vec!["analyze.v2".into()],
                "cam-verify" => vec!["verify.v1".into()],
                "cam-verify-v2" => vec!["verify.v2".into()],
                "orca" => vec!["slice.v1".into()],
                "orca-verify" => vec!["verify-fdm.v1".into()],
                "orca-verify-v2" => vec!["verify-fdm.v2".into()],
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
            let step = matches!(op.id, "file.analyze" | "file.volume" | "file.surface_area" | "file.convert");
            if !principal.allows(op.profile) && !(step && principal.allows("cam-v2")) {
                continue;
            }
            let v2 = step && principal.allows("cam-v2")
                && (!principal.allows("cam") || (!profiles.get("cam").is_some_and(|p| p.ready)
                    && profiles.get("cam-v2").is_some_and(|p| p.ready)));
            let profile = if v2 { "cam-v2" } else { op.profile };
            let ready = profile == "gateway" || profiles.get(profile).is_some_and(|p| p.ready);
            let format_pairs = if op.id == "file.convert" {
                let mut pairs = Vec::new();
                pairs.push(catalog::step_to_glb_pair());
                if principal.allows("cam-v2") {
                    pairs.push(catalog::step_to_stl_pair());
                }
                pairs
            } else {
                vec![]
            };
            operations.push(AdvertisedOperation {
                id: op.id.to_string(),
                method: op.method.to_string(),
                path: op.path.to_string(),
                group: op.group.as_str().to_string(),
                profile: profile.to_string(),
                job_kind: if v2 { Some("analyze.v2".into()) } else { op.job_kind.map(ToOwned::to_owned) },
                ready,
                requires_idempotency_key: op.requires_idempotency_key,
                input_formats: op.input_formats.iter().map(|s| (*s).to_string()).collect(),
                output_formats: op.output_formats.iter().map(|s| (*s).to_string()).collect(),
                required_roles: if v2 { ANALYZE_V2.roles } else { op.required_roles }
                    .iter().map(|s| (*s).to_string()).collect(),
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
    pub fn submit_file_mass(
        &self,
        principal: &PrincipalPolicy,
        external_key: Option<&str>,
        step_bytes: Vec<u8>,
        source_format: &str,
        density_spec: DensitySpecDto,
        coincident_policy: &str,
        client_pins: Option<AnalysisV2Pins>,
        labels: Labels,
    ) -> Result<SubmitResult, ServiceError> {
        self.submit_mass_or_com(
            principal,
            external_key,
            "file.mass",
            step_bytes,
            source_format,
            density_spec,
            coincident_policy,
            client_pins,
            labels,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn submit_file_center_of_mass(
        &self,
        principal: &PrincipalPolicy,
        external_key: Option<&str>,
        step_bytes: Vec<u8>,
        source_format: &str,
        density_spec: DensitySpecDto,
        coincident_policy: &str,
        client_pins: Option<AnalysisV2Pins>,
        labels: Labels,
    ) -> Result<SubmitResult, ServiceError> {
        self.submit_mass_or_com(
            principal,
            external_key,
            "file.center_of_mass",
            step_bytes,
            source_format,
            density_spec,
            coincident_policy,
            client_pins,
            labels,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_mass_or_com(
        &self,
        principal: &PrincipalPolicy,
        external_key: Option<&str>,
        operation: &str,
        step_bytes: Vec<u8>,
        source_format: &str,
        density_spec: DensitySpecDto,
        coincident_policy: &str,
        client_pins: Option<AnalysisV2Pins>,
        labels: Labels,
    ) -> Result<SubmitResult, ServiceError> {
        self.require_profile_access(principal, "cam-v2")?;
        if source_format != "step" {
            return Err(ServiceError::new(
                422,
                "unsupported_format_pair",
                format!("unsupported source format `{source_format}` (expected `step`)"),
                false,
            ));
        }
        density_spec.validate().map_err(|e| {
            ServiceError::new(
                400,
                e,
                "densitySpec must supply a valid source and strictly positive finite density",
                false,
            )
        })?;
        if coincident_policy != "occurrence_sum" {
            return Err(ServiceError::new(
                400,
                "bad_request",
                format!("unsupported coincidentPolicy `{coincident_policy}` (expected `occurrence_sum`)"),
                false,
            ));
        }
        let policy = AnalyzeV2Policy {
            schema_version: 1,
            kind: "analyze-v2-policy.v1".to_string(),
            stl_chord_mm: 0.005,
            require_closed_solid: true,
            coincident_policy: coincident_policy.to_string(),
            density: Some(density_spec.clone()),
        };
        let options = json!({
            "sourceFormat": "step",
            "coincidentPolicy": coincident_policy,
            "densitySpec": density_spec
        });
        let res = self.submit_analyze_v2_backed(
            principal,
            external_key,
            operation,
            options,
            step_bytes,
            policy,
            client_pins,
            labels,
        )?;
        Self::map_sync_domain_failure(res)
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
        self.submit_file_convert_v2(
            principal,
            external_key,
            source_format,
            target_format,
            policy,
            None,
            step_bytes,
            source_analysis_key,
            client_pins,
            None,
            labels,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn submit_file_convert_v2(
        &self,
        principal: &PrincipalPolicy,
        external_key: Option<&str>,
        source_format: &str,
        target_format: &str,
        policy: &str,
        stl_chord_mm: Option<f64>,
        step_bytes: Option<Vec<u8>>,
        source_analysis_key: Option<&str>,
        client_pins: Option<AnalysisPins>,
        client_pins_v2: Option<AnalysisV2Pins>,
        labels: Labels,
    ) -> Result<SubmitResult, ServiceError> {
        let is_stl = source_format == "step" && target_format == "stl";
        let is_glb = source_format == "step" && target_format == "glb";
        if !is_glb && !is_stl {
            return Err(ServiceError::new(
                422,
                "unsupported_format_pair",
                format!(
                    "unsupported conversion pair `{source_format}` -> `{target_format}` (qualified pairs: `step` -> `glb`, `step` -> `stl`)"
                ),
                false,
            ));
        }
        if is_stl {
            self.require_profile_access(principal, "cam-v2")?;
        }
        let key = Self::require_key(external_key)?;
        labels.check().map_err(|e| ServiceError::new(400, e, "invalid labels", false))?;

        if is_glb && policy != "preview-v1" {
            return Err(ServiceError::new(
                400,
                "bad_request",
                format!("unsupported convert policy `{policy}` for step->glb (expected `preview-v1`)"),
                false,
            ));
        }
        if is_stl && policy != "certified-mesh-v1" {
            return Err(ServiceError::new(
                400,
                "bad_request",
                format!("unsupported convert policy `{policy}` for step->stl (expected `certified-mesh-v1`)"),
                false,
            ));
        }
        let chord = stl_chord_mm.unwrap_or(0.005);
        if is_stl && (!chord.is_finite() || chord <= 0.0 || chord > 0.005) {
            return Err(ServiceError::new(
                400,
                "bad_request",
                "stlChordMm must be finite and within (0.0, 0.005]",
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
            let target_profile = src_root.profile.as_str();
            if target_profile != "cam-v2" && (is_stl || target_profile != "cam") {
                return Err(ServiceError::new(
                    400,
                    "bad_request",
                    format!("sourceAnalysisKey profile `{target_profile}` cannot provide {target_format}"),
                    false,
                ));
            }
            if is_glb
                && let Some(pins) = &client_pins
                && serde_json::to_value(pins).unwrap() != src_root.parsed_pins()
            {
                return Err(ServiceError::new(
                    409,
                    "key_conflict",
                    "requested pins differ from sourceAnalysisKey",
                    false,
                ));
            }
            if let Some(pins) = &client_pins_v2
                && serde_json::to_value(pins).unwrap() != src_root.parsed_pins()
            {
                return Err(ServiceError::new(
                    409,
                    "key_conflict",
                    "requested pinsV2 differ from sourceAnalysisKey",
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
            let mut options = json!({
                "sourceFormat": "step",
                "targetFormat": target_format,
                "policy": policy,
                "sourceAnalysisKey": src_root.external_key
            });
            if is_stl {
                options["stlChordMm"] = json!(chord);
            }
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
                profile: target_profile.to_string(),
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
        if is_stl || client_pins_v2.is_some() {
            if client_pins.is_some() {
                return Err(ServiceError::new(400, "bad_request", "use only pinsV2 for v2 analysis", false));
            }
            let mut options = json!({
                "sourceFormat": "step", "targetFormat": target_format, "policy": policy
            });
            if is_stl { options["stlChordMm"] = json!(chord); }
            let v2_policy = AnalyzeV2Policy {
                schema_version: 1,
                kind: "analyze-v2-policy.v1".to_string(),
                stl_chord_mm: chord,
                require_closed_solid: true,
                coincident_policy: "occurrence_sum".to_string(),
                density: None,
            };
            let res = self.submit_analyze_v2_backed(
                principal,
                external_key,
                "file.convert",
                options,
                bytes,
                v2_policy,
                client_pins_v2,
                labels,
            )?;
            return Self::map_sync_domain_failure(res);
        }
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
    fn submit_analyze_v2_backed(
        &self,
        principal: &PrincipalPolicy,
        external_key: Option<&str>,
        operation: &str,
        options: Value,
        step_bytes: Vec<u8>,
        policy: AnalyzeV2Policy,
        client_pins: Option<AnalysisV2Pins>,
        labels: Labels,
    ) -> Result<SubmitResult, ServiceError> {
        self.require_profile_access(principal, "cam-v2")?;
        let key = Self::require_key(external_key)?;
        labels.check().map_err(|e| ServiceError::new(400, e, "invalid labels", false))?;
        policy.validate().map_err(|e| {
            ServiceError::new(400, e, format!("invalid analyze.v2 policy: {e}"), false)
        })?;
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
            return Err(ServiceError::new(400, "bad_request", "invalid AnalysisV2Pins digest", false));
        }

        let policy_bytes = serde_json::to_vec(&policy).unwrap();
        hiram_wire::checked_aggregate_bytes(&[step_bytes.len(), policy_bytes.len()], CAM_MAX_INPUT)
            .map_err(|e| ServiceError::new(400, e, "analyze.v2 inputs exceed 64 MiB limit", false))?;

        let step_sha = sha256_hex(&step_bytes);
        let policy_sha = sha256_hex(&policy_bytes);
        let descriptors = vec![
            SourceDescriptor {
                kind: "step".into(),
                sha256: step_sha.clone(),
                bytes: step_bytes.len(),
            },
            SourceDescriptor {
                kind: "policy".into(),
                sha256: policy_sha.clone(),
                bytes: policy_bytes.len(),
            },
        ];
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
        let uploads = vec![
            ("step", step_sha.clone(), step_bytes),
            ("policy", policy_sha.clone(), policy_bytes),
        ];

        if let Some(existing) = self.store.find_owned(&principal.name, key)? {
            return self.reconcile_existing(
                &existing, operation, &norm_opts, &src_descs, &fp, uploads, &labels,
            );
        }

        let endpoint = self.active_endpoint("cam-v2")?;
        let caps = self.transport.capabilities(&endpoint, ANALYZE_V2)?;
        let authority = caps["authority"]
            .as_str()
            .filter(|a| identifier(a))
            .ok_or_else(|| ServiceError::new(503, "unavailable", "worker missing authority", true))?
            .to_string();
        let pins: AnalysisV2Pins = if let Some(p) = client_pins {
            p
        } else {
            serde_json::from_value(caps["pins"].clone()).map_err(|_| {
                ServiceError::new(
                    503,
                    "profile_unavailable",
                    "CAM analyze.v2 worker is not ready or has no enrolled pins",
                    true,
                )
            })?
        };
        let manifest_val = json!({
            "kind": "analyze.v2",
            "pins": pins,
            "step": { "sha256": step_sha, "bytes": uploads[0].2.len() },
            "policy": { "sha256": policy_sha, "bytes": uploads[1].2.len() }
        });
        let manifest_bytes = serde_json::to_vec(&manifest_val).unwrap();
        CamManifest::parse(&manifest_bytes)
            .map_err(|e| ServiceError::new(400, e, "invalid generated analyze.v2 manifest", false))?;

        let reservation = NewReservation {
            principal: principal.name.clone(),
            external_key: key.to_string(),
            operation: operation.to_string(),
            normalized_options: norm_opts,
            source_descriptors: src_descs,
            request_fingerprint: fp,
            profile: "cam-v2".to_string(),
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

    fn map_sync_domain_failure(res: SubmitResult) -> Result<SubmitResult, ServiceError> {
        if res.operation.status == "failed"
            && let Some(code) = res.operation.code.as_deref()
        {
            match code {
                "bad_density" | "bad_policy" => {
                    return Err(ServiceError::new(
                        400,
                        code,
                        format!("operation `{}` failed validation: {code}", res.operation.key),
                        false,
                    ));
                }
                "invalid_geometry"
                | "preview_only_model"
                | "stale_model_lineage"
                | "stale_geometry"
                | "open_mesh"
                | "open_mesh_gap"
                | "invalid_mesh"
                | "invalid_mesh_orientation"
                | "degenerate_triangle"
                | "invalid_model_reference"
                | "digest_mismatch"
                | "invalid_archive" => {
                    return Err(ServiceError::new(
                        422,
                        code,
                        format!("operation `{}` failed domain validation: {code}", res.operation.key),
                        false,
                    ));
                }
                _ => {}
            }
        }
        Ok(res)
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
        if !principal.allows("cam-v2") || client_pins.is_some() {
            self.require_profile_access(principal, "cam")?;
        }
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
        // Bind once, before submitting any bytes. A retry must never migrate to
        // a different journal merely because a worker was upgraded or is offline.
        let existing = self.store.find_owned(&principal.name, key)?;
        let legacy = if existing.is_none() && principal.allows("cam") {
            Some(self.active_endpoint("cam").and_then(|ep| {
                self.transport.capabilities(&ep, ANALYZE)
                    .map(|caps| (ep, caps)).map_err(ServiceError::from)
            }))
        } else { None };
        let use_v2 = match &existing {
            Some(binding) => binding.profile == "cam-v2" && client_pins.is_none(),
            None if client_pins.is_some() || !principal.allows("cam-v2") => false,
            None => match &legacy {
                None => true,
                Some(Err(e)) => e.status == 503 && self.active_endpoint("cam-v2").is_ok(),
                Some(Ok((_, caps))) => caps["approvedSteps"].as_array()
                    .is_some_and(|ids| !ids.iter().any(|id| id == &step_sha)),
            },
        };
        if use_v2 {
            let policy = AnalyzeV2Policy {
                schema_version: 1,
                kind: "analyze-v2-policy.v1".into(),
                stl_chord_mm: 0.005,
                require_closed_solid: true,
                coincident_policy: "occurrence_sum".into(),
                density: None,
            };
            return self.submit_analyze_v2_backed(
                principal, external_key, operation, options, step_bytes, policy, None, labels,
            ).and_then(Self::map_sync_domain_failure);
        }
        self.require_profile_access(principal, "cam")?;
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
        if let Some(existing) = existing {
            return self.reconcile_existing(
                &existing, operation, &norm_opts, &src_descs, &fp, uploads, &labels,
            );
        }

        // Fresh reservation: fetch current active worker authority & enrolled pins.
        let (endpoint, caps) = legacy.ok_or_else(|| {
            ServiceError::new(503, "profile_unavailable", "CAM worker unavailable", true)
        })??;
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
    pub fn submit_cam_verify_v2(
        &self,
        principal: &PrincipalPolicy,
        external_key: Option<&str>,
        program_bytes: Vec<u8>,
        context_bytes: Vec<u8>,
        controller_dialect: Option<&str>,
        controller_policy: Option<Value>,
        mesh_bytes: Option<Vec<u8>>,
        face_map_bytes: Option<Vec<u8>>,
        model_reference: Option<Value>,
        dexel_pitch_mm: Option<f64>,
        reference_bytes: Option<Vec<u8>>,
        client_pins: Option<VerifyV2Pins>,
        labels: Labels,
    ) -> Result<SubmitResult, ServiceError> {
        self.require_profile_access(principal, "cam-verify-v2")?;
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
        if let Some(p) = &client_pins
            && !p.valid()
        {
            return Err(ServiceError::new(400, "bad_request", "invalid VerifyV2Pins digest", false));
        }

        let ctrl_policy = match controller_policy {
            Some(v) if v.is_object() => v,
            Some(_) => {
                return Err(ServiceError::new(
                    400,
                    "bad_policy",
                    "controllerPolicy must be a JSON object",
                    false,
                ));
            }
            None => {
                let dialect = controller_dialect.unwrap_or("linuxcnc-3axis-v1");
                let rapid = match dialect {
                    "linuxcnc-3axis-v1" => "linear_only",
                    "fanuc-0i-31i-v1" | "haas-ngc-v1" => "dual_straight_and_dog_leg",
                    _ => {
                        return Err(ServiceError::new(
                            400,
                            "bad_policy",
                            format!("unsupported controllerDialect `{dialect}`"),
                            false,
                        ));
                    }
                };
                json!({
                    "policyVersion": 1,
                    "dialect": dialect,
                    "rapidInterpolation": rapid,
                    "toolLengthOffsetsMm": {},
                    "workOffsets": {},
                    "chipBreakRetractMm": 1.0,
                    "maxCyclePecks": 2048,
                    "requireMatchingHRegister": false
                })
            }
        };
        if mesh_bytes.is_some() && model_reference.is_none() {
            return Err(ServiceError::new(
                422,
                "invalid_model_reference",
                "modelReference is required when meshBase64 is supplied",
                false,
            ));
        }
        let policy = VerifyV2Policy {
            schema_version: 1,
            kind: "verify-v2-policy.v1".to_string(),
            controller_policy: ctrl_policy,
            dexel_pitch_mm,
            model_reference,
        };
        policy.validate().map_err(|e| {
            let status = if matches!(e, "preview_only_model" | "invalid_model_reference") {
                422
            } else {
                400
            };
            ServiceError::new(status, e, format!("invalid verify.v2 policy: {e}"), false)
        })?;
        let policy_bytes = serde_json::to_vec(&policy).unwrap();

        let mut sizes = vec![program_bytes.len(), context_bytes.len(), policy_bytes.len()];
        if let Some(m) = &mesh_bytes {
            sizes.push(m.len());
        }
        if let Some(fm) = &face_map_bytes {
            if fm.len() > (16 << 20) {
                return Err(ServiceError::new(
                    400,
                    "bad_request",
                    "face_map exceeds 16 MiB limit",
                    false,
                ));
            }
            sizes.push(fm.len());
        }
        if let Some(r) = &reference_bytes {
            sizes.push(r.len());
        }
        hiram_wire::checked_aggregate_bytes(&sizes, CAM_MAX_INPUT)
            .map_err(|e| ServiceError::new(400, e, "verify.v2 inputs exceed 64 MiB limit", false))?;

        let prog_sha = sha256_hex(&program_bytes);
        let ctx_sha = sha256_hex(&context_bytes);
        let pol_sha = sha256_hex(&policy_bytes);
        let mut descriptors = vec![
            SourceDescriptor { kind: "program".into(), sha256: prog_sha.clone(), bytes: program_bytes.len() },
            SourceDescriptor { kind: "context".into(), sha256: ctx_sha.clone(), bytes: context_bytes.len() },
            SourceDescriptor { kind: "policy".into(), sha256: pol_sha.clone(), bytes: policy_bytes.len() },
        ];
        let mut uploads = vec![
            ("program", prog_sha.clone(), program_bytes),
            ("context", ctx_sha.clone(), context_bytes),
            ("policy", pol_sha.clone(), policy_bytes),
        ];
        let mesh_desc = mesh_bytes.map(|b| {
            let s = sha256_hex(&b);
            let n = b.len();
            descriptors.push(SourceDescriptor { kind: "mesh".into(), sha256: s.clone(), bytes: n });
            uploads.push(("mesh", s.clone(), b));
            (s, n)
        });
        let fm_desc = face_map_bytes.map(|b| {
            let s = sha256_hex(&b);
            let n = b.len();
            descriptors.push(SourceDescriptor { kind: "face_map".into(), sha256: s.clone(), bytes: n });
            uploads.push(("face_map", s.clone(), b));
            (s, n)
        });
        let ref_desc = reference_bytes.map(|b| {
            let s = sha256_hex(&b);
            let n = b.len();
            descriptors.push(SourceDescriptor { kind: "reference".into(), sha256: s.clone(), bytes: n });
            uploads.push(("reference", s.clone(), b));
            (s, n)
        });

        let options = json!({ "kind": "verify.v2", "policySha256": pol_sha });
        let norm_opts = canonical_json(&options);
        let src_descs = canonical_json(&serde_json::to_value(&descriptors).unwrap());
        let client_pins_canon = client_pins
            .as_ref()
            .map(|p| canonical_json(&serde_json::to_value(p).unwrap()));
        let fp = compute_request_fingerprint(
            "cam.verify.v2",
            &norm_opts,
            &src_descs,
            client_pins_canon.as_deref(),
        );

        if let Some(existing) = self.store.find_owned(&principal.name, key)? {
            let res = self.reconcile_existing(
                &existing,
                "cam.verify.v2",
                &norm_opts,
                &src_descs,
                &fp,
                uploads,
                &labels,
            )?;
            return Self::map_sync_domain_failure(res);
        }

        let endpoint = self.active_endpoint("cam-verify-v2")?;
        let caps = self.transport.capabilities(&endpoint, VERIFY_V2)?;
        let authority = caps["authority"]
            .as_str()
            .filter(|a| identifier(a))
            .ok_or_else(|| ServiceError::new(503, "unavailable", "worker missing authority", true))?
            .to_string();
        let pins: VerifyV2Pins = if let Some(p) = client_pins {
            p
        } else {
            serde_json::from_value(caps["pins"].clone()).map_err(|_| {
                ServiceError::new(
                    503,
                    "profile_unavailable",
                    "CAM verify.v2 worker is not ready or has no enrolled pins",
                    true,
                )
            })?
        };
        let mut manifest_val = json!({
            "kind": "verify.v2",
            "pins": pins,
            "program": { "sha256": prog_sha, "bytes": uploads[0].2.len() },
            "context": { "sha256": ctx_sha, "bytes": uploads[1].2.len() },
            "policy": { "sha256": pol_sha, "bytes": uploads[2].2.len() }
        });
        if let Some((s, n)) = mesh_desc {
            manifest_val["mesh"] = json!({ "sha256": s, "bytes": n });
        }
        if let Some((s, n)) = fm_desc {
            manifest_val["faceMap"] = json!({ "sha256": s, "bytes": n });
        }
        if let Some((s, n)) = ref_desc {
            manifest_val["reference"] = json!({ "sha256": s, "bytes": n });
        }
        let manifest_bytes = serde_json::to_vec(&manifest_val).unwrap();
        CamManifest::parse(&manifest_bytes)
            .map_err(|e| ServiceError::new(400, e, "invalid generated verify.v2 manifest", false))?;

        let reservation = NewReservation {
            principal: principal.name.clone(),
            external_key: key.to_string(),
            operation: "cam.verify.v2".to_string(),
            normalized_options: norm_opts,
            source_descriptors: src_descs,
            request_fingerprint: fp,
            profile: "cam-verify-v2".to_string(),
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
        let res = self.dispatch_or_reconcile(&binding, uploads, &labels)?;
        Self::map_sync_domain_failure(res)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn submit_fdm_verify(
        &self,
        principal: &PrincipalPolicy,
        external_key: Option<&str>,
        gcode_bytes: Option<Vec<u8>>,
        package_bytes: Option<Vec<u8>>,
        reference_bytes: Option<Vec<u8>>,
        policy_override: Option<Value>,
        dialect: Option<&str>,
        slice_receipt_sha256: Option<&str>,
        expected_gcode_sha256: Option<&str>,
        expected_effective_settings_sha256: Option<&str>,
        client_pins: Option<VerifyFdmPins>,
        labels: Labels,
    ) -> Result<SubmitResult, ServiceError> {
        self.require_profile_access(principal, "orca-verify")?;
        let key = Self::require_key(external_key)?;
        labels.check().map_err(|e| ServiceError::new(400, e, "invalid labels", false))?;
        if gcode_bytes.is_some() == package_bytes.is_some() {
            return Err(ServiceError::new(
                400,
                "bad_request",
                "specify exactly one of gcodeBase64 or packageBase64",
                false,
            ));
        }
        if let Some(ref g) = gcode_bytes
            && (g.is_empty() || std::str::from_utf8(g).is_err())
        {
            return Err(ServiceError::new(
                400,
                "bad_request",
                "gcode must be non-empty UTF-8",
                false,
            ));
        }
        if let Some(ref p) = package_bytes
            && p.is_empty()
        {
            return Err(ServiceError::new(
                400,
                "bad_request",
                "package payload must be non-empty",
                false,
            ));
        }
        if let Some(ref r) = reference_bytes
            && (r.is_empty() || std::str::from_utf8(r).is_err())
        {
            return Err(ServiceError::new(
                400,
                "bad_request",
                "reference gcode must be non-empty UTF-8",
                false,
            ));
        }
        if let Some(p) = &client_pins
            && !p.valid()
        {
            return Err(ServiceError::new(400, "bad_request", "invalid VerifyFdmPins digest", false));
        }

        let mut policy_obj = match policy_override {
            Some(Value::Object(map)) => map,
            Some(_) => {
                return Err(ServiceError::new(
                    400,
                    "bad_policy",
                    "policy must be a JSON object",
                    false,
                ));
            }
            None => serde_json::Map::new(),
        };
        if let Some(d) = dialect {
            if !matches!(d, "marlin" | "klipper") {
                return Err(ServiceError::new(
                    400,
                    "bad_policy",
                    format!("unsupported FDM dialect `{d}` (expected `marlin` or `klipper`)"),
                    false,
                ));
            }
            policy_obj.insert("dialect".into(), json!(d));
        }
        for (field, val) in [
            ("sliceReceiptSha256", slice_receipt_sha256),
            ("expectedGcodeSha256", expected_gcode_sha256),
            ("expectedEffectiveSettingsSha256", expected_effective_settings_sha256),
        ] {
            if let Some(h) = val {
                if !digest(h) {
                    return Err(ServiceError::new(
                        400,
                        "bad_policy",
                        format!("{field} must be a 64-hex SHA-256 digest"),
                        false,
                    ));
                }
                policy_obj.insert(field.into(), json!(h));
            }
        }
        if policy_obj.contains_key("sliceReceiptSha256")
            && !policy_obj.contains_key("expectedGcodeSha256")
            && !policy_obj.contains_key("expectedEffectiveSettingsSha256")
        {
            return Err(ServiceError::new(
                400,
                "bad_policy",
                "sliceReceiptSha256 requires expectedGcodeSha256 or expectedEffectiveSettingsSha256",
                false,
            ));
        }

        let policy_val = Value::Object(policy_obj);
        let policy_bytes = canonical_json(&policy_val).into_bytes();
        if policy_bytes.len() > hiram_wire::MAX_HEADER {
            return Err(ServiceError::new(400, "bad_policy", "policy exceeds 64 KiB limit", false));
        }

        let mut sizes = vec![policy_bytes.len()];
        if let Some(g) = &gcode_bytes {
            sizes.push(g.len());
        }
        if let Some(p) = &package_bytes {
            sizes.push(p.len());
        }
        if let Some(r) = &reference_bytes {
            sizes.push(r.len());
        }
        hiram_wire::checked_aggregate_bytes(&sizes, VERIFY_FDM_MAX_INPUT)
            .map_err(|e| ServiceError::new(400, e, "verify-fdm.v1 inputs exceed 32 MiB limit", false))?;

        let pol_sha = sha256_hex(&policy_bytes);
        let mut descriptors = vec![SourceDescriptor {
            kind: "policy".into(),
            sha256: pol_sha.clone(),
            bytes: policy_bytes.len(),
        }];
        let mut uploads = vec![("policy", pol_sha.clone(), policy_bytes)];
        let gcode_desc = gcode_bytes.map(|b| {
            let s = sha256_hex(&b);
            let n = b.len();
            descriptors.push(SourceDescriptor { kind: "gcode".into(), sha256: s.clone(), bytes: n });
            uploads.push(("gcode", s.clone(), b));
            (s, n)
        });
        let pkg_desc = package_bytes.map(|b| {
            let s = sha256_hex(&b);
            let n = b.len();
            descriptors.push(SourceDescriptor { kind: "package".into(), sha256: s.clone(), bytes: n });
            uploads.push(("package", s.clone(), b));
            (s, n)
        });
        let ref_desc = reference_bytes.map(|b| {
            let s = sha256_hex(&b);
            let n = b.len();
            descriptors.push(SourceDescriptor { kind: "reference".into(), sha256: s.clone(), bytes: n });
            uploads.push(("reference", s.clone(), b));
            (s, n)
        });

        let options = json!({
            "kind": "verify-fdm.v1",
            "policySha256": pol_sha
        });
        let norm_opts = canonical_json(&options);
        let src_descs = canonical_json(&serde_json::to_value(&descriptors).unwrap());
        let client_pins_canon = client_pins
            .as_ref()
            .map(|p| canonical_json(&serde_json::to_value(p).unwrap()));
        let fp = compute_request_fingerprint(
            "fdm.verify",
            &norm_opts,
            &src_descs,
            client_pins_canon.as_deref(),
        );

        if let Some(existing) = self.store.find_owned(&principal.name, key)? {
            let res = self.reconcile_existing(
                &existing,
                "fdm.verify",
                &norm_opts,
                &src_descs,
                &fp,
                uploads,
                &labels,
            )?;
            return Self::map_sync_domain_failure(res);
        }

        let endpoint = self.active_endpoint("orca-verify")?;
        let caps = self.transport.capabilities(&endpoint, VERIFY_FDM)?;
        let authority = caps["authority"]
            .as_str()
            .filter(|a| identifier(a))
            .ok_or_else(|| ServiceError::new(503, "unavailable", "worker missing authority", true))?
            .to_string();
        let pins: VerifyFdmPins = if let Some(p) = client_pins {
            p
        } else {
            serde_json::from_value(caps["pins"].clone()).map_err(|_| {
                ServiceError::new(
                    503,
                    "profile_unavailable",
                    "Orca verify worker is not ready or has no enrolled pins",
                    true,
                )
            })?
        };
        let mut manifest_val = json!({
            "kind": "verify-fdm.v1",
            "pins": pins,
            "policy": { "sha256": pol_sha, "bytes": uploads[0].2.len() }
        });
        if let Some((s, n)) = gcode_desc {
            manifest_val["gcode"] = json!({ "sha256": s, "bytes": n });
        }
        if let Some((s, n)) = pkg_desc {
            manifest_val["package"] = json!({ "sha256": s, "bytes": n });
        }
        if let Some((s, n)) = ref_desc {
            manifest_val["reference"] = json!({ "sha256": s, "bytes": n });
        }
        let manifest_bytes = serde_json::to_vec(&manifest_val).unwrap();
        VerifyFdmManifest::parse(&manifest_bytes)
            .map_err(|e| ServiceError::new(400, e, "invalid generated verify-fdm.v1 manifest", false))?;

        let reservation = NewReservation {
            principal: principal.name.clone(),
            external_key: key.to_string(),
            operation: "fdm.verify".to_string(),
            normalized_options: norm_opts,
            source_descriptors: src_descs,
            request_fingerprint: fp,
            profile: "orca-verify".to_string(),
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
        let res = self.dispatch_or_reconcile(&binding, uploads, &labels)?;
        Self::map_sync_domain_failure(res)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn submit_fdm_verify_v2(
        &self,
        principal: &PrincipalPolicy,
        external_key: Option<&str>,
        gcode_bytes: Option<Vec<u8>>,
        package_bytes: Option<Vec<u8>>,
        bgcode_bytes: Option<Vec<u8>>,
        cad_spec: Option<Value>,
        reference_bytes: Option<Vec<u8>>,
        policy_override: Option<Value>,
        dialect: Option<&str>,
        machine_profile: Option<&str>,
        strict_flow: Option<bool>,
        treat_thermal_warnings_as_fail: Option<bool>,
        slice_receipt_sha256: Option<&str>,
        expected_gcode_sha256: Option<&str>,
        expected_effective_settings_sha256: Option<&str>,
        client_pins: Option<VerifyFdmV2Pins>,
        labels: Labels,
    ) -> Result<SubmitResult, ServiceError> {
        self.require_profile_access(principal, "orca-verify-v2")?;
        let key = Self::require_key(external_key)?;
        labels.check().map_err(|e| ServiceError::new(400, e, "invalid labels", false))?;
        let primary_count = usize::from(gcode_bytes.is_some())
            + usize::from(package_bytes.is_some())
            + usize::from(bgcode_bytes.is_some());
        if primary_count != 1 {
            return Err(ServiceError::new(
                400,
                "bad_request",
                "specify exactly one of gcodeBase64, packageBase64, or bgcodeBase64",
                false,
            ));
        }
        if let Some(ref g) = gcode_bytes
            && (g.is_empty() || std::str::from_utf8(g).is_err())
        {
            return Err(ServiceError::new(
                400,
                "bad_request",
                "gcode must be non-empty UTF-8",
                false,
            ));
        }
        if let Some(ref p) = package_bytes
            && p.is_empty()
        {
            return Err(ServiceError::new(
                400,
                "bad_request",
                "package payload must be non-empty",
                false,
            ));
        }
        if let Some(ref b) = bgcode_bytes
            && b.is_empty()
        {
            return Err(ServiceError::new(
                400,
                "bad_request",
                "bgcode payload must be non-empty",
                false,
            ));
        }
        if let Some(ref r) = reference_bytes
            && (r.is_empty() || std::str::from_utf8(r).is_err())
        {
            return Err(ServiceError::new(
                400,
                "bad_request",
                "reference gcode must be non-empty UTF-8",
                false,
            ));
        }
        if let Some(p) = &client_pins
            && !p.valid()
        {
            return Err(ServiceError::new(
                400,
                "bad_request",
                "invalid VerifyFdmV2Pins digest",
                false,
            ));
        }

        let mut policy_obj = match policy_override {
            Some(Value::Object(map)) => map,
            Some(_) => {
                return Err(ServiceError::new(
                    400,
                    "bad_policy",
                    "policy must be a JSON object",
                    false,
                ));
            }
            None => serde_json::Map::new(),
        };
        if let Some(d) = dialect {
            if !matches!(d, "marlin" | "klipper") {
                return Err(ServiceError::new(
                    400,
                    "bad_policy",
                    format!("unsupported FDM dialect `{d}` (expected `marlin` or `klipper`)"),
                    false,
                ));
            }
            policy_obj.insert("dialect".into(), json!(d));
        }
        if let Some(mp) = machine_profile {
            if !matches!(
                mp,
                "bambu_a1_mini"
                    | "bambu_p1s"
                    | "voron_24_klipper"
                    | "prusa_mk4"
                    | "elegoo_cc2_cosmos"
            ) {
                return Err(ServiceError::new(
                    400,
                    "bad_policy",
                    format!("unsupported machineProfile `{mp}`"),
                    false,
                ));
            }
            policy_obj.insert("machineProfile".into(), json!(mp));
        }
        if let Some(sf) = strict_flow {
            policy_obj.insert("strictFlow".into(), json!(sf));
        }
        if let Some(tw) = treat_thermal_warnings_as_fail {
            policy_obj.insert("treatThermalWarningsAsFail".into(), json!(tw));
        }
        for (field, val) in [
            ("sliceReceiptSha256", slice_receipt_sha256),
            ("expectedGcodeSha256", expected_gcode_sha256),
            ("expectedEffectiveSettingsSha256", expected_effective_settings_sha256),
        ] {
            if let Some(h) = val {
                if !digest(h) {
                    return Err(ServiceError::new(
                        400,
                        "bad_policy",
                        format!("{field} must be a 64-hex SHA-256 digest"),
                        false,
                    ));
                }
                policy_obj.insert(field.into(), json!(h));
            }
        }
        if policy_obj.contains_key("sliceReceiptSha256")
            && !policy_obj.contains_key("expectedGcodeSha256")
            && !policy_obj.contains_key("expectedEffectiveSettingsSha256")
        {
            return Err(ServiceError::new(
                400,
                "bad_policy",
                "sliceReceiptSha256 requires expectedGcodeSha256 or expectedEffectiveSettingsSha256",
                false,
            ));
        }

        let policy_val = Value::Object(policy_obj);
        let policy_bytes = canonical_json(&policy_val).into_bytes();
        if policy_bytes.len() > hiram_wire::MAX_HEADER {
            return Err(ServiceError::new(400, "bad_policy", "policy exceeds 64 KiB limit", false));
        }

        let cad_spec_bytes = match cad_spec {
            Some(ref cs) if cs.is_object() => Some(canonical_json(cs).into_bytes()),
            Some(_) => {
                return Err(ServiceError::new(
                    400,
                    "bad_request",
                    "cadSpec must be a JSON object",
                    false,
                ));
            }
            None => None,
        };

        let mut sizes = vec![policy_bytes.len()];
        if let Some(g) = &gcode_bytes {
            sizes.push(g.len());
        }
        if let Some(p) = &package_bytes {
            sizes.push(p.len());
        }
        if let Some(b) = &bgcode_bytes {
            sizes.push(b.len());
        }
        if let Some(cs) = &cad_spec_bytes {
            sizes.push(cs.len());
        }
        if let Some(r) = &reference_bytes {
            sizes.push(r.len());
        }
        hiram_wire::checked_aggregate_bytes(&sizes, VERIFY_FDM_MAX_INPUT)
            .map_err(|e| ServiceError::new(400, e, "verify-fdm.v2 inputs exceed 32 MiB limit", false))?;

        let pol_sha = sha256_hex(&policy_bytes);
        let mut descriptors = vec![SourceDescriptor {
            kind: "policy".into(),
            sha256: pol_sha.clone(),
            bytes: policy_bytes.len(),
        }];
        let mut uploads = vec![("policy", pol_sha.clone(), policy_bytes)];
        let gcode_desc = gcode_bytes.map(|b| {
            let s = sha256_hex(&b);
            let n = b.len();
            descriptors.push(SourceDescriptor { kind: "gcode".into(), sha256: s.clone(), bytes: n });
            uploads.push(("gcode", s.clone(), b));
            (s, n)
        });
        let pkg_desc = package_bytes.map(|b| {
            let s = sha256_hex(&b);
            let n = b.len();
            descriptors.push(SourceDescriptor { kind: "package".into(), sha256: s.clone(), bytes: n });
            uploads.push(("package", s.clone(), b));
            (s, n)
        });
        let bg_desc = bgcode_bytes.map(|b| {
            let s = sha256_hex(&b);
            let n = b.len();
            descriptors.push(SourceDescriptor { kind: "bgcode".into(), sha256: s.clone(), bytes: n });
            uploads.push(("bgcode", s.clone(), b));
            (s, n)
        });
        let cad_desc = cad_spec_bytes.map(|b| {
            let s = sha256_hex(&b);
            let n = b.len();
            descriptors.push(SourceDescriptor { kind: "cad_spec".into(), sha256: s.clone(), bytes: n });
            uploads.push(("cad_spec", s.clone(), b));
            (s, n)
        });
        let ref_desc = reference_bytes.map(|b| {
            let s = sha256_hex(&b);
            let n = b.len();
            descriptors.push(SourceDescriptor { kind: "reference".into(), sha256: s.clone(), bytes: n });
            uploads.push(("reference", s.clone(), b));
            (s, n)
        });

        let options = json!({
            "kind": "verify-fdm.v2",
            "policySha256": pol_sha
        });
        let norm_opts = canonical_json(&options);
        let src_descs = canonical_json(&serde_json::to_value(&descriptors).unwrap());
        let client_pins_canon = client_pins
            .as_ref()
            .map(|p| canonical_json(&serde_json::to_value(p).unwrap()));
        let fp = compute_request_fingerprint(
            "fdm.verify.v2",
            &norm_opts,
            &src_descs,
            client_pins_canon.as_deref(),
        );

        if let Some(existing) = self.store.find_owned(&principal.name, key)? {
            let res = self.reconcile_existing(
                &existing,
                "fdm.verify.v2",
                &norm_opts,
                &src_descs,
                &fp,
                uploads,
                &labels,
            )?;
            return Self::map_sync_domain_failure(res);
        }

        let endpoint = self.active_endpoint("orca-verify-v2")?;
        let caps = self.transport.capabilities(&endpoint, VERIFY_FDM_V2)?;
        let authority = caps["authority"]
            .as_str()
            .filter(|a| identifier(a))
            .ok_or_else(|| ServiceError::new(503, "unavailable", "worker missing authority", true))?
            .to_string();
        let pins: VerifyFdmV2Pins = if let Some(p) = client_pins {
            p
        } else {
            serde_json::from_value(caps["pins"].clone()).map_err(|_| {
                ServiceError::new(
                    503,
                    "profile_unavailable",
                    "Orca verify-v2 worker is not ready or has no enrolled pins",
                    true,
                )
            })?
        };
        let mut manifest_val = json!({
            "kind": "verify-fdm.v2",
            "pins": pins,
            "policy": { "sha256": pol_sha, "bytes": uploads[0].2.len() }
        });
        if let Some((s, n)) = gcode_desc {
            manifest_val["gcode"] = json!({ "sha256": s, "bytes": n });
        }
        if let Some((s, n)) = pkg_desc {
            manifest_val["package"] = json!({ "sha256": s, "bytes": n });
        }
        if let Some((s, n)) = bg_desc {
            manifest_val["bgcode"] = json!({ "sha256": s, "bytes": n });
        }
        if let Some((s, n)) = cad_desc {
            manifest_val["cadSpec"] = json!({ "sha256": s, "bytes": n });
        }
        if let Some((s, n)) = ref_desc {
            manifest_val["reference"] = json!({ "sha256": s, "bytes": n });
        }
        let manifest_bytes = serde_json::to_vec(&manifest_val).unwrap();
        VerifyFdmV2Manifest::parse(&manifest_bytes).map_err(|e| {
            ServiceError::new(400, e, "invalid generated verify-fdm.v2 manifest", false)
        })?;

        let reservation = NewReservation {
            principal: principal.name.clone(),
            external_key: key.to_string(),
            operation: "fdm.verify.v2".to_string(),
            normalized_options: norm_opts,
            source_descriptors: src_descs,
            request_fingerprint: fp,
            profile: "orca-verify-v2".to_string(),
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
        let res = self.dispatch_or_reconcile(&binding, uploads, &labels)?;
        Self::map_sync_domain_failure(res)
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
            "stl" => "model/stl",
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
        match (target.profile.as_str(), role) {
            (_, "metrics") => {
                let bounds = val["boundsMm"].as_array().ok_or_else(invalid_output)?;
                if !matches_input("step", "stepSha256")
                    || val["units"] != "mm"
                    || bounds.len() != 6
                    || !bounds.iter().all(Value::is_number)
                {
                    return Err(invalid_output());
                }
            }
            ("cam-v2", "report") => {
                if val["schemaVersion"] != 2
                    || val["kind"] != "analyze.v2"
                    || !matches_input("step", "stepSha256")
                    || val["units"] != "mm"
                {
                    return Err(invalid_output());
                }
            }
            ("cam-verify", "findings" | "coverage") => {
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
            ("cam-verify-v2", "findings" | "coverage" | "report") => {
                if val["schemaVersion"] != 2
                    || val["kind"] != format!("verify.{role}.v2")
                    || val["pins"] != target.parsed_pins()
                    || !matches_input("program", "programSha256")
                    || !matches_input("context", "contextSha256")
                {
                    return Err(invalid_output());
                }
                if matches!(role, "findings" | "report")
                    && (!matches!(
                        val["verdict"].as_str().ok_or_else(invalid_output)?,
                        "pass" | "fail" | "unknown"
                    ) || val["authorizesProduction"] != json!(false))
                {
                    return Err(invalid_output());
                }
            }
            ("orca-verify", "findings") => {
                if val["schemaVersion"] != 1
                    || val["kind"] != "verify-fdm.findings.v1"
                    || val["pins"] != target.parsed_pins()
                    || !matches_input("policy", "policySha256")
                    || !matches!(
                        val["verdict"].as_str().ok_or_else(invalid_output)?,
                        "pass" | "fail" | "unknown"
                    )
                    || val["authorizesProduction"] != json!(false)
                {
                    return Err(invalid_output());
                }
                let expected_input_kind = if input("gcode").is_some() { "gcode" } else { "package" };
                if val["inputKind"] != expected_input_kind
                    || !matches_input(expected_input_kind, "inputSha256")
                {
                    return Err(invalid_output());
                }
            }
            ("orca-verify", "report") => {
                if val["v"] != 1
                    || val["kind"] != "verify-fdm.v1"
                    || val["pins"] != target.parsed_pins()
                    || !matches_input("policy", "policySha256")
                    || !matches!(
                        val["verdict"].as_str().ok_or_else(invalid_output)?,
                        "pass" | "fail" | "unknown"
                    )
                    || val["authorizesProduction"] != json!(false)
                {
                    return Err(invalid_output());
                }
            }
            ("orca-verify-v2", "findings") => {
                if val["schemaVersion"] != 2
                    || val["kind"] != "verify-fdm.findings.v2"
                    || val["pins"] != target.parsed_pins()
                    || !matches_input("policy", "policySha256")
                    || !matches!(
                        val["verdict"].as_str().ok_or_else(invalid_output)?,
                        "pass" | "fail" | "unknown"
                    )
                    || val["authorizesProduction"] != json!(false)
                    || val["measuredTemperatureKnown"] != json!(false)
                {
                    return Err(invalid_output());
                }
                let expected_input_kind = if input("gcode").is_some() {
                    "gcode"
                } else if input("package").is_some() {
                    "package"
                } else {
                    "bgcode"
                };
                if val["inputKind"] != expected_input_kind
                    || !matches_input(expected_input_kind, "inputSha256")
                {
                    return Err(invalid_output());
                }
            }
            ("orca-verify-v2", "canonical") => {
                if val["schemaVersion"] != 2
                    || val["kind"] != "verify-fdm.canonical.v2"
                    || !matches!(
                        val["verdict"].as_str().ok_or_else(invalid_output)?,
                        "pass" | "fail" | "unknown"
                    )
                    || val["authorizesProduction"] != json!(false)
                    || val["measuredTemperatureKnown"] != json!(false)
                {
                    return Err(invalid_output());
                }
            }
            ("orca-verify-v2", "telemetry") => {
                if val["schemaVersion"] != 2 || val["kind"] != "verify-fdm.telemetry.v2" {
                    return Err(invalid_output());
                }
            }
            _ => return Err(invalid_output()),
        }
        Ok((desc.clone(), val))
    }

    // V2 carries solid metrics in the authenticated report. Keep the public
    // projection stable and point its digest at the actual receipt role.
    fn step_metrics(
        &self, target: &Binding, receipt_sha: &str, artifacts: &[Artifact],
    ) -> Result<(Artifact, Value), ServiceError> {
        if target.profile != "cam-v2" {
            return self.fetch_verified_role_json(target, receipt_sha, artifacts, "metrics");
        }
        let (desc, report) = self.fetch_verified_role_json(target, receipt_sha, artifacts, "report")?;
        let summary = &report["summary"];
        let bounds = summary["boundsMm"].as_array().ok_or_else(invalid_output)?;
        if bounds.len() != 6 || !bounds.iter().all(Value::is_number)
            || report["massProperties"]["solidClosed"] != true
            || report["massProperties"]["openShellCount"] != 0
            || !report["sourceUnit"].is_string()
            || !summary["volumeMm3"].as_f64().is_some_and(|n| n > 0.0)
            || !summary["areaMm2"].as_f64().is_some_and(|n| n > 0.0)
            || ![&summary["occurrenceCount"], &summary["faceCount"], &report["stl"]["triangles"]]
                .iter().all(|n| n.as_u64().is_some_and(|n| n > 0))
        {
            return Err(invalid_output());
        }
        Ok((desc, json!({
            "sourceUnit": report["sourceUnit"], "units": "mm", "stepSha256": report["stepSha256"],
            "volumeMm3": summary["volumeMm3"], "areaMm2": summary["areaMm2"],
            "boundsMm": bounds, "solidOccurrences": summary["occurrenceCount"],
            "faces": summary["faceCount"], "triangles": report["stl"]["triangles"]
        })))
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
                    self.step_metrics(target, receipt_sha, artifacts)?;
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
                    self.step_metrics(target, receipt_sha, artifacts)?;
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
            "file.mass" | "file.center_of_mass" => {
                let (desc, report) =
                    self.fetch_verified_role_json(target, receipt_sha, artifacts, "report")?;
                let mp = report.get("massProperties").ok_or_else(invalid_output)?;
                let solid_closed = mp["solidClosed"].as_bool().ok_or_else(invalid_output)?;
                let open_shell_count = mp["openShellCount"].as_u64().ok_or_else(invalid_output)?;
                if !solid_closed || open_shell_count > 0 {
                    return Err(ServiceError::new(
                        422,
                        "invalid_geometry",
                        "mass and center-of-mass require a closed solid without open shells",
                        false,
                    ));
                }
                let total_mass_g = mp["massGrams"]
                    .as_f64()
                    .or_else(|| mp["totalMassG"].as_f64())
                    .ok_or_else(invalid_output)?;
                let total_volume_mm3 = mp["volumeMm3"]
                    .as_f64()
                    .or_else(|| mp["totalVolumeMm3"].as_f64())
                    .ok_or_else(invalid_output)?;
                let parse_vec3 = |v: &Value| -> Result<[f64; 3], ServiceError> {
                    let arr = v.as_array().ok_or_else(invalid_output)?;
                    if arr.len() != 3 {
                        return Err(invalid_output());
                    }
                    Ok([
                        arr[0].as_f64().ok_or_else(invalid_output)?,
                        arr[1].as_f64().ok_or_else(invalid_output)?,
                        arr[2].as_f64().ok_or_else(invalid_output)?,
                    ])
                };
                let geometric_centroid_mm = parse_vec3(&mp["geometricCentroidMm"])?;
                let center_of_mass_mm = parse_vec3(&mp["centerOfMassMm"])?;
                let density_source = mp["densitySource"]
                    .as_str()
                    .ok_or_else(invalid_output)?
                    .to_string();
                let weighting_mode = mp["weightingMode"]
                    .as_str()
                    .ok_or_else(invalid_output)?
                    .to_string();
                let coincident_policy = mp["coincidentPolicy"]
                    .as_str()
                    .unwrap_or("occurrence_sum")
                    .to_string();
                let source_unit = report["sourceUnit"]
                    .as_str()
                    .ok_or_else(invalid_output)?
                    .to_string();
                let step_sha256 = report["stepSha256"]
                    .as_str()
                    .ok_or_else(invalid_output)?
                    .to_string();
                let occurrences: Vec<OccurrenceMassDto> =
                    serde_json::from_value(mp["occurrences"].clone())
                        .map_err(|_| invalid_output())?;
                if binding.operation == "file.mass" {
                    let proj = MassProjection {
                        kind: "mass".into(),
                        total_mass_g,
                        total_volume_mm3,
                        units_mass: "g".into(),
                        units_length: "mm".into(),
                        source_unit,
                        step_sha256,
                        geometric_centroid_mm,
                        center_of_mass_mm,
                        density_source,
                        weighting_mode,
                        coincident_policy,
                        solid_closed,
                        open_shell_count,
                        occurrences,
                        report_role_sha256: desc.sha256,
                        receipt_sha256: receipt_sha.to_string(),
                        fidelity_class: "brep_integration".into(),
                    };
                    serde_json::to_value(proj).map_err(|_| invalid_output())
                } else {
                    let proj = CenterOfMassProjection {
                        kind: "center_of_mass".into(),
                        center_of_mass_mm,
                        geometric_centroid_mm,
                        total_mass_g,
                        total_volume_mm3,
                        units_mass: "g".into(),
                        units_length: "mm".into(),
                        source_unit,
                        step_sha256,
                        frame: "model_mm".into(),
                        density_source,
                        weighting_mode,
                        coincident_policy,
                        solid_closed,
                        open_shell_count,
                        occurrences,
                        report_role_sha256: desc.sha256,
                        receipt_sha256: receipt_sha.to_string(),
                        fidelity_class: "brep_integration".into(),
                    };
                    serde_json::to_value(proj).map_err(|_| invalid_output())
                }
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
                let opts = binding.parsed_options();
                let target_format = opts["targetFormat"].as_str().unwrap_or("glb");
                if target_format == "stl" {
                    let stl = artifacts
                        .iter()
                        .find(|a| a.role == "stl")
                        .ok_or_else(invalid_output)?;
                    let (_, report) =
                        self.fetch_verified_role_json(target, receipt_sha, artifacts, "report")?;
                    let eps_chord_mm = report["stlChordMm"]
                        .as_f64()
                        .or_else(|| opts["stlChordMm"].as_f64())
                        .unwrap_or(0.005);
                    if report["stlSha256"].as_str().is_some_and(|s| s != stl.sha256) {
                        return Err(invalid_output());
                    }
                    let proj = ConvertProjection {
                        kind: "convert".into(),
                        source_format: "step".into(),
                        target_format: "stl".into(),
                        source_sha256: step_sha,
                        glb_sha256: glb.sha256.clone(),
                        glb_bytes: glb.bytes,
                        face_map_sha256: face_map.sha256.clone(),
                        face_map_bytes: face_map.bytes,
                        stl_sha256: Some(stl.sha256.clone()),
                        stl_bytes: Some(stl.bytes),
                        eps_chord_mm: Some(eps_chord_mm),
                        policy: Some("certified-mesh-v1".into()),
                        receipt_sha256: receipt_sha.to_string(),
                        units: "mm".into(),
                        coordinate_convention: "[x, y, z] right-handed mm".into(),
                        writer: "Hiram CAM".into(),
                        fidelity_class: "certified_mesh".into(),
                        known_losses: catalog::STEP_TO_STL_LOSSES
                            .iter()
                            .map(|s| (*s).to_string())
                            .collect(),
                        reused_from_key: binding.reused_from_key.clone(),
                    };
                    serde_json::to_value(proj).map_err(|_| invalid_output())
                } else {
                    let proj = ConvertProjection {
                        kind: "convert".into(),
                        source_format: "step".into(),
                        target_format: "glb".into(),
                        source_sha256: step_sha,
                        glb_sha256: glb.sha256.clone(),
                        glb_bytes: glb.bytes,
                        face_map_sha256: face_map.sha256.clone(),
                        face_map_bytes: face_map.bytes,
                        stl_sha256: None,
                        stl_bytes: None,
                        eps_chord_mm: None,
                        policy: None,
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
            }
            "file.analyze" => {
                let (desc, metrics) =
                    self.step_metrics(target, receipt_sha, artifacts)?;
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
            "cam.verify.v2" => {
                let (f_desc, findings) =
                    self.fetch_verified_role_json(target, receipt_sha, artifacts, "findings")?;
                let (c_desc, coverage) =
                    self.fetch_verified_role_json(target, receipt_sha, artifacts, "coverage")?;
                let (r_desc, report) =
                    self.fetch_verified_role_json(target, receipt_sha, artifacts, "report")?;
                let m_desc = artifacts
                    .iter()
                    .find(|a| a.role == "motion")
                    .ok_or_else(invalid_output)?;
                let proj = CamVerifyV2Projection {
                    kind: "cam_verify_v2".into(),
                    verdict: findings["verdict"]
                        .as_str()
                        .ok_or_else(invalid_output)?
                        .to_string(),
                    dialect: report["dialect"]
                        .as_str()
                        .ok_or_else(invalid_output)?
                        .to_string(),
                    ir_version: report["irVersion"].as_u64().ok_or_else(invalid_output)? as u32,
                    model_checked: report["modelChecked"].as_bool().unwrap_or(false),
                    dexel_checked: report["dexelChecked"].as_bool().unwrap_or(false),
                    eps_chord_mm: coverage["epsChordMm"]
                        .as_f64()
                        .or_else(|| report["epsChordMm"].as_f64()),
                    findings_role_sha256: f_desc.sha256,
                    coverage_role_sha256: c_desc.sha256,
                    motion_role_sha256: m_desc.sha256.clone(),
                    report_role_sha256: r_desc.sha256,
                    receipt_sha256: receipt_sha.to_string(),
                    required_checks: coverage["requiredChecks"].clone(),
                    evaluated_checks: coverage["evaluatedChecks"].clone(),
                    unavailable_checks: coverage["unavailableChecks"].clone(),
                    material_witness: findings
                        .get("materialWitness")
                        .filter(|v| !v.is_null())
                        .cloned(),
                    authorizes_production: false,
                };
                serde_json::to_value(proj).map_err(|_| invalid_output())
            }
            "fdm.verify" => {
                let (f_desc, findings) =
                    self.fetch_verified_role_json(target, receipt_sha, artifacts, "findings")?;
                let (r_desc, report) =
                    self.fetch_verified_role_json(target, receipt_sha, artifacts, "report")?;
                let summary = report.get("summary").ok_or_else(invalid_output)?;
                let findings_count = findings["findings"]
                    .as_array()
                    .map(Vec::len)
                    .ok_or_else(invalid_output)?;
                let proj = FdmVerifyProjection {
                    kind: "fdm_verify".into(),
                    verdict: findings["verdict"]
                        .as_str()
                        .ok_or_else(invalid_output)?
                        .to_string(),
                    dialect: findings["dialect"]
                        .as_str()
                        .ok_or_else(invalid_output)?
                        .to_string(),
                    input_kind: findings["inputKind"]
                        .as_str()
                        .ok_or_else(invalid_output)?
                        .to_string(),
                    input_sha256: findings["inputSha256"]
                        .as_str()
                        .ok_or_else(invalid_output)?
                        .to_string(),
                    gcode_sha256: findings["gcodeSha256"]
                        .as_str()
                        .ok_or_else(invalid_output)?
                        .to_string(),
                    checks: findings["checks"].clone(),
                    findings_count,
                    peak_volumetric_flow_mm3_s: summary["peakVolumetricFlowMm3S"]
                        .as_f64()
                        .unwrap_or(0.0),
                    measured_temperature_known: false,
                    physical_deposition_known: false,
                    authorizes_production: false,
                    findings_role_sha256: f_desc.sha256,
                    report_role_sha256: r_desc.sha256,
                    receipt_sha256: receipt_sha.to_string(),
                };
                serde_json::to_value(proj).map_err(|_| invalid_output())
            }
            "fdm.verify.v2" => {
                let (f_desc, findings) =
                    self.fetch_verified_role_json(target, receipt_sha, artifacts, "findings")?;
                let (c_desc, canonical) =
                    self.fetch_verified_role_json(target, receipt_sha, artifacts, "canonical")?;
                let (t_desc, telemetry) =
                    self.fetch_verified_role_json(target, receipt_sha, artifacts, "telemetry")?;
                let content_sha = findings["verificationContentSha256"]
                    .as_str()
                    .ok_or_else(invalid_output)?;
                if content_sha != c_desc.sha256
                    || telemetry["verificationContentSha256"].as_str() != Some(content_sha)
                    || findings["verdict"] != canonical["verdict"]
                {
                    return Err(invalid_output());
                }
                let witnesses_count = canonical["witnesses"]
                    .as_array()
                    .map(Vec::len)
                    .ok_or_else(invalid_output)?;
                let warnings_count = canonical
                    .get("warnings")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                let proj = FdmVerifyV2Projection {
                    kind: "fdm_verify_v2".into(),
                    verdict: canonical["verdict"]
                        .as_str()
                        .ok_or_else(invalid_output)?
                        .to_string(),
                    dialect: canonical["dialect"]
                        .as_str()
                        .ok_or_else(invalid_output)?
                        .to_string(),
                    kernel_abi: canonical["kernelAbi"]
                        .as_str()
                        .ok_or_else(invalid_output)?
                        .to_string(),
                    input_kind: findings["inputKind"]
                        .as_str()
                        .ok_or_else(invalid_output)?
                        .to_string(),
                    input_sha256: findings["inputSha256"]
                        .as_str()
                        .ok_or_else(invalid_output)?
                        .to_string(),
                    gcode_sha256: canonical["gcodeSha256"]
                        .as_str()
                        .ok_or_else(invalid_output)?
                        .to_string(),
                    verification_content_sha256: content_sha.to_string(),
                    checks: canonical["checks"].clone(),
                    witnesses_count,
                    warnings_count,
                    kinematics_summary: canonical
                        .get("kinematicsSummary")
                        .filter(|v| !v.is_null())
                        .cloned(),
                    thermal_summary: canonical
                        .get("thermalSummary")
                        .filter(|v| !v.is_null())
                        .cloned(),
                    stability_summary: canonical
                        .get("stabilitySummary")
                        .filter(|v| !v.is_null())
                        .cloned(),
                    exclusion_zone_violations: canonical["exclusionZoneViolations"]
                        .as_u64()
                        .unwrap_or(0) as u32,
                    measured_temperature_known: false,
                    physical_deposition_known: false,
                    authorizes_production: false,
                    findings_role_sha256: f_desc.sha256,
                    canonical_role_sha256: c_desc.sha256,
                    telemetry_role_sha256: t_desc.sha256,
                    receipt_sha256: receipt_sha.to_string(),
                };
                serde_json::to_value(proj).map_err(|_| invalid_output())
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
