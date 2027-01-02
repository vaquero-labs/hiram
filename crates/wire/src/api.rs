//! Unified Hiram HTTP/REST API DTOs shared across gateway, CLI, MCP, and generated SDKs.
use crate::contracts::{
    AnalysisPins, AnalysisV2Pins, DensitySpecDto, SlicePins, VerifyFdmPins, VerifyFdmV2Pins,
    VerifyPins, VerifyV2Pins,
};
use crate::envelope::{Artifact, Metadata};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SourceDescriptor {
    pub kind: String,
    pub sha256: String,
    pub bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FormatPair {
    pub source: String,
    pub target: String,
    pub fidelity_class: String,
    pub units: String,
    pub coordinate_convention: String,
    pub known_losses: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProfileCapability {
    pub profile: String,
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked: Option<String>,
    pub job_kinds: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pins: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<Value>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AdvertisedOperation {
    pub id: String,
    pub method: String,
    pub path: String,
    pub group: String,
    pub profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_kind: Option<String>,
    pub ready: bool,
    pub requires_idempotency_key: bool,
    pub input_formats: Vec<String>,
    pub output_formats: Vec<String>,
    pub required_roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub units: Option<String>,
    pub max_input_bytes: usize,
    pub max_output_bytes: usize,
    pub fidelity_class: String,
    pub format_pairs: Vec<FormatPair>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UnavailableOperation {
    pub id: String,
    pub method: String,
    pub path: String,
    pub available: bool,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CapabilitiesResponse {
    pub api_version: String,
    pub principal: String,
    pub open_api_31_url: String,
    pub open_api_32_url: String,
    pub profiles: BTreeMap<String, ProfileCapability>,
    pub operations: Vec<AdvertisedOperation>,
    pub unavailable_operations: Vec<UnavailableOperation>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FileAnalyzeRequest {
    pub step_base64: String,
    #[serde(default = "default_step_format")]
    pub source_format: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pins: Option<AnalysisPins>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Metadata::is_empty")]
    pub metadata: Metadata,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FileMeasureRequest {
    pub step_base64: String,
    #[serde(default = "default_step_format")]
    pub source_format: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_unit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pins: Option<AnalysisPins>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Metadata::is_empty")]
    pub metadata: Metadata,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FileMassRequest {
    pub step_base64: String,
    #[serde(default = "default_step_format")]
    pub source_format: String,
    pub density_spec: DensitySpecDto,
    #[serde(default = "default_coincident_policy")]
    pub coincident_policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pins: Option<AnalysisV2Pins>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Metadata::is_empty")]
    pub metadata: Metadata,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FileCenterOfMassRequest {
    pub step_base64: String,
    #[serde(default = "default_step_format")]
    pub source_format: String,
    pub density_spec: DensitySpecDto,
    #[serde(default = "default_coincident_policy")]
    pub coincident_policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pins: Option<AnalysisV2Pins>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Metadata::is_empty")]
    pub metadata: Metadata,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FileConvertRequest {
    #[serde(default = "default_step_format")]
    pub source_format: String,
    pub target_format: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_analysis_key: Option<String>,
    #[serde(default = "default_preview_policy")]
    pub policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stl_chord_mm: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pins: Option<AnalysisPins>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pins_v2: Option<AnalysisV2Pins>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Metadata::is_empty")]
    pub metadata: Metadata,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CamVerifyRequest {
    pub program_base64: String,
    pub context_base64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pins: Option<VerifyPins>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Metadata::is_empty")]
    pub metadata: Metadata,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CamVerifyV2Request {
    pub program_base64: String,
    pub context_base64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_dialect: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_policy: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub face_map_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_reference: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dexel_pitch_mm: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pins: Option<VerifyV2Pins>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Metadata::is_empty")]
    pub metadata: Metadata,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FdmSliceRequest {
    pub project_base64: String,
    #[serde(default = "default_plate")]
    pub plate: u8,
    pub plan_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pins: Option<SlicePins>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Metadata::is_empty")]
    pub metadata: Metadata,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FdmVerifyRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gcode_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dialect: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slice_receipt_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_gcode_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_effective_settings_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pins: Option<VerifyFdmPins>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Metadata::is_empty")]
    pub metadata: Metadata,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FdmVerifyV2Request {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gcode_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bgcode_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cad_spec: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dialect: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strict_flow: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub treat_thermal_warnings_as_fail: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slice_receipt_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_gcode_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_effective_settings_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pins: Option<VerifyFdmV2Pins>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Metadata::is_empty")]
    pub metadata: Metadata,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AckOperationRequest {
    pub receipt_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct OperationLinks {
    pub self_href: String,
    pub receipt_href: String,
    pub cancel_href: String,
    pub ack_href: String,
    pub events_href: String,
    pub artifact_hrefs: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VolumeProjection {
    pub kind: String,
    pub volume_mm3: f64,
    pub units: String,
    pub source_unit: String,
    pub step_sha256: String,
    pub metrics_role_sha256: String,
    pub receipt_sha256: String,
    pub bounds_mm: Vec<f64>,
    pub solid_occurrences: u64,
    pub faces: u64,
    pub triangles: u64,
    pub fidelity_class: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SurfaceAreaProjection {
    pub kind: String,
    pub area_mm2: f64,
    pub units: String,
    pub source_unit: String,
    pub step_sha256: String,
    pub metrics_role_sha256: String,
    pub receipt_sha256: String,
    pub bounds_mm: Vec<f64>,
    pub solid_occurrences: u64,
    pub faces: u64,
    pub triangles: u64,
    pub fidelity_class: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct OccurrenceMassDto {
    pub occurrence_id: u32,
    pub volume_mm3: f64,
    pub density_g_per_mm3: f64,
    pub mass_g: f64,
    pub center_of_mass_mm: [f64; 3],
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MassProjection {
    pub kind: String,
    pub total_mass_g: f64,
    pub total_volume_mm3: f64,
    pub units_mass: String,
    pub units_length: String,
    pub source_unit: String,
    pub step_sha256: String,
    pub geometric_centroid_mm: [f64; 3],
    pub center_of_mass_mm: [f64; 3],
    pub density_source: String,
    pub weighting_mode: String,
    pub coincident_policy: String,
    pub solid_closed: bool,
    pub open_shell_count: u64,
    pub occurrences: Vec<OccurrenceMassDto>,
    pub report_role_sha256: String,
    pub receipt_sha256: String,
    pub fidelity_class: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CenterOfMassProjection {
    pub kind: String,
    pub center_of_mass_mm: [f64; 3],
    pub geometric_centroid_mm: [f64; 3],
    pub total_mass_g: f64,
    pub total_volume_mm3: f64,
    pub units_mass: String,
    pub units_length: String,
    pub source_unit: String,
    pub step_sha256: String,
    pub frame: String,
    pub density_source: String,
    pub weighting_mode: String,
    pub coincident_policy: String,
    pub solid_closed: bool,
    pub open_shell_count: u64,
    pub occurrences: Vec<OccurrenceMassDto>,
    pub report_role_sha256: String,
    pub receipt_sha256: String,
    pub fidelity_class: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FdmVerifyProjection {
    pub kind: String,
    pub verdict: String,
    pub dialect: String,
    pub input_kind: String,
    pub input_sha256: String,
    pub gcode_sha256: String,
    pub checks: Value,
    pub findings_count: usize,
    pub peak_volumetric_flow_mm3_s: f64,
    pub measured_temperature_known: bool,
    pub physical_deposition_known: bool,
    pub authorizes_production: bool,
    pub findings_role_sha256: String,
    pub report_role_sha256: String,
    pub receipt_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FdmVerifyV2Projection {
    pub kind: String,
    pub verdict: String,
    pub dialect: String,
    pub kernel_abi: String,
    pub input_kind: String,
    pub input_sha256: String,
    pub gcode_sha256: String,
    pub verification_content_sha256: String,
    pub checks: Value,
    pub witnesses_count: usize,
    pub warnings_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kinematics_summary: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thermal_summary: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stability_summary: Option<Value>,
    pub exclusion_zone_violations: u32,
    pub measured_temperature_known: bool,
    pub physical_deposition_known: bool,
    pub authorizes_production: bool,
    pub findings_role_sha256: String,
    pub canonical_role_sha256: String,
    pub telemetry_role_sha256: String,
    pub receipt_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CamVerifyV2Projection {
    pub kind: String,
    pub verdict: String,
    pub dialect: String,
    pub ir_version: u32,
    pub model_checked: bool,
    pub dexel_checked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eps_chord_mm: Option<f64>,
    pub findings_role_sha256: String,
    pub coverage_role_sha256: String,
    pub motion_role_sha256: String,
    pub report_role_sha256: String,
    pub receipt_sha256: String,
    pub required_checks: Value,
    pub evaluated_checks: Value,
    pub unavailable_checks: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub material_witness: Option<Value>,
    pub authorizes_production: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ConvertProjection {
    pub kind: String,
    pub source_format: String,
    pub target_format: String,
    pub source_sha256: String,
    pub glb_sha256: String,
    pub glb_bytes: usize,
    pub face_map_sha256: String,
    pub face_map_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stl_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stl_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eps_chord_mm: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    pub receipt_sha256: String,
    pub units: String,
    pub coordinate_convention: String,
    pub writer: String,
    pub fidelity_class: String,
    pub known_losses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reused_from_key: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AsyncOperationResponse {
    pub key: String,
    pub operation: String,
    pub profile: String,
    pub authority: String,
    pub worker_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    pub manifest_sha256: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_state: Option<String>,
    pub revision: u64,
    pub execution: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub availability: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_sha256: Option<String>,
    pub pins: Value,
    pub options: Value,
    pub inputs: Vec<SourceDescriptor>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<Artifact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projection: Option<Value>,
    pub links: OperationLinks,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ApiErrorDetail {
    pub code: String,
    pub message: String,
    pub retryable: bool,
    pub status: u16,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ApiErrorResponse {
    pub error: ApiErrorDetail,
}

/// OpenAPI 3.2 Server-Sent Event item envelope (`text/event-stream`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationEvent {
    pub id: String,
    pub event: String,
    pub data: String,
}

fn default_step_format() -> String {
    "step".to_string()
}

fn default_preview_policy() -> String {
    "preview-v1".to_string()
}

fn default_plate() -> u8 {
    1
}

fn default_coincident_policy() -> String {
    "occurrence_sum".to_string()
}
