//! Unified Hiram HTTP/REST API DTOs shared across gateway, CLI, MCP, and generated SDKs.
use crate::contracts::{AnalysisPins, SlicePins, VerifyPins};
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
    pub pins: Option<AnalysisPins>,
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
