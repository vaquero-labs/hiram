// SPDX-License-Identifier: AGPL-3.0-only
// Generated deterministically by hiram-gateway::codegen from hiram-wire::CATALOG.
// API version: 0.0.3-beta
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const API_VERSION: &str = "0.0.3-beta";
pub const OPENAPI_31_SHA256: &str = "4d3bb43d047b8d85594a026088ecc2bb6851eade46d66f24f6a897a6cd4bfe6c";
pub const OPENAPI_32_SHA256: &str = "bfd9a28e9c22a2f62d7b172c238a487980a78a3ae46a0ec5550950e905a2ad7e";
pub const CATALOG_SHA256: &str = "9173d6b372b5726c742ab9c2364fa9ab3932509141d6df23738571116dd9fe00";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CatalogOp {
    pub id: &'static str,
    pub method: &'static str,
    pub path: &'static str,
    pub sse_only: bool,
}

pub const CATALOG_OPERATIONS: &[CatalogOp] = &[
    CatalogOp { id: "capabilities.get", method: "GET", path: "/v1/capabilities", sse_only: false },
    CatalogOp { id: "file.analyze", method: "POST", path: "/v1/file/analyze", sse_only: false },
    CatalogOp { id: "file.volume", method: "POST", path: "/v1/file/volume", sse_only: false },
    CatalogOp { id: "file.surface_area", method: "POST", path: "/v1/file/surface-area", sse_only: false },
    CatalogOp { id: "file.mass", method: "POST", path: "/v1/file/mass", sse_only: false },
    CatalogOp { id: "file.center_of_mass", method: "POST", path: "/v1/file/center-of-mass", sse_only: false },
    CatalogOp { id: "file.convert", method: "POST", path: "/v1/file/convert", sse_only: false },
    CatalogOp { id: "cam.verify", method: "POST", path: "/v1/cam/verify", sse_only: false },
    CatalogOp { id: "cam.verify.v2", method: "POST", path: "/v2/cam/verify", sse_only: false },
    CatalogOp { id: "fdm.slice", method: "POST", path: "/v1/fdm/slice", sse_only: false },
    CatalogOp { id: "fdm.verify", method: "POST", path: "/v1/fdm/verify", sse_only: false },
    CatalogOp { id: "fdm.verify.v2", method: "POST", path: "/v2/fdm/verify", sse_only: false },
    CatalogOp { id: "operations.lookup", method: "GET", path: "/v1/async/operations/{key}", sse_only: false },
    CatalogOp { id: "operations.cancel", method: "POST", path: "/v1/async/operations/{key}/cancel", sse_only: false },
    CatalogOp { id: "operations.receipt", method: "GET", path: "/v1/async/operations/{key}/receipt", sse_only: false },
    CatalogOp { id: "operations.artifact", method: "GET", path: "/v1/async/operations/{key}/artifacts/{role}", sse_only: false },
    CatalogOp { id: "operations.ack", method: "POST", path: "/v1/async/operations/{key}/ack", sse_only: false },
    CatalogOp { id: "operations.events", method: "GET", path: "/v1/async/operations/{key}/events", sse_only: true },
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceDescriptor {
    pub kind: String,
    pub sha256: String,
    pub bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactDescriptor {
    pub role: String,
    pub sha256: String,
    pub bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OperationLinks {
    pub self_href: String,
    pub receipt_href: String,
    pub cancel_href: String,
    pub ack_href: String,
    pub events_href: String,
    pub artifact_hrefs: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AsyncOperationResponse {
    pub key: String,
    pub operation: String,
    pub profile: String,
    pub authority: String,
    pub worker_key: String,
    #[serde(default)]
    pub job_id: Option<String>,
    pub manifest_sha256: String,
    pub status: String,
    #[serde(default)]
    pub worker_state: Option<String>,
    pub revision: u64,
    pub execution: u32,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub availability: Option<String>,
    #[serde(default)]
    pub receipt_sha256: Option<String>,
    pub pins: Value,
    pub options: Value,
    pub inputs: Vec<SourceDescriptor>,
    #[serde(default)]
    pub artifacts: Vec<ArtifactDescriptor>,
    #[serde(default)]
    pub projection: Option<Value>,
    pub links: OperationLinks,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilitiesResponse {
    pub api_version: String,
    pub principal: String,
    pub open_api_31_url: String,
    pub open_api_32_url: String,
    pub profiles: BTreeMap<String, Value>,
    pub operations: Vec<Value>,
    pub unavailable_operations: Vec<Value>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiErrorDetail {
    pub code: String,
    pub message: String,
    pub retryable: bool,
    pub status: u16,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationEvent {
    pub id: String,
    pub event: String,
    pub data: String,
}
