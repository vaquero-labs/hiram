//! Deterministic offline OpenAPI 3.1.0, OpenAPI 3.2.0, and JSON Schema 2020-12 emitter
//! driven solely from `hiram_wire::CATALOG`.
use hiram_wire::{CATALOG, OperationSpec, sha256_hex};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

pub const API_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenApiDialect {
    /// PRD compatibility contract (`GET /`, `GET /openapi.json`): zero 3.2-only keywords.
    V31,
    /// Streaming description (`GET /openapi-3.2.json`): includes SSE `itemSchema`.
    V32,
}

impl OpenApiDialect {
    pub const fn version_str(self) -> &'static str {
        match self {
            Self::V31 => "3.1.0",
            Self::V32 => "3.2.0",
        }
    }
}

/// Canonical deterministic map of component JSON Schemas shared across OpenAPI 3.1,
/// OpenAPI 3.2, and standalone Draft 2020-12 files.
pub fn component_schemas(include_sse: bool) -> BTreeMap<String, Value> {
    let mut schemas = BTreeMap::new();

    schemas.insert(
        "Sha256Hex".into(),
        json!({
            "type": "string",
            "pattern": "^[0-9a-f]{64}$",
            "description": "Lowercase 64-character hexadecimal SHA-256 digest."
        }),
    );

    schemas.insert(
        "Identifier".into(),
        json!({
            "type": "string",
            "minLength": 1,
            "maxLength": 96,
            "pattern": "^[A-Za-z0-9_-]{1,96}$",
            "description": "Opaque Hiram identifier or caller-supplied external operation key."
        }),
    );

    schemas.insert(
        "SourceDescriptor".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["kind", "sha256", "bytes"],
            "properties": {
                "kind": { "type": "string", "minLength": 1 },
                "sha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "bytes": { "type": "integer", "minimum": 1 }
            }
        }),
    );

    schemas.insert(
        "ArtifactDescriptor".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["role", "sha256", "bytes"],
            "properties": {
                "role": { "type": "string", "minLength": 1 },
                "sha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "bytes": { "type": "integer", "minimum": 1 }
            }
        }),
    );

    schemas.insert(
        "AnalysisPins".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["workerSha256", "brepPackSha256"],
            "properties": {
                "workerSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "brepPackSha256": { "$ref": "#/components/schemas/Sha256Hex" }
            }
        }),
    );

    schemas.insert(
        "AnalysisV2Pins".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["workerSha256", "brepPackSha256", "occtFpSha256"],
            "properties": {
                "workerSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "brepPackSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "occtFpSha256": { "$ref": "#/components/schemas/Sha256Hex" }
            }
        }),
    );

    schemas.insert(
        "VerifyPins".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": [
                "workerSha256",
                "interpreterSha256",
                "rulesSha256",
                "simulatorSha256",
                "machineSha256",
                "toolLibrarySha256"
            ],
            "properties": {
                "workerSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "interpreterSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "rulesSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "simulatorSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "machineSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "toolLibrarySha256": { "$ref": "#/components/schemas/Sha256Hex" }
            }
        }),
    );

    schemas.insert(
        "VerifyV2Pins".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": [
                "workerSha256",
                "interpreterSha256",
                "cvmIrSha256",
                "rulesSha256",
                "simulatorSha256",
                "machineSha256",
                "toolLibrarySha256"
            ],
            "properties": {
                "workerSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "interpreterSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "cvmIrSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "rulesSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "simulatorSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "machineSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "toolLibrarySha256": { "$ref": "#/components/schemas/Sha256Hex" }
            }
        }),
    );

    schemas.insert(
        "VerifyFdmPins".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["workerSha256", "interpreterSha256", "rulesSha256"],
            "properties": {
                "workerSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "interpreterSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "rulesSha256": { "$ref": "#/components/schemas/Sha256Hex" }
            }
        }),
    );

    schemas.insert(
        "VerifyFdmV2Pins".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["workerSha256", "interpreterSha256", "rulesSha256", "kernelAbiSha256"],
            "properties": {
                "workerSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "interpreterSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "rulesSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "kernelAbiSha256": { "$ref": "#/components/schemas/Sha256Hex" }
            }
        }),
    );

    schemas.insert(
        "SlicePins".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["workerSha256", "packSha256", "profilesSha256"],
            "properties": {
                "workerSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "packSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "profilesSha256": { "$ref": "#/components/schemas/Sha256Hex" }
            }
        }),
    );

    schemas.insert(
        "FormatPair".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": [
                "source",
                "target",
                "fidelityClass",
                "units",
                "coordinateConvention",
                "knownLosses"
            ],
            "properties": {
                "source": { "type": "string" },
                "target": { "type": "string" },
                "fidelityClass": { "type": "string" },
                "units": { "type": "string" },
                "coordinateConvention": { "type": "string" },
                "knownLosses": { "type": "array", "items": { "type": "string" } }
            }
        }),
    );

    schemas.insert(
        "ProfileCapability".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["profile", "ready", "jobKinds"],
            "properties": {
                "profile": { "type": "string" },
                "ready": { "type": "boolean" },
                "authority": { "type": "string" },
                "blocked": { "type": "string" },
                "jobKinds": { "type": "array", "items": { "type": "string" } },
                "pins": { "type": "object" },
                "limits": { "type": "object" }
            }
        }),
    );

    schemas.insert(
        "AdvertisedOperation".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": [
                "id",
                "method",
                "path",
                "group",
                "profile",
                "ready",
                "requiresIdempotencyKey",
                "inputFormats",
                "outputFormats",
                "requiredRoles",
                "maxInputBytes",
                "maxOutputBytes",
                "fidelityClass",
                "formatPairs"
            ],
            "properties": {
                "id": { "type": "string" },
                "method": { "type": "string" },
                "path": { "type": "string" },
                "group": { "type": "string" },
                "profile": { "type": "string" },
                "jobKind": { "type": "string" },
                "ready": { "type": "boolean" },
                "requiresIdempotencyKey": { "type": "boolean" },
                "inputFormats": { "type": "array", "items": { "type": "string" } },
                "outputFormats": { "type": "array", "items": { "type": "string" } },
                "requiredRoles": { "type": "array", "items": { "type": "string" } },
                "units": { "type": "string" },
                "maxInputBytes": { "type": "integer", "minimum": 0 },
                "maxOutputBytes": { "type": "integer", "minimum": 0 },
                "fidelityClass": { "type": "string" },
                "formatPairs": {
                    "type": "array",
                    "items": { "$ref": "#/components/schemas/FormatPair" }
                }
            }
        }),
    );

    schemas.insert(
        "UnavailableOperation".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["id", "method", "path", "available", "reason"],
            "properties": {
                "id": { "type": "string" },
                "method": { "type": "string" },
                "path": { "type": "string" },
                "available": { "type": "boolean", "const": false },
                "reason": { "type": "string" }
            }
        }),
    );

    schemas.insert(
        "CapabilitiesResponse".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": [
                "apiVersion",
                "principal",
                "openApi31Url",
                "openApi32Url",
                "profiles",
                "operations",
                "unavailableOperations"
            ],
            "properties": {
                "apiVersion": { "type": "string" },
                "principal": { "type": "string" },
                "openApi31Url": { "type": "string" },
                "openApi32Url": { "type": "string" },
                "profiles": {
                    "type": "object",
                    "additionalProperties": { "$ref": "#/components/schemas/ProfileCapability" }
                },
                "operations": {
                    "type": "array",
                    "items": { "$ref": "#/components/schemas/AdvertisedOperation" }
                },
                "unavailableOperations": {
                    "type": "array",
                    "items": { "$ref": "#/components/schemas/UnavailableOperation" }
                }
            }
        }),
    );

    schemas.insert(
        "FileAnalyzeRequest".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["stepBase64"],
            "properties": {
                "stepBase64": { "type": "string", "contentEncoding": "base64" },
                "sourceFormat": { "type": "string", "enum": ["step"], "default": "step" },
                "pins": { "$ref": "#/components/schemas/AnalysisPins" },
                "tags": {
                    "type": "array",
                    "maxItems": 16,
                    "items": { "$ref": "#/components/schemas/Identifier" }
                },
                "metadata": {
                    "type": "object",
                    "additionalProperties": { "type": "string", "minLength": 1, "maxLength": 256 }
                }
            }
        }),
    );

    schemas.insert(
        "FileMeasureRequest".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["stepBase64"],
            "properties": {
                "stepBase64": { "type": "string", "contentEncoding": "base64" },
                "sourceFormat": { "type": "string", "enum": ["step"], "default": "step" },
                "outputUnit": { "type": "string", "enum": ["mm3", "mm2"] },
                "pins": { "$ref": "#/components/schemas/AnalysisPins" },
                "tags": {
                    "type": "array",
                    "maxItems": 16,
                    "items": { "$ref": "#/components/schemas/Identifier" }
                },
                "metadata": {
                    "type": "object",
                    "additionalProperties": { "type": "string", "minLength": 1, "maxLength": 256 }
                }
            }
        }),
    );

    schemas.insert(
        "OccurrenceDensityDto".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["occurrenceId", "densityGPerMm3"],
            "properties": {
                "occurrenceId": { "type": "integer", "minimum": 0 },
                "densityGPerMm3": { "type": "number", "exclusiveMinimum": 0 }
            }
        }),
    );

    schemas.insert(
        "DensitySpecDto".into(),
        json!({
            "oneOf": [
                {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["mode", "densityGPerMm3", "source"],
                    "properties": {
                        "mode": { "type": "string", "const": "uniform" },
                        "densityGPerMm3": { "type": "number", "exclusiveMinimum": 0 },
                        "source": { "type": "string", "minLength": 1, "maxLength": 128 }
                    }
                },
                {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["mode", "occurrences", "source"],
                    "properties": {
                        "mode": { "type": "string", "const": "per_occurrence" },
                        "occurrences": {
                            "type": "array",
                            "minItems": 1,
                            "maxItems": 4096,
                            "items": { "$ref": "#/components/schemas/OccurrenceDensityDto" }
                        },
                        "source": { "type": "string", "minLength": 1, "maxLength": 128 }
                    }
                }
            ]
        }),
    );

    schemas.insert(
        "FileMassRequest".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["stepBase64", "densitySpec"],
            "properties": {
                "stepBase64": { "type": "string", "contentEncoding": "base64" },
                "sourceFormat": { "type": "string", "enum": ["step"], "default": "step" },
                "densitySpec": { "$ref": "#/components/schemas/DensitySpecDto" },
                "coincidentPolicy": { "type": "string", "enum": ["occurrence_sum"], "default": "occurrence_sum" },
                "pins": { "$ref": "#/components/schemas/AnalysisV2Pins" },
                "tags": {
                    "type": "array",
                    "maxItems": 16,
                    "items": { "$ref": "#/components/schemas/Identifier" }
                },
                "metadata": {
                    "type": "object",
                    "additionalProperties": { "type": "string", "minLength": 1, "maxLength": 256 }
                }
            }
        }),
    );

    schemas.insert(
        "FileCenterOfMassRequest".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["stepBase64", "densitySpec"],
            "properties": {
                "stepBase64": { "type": "string", "contentEncoding": "base64" },
                "sourceFormat": { "type": "string", "enum": ["step"], "default": "step" },
                "densitySpec": { "$ref": "#/components/schemas/DensitySpecDto" },
                "coincidentPolicy": { "type": "string", "enum": ["occurrence_sum"], "default": "occurrence_sum" },
                "pins": { "$ref": "#/components/schemas/AnalysisV2Pins" },
                "tags": {
                    "type": "array",
                    "maxItems": 16,
                    "items": { "$ref": "#/components/schemas/Identifier" }
                },
                "metadata": {
                    "type": "object",
                    "additionalProperties": { "type": "string", "minLength": 1, "maxLength": 256 }
                }
            }
        }),
    );

    schemas.insert(
        "FileConvertRequest".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["targetFormat"],
            "properties": {
                "sourceFormat": { "type": "string", "enum": ["step"], "default": "step" },
                "targetFormat": { "type": "string", "enum": ["glb", "stl"] },
                "stepBase64": { "type": "string", "contentEncoding": "base64" },
                "sourceAnalysisKey": { "$ref": "#/components/schemas/Identifier" },
                "policy": { "type": "string", "enum": ["preview-v1", "certified-mesh-v1"], "default": "preview-v1" },
                "stlChordMm": { "type": "number", "exclusiveMinimum": 0, "maximum": 0.005 },
                "pins": { "$ref": "#/components/schemas/AnalysisPins" },
                "pinsV2": { "$ref": "#/components/schemas/AnalysisV2Pins" },
                "tags": {
                    "type": "array",
                    "maxItems": 16,
                    "items": { "$ref": "#/components/schemas/Identifier" }
                },
                "metadata": {
                    "type": "object",
                    "additionalProperties": { "type": "string", "minLength": 1, "maxLength": 256 }
                }
            }
        }),
    );

    schemas.insert(
        "CamVerifyRequest".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["programBase64", "contextBase64"],
            "properties": {
                "programBase64": { "type": "string", "contentEncoding": "base64" },
                "contextBase64": { "type": "string", "contentEncoding": "base64" },
                "referenceBase64": { "type": "string", "contentEncoding": "base64" },
                "pins": { "$ref": "#/components/schemas/VerifyPins" },
                "tags": {
                    "type": "array",
                    "maxItems": 16,
                    "items": { "$ref": "#/components/schemas/Identifier" }
                },
                "metadata": {
                    "type": "object",
                    "additionalProperties": { "type": "string", "minLength": 1, "maxLength": 256 }
                }
            }
        }),
    );

    schemas.insert(
        "CamVerifyV2Request".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["programBase64", "contextBase64"],
            "properties": {
                "programBase64": { "type": "string", "contentEncoding": "base64" },
                "contextBase64": { "type": "string", "contentEncoding": "base64" },
                "controllerDialect": {
                    "type": "string",
                    "enum": ["linuxcnc-3axis-v1", "fanuc-0i-31i-v1", "haas-ngc-v1"]
                },
                "controllerPolicy": { "type": "object" },
                "meshBase64": { "type": "string", "contentEncoding": "base64" },
                "faceMapBase64": { "type": "string", "contentEncoding": "base64" },
                "modelReference": { "type": "object" },
                "dexelPitchMm": { "type": "number", "exclusiveMinimum": 0, "maximum": 50.0 },
                "referenceBase64": { "type": "string", "contentEncoding": "base64" },
                "pins": { "$ref": "#/components/schemas/VerifyV2Pins" },
                "tags": {
                    "type": "array",
                    "maxItems": 16,
                    "items": { "$ref": "#/components/schemas/Identifier" }
                },
                "metadata": {
                    "type": "object",
                    "additionalProperties": { "type": "string", "minLength": 1, "maxLength": 256 }
                }
            }
        }),
    );

    schemas.insert(
        "FdmSliceRequest".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["projectBase64", "planSha256"],
            "properties": {
                "projectBase64": { "type": "string", "contentEncoding": "base64" },
                "plate": { "type": "integer", "const": 1, "default": 1 },
                "planSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "pins": { "$ref": "#/components/schemas/SlicePins" },
                "tags": {
                    "type": "array",
                    "maxItems": 16,
                    "items": { "$ref": "#/components/schemas/Identifier" }
                },
                "metadata": {
                    "type": "object",
                    "additionalProperties": { "type": "string", "minLength": 1, "maxLength": 256 }
                }
            }
        }),
    );

    schemas.insert(
        "FdmVerifyRequest".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "gcodeBase64": { "type": "string", "contentEncoding": "base64" },
                "packageBase64": { "type": "string", "contentEncoding": "base64" },
                "referenceBase64": { "type": "string", "contentEncoding": "base64" },
                "policy": { "type": "object" },
                "dialect": { "type": "string", "enum": ["marlin", "klipper"] },
                "sliceReceiptSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "expectedGcodeSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "expectedEffectiveSettingsSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "pins": { "$ref": "#/components/schemas/VerifyFdmPins" },
                "tags": {
                    "type": "array",
                    "maxItems": 16,
                    "items": { "$ref": "#/components/schemas/Identifier" }
                },
                "metadata": {
                    "type": "object",
                    "additionalProperties": { "type": "string", "minLength": 1, "maxLength": 256 }
                }
            }
        }),
    );

    schemas.insert(
        "FdmVerifyV2Request".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "gcodeBase64": { "type": "string", "contentEncoding": "base64" },
                "packageBase64": { "type": "string", "contentEncoding": "base64" },
                "bgcodeBase64": { "type": "string", "contentEncoding": "base64" },
                "cadSpec": { "type": "object" },
                "referenceBase64": { "type": "string", "contentEncoding": "base64" },
                "policy": { "type": "object" },
                "dialect": { "type": "string", "enum": ["marlin", "klipper"] },
                "machineProfile": {
                    "type": "string",
                    "enum": ["bambu_a1_mini", "bambu_p1s", "voron_24_klipper", "prusa_mk4", "elegoo_cc2_cosmos"]
                },
                "strictFlow": { "type": "boolean" },
                "treatThermalWarningsAsFail": { "type": "boolean" },
                "sliceReceiptSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "expectedGcodeSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "expectedEffectiveSettingsSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "pins": { "$ref": "#/components/schemas/VerifyFdmV2Pins" },
                "tags": {
                    "type": "array",
                    "maxItems": 16,
                    "items": { "$ref": "#/components/schemas/Identifier" }
                },
                "metadata": {
                    "type": "object",
                    "additionalProperties": { "type": "string", "minLength": 1, "maxLength": 256 }
                }
            }
        }),
    );

    schemas.insert(
        "AckOperationRequest".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["receiptSha256"],
            "properties": {
                "receiptSha256": { "$ref": "#/components/schemas/Sha256Hex" }
            }
        }),
    );

    schemas.insert(
        "OperationLinks".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["selfHref", "receiptHref", "cancelHref", "ackHref", "eventsHref", "artifactHrefs"],
            "properties": {
                "selfHref": { "type": "string" },
                "receiptHref": { "type": "string" },
                "cancelHref": { "type": "string" },
                "ackHref": { "type": "string" },
                "eventsHref": { "type": "string" },
                "artifactHrefs": {
                    "type": "object",
                    "additionalProperties": { "type": "string" }
                }
            }
        }),
    );

    schemas.insert(
        "VolumeProjection".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": [
                "kind",
                "volumeMm3",
                "units",
                "sourceUnit",
                "stepSha256",
                "metricsRoleSha256",
                "receiptSha256",
                "boundsMm",
                "solidOccurrences",
                "faces",
                "triangles",
                "fidelityClass"
            ],
            "properties": {
                "kind": { "type": "string", "const": "volume" },
                "volumeMm3": { "type": "number" },
                "units": { "type": "string", "const": "mm3" },
                "sourceUnit": { "type": "string" },
                "stepSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "metricsRoleSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "receiptSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "boundsMm": { "type": "array", "items": { "type": "number" }, "minItems": 6, "maxItems": 6 },
                "solidOccurrences": { "type": "integer", "minimum": 1 },
                "faces": { "type": "integer", "minimum": 1 },
                "triangles": { "type": "integer", "minimum": 1 },
                "fidelityClass": { "type": "string" }
            }
        }),
    );

    schemas.insert(
        "SurfaceAreaProjection".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": [
                "kind",
                "areaMm2",
                "units",
                "sourceUnit",
                "stepSha256",
                "metricsRoleSha256",
                "receiptSha256",
                "boundsMm",
                "solidOccurrences",
                "faces",
                "triangles",
                "fidelityClass"
            ],
            "properties": {
                "kind": { "type": "string", "const": "surface_area" },
                "areaMm2": { "type": "number" },
                "units": { "type": "string", "const": "mm2" },
                "sourceUnit": { "type": "string" },
                "stepSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "metricsRoleSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "receiptSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "boundsMm": { "type": "array", "items": { "type": "number" }, "minItems": 6, "maxItems": 6 },
                "solidOccurrences": { "type": "integer", "minimum": 1 },
                "faces": { "type": "integer", "minimum": 1 },
                "triangles": { "type": "integer", "minimum": 1 },
                "fidelityClass": { "type": "string" }
            }
        }),
    );

    schemas.insert(
        "OccurrenceMassDto".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["occurrenceId", "volumeMm3", "densityGPerMm3", "massG", "centerOfMassMm"],
            "properties": {
                "occurrenceId": { "type": "integer", "minimum": 0 },
                "volumeMm3": { "type": "number" },
                "densityGPerMm3": { "type": "number" },
                "massG": { "type": "number" },
                "centerOfMassMm": { "type": "array", "items": { "type": "number" }, "minItems": 3, "maxItems": 3 }
            }
        }),
    );

    schemas.insert(
        "MassProjection".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": [
                "kind",
                "totalMassG",
                "totalVolumeMm3",
                "unitsMass",
                "unitsLength",
                "sourceUnit",
                "stepSha256",
                "geometricCentroidMm",
                "centerOfMassMm",
                "densitySource",
                "weightingMode",
                "coincidentPolicy",
                "solidClosed",
                "openShellCount",
                "occurrences",
                "reportRoleSha256",
                "receiptSha256",
                "fidelityClass"
            ],
            "properties": {
                "kind": { "type": "string", "const": "mass" },
                "totalMassG": { "type": "number" },
                "totalVolumeMm3": { "type": "number" },
                "unitsMass": { "type": "string", "const": "g" },
                "unitsLength": { "type": "string", "const": "mm" },
                "sourceUnit": { "type": "string" },
                "stepSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "geometricCentroidMm": { "type": "array", "items": { "type": "number" }, "minItems": 3, "maxItems": 3 },
                "centerOfMassMm": { "type": "array", "items": { "type": "number" }, "minItems": 3, "maxItems": 3 },
                "densitySource": { "type": "string" },
                "weightingMode": { "type": "string" },
                "coincidentPolicy": { "type": "string" },
                "solidClosed": { "type": "boolean" },
                "openShellCount": { "type": "integer", "minimum": 0 },
                "occurrences": { "type": "array", "items": { "$ref": "#/components/schemas/OccurrenceMassDto" } },
                "reportRoleSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "receiptSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "fidelityClass": { "type": "string" }
            }
        }),
    );

    schemas.insert(
        "CenterOfMassProjection".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": [
                "kind",
                "centerOfMassMm",
                "geometricCentroidMm",
                "totalMassG",
                "totalVolumeMm3",
                "unitsMass",
                "unitsLength",
                "sourceUnit",
                "stepSha256",
                "frame",
                "densitySource",
                "weightingMode",
                "coincidentPolicy",
                "solidClosed",
                "openShellCount",
                "occurrences",
                "reportRoleSha256",
                "receiptSha256",
                "fidelityClass"
            ],
            "properties": {
                "kind": { "type": "string", "const": "center_of_mass" },
                "centerOfMassMm": { "type": "array", "items": { "type": "number" }, "minItems": 3, "maxItems": 3 },
                "geometricCentroidMm": { "type": "array", "items": { "type": "number" }, "minItems": 3, "maxItems": 3 },
                "totalMassG": { "type": "number" },
                "totalVolumeMm3": { "type": "number" },
                "unitsMass": { "type": "string", "const": "g" },
                "unitsLength": { "type": "string", "const": "mm" },
                "sourceUnit": { "type": "string" },
                "stepSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "frame": { "type": "string" },
                "densitySource": { "type": "string" },
                "weightingMode": { "type": "string" },
                "coincidentPolicy": { "type": "string" },
                "solidClosed": { "type": "boolean" },
                "openShellCount": { "type": "integer", "minimum": 0 },
                "occurrences": { "type": "array", "items": { "$ref": "#/components/schemas/OccurrenceMassDto" } },
                "reportRoleSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "receiptSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "fidelityClass": { "type": "string" }
            }
        }),
    );

    schemas.insert(
        "FdmVerifyProjection".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": [
                "kind",
                "verdict",
                "dialect",
                "inputKind",
                "inputSha256",
                "gcodeSha256",
                "checks",
                "findingsCount",
                "peakVolumetricFlowMm3S",
                "measuredTemperatureKnown",
                "physicalDepositionKnown",
                "authorizesProduction",
                "findingsRoleSha256",
                "reportRoleSha256",
                "receiptSha256"
            ],
            "properties": {
                "kind": { "type": "string", "const": "fdm_verify" },
                "verdict": { "type": "string", "enum": ["pass", "fail", "unknown"] },
                "dialect": { "type": "string", "enum": ["marlin", "klipper"] },
                "inputKind": { "type": "string", "enum": ["gcode", "package"] },
                "inputSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "gcodeSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "checks": { "type": "object" },
                "findingsCount": { "type": "integer", "minimum": 0 },
                "peakVolumetricFlowMm3S": { "type": "number" },
                "measuredTemperatureKnown": { "type": "boolean", "const": false },
                "physicalDepositionKnown": { "type": "boolean", "const": false },
                "authorizesProduction": { "type": "boolean", "const": false },
                "findingsRoleSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "reportRoleSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "receiptSha256": { "$ref": "#/components/schemas/Sha256Hex" }
            }
        }),
    );

    schemas.insert(
        "FdmVerifyV2Projection".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": [
                "kind",
                "verdict",
                "dialect",
                "kernelAbi",
                "inputKind",
                "inputSha256",
                "gcodeSha256",
                "verificationContentSha256",
                "checks",
                "witnessesCount",
                "warningsCount",
                "exclusionZoneViolations",
                "measuredTemperatureKnown",
                "physicalDepositionKnown",
                "authorizesProduction",
                "findingsRoleSha256",
                "canonicalRoleSha256",
                "telemetryRoleSha256",
                "receiptSha256"
            ],
            "properties": {
                "kind": { "type": "string", "const": "fdm_verify_v2" },
                "verdict": { "type": "string", "enum": ["pass", "fail", "unknown"] },
                "dialect": { "type": "string", "enum": ["marlin", "klipper"] },
                "kernelAbi": { "type": "string" },
                "inputKind": { "type": "string", "enum": ["gcode", "package", "bgcode"] },
                "inputSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "gcodeSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "verificationContentSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "checks": { "type": "object" },
                "witnessesCount": { "type": "integer", "minimum": 0 },
                "warningsCount": { "type": "integer", "minimum": 0 },
                "kinematicsSummary": { "type": "object" },
                "thermalSummary": { "type": "object" },
                "stabilitySummary": { "type": "object" },
                "exclusionZoneViolations": { "type": "integer", "minimum": 0 },
                "measuredTemperatureKnown": { "type": "boolean", "const": false },
                "physicalDepositionKnown": { "type": "boolean", "const": false },
                "authorizesProduction": { "type": "boolean", "const": false },
                "findingsRoleSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "canonicalRoleSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "telemetryRoleSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "receiptSha256": { "$ref": "#/components/schemas/Sha256Hex" }
            }
        }),
    );

    schemas.insert(
        "CamVerifyV2Projection".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": [
                "kind",
                "verdict",
                "dialect",
                "irVersion",
                "modelChecked",
                "dexelChecked",
                "findingsRoleSha256",
                "coverageRoleSha256",
                "motionRoleSha256",
                "reportRoleSha256",
                "receiptSha256",
                "requiredChecks",
                "evaluatedChecks",
                "unavailableChecks",
                "authorizesProduction"
            ],
            "properties": {
                "kind": { "type": "string", "const": "cam_verify_v2" },
                "verdict": { "type": "string", "enum": ["pass", "fail", "unknown"] },
                "dialect": { "type": "string" },
                "irVersion": { "type": "integer", "minimum": 1 },
                "modelChecked": { "type": "boolean" },
                "dexelChecked": { "type": "boolean" },
                "epsChordMm": { "type": "number" },
                "findingsRoleSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "coverageRoleSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "motionRoleSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "reportRoleSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "receiptSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "requiredChecks": { "type": "array", "items": { "type": "string" } },
                "evaluatedChecks": { "type": "array", "items": { "type": "string" } },
                "unavailableChecks": { "type": "array", "items": { "type": "string" } },
                "materialWitness": { "type": "object" },
                "authorizesProduction": { "type": "boolean", "const": false }
            }
        }),
    );

    schemas.insert(
        "ConvertProjection".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": [
                "kind",
                "sourceFormat",
                "targetFormat",
                "sourceSha256",
                "glbSha256",
                "glbBytes",
                "faceMapSha256",
                "faceMapBytes",
                "receiptSha256",
                "units",
                "coordinateConvention",
                "writer",
                "fidelityClass",
                "knownLosses"
            ],
            "properties": {
                "kind": { "type": "string", "const": "convert" },
                "sourceFormat": { "type": "string" },
                "targetFormat": { "type": "string" },
                "sourceSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "glbSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "glbBytes": { "type": "integer", "minimum": 1 },
                "faceMapSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "faceMapBytes": { "type": "integer", "minimum": 1 },
                "stlSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "stlBytes": { "type": "integer", "minimum": 1 },
                "epsChordMm": { "type": "number" },
                "policy": { "type": "string" },
                "receiptSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "units": { "type": "string" },
                "coordinateConvention": { "type": "string" },
                "writer": { "type": "string" },
                "fidelityClass": { "type": "string" },
                "knownLosses": { "type": "array", "items": { "type": "string" } },
                "reusedFromKey": { "$ref": "#/components/schemas/Identifier" }
            }
        }),
    );

    schemas.insert(
        "AsyncOperationResponse".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": [
                "key",
                "operation",
                "profile",
                "authority",
                "workerKey",
                "manifestSha256",
                "status",
                "revision",
                "execution",
                "pins",
                "options",
                "inputs",
                "links"
            ],
            "properties": {
                "key": { "$ref": "#/components/schemas/Identifier" },
                "operation": { "type": "string" },
                "profile": { "type": "string" },
                "authority": { "type": "string" },
                "workerKey": { "$ref": "#/components/schemas/Identifier" },
                "jobId": { "type": "string" },
                "manifestSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "status": {
                    "type": "string",
                    "enum": [
                        "pending_admission",
                        "queued",
                        "running",
                        "cancelling",
                        "succeeded",
                        "failed",
                        "cancelled",
                        "integrity_hold"
                    ]
                },
                "workerState": { "type": "string" },
                "revision": { "type": "integer", "minimum": 0 },
                "execution": { "type": "integer", "minimum": 0 },
                "code": { "type": "string" },
                "availability": { "type": "string" },
                "receiptSha256": { "$ref": "#/components/schemas/Sha256Hex" },
                "pins": { "type": "object" },
                "options": { "type": "object" },
                "inputs": {
                    "type": "array",
                    "items": { "$ref": "#/components/schemas/SourceDescriptor" }
                },
                "artifacts": {
                    "type": "array",
                    "items": { "$ref": "#/components/schemas/ArtifactDescriptor" }
                },
                "projection": { "type": "object" },
                "links": { "$ref": "#/components/schemas/OperationLinks" }
            }
        }),
    );

    schemas.insert(
        "ApiErrorDetail".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["code", "message", "retryable", "status"],
            "properties": {
                "code": { "type": "string" },
                "message": { "type": "string" },
                "retryable": { "type": "boolean" },
                "status": { "type": "integer", "minimum": 400, "maximum": 599 }
            }
        }),
    );

    schemas.insert(
        "ApiErrorResponse".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["error"],
            "properties": {
                "error": { "$ref": "#/components/schemas/ApiErrorDetail" }
            }
        }),
    );

    if include_sse {
        schemas.insert(
            "OperationEvent".into(),
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["id", "event", "data"],
                "properties": {
                    "id": {
                        "type": "string",
                        "pattern": "^(0|[1-9][0-9]*)$",
                        "description": "Monotonic decimal snapshot revision. Zero denotes pending admission."
                    },
                    "event": {
                        "type": "string",
                        "const": "snapshot"
                    },
                    "data": {
                        "type": "string",
                        "contentMediaType": "application/json",
                        "contentSchema": { "$ref": "#/components/schemas/AsyncOperationResponse" }
                    }
                }
            }),
        );
    }

    schemas
}

fn operation_object(op: &OperationSpec, dialect: OpenApiDialect) -> Value {
    let mut parameters = Vec::new();
    if op.path.contains("{key}") {
        parameters.push(json!({
            "name": "key",
            "in": "path",
            "required": true,
            "schema": { "$ref": "#/components/schemas/Identifier" },
            "description": "Caller-scoped external operation key."
        }));
    }
    if op.path.contains("{role}") {
        parameters.push(json!({
            "name": "role",
            "in": "path",
            "required": true,
            "schema": { "type": "string", "minLength": 1 },
            "description": "Artifact role name bound in the terminal receipt."
        }));
    }
    if op.requires_idempotency_key {
        parameters.push(json!({ "$ref": "#/components/parameters/IdempotencyKey" }));
    }
    if op.sse_only {
        parameters.push(json!({
            "name": "Last-Event-ID",
            "in": "header",
            "required": false,
            "schema": { "type": "string", "pattern": "^[0-9]+$" },
            "description": "Last seen decimal snapshot revision for reconnect resynchronization."
        }));
    }

    let mut responses = Map::new();
    if op.sse_only {
        debug_assert_eq!(dialect, OpenApiDialect::V32);
        responses.insert(
            "200".into(),
            json!({
                "description": "Read-only Server-Sent Events stream of committed operation snapshots.",
                "content": {
                    "text/event-stream": {
                        "itemSchema": { "$ref": "#/components/schemas/OperationEvent" }
                    }
                }
            }),
        );
    } else if op.response_schema == "RawReceiptBytes" {
        responses.insert(
            "200".into(),
            json!({
                "description": "Exact verified UTF-8 receipt JSON bytes.",
                "headers": {
                    "X-Hiram-Receipt-Sha256": {
                        "required": true,
                        "schema": { "$ref": "#/components/schemas/Sha256Hex" }
                    }
                },
                "content": {
                    "application/json": {
                        "schema": { "type": "object" }
                    }
                }
            }),
        );
    } else if op.response_schema == "RawArtifactBytes" {
        responses.insert(
            "200".into(),
            json!({
                "description": "Exact verified raw artifact bytes for the requested role.",
                "headers": {
                    "X-Hiram-Receipt-Sha256": {
                        "required": true,
                        "schema": { "$ref": "#/components/schemas/Sha256Hex" }
                    },
                    "X-Hiram-Sha256": {
                        "required": true,
                        "schema": { "$ref": "#/components/schemas/Sha256Hex" }
                    }
                },
                "content": {
                    "application/octet-stream": {
                        "schema": { "type": "string", "contentEncoding": "binary" }
                    },
                    "model/gltf-binary": {
                        "schema": { "type": "string", "contentEncoding": "binary" }
                    },
                    "application/json": {
                        "schema": { "type": "object" }
                    }
                }
            }),
        );
    } else if op.requires_idempotency_key {
        let schema_ref = format!("#/components/schemas/{}", op.response_schema);
        responses.insert(
            "202".into(),
            json!({
                "description": "Operation reserved and admitted or reconciled on original authority.",
                "headers": {
                    "Location": {
                        "description": "Authoritative async operation lookup path.",
                        "schema": { "type": "string" }
                    }
                },
                "content": {
                    "application/json": {
                        "schema": { "$ref": schema_ref }
                    }
                }
            }),
        );
        responses.insert(
            "200".into(),
            json!({
                "description": "Completed idempotent replay or synchronous wait result.",
                "content": {
                    "application/json": {
                        "schema": { "$ref": schema_ref }
                    }
                }
            }),
        );
    } else {
        let schema_ref = format!("#/components/schemas/{}", op.response_schema);
        responses.insert(
            "200".into(),
            json!({
                "description": op.summary,
                "content": {
                    "application/json": {
                        "schema": { "$ref": schema_ref }
                    }
                }
            }),
        );
    }

    for (status, desc) in [
        ("400", "Invalid request syntax, headers, or payload bounds."),
        ("401", "Missing or invalid Bearer authentication token."),
        ("403", "Principal lacks capability scope or attempted cross-principal key read."),
        ("404", "Operation key not found for principal."),
        ("409", "Idempotency key conflict, receipt mismatch, or integrity hold."),
        ("422", "Semantic domain or format-pair validation error (e.g. invalid_geometry, preview_only_model, digest_mismatch)."),
        ("503", "Worker profile unavailable or transient storage pressure."),
    ] {
        responses.insert(
            status.into(),
            json!({
                "description": desc,
                "content": {
                    "application/json": {
                        "schema": { "$ref": "#/components/schemas/ApiErrorResponse" }
                    }
                }
            }),
        );
    }

    let mut obj = Map::new();
    obj.insert("operationId".into(), json!(op.id));
    obj.insert("summary".into(), json!(op.summary));
    obj.insert("description".into(), json!(op.description));
    obj.insert("tags".into(), json!([op.group.as_str()]));
    obj.insert("security".into(), json!([{ "bearerAuth": [] }]));
    if !parameters.is_empty() {
        obj.insert("parameters".into(), Value::Array(parameters));
    }
    if let Some(req_schema) = op.request_schema {
        let mut content = Map::new();
        content.insert(
            "application/json".into(),
            json!({
                "schema": { "$ref": format!("#/components/schemas/{req_schema}") }
            }),
        );
        if matches!(
            op.id,
            "file.analyze" | "file.volume" | "file.surface_area" | "file.convert" | "fdm.slice"
        ) {
            content.insert(
                "application/octet-stream".into(),
                json!({
                    "schema": { "type": "string", "contentEncoding": "binary" }
                }),
            );
        }
        obj.insert(
            "requestBody".into(),
            json!({
                "required": true,
                "content": content
            }),
        );
    }
    obj.insert("responses".into(), Value::Object(responses));
    obj.insert(
        "x-hiram".into(),
        json!({
            "profile": op.profile,
            "jobKind": op.job_kind,
            "fidelityClass": op.fidelity_class,
            "units": op.units,
            "maxInputBytes": op.max_input_bytes,
            "maxOutputBytes": op.max_output_bytes,
            "requiredRoles": op.required_roles,
            "errorCodes": op.error_codes
        }),
    );
    Value::Object(obj)
}

/// Emit a deterministic OpenAPI 3.1.0 or 3.2.0 JSON document from `hiram_wire::CATALOG`.
pub fn emit_openapi(dialect: OpenApiDialect) -> Value {
    let include_sse = dialect == OpenApiDialect::V32;
    let mut paths: BTreeMap<String, BTreeMap<String, Value>> = BTreeMap::new();
    for op in CATALOG {
        if op.sse_only && !include_sse {
            continue;
        }
        let method_key = op.method.to_ascii_lowercase();
        paths
            .entry(op.path.to_string())
            .or_default()
            .insert(method_key, operation_object(op, dialect));
    }

    let mut path_map = Map::new();
    for (path, methods) in paths {
        let mut method_map = Map::new();
        for (method, item) in methods {
            method_map.insert(method, item);
        }
        path_map.insert(path, Value::Object(method_map));
    }

    let mut schema_map = Map::new();
    for (name, schema) in component_schemas(include_sse) {
        schema_map.insert(name, schema);
    }

    let mut root = Map::new();
    root.insert("openapi".into(), json!(dialect.version_str()));
    root.insert(
        "info".into(),
        json!({
            "title": "Hiram Manufacturing Toolchain API",
            "version": API_VERSION,
            "description": "Unified offline manufacturing API for CAD file conversion, B-Rep geometry analysis, 3D printing, and independent CNC verification backed by durable local worker journals.",
            "license": {
                "name": "AGPL-3.0-only",
                "identifier": "AGPL-3.0-only"
            }
        }),
    );
    root.insert(
        "jsonSchemaDialect".into(),
        json!("https://json-schema.org/draft/2020-12/schema"),
    );
    root.insert(
        "servers".into(),
        json!([{
            "url": "http://127.0.0.1:8080",
            "description": "Local authenticated loopback Hiram gateway"
        }]),
    );
    root.insert("paths".into(), Value::Object(path_map));
    root.insert(
        "components".into(),
        json!({
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "Principal-scoped Bearer token."
                }
            },
            "parameters": {
                "IdempotencyKey": {
                    "name": "Idempotency-Key",
                    "in": "header",
                    "required": true,
                    "schema": { "$ref": "#/components/schemas/Identifier" },
                    "description": "Caller-supplied unique key bound to (principal, external_key) before worker dispatch."
                }
            },
            "schemas": Value::Object(schema_map)
        }),
    );

    Value::Object(root)
}

/// Deterministic pretty JSON string with trailing newline.
pub fn emit_openapi_json(dialect: OpenApiDialect) -> String {
    let mut s = serde_json::to_string_pretty(&emit_openapi(dialect)).expect("openapi serialize");
    s.push('\n');
    s
}

/// Standalone JSON Schema Draft 2020-12 documents derived from the single component registry.
pub fn emit_standalone_schemas() -> BTreeMap<String, Value> {
    let all = component_schemas(true);
    let mut defs = Map::new();
    for (k, v) in &all {
        defs.insert(k.clone(), rewrite_refs_to_defs(v));
    }
    let mut out = BTreeMap::new();
    for (name, schema) in &all {
        let file_stem = pascal_to_kebab(name);
        let mut doc = Map::new();
        doc.insert(
            "$schema".into(),
            json!("https://json-schema.org/draft/2020-12/schema"),
        );
        doc.insert(
            "$id".into(),
            json!(format!("https://hiram.local/schemas/v1/{file_stem}.schema.json")),
        );
        doc.insert("title".into(), json!(name));
        if let Value::Object(obj) = rewrite_refs_to_defs(schema) {
            for (k, v) in obj {
                doc.insert(k, v);
            }
        }
        // Keep every document self-contained without duplicating the entire API.
        let mut used = Map::new();
        collect_definitions(&Value::Object(doc.clone()), &defs, &mut used);
        if !used.is_empty() {
            doc.insert("$defs".into(), Value::Object(used));
        }
        out.insert(format!("{file_stem}.schema.json"), Value::Object(doc));
    }
    out
}

fn collect_definitions(value: &Value, all: &Map<String, Value>, used: &mut Map<String, Value>) {
    match value {
        Value::Object(obj) => {
            if let Some(name) = obj
                .get("$ref")
                .and_then(Value::as_str)
                .and_then(|s| s.strip_prefix("#/$defs/"))
                && !used.contains_key(name)
            {
                let definition = &all[name];
                used.insert(name.to_owned(), definition.clone());
                collect_definitions(definition, all, used);
            }
            for child in obj.values() {
                collect_definitions(child, all, used);
            }
        }
        Value::Array(items) => {
            for child in items {
                collect_definitions(child, all, used);
            }
        }
        _ => {}
    }
}

fn rewrite_refs_to_defs(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                if k == "$ref"
                    && let Some(s) = v.as_str()
                    && let Some(rest) = s.strip_prefix("#/components/schemas/")
                {
                    out.insert(k.clone(), json!(format!("#/$defs/{rest}")));
                } else {
                    out.insert(k.clone(), rewrite_refs_to_defs(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(rewrite_refs_to_defs).collect()),
        other => other.clone(),
    }
}

fn pascal_to_kebab(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for (i, ch) in s.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if i > 0 {
                out.push('-');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

/// Write `openapi-3.1.json`, `openapi-3.2.json`, `schemas/*.schema.json`, and `catalog.json`
/// deterministically into `out_dir`, returning sorted relative paths and their SHA-256 digests.
pub fn write_schema_bundle(out_dir: &Path) -> io::Result<BTreeMap<String, String>> {
    let schemas_dir = out_dir.join("schemas");
    fs::create_dir_all(&schemas_dir)?;
    let mut digests = BTreeMap::new();

    let v31 = emit_openapi_json(OpenApiDialect::V31);
    let v32 = emit_openapi_json(OpenApiDialect::V32);
    assert_no_32_keywords(&serde_json::from_str(&v31).expect("valid v31 json"))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    fs::write(out_dir.join("openapi-3.1.json"), v31.as_bytes())?;
    digests.insert("openapi-3.1.json".into(), sha256_hex(v31.as_bytes()));

    fs::write(out_dir.join("openapi-3.2.json"), v32.as_bytes())?;
    digests.insert("openapi-3.2.json".into(), sha256_hex(v32.as_bytes()));

    for (filename, schema) in emit_standalone_schemas() {
        let mut pretty = serde_json::to_string_pretty(&schema).expect("schema serialize");
        pretty.push('\n');
        fs::write(schemas_dir.join(&filename), pretty.as_bytes())?;
        digests.insert(format!("schemas/{filename}"), sha256_hex(pretty.as_bytes()));
    }

    let ops: Vec<Value> = CATALOG
        .iter()
        .map(|op| {
            json!({
                "id": op.id,
                "method": op.method,
                "path": op.path,
                "group": op.group.as_str(),
                "profile": op.profile,
                "jobKind": op.job_kind,
                "requiresIdempotencyKey": op.requires_idempotency_key,
                "sseOnly": op.sse_only,
                "mcpTool": op.mcp_tool
            })
        })
        .collect();
    let catalog_doc = json!({
        "apiVersion": API_VERSION,
        "generator": "hiram-gateway::schema",
        "operations": ops,
        "digests": digests
    });
    let mut catalog_str = serde_json::to_string_pretty(&catalog_doc).expect("catalog serialize");
    catalog_str.push('\n');
    fs::write(out_dir.join("catalog.json"), catalog_str.as_bytes())?;
    digests.insert("catalog.json".into(), sha256_hex(catalog_str.as_bytes()));
    Ok(digests)
}

/// Recursively verify that an OpenAPI 3.1 document contains NO OpenAPI 3.2-only keywords.
pub fn assert_no_32_keywords(value: &Value) -> Result<(), String> {
    const FORBIDDEN_32: &[&str] = &["itemSchema", "itemEncoding", "querystring", "additionalOperations"];
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if FORBIDDEN_32.contains(&k.as_str()) {
                    return Err(format!("forbidden OpenAPI 3.2 keyword `{k}` found in 3.1 output"));
                }
                assert_no_32_keywords(v)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                assert_no_32_keywords(item)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Verify that all shared paths and shared schemas in 3.1 and 3.2 are structurally identical.
pub fn assert_shared_parity(v31: &Value, v32: &Value) -> Result<(), String> {
    if v31["openapi"] != "3.1.0" {
        return Err("v31 header must be 3.1.0".into());
    }
    if v32["openapi"] != "3.2.0" {
        return Err("v32 header must be 3.2.0".into());
    }
    assert_no_32_keywords(v31)?;
    let p31 = v31["paths"].as_object().ok_or("missing v31 paths")?;
    let p32 = v32["paths"].as_object().ok_or("missing v32 paths")?;
    for (path, item) in p31 {
        if p32.get(path) != Some(item) {
            return Err(format!("shared path `{path}` differs between 3.1 and 3.2"));
        }
    }
    let s31 = v31["components"]["schemas"].as_object().ok_or("missing v31 schemas")?;
    let s32 = v32["components"]["schemas"].as_object().ok_or("missing v32 schemas")?;
    for (name, schema) in s31 {
        if s32.get(name) != Some(schema) {
            return Err(format!("shared schema `{name}` differs between 3.1 and 3.2"));
        }
    }
    let sse = &v32["paths"]["/v1/async/operations/{key}/events"]["get"]["responses"]["200"]["content"]
        ["text/event-stream"]["itemSchema"]["$ref"];
    if sse != "#/components/schemas/OperationEvent" {
        return Err("v32 missing SSE itemSchema $ref".into());
    }
    Ok(())
}
