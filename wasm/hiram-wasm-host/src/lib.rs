// SPDX-License-Identifier: AGPL-3.0-only
//! Isolated opt-in WASM sandbox host & `wit/hiram.wit` (`hiram:toolchain@1.1.0`)
//! component host conformance suite (`WASM`, `WIT`, `G8`, `G13`).
#![forbid(unsafe_code)]

pub mod config;
pub mod kernel_runner;
pub mod wasm_vm;
pub mod wit_host;

pub use config::{
    MAX_STORE_MEMORY_BYTES, MIN_STORE_MEMORY_BYTES, SandboxError, WasmSandboxConfig,
    WasmToolchainStatus, detect_wasm_toolchain, wasmtime_cli_args,
};
pub use kernel_runner::{
    KernelSandbox, SandboxedFdmPhysicsResult, SandboxedFdmResult, SandboxedNcResult,
};
pub use wasm_vm::{
    WasmImport, WasmModule, WasmVal, WasmVm, builder as wasm_builder, inspect_wasm_imports,
};
pub use wit_host::{
    AdvertisedOperation, ApiError, ArtifactDescriptor, ByteStreamHandle, CamVerifyRequest,
    CamVerifyV2Request, Capabilities, ClientHandle, DensitySpec, ErrorCode, EventStreamHandle,
    FdmSliceRequest, FdmVerifyRequest, FdmVerifyV2Request, FileAnalyzeRequest,
    FileCenterOfMassRequest,
    FileConvertRequest, FileMassRequest, FileMeasureRequest, FormatPair, LabelEntry, Labels,
    OccurrenceDensity, OperationEvent, OperationHandle, OperationSnapshot, OperationStatus,
    PerOccurrenceDensity, PrincipalCapabilities, ProfileCapability, ReceiptHandle,
    SourceDescriptor, UnavailableOperation, UniformDensity, WitHostRuntime,
};
