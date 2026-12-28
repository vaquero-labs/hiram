// SPDX-License-Identifier: AGPL-3.0-only
// Generated deterministically by hiram-gateway::codegen.
#![forbid(unsafe_code)]

pub mod client;
pub mod transport;
pub mod types;

pub use client::{Client, verify_bytes};
pub use transport::{ClientError, EventStream, SseDecoder, parse_sse_events, sha256_hex};
pub use types::*;
