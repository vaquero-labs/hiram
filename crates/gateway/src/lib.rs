//! Unified Hiram API gateway, durable SQLite reservation router, OpenAPI 3.1/3.2
//! emitter, authenticated loopback HTTP/1.1 server, CLI/MCP clients, and SDK codegen.
#![deny(unsafe_op_in_unsafe_fn)]

pub mod cli;
pub mod client;
pub mod codegen;
pub mod db;
pub mod flight;
pub mod http;
mod local;
pub mod mcp;
pub mod router;
pub mod schema;
pub mod service;
pub mod v2_routes;
pub mod worker;
pub mod worker_v2;
pub mod ws;
