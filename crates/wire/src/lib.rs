//! Pure Hiram wire contracts, bounded validators, and canonical operation catalog.
//!
//! Zero engine, SQLite, socket, or platform dependencies.
#![forbid(unsafe_code)]

pub mod api;
pub mod bounds;
pub mod catalog;
pub mod contracts;
pub mod envelope;
pub mod flight_ipc;
pub mod validate;
pub mod ws_proto;

pub type Result<T> = std::result::Result<T, &'static str>;

pub use api::*;
pub use catalog::{CATALOG, CapabilityGroup, OperationSpec, UNAVAILABLE_OPERATIONS};
pub use contracts::*;
pub use envelope::*;
pub use validate::*;
