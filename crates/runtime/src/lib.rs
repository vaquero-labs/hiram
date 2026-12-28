//! Local IPC and durable job primitives shared by Hiram workers.
#![deny(unsafe_op_in_unsafe_fn)]

pub mod platform;
pub mod protocol;

pub use platform::sha256;
pub type Result<T> = std::result::Result<T, &'static str>;
pub mod cas;
pub mod cas_os;
pub mod client;
pub mod epoch;
pub mod fd_pass;
pub mod journal;
pub mod registry;
pub mod service;
pub mod sqlite;
pub mod sqlite_pool;
pub mod v2_protocol;
pub mod v2_reactor;
