//! Local IPC and durable job primitives shared by Hiram workers.
#![deny(unsafe_op_in_unsafe_fn)]

pub mod platform;
pub mod protocol;

pub use platform::sha256;
pub type Result<T> = std::result::Result<T, &'static str>;
pub mod client;
pub mod journal;
pub mod service;
pub mod sqlite;
