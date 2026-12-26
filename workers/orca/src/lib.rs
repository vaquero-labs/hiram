//! Durable local supervisor for prepared OrcaSlicer work.
#![deny(unsafe_op_in_unsafe_fn)]

mod archive;
mod inspect;
mod platform;
mod project;
mod sqlite;

pub mod client;
pub mod journal;
pub mod orca;
pub mod protocol;
pub mod service;
pub mod tools;

pub use platform::sha256;
pub type Result<T> = std::result::Result<T, &'static str>;
