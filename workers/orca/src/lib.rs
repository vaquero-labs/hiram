//! Durable local supervisor for prepared OrcaSlicer work.
#![deny(unsafe_op_in_unsafe_fn)]

mod archive;
mod inspect;
mod platform;
mod project;
use hiram_runtime::sqlite;

pub mod client;
pub mod journal;
pub mod orca;
pub mod protocol;
pub mod service;
pub mod tools;

pub use hiram_runtime::{Result, sha256};

pub mod cli;
