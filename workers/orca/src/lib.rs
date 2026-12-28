//! Durable local supervisor for prepared OrcaSlicer work.
#![deny(unsafe_op_in_unsafe_fn)]

#[forbid(unsafe_code)]
pub mod archive;
pub mod bgcode;
#[forbid(unsafe_code)]
pub mod inspect;
#[forbid(unsafe_code)]
pub mod nest;
pub mod ornl;
pub mod platform;
#[forbid(unsafe_code)]
pub mod profiles;
#[forbid(unsafe_code)]
pub mod project;
#[forbid(unsafe_code)]
pub mod verify;
#[forbid(unsafe_code)]
pub mod verify_gpu;
#[forbid(unsafe_code)]
pub mod verify_service;
use hiram_runtime::sqlite;

pub mod client;
pub mod journal;
pub mod orca;
pub mod protocol;
pub mod service;
pub mod tools;

pub use hiram_runtime::{Result, sha256};

pub mod cli;
