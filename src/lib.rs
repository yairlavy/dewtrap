//! dewtrap: a fast, fully local code scanner for AI-era codebases.
//!
//! The binary in `main.rs` is a thin CLI over these modules.
#![forbid(unsafe_code)]

pub mod config;
pub mod fix;
mod flow;
pub mod git;
pub mod report;
pub mod rules;
pub mod scan;
pub mod suppress;
