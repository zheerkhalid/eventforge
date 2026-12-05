//! EventForge: Windows event logs in plain language.
//!
//! The logic lives in this library so that it can be unit-tested; `main.rs`
//! only parses the command line.
pub mod analysis;
pub mod classify;
pub mod crash;
pub mod demo;
pub mod kb;
pub mod model;
pub mod report;
pub mod scan;
pub mod selftest;
pub mod settings;
pub mod sources;
pub mod sys;
pub mod timeutil;
pub mod ui;
pub mod watch;
