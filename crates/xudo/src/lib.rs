//! The unprivileged `xudo` front-end.
//!

//!
//! This crate parses a request, loads the root-owned ruleset, asks
//! `xudo-policy` for a decision, and renders it. It **decides nothing**, holds
//! no secret, and at this milestone executes nothing at all: there is no
//! privileged path yet, so every subcommand here is introspection.
//!
//! # Why the entry point lives in a different package
//!
//! Every module here is driven directly by unit tests, because a decision path
//! that can only be reached by spawning a process is a decision path that gets
//! tested less carefully than it deserves. The five-line `main` sits in
//! `xudo-bin`, whose own integration tests assert the exit status a shell
//! actually receives.
//!
//! The split is also what makes coverage honest: a package that is both a
//! library and a binary compiles every module twice, so each file is measured
//! twice and covered once.
//!
//! # `clap` without the `env` feature
//!
//! Declared in `Cargo.toml`, and load-bearing. If a flag could be set from the
//! environment, then a safety default would be one `export` away from off — and
//! in the case this project exists for, the agent controls the export.

#![forbid(unsafe_code)]

pub mod agent;
mod agent_path;
pub mod agentdoc;
mod check;
pub mod cli;
pub mod doctor;
mod exchange;
pub mod exec;
mod lifecycle_note;
pub mod packs;
pub mod probe;
pub mod render;
pub mod rules;
mod setup;
#[cfg(test)]
mod test_broker;
#[cfg(test)]
mod test_dir;
pub mod watch;

pub use cli::{
    Cli, Command, Format, Invocation, OpCommand, Platform, run, run_with, run_with_installer,
};
pub use rules::{LoadError, LoadedRules};
