//! Library surface of the unified `interflow-cli` entry point: Credential Pack →
//! runtime-engine translation and manifest-derived deployment artifacts,
//! shared by the CLI binary and the GUI.

pub mod deployment;
pub mod doctor_journal;
pub mod host_reconcile;
pub mod journal_source;
pub mod manifest_edit;
pub mod node_install;
pub mod out;
pub mod plan;
pub mod realm;
pub mod render;
pub mod runtime;
pub mod stale_exec;
pub mod streams;
