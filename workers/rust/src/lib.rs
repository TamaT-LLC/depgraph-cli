//! Safe, static Rust adapter for the depgraph v1 protocol.
//!
//! The scanner deliberately limits Cargo invocation to `cargo metadata
//! --frozen --offline --no-deps` against a sanitized, worker-owned input
//! mirror. Source, manifests, build scripts, and procedural macros from the
//! scanned repository are never executed or passed directly to Cargo.

mod cargo_mirror;
mod emit;
mod hir_project;
pub mod hir_scaffold;
mod hir_semantic;
mod hir_sysroot;
mod manifest;
mod metadata;
mod repository_inventory;
mod scanner;
mod source;
mod toolchain;
mod workspaces;

pub use emit::{
    EvidenceEncoding, build_events, emit_events, write_compact_ndjson, write_events,
    write_events_with_encoding, write_ndjson,
};
pub use scanner::{
    FileCoverage, HirMode, ScanPhaseMetric, ScanResult, scan, scan_with_inventory_file,
    scan_with_options, scan_with_options_for_emit,
};

pub const ADAPTER: &str = "rust";
pub const ADAPTER_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const EXTRACTOR: &str = "rust-static";
pub const RUST_TOOLCHAIN_BASELINE: &str = "1.101.0";
pub const RUSTC_BASELINE_COMMIT: &str = "4fe83d837d4fb63f0c49e9bf5c74ea07cb8ced25";
pub const CARGO_BASELINE_COMMIT: &str = "6b5fa4792519f6f5da5af5cc67d7f00ae8170532";
pub const RUST_HIR_INTEGRATION_POLICY: &str = "pinned-rust-analyzer-library";
pub const RUST_SYSROOT_CONTRACT_VERSION: &str = "rust-src-data-tree-v1";
pub const RUST_SYSROOT_COMPONENT_VERSION: &str =
    "1.101.0+rustc.4fe83d837d4fb63f0c49e9bf5c74ea07cb8ced25";
pub const RUST_SYSROOT_SOURCE_LAYOUT: &str = "rustup-rust-src-library-v1";
pub const RUST_SYSROOT_LICENSE_EXPRESSION: &str = "MIT OR Apache-2.0";
pub const RUST_ANALYZER_CRATE_VERSION: &str = "0.0.373";
pub const RUST_ANALYZER_REVISION: &str = "93f48034d8e96a3428438ad77da548025550bf84";
pub const RUST_ANALYZER_SALSA_VERSION: &str = "0.28.7";
