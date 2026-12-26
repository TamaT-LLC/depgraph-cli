//! Confined multi-file project input for the pinned rust-analyzer backend.
//!
//! The builder in this module has no repository loader. Its only source input
//! is the UTF-8 inventory already admitted by the scanner, and every path
//! exposed to rust-analyzer is virtual. Cargo discovery, project configuration,
//! build scripts, and procedural macro binaries remain outside this boundary.
//! The only non-repository source is a separately attested bundled sysroot
//! inventory supplied by core or, without one, the lang item declarations
//! compiled into this worker.

use crate::{
    RUST_TOOLCHAIN_BASELINE,
    hir_sysroot::AttestedSysroot,
    manifest::{
        Dependency, DependencyKind, Package, Target, expanded_named_features, is_library_kind,
    },
    source::{
        cfg_conditions, cfg_name, expr_attributes, foreign_item_attributes, impl_item_attributes,
        item_attributes, pat_attributes, trait_item_attributes,
    },
    workspaces::PRIMARY_WORKSPACE_INDEX,
};
use depgraph_protocol::Condition;
use proc_macro2::TokenStream;
use ra_ap_hir::{CfgOptions, ChangeWithProcMacros, Crate, Module, Symbol};
use ra_ap_ide_db::{
    RootDatabase,
    base_db::{
        Crate as BaseCrate, CrateBuilderId, CrateDisplayName, CrateGraphBuilder, CrateName,
        CrateOrigin, CrateWorkspaceData, DependencyBuilder, Env, FileChange, FileId, FileSet,
        LangCrateOrigin, SourceRoot, TargetKind, VfsPath,
    },
    span::Edition,
};
use ra_ap_syntax::{AstNode as _, ast::HasAttrs as _};
use ra_ap_vfs::AbsPathBuf;
use serde::Serialize;
#[cfg(test)]
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    path::{Component, Path},
    time::Instant,
};
use syn::{Attribute, Expr, ExprLit, Lit, Meta, Token, punctuated::Punctuated, visit::Visit as _};
use triomphe::Arc;

/// Pre-extracted cfg predicates and crate-root sysroot attributes collected
/// during the initial `syn::parse_file` pass so HIR project model construction
/// never re-parses repository source files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HirSyntaxFacts {
    Parsed {
        /// The condition that the file's own `#![cfg(..)]` attributes set.
        condition: CfgPredicate,
        cfg_items: Vec<CfgValidationItem>,
        sysroot: CrateRootSysrootFacts,
    },
    ParseError,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CfgPredicate {
    Flag(String),
    KeyValue { key: String, value: String },
    All(Vec<CfgPredicate>),
    Any(Vec<CfgPredicate>),
    Not(Box<CfgPredicate>),
    Invalid(String),
}

impl CfgPredicate {
    /// Reads back a condition that `source::condition_from_meta` made from a
    /// cfg predicate.
    pub(crate) fn from_condition(condition: &Condition) -> Self {
        let cfg_name = |key: &str| cfg_name(key).map(str::to_owned);
        let from_all =
            |conditions: &[Condition]| conditions.iter().map(Self::from_condition).collect();
        let predicate = match condition {
            Condition::All { conditions } => Some(Self::All(from_all(conditions))),
            Condition::Any { conditions } => Some(Self::Any(from_all(conditions))),
            Condition::Not { condition } => {
                Some(Self::Not(Box::new(Self::from_condition(condition))))
            }
            Condition::Defined { key } => cfg_name(key).map(Self::Flag),
            Condition::Eq { key, value } => {
                cfg_name(key)
                    .zip(value.as_str())
                    .map(|(key, value)| Self::KeyValue {
                        key,
                        value: value.to_owned(),
                    })
            }
            Condition::In { .. } => None,
        };
        predicate.unwrap_or_else(|| Self::Invalid("condition is not a cfg predicate".into()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CfgValidationItem {
    Cfg(CfgPredicate),
    CfgAttr {
        predicate: CfgPredicate,
        nested: Vec<CfgValidationItem>,
    },
    Invalid(String),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CrateRootSysrootFacts {
    crate_attrs: Vec<SysrootCrateAttr>,
    sysroot_extern_crates: Vec<SysrootExternCrate>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SysrootCrateAttr {
    NoStd,
    NoCore,
    CfgAttr {
        predicate: CfgPredicate,
        nested: Vec<SysrootCrateAttr>,
    },
    Invalid(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SysrootExternCrate {
    name: String,
    condition: CfgPredicate,
}

impl HirSyntaxFacts {
    pub(crate) fn extract(syntax: &syn::File) -> Self {
        let mut cfg_collector = CfgValidationCollector { items: Vec::new() };
        cfg_collector.visit_file(syntax);

        let mut crate_attrs = Vec::new();
        for attribute in &syntax.attrs {
            if let Some(attr) = parse_sysroot_crate_attr(&attribute.meta) {
                crate_attrs.push(attr);
            }
        }
        let mut sysroot_extern_crates = Vec::new();
        for item in &syntax.items {
            let syn::Item::ExternCrate(extern_crate) = item else {
                continue;
            };
            let name = extern_crate.ident.to_string();
            if matches!(name.as_str(), "alloc" | "core" | "std") {
                let condition = CfgPredicate::All(attribute_predicates(&extern_crate.attrs));
                sysroot_extern_crates.push(SysrootExternCrate { name, condition });
            }
        }

        Self::Parsed {
            condition: CfgPredicate::All(attribute_predicates(&syntax.attrs)),
            cfg_items: cfg_collector.items,
            sysroot: CrateRootSysrootFacts {
                crate_attrs,
                sysroot_extern_crates,
            },
        }
    }

    fn parse_str(text: &str) -> Self {
        match syn::parse_file(text) {
            Ok(syntax) => Self::extract(&syntax),
            Err(_) => Self::ParseError,
        }
    }
}

/// Collects every cfg predicate below the conditions of the code that holds it,
/// because a predicate in code that is not compiled has no effect.
struct CfgValidationCollector {
    items: Vec<CfgValidationItem>,
}

impl CfgValidationCollector {
    /// Visits code whose attributes also apply to each other: when one `cfg`
    /// is false, the others are never evaluated.
    fn visit_conditional(&mut self, attributes: &[Attribute], visit: impl FnOnce(&mut Self)) {
        let predicates = attribute_predicates(attributes);
        if predicates.is_empty() {
            return visit(self);
        }
        let outer = std::mem::take(&mut self.items);
        visit(self);
        let nested = std::mem::replace(&mut self.items, outer);
        self.items.push(CfgValidationItem::CfgAttr {
            predicate: CfgPredicate::All(predicates),
            nested,
        });
    }
}

impl<'ast> syn::visit::Visit<'ast> for CfgValidationCollector {
    fn visit_file(&mut self, node: &'ast syn::File) {
        self.visit_conditional(&node.attrs, |this| syn::visit::visit_file(this, node));
    }

    fn visit_item(&mut self, node: &'ast syn::Item) {
        self.visit_conditional(item_attributes(node), |this| {
            syn::visit::visit_item(this, node);
        });
    }

    fn visit_impl_item(&mut self, node: &'ast syn::ImplItem) {
        self.visit_conditional(impl_item_attributes(node), |this| {
            syn::visit::visit_impl_item(this, node);
        });
    }

    fn visit_trait_item(&mut self, node: &'ast syn::TraitItem) {
        self.visit_conditional(trait_item_attributes(node), |this| {
            syn::visit::visit_trait_item(this, node);
        });
    }

    fn visit_foreign_item(&mut self, node: &'ast syn::ForeignItem) {
        self.visit_conditional(foreign_item_attributes(node), |this| {
            syn::visit::visit_foreign_item(this, node);
        });
    }

    fn visit_field(&mut self, node: &'ast syn::Field) {
        self.visit_conditional(&node.attrs, |this| syn::visit::visit_field(this, node));
    }

    fn visit_variant(&mut self, node: &'ast syn::Variant) {
        self.visit_conditional(&node.attrs, |this| syn::visit::visit_variant(this, node));
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        self.visit_conditional(&node.attrs, |this| syn::visit::visit_local(this, node));
    }

    fn visit_stmt_macro(&mut self, node: &'ast syn::StmtMacro) {
        self.visit_conditional(&node.attrs, |this| {
            syn::visit::visit_stmt_macro(this, node);
        });
    }

    fn visit_arm(&mut self, node: &'ast syn::Arm) {
        self.visit_conditional(&node.attrs, |this| syn::visit::visit_arm(this, node));
    }

    fn visit_bare_fn_arg(&mut self, node: &'ast syn::BareFnArg) {
        self.visit_conditional(&node.attrs, |this| {
            syn::visit::visit_bare_fn_arg(this, node);
        });
    }

    fn visit_field_pat(&mut self, node: &'ast syn::FieldPat) {
        self.visit_conditional(&node.attrs, |this| syn::visit::visit_field_pat(this, node));
    }

    fn visit_pat(&mut self, node: &'ast syn::Pat) {
        self.visit_conditional(pat_attributes(node), |this| {
            syn::visit::visit_pat(this, node)
        });
    }

    fn visit_field_value(&mut self, node: &'ast syn::FieldValue) {
        self.visit_conditional(&node.attrs, |this| {
            syn::visit::visit_field_value(this, node);
        });
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        self.visit_conditional(expr_attributes(node), |this| {
            syn::visit::visit_expr(this, node);
        });
    }

    fn visit_attribute(&mut self, attribute: &'ast Attribute) {
        for name in ["cfg", "cfg_attr"] {
            if attribute.path().is_ident(name) {
                self.items.push(match attribute.meta.require_list() {
                    Ok(list) => parse_cfg_tokens_item(name, list.tokens.clone()),
                    Err(_) => {
                        CfgValidationItem::Invalid(format!("source {name} attribute is malformed"))
                    }
                });
            }
        }
        syn::visit::visit_attribute(self, attribute);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if mac.path.is_ident("cfg") {
            self.items
                .push(parse_cfg_tokens_item("cfg", mac.tokens.clone()));
        }
        syn::visit::visit_macro(self, mac);
    }
}

/// The predicates that must hold for code with these attributes to compile.
fn attribute_predicates(attributes: &[Attribute]) -> Vec<CfgPredicate> {
    cfg_conditions(attributes)
        .iter()
        .map(CfgPredicate::from_condition)
        .collect()
}

fn parse_cfg_tokens_item(name: &str, tokens: TokenStream) -> CfgValidationItem {
    if name == "cfg" {
        return match syn::parse2::<Meta>(tokens) {
            Ok(meta) => CfgValidationItem::Cfg(parse_cfg_predicate(&meta)),
            Err(_) => CfgValidationItem::Invalid("source cfg predicate is malformed".into()),
        };
    }
    let nested =
        match syn::parse::Parser::parse2(Punctuated::<Meta, Token![,]>::parse_terminated, tokens) {
            Ok(nested) => nested,
            Err(_) => {
                return CfgValidationItem::Invalid("source cfg_attr predicate is malformed".into());
            }
        };
    if nested.len() < 2 {
        return CfgValidationItem::Invalid(
            "source cfg_attr attribute requires a predicate and attribute".into(),
        );
    }
    let predicate = parse_cfg_predicate(nested.first().expect("length checked"));
    let nested_items = nested
        .iter()
        .skip(1)
        .filter_map(parse_nested_cfg_validation_item)
        .collect();
    CfgValidationItem::CfgAttr {
        predicate,
        nested: nested_items,
    }
}

fn parse_nested_cfg_validation_item(meta: &Meta) -> Option<CfgValidationItem> {
    let Meta::List(list) = meta else {
        return None;
    };
    if list.path.is_ident("cfg") {
        return Some(match list.parse_args::<Meta>() {
            Ok(predicate) => CfgValidationItem::Cfg(parse_cfg_predicate(&predicate)),
            Err(_) => CfgValidationItem::Invalid("nested source cfg attribute is malformed".into()),
        });
    }
    if list.path.is_ident("cfg_attr") {
        let nested = match list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated) {
            Ok(nested) => nested,
            Err(_) => {
                return Some(CfgValidationItem::Invalid(
                    "nested source cfg_attr attribute is malformed".into(),
                ));
            }
        };
        if nested.len() < 2 {
            return Some(CfgValidationItem::Invalid(
                "nested source cfg_attr attribute requires a predicate and attribute".into(),
            ));
        }
        let predicate = parse_cfg_predicate(nested.first().expect("length checked"));
        let nested_items = nested
            .iter()
            .skip(1)
            .filter_map(parse_nested_cfg_validation_item)
            .collect();
        return Some(CfgValidationItem::CfgAttr {
            predicate,
            nested: nested_items,
        });
    }
    None
}

fn parse_sysroot_crate_attr(meta: &Meta) -> Option<SysrootCrateAttr> {
    if meta.path().is_ident("no_core") {
        return Some(SysrootCrateAttr::NoCore);
    }
    if meta.path().is_ident("no_std") {
        return Some(SysrootCrateAttr::NoStd);
    }
    let Meta::List(list) = meta else {
        return None;
    };
    if !list.path.is_ident("cfg_attr") {
        return None;
    }
    let nested = match list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated) {
        Ok(nested) => nested,
        Err(_) => {
            return Some(SysrootCrateAttr::Invalid(
                "crate-level cfg_attr predicate is malformed".into(),
            ));
        }
    };
    if nested.len() < 2 {
        return Some(SysrootCrateAttr::Invalid(
            "crate-level cfg_attr requires a predicate and attribute".into(),
        ));
    }
    let predicate = parse_cfg_predicate(nested.first().expect("length checked"));
    let nested_attrs = nested
        .iter()
        .skip(1)
        .filter_map(parse_sysroot_crate_attr)
        .collect();
    Some(SysrootCrateAttr::CfgAttr {
        predicate,
        nested: nested_attrs,
    })
}

fn parse_cfg_predicate(meta: &Meta) -> CfgPredicate {
    match meta {
        Meta::Path(path) => match path.get_ident() {
            Some(ident) => CfgPredicate::Flag(ident.to_string()),
            None => CfgPredicate::Invalid("qualified cfg paths are not supported".into()),
        },
        Meta::NameValue(name_value) => {
            let Some(key) = name_value.path.get_ident().map(ToString::to_string) else {
                return CfgPredicate::Invalid("qualified cfg keys are not supported".into());
            };
            let Expr::Lit(ExprLit {
                lit: Lit::Str(value),
                ..
            }) = &name_value.value
            else {
                return CfgPredicate::Invalid("cfg values must be string literals".into());
            };
            CfgPredicate::KeyValue {
                key,
                value: value.value(),
            }
        }
        Meta::List(list) => {
            let Some(operator) = list.path.get_ident().map(ToString::to_string) else {
                return CfgPredicate::Invalid("qualified cfg operators are not supported".into());
            };
            let Ok(nested) = list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            else {
                return CfgPredicate::Invalid(format!(
                    "cfg operator {operator} has malformed arguments"
                ));
            };
            match operator.as_str() {
                "all" => CfgPredicate::All(nested.iter().map(parse_cfg_predicate).collect()),
                "any" => CfgPredicate::Any(nested.iter().map(parse_cfg_predicate).collect()),
                "not" if nested.len() == 1 => {
                    CfgPredicate::Not(Box::new(parse_cfg_predicate(&nested[0])))
                }
                "not" => CfgPredicate::Invalid("cfg not() requires exactly one argument".into()),
                _ => CfgPredicate::Invalid(format!("cfg operator {operator} is not supported")),
            }
        }
    }
}

/// Source text read once through the scanner's confined inventory path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InventorySource {
    pub rel_path: String,
    /// The package whose directory holds the file.
    pub package_index: Option<usize>,
    pub referenced_files: Vec<ReferencedFile>,
    pub text: String,
    pub syntax_facts: Option<HirSyntaxFacts>,
}

/// A file of the inventory that a literal `#[path]` or `include!` names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReferencedFile {
    pub path: String,
    pub condition: CfgPredicate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum HirProjectMode {
    Check,
    Build,
    Test,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HirProjectProfile {
    pub target_triple: String,
    pub mode: HirProjectMode,
    pub requested_features: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct ProjectModelSnapshot {
    pub target_triple: String,
    pub mode: HirProjectMode,
    pub files: Vec<VfsFileSnapshot>,
    pub crates: Vec<CrateSnapshot>,
    pub sysroot_crates: Vec<SysrootCrateSnapshot>,
    pub externals: Vec<ExternalCrateSnapshot>,
    pub issues: Vec<ProjectModelIssue>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct SysrootCrateSnapshot {
    pub name: String,
    pub key: String,
    pub root_path: String,
    pub root_file_id: u32,
    pub dependencies: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct VfsFileSnapshot {
    pub file_id: u32,
    pub path: String,
    pub bytes: usize,
    #[cfg(test)]
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct CrateSnapshot {
    pub key: String,
    pub package: String,
    pub target_name: String,
    pub target_kind: String,
    pub root_path: String,
    pub root_file_id: u32,
    pub edition: String,
    pub feature_resolver: u8,
    pub cfg: Vec<String>,
    pub dependencies: Vec<CrateDependencySnapshot>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(crate) struct CrateDependencySnapshot {
    pub name: String,
    pub crate_key: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ExternalCrateKind {
    Registry,
    Git,
    OutsideOrUnmodeledPath,
    /// A repository package that the model left out because of its cfg. A use
    /// of it is a lost local edge, not an external dependency.
    LeftOutPackage,
    Sysroot,
    BuildDependency,
    ProcMacro,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(crate) struct ExternalCrateSnapshot {
    pub from_crate: String,
    pub name: String,
    pub kind: ExternalCrateKind,
}

/// Issue code of a package left out of the model because of its cfg.
pub(crate) const PACKAGE_CFG_UNDETERMINED: &str = "RUST_HIR_PACKAGE_CFG_UNDETERMINED";
/// Issue code of a target left out of the model because of its kind.
pub(crate) const TARGET_KIND_UNSUPPORTED: &str = "RUST_HIR_TARGET_KIND_UNSUPPORTED";
/// Issue code of a loaded package whose custom cfg names are taken as unset.
pub(crate) const CUSTOM_CFG_UNSET: &str = "RUST_HIR_CUSTOM_CFG_UNSET";

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(crate) struct ProjectModelIssue {
    pub code: String,
    pub path: Option<String>,
    pub reason: String,
}

/// The semantic definition pass consumes the database together with the
/// canonical audit snapshot and stable crate-instance mapping.
pub(crate) struct SafeProjectModel {
    database: RootDatabase,
    snapshot: ProjectModelSnapshot,
    crate_instances: BTreeMap<String, BaseCrate>,
    sysroot_crate_instances: BTreeMap<String, BaseCrate>,
    performance: Vec<ProjectModelPhaseMetric>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProjectModelPhaseMetric {
    pub phase: &'static str,
    pub duration_ms: u64,
    pub items: u64,
    pub bytes: u64,
}

impl SafeProjectModel {
    pub(crate) fn database(&self) -> &RootDatabase {
        &self.database
    }

    pub(crate) fn snapshot(&self) -> &ProjectModelSnapshot {
        &self.snapshot
    }

    /// Stable crate keys paired with the exact rust-analyzer crate instances
    /// created by this model. Root files are not unique in test mode, where a
    /// normal crate and its cfg(test) harness intentionally share one file.
    pub(crate) fn crate_instances(&self) -> &BTreeMap<String, BaseCrate> {
        &self.crate_instances
    }

    pub(crate) fn sysroot_crate_instances(&self) -> &BTreeMap<String, BaseCrate> {
        &self.sysroot_crate_instances
    }

    pub(crate) fn performance(&self) -> &[ProjectModelPhaseMetric] {
        &self.performance
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProjectModelErrorKind {
    UnsupportedInput,
    Incomplete,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProjectModelError {
    pub kind: ProjectModelErrorKind,
    pub path: Option<String>,
    pub reason: String,
}

impl ProjectModelError {
    fn unsupported(path: Option<&str>, reason: impl Into<String>) -> Self {
        Self {
            kind: ProjectModelErrorKind::UnsupportedInput,
            path: path.map(str::to_owned),
            reason: reason.into(),
        }
    }

    fn incomplete(path: Option<&str>, reason: impl Into<String>) -> Self {
        Self {
            kind: ProjectModelErrorKind::Incomplete,
            path: path.map(str::to_owned),
            reason: reason.into(),
        }
    }
}

impl fmt::Display for ProjectModelError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.reason)
    }
}

impl std::error::Error for ProjectModelError {}

#[derive(Clone, Debug)]
struct TargetCfg {
    flags: BTreeSet<String>,
    values: BTreeMap<String, BTreeSet<String>>,
}

impl TargetCfg {
    fn ra_options(&self, features: &BTreeSet<String>, test: bool) -> CfgOptions {
        let mut options = CfgOptions::default();
        for flag in &self.flags {
            options.insert_atom(Symbol::intern(flag));
        }
        if test {
            options.insert_atom(Symbol::intern("test"));
        }
        for (key, values) in &self.values {
            for value in values {
                options.insert_key_value(Symbol::intern(key), Symbol::intern(value));
            }
        }
        for feature in features {
            options.insert_key_value(Symbol::intern("feature"), Symbol::intern(feature));
        }
        options
    }

    fn snapshot(&self, features: &BTreeSet<String>, test: bool) -> Vec<String> {
        let mut result = vec!["true".to_owned()];
        result.extend(self.flags.iter().cloned());
        if test {
            result.push("test".into());
        }
        for (key, values) in &self.values {
            for value in values {
                result.push(format!(r#"{key}="{value}""#));
            }
        }
        for feature in features {
            result.push(format!(r#"feature="{feature}""#));
        }
        result.sort();
        result.dedup();
        result
    }
}

/// Flags that rustc and Cargo define, including `sanitize`, which rustc also
/// sets as a key. Those that `TargetCfg::flags` does not
/// hold are set only for tools and modes other than the check, build, and
/// test profiles modeled here.
fn is_compiler_flag(name: &str) -> bool {
    matches!(
        name,
        "clippy"
            | "debug_assertions"
            | "doc"
            | "docsrs"
            | "doctest"
            | "false"
            | "miri"
            | "proc_macro"
            | "rust_analyzer"
            | "rustfmt"
            | "sanitize"
            | "test"
            | "true"
            | "unix"
            | "windows"
    )
}

/// Compiler-defined cfg names whose value the safe profile does not model.
/// They are never assumed to be unset, because rustc may set them.
fn is_unmodeled_compiler_cfg(name: &str) -> bool {
    name.starts_with("target_")
        || name.starts_with("sanitizer_")
        || matches!(
            name,
            "contract_checks"
                | "fmt_debug"
                | "overflow_checks"
                | "panic"
                | "relocation_model"
                | "ub_checks"
        )
}

/// Why a cfg predicate has no value in the safe project model.
#[derive(Clone, Debug, PartialEq, Eq)]
enum CfgEvaluationError {
    /// The predicate is valid, but its value depends on input that the safe
    /// scan does not have, such as build-script output.
    Undetermined(String),
    Malformed(String),
}

impl CfgEvaluationError {
    fn into_reason(self) -> String {
        match self {
            Self::Undetermined(reason) | Self::Malformed(reason) => reason,
        }
    }
}

type CfgResult<T> = std::result::Result<T, CfgEvaluationError>;

/// The cfg environment of one crate instance.
#[derive(Clone, Copy)]
struct CfgScope<'a> {
    target_cfg: &'a TargetCfg,
    features: &'a BTreeSet<String>,
    test: bool,
    /// The package has a build script, whose `cargo::rustc-cfg` output is
    /// unknown because a safe scan does not run it.
    build_script: bool,
}

impl CfgScope<'_> {
    fn flag_value(&self, flag: &str) -> CfgResult<CfgValue> {
        match flag {
            "true" => Ok(true.into()),
            "test" => Ok(self.test.into()),
            _ if is_compiler_flag(flag) => Ok(self.target_cfg.flags.contains(flag).into()),
            _ => self.custom_cfg_value("flag", flag),
        }
    }

    fn key_value(&self, key: &str, value: &str) -> CfgResult<CfgValue> {
        if key == "feature" {
            return Ok(self.features.contains(value).into());
        }
        match self.target_cfg.values.get(key) {
            Some(values) => Ok(values.contains(value).into()),
            None if is_compiler_flag(key) => Ok(false.into()),
            None => self.custom_cfg_value("key", key),
        }
    }

    /// A custom cfg comes from a build script or from `RUSTFLAGS`. The safe
    /// profile has no `RUSTFLAGS`, so without a build script it is unset.
    fn custom_cfg_value(&self, kind: &str, name: &str) -> CfgResult<CfgValue> {
        if is_unmodeled_compiler_cfg(name) {
            return Err(CfgEvaluationError::Undetermined(format!(
                "cfg {kind} {name} is set by the compiler and is not modeled by the safe scan"
            )));
        }
        if self.build_script {
            return Err(CfgEvaluationError::Undetermined(format!(
                "custom cfg {kind} {name} is unavailable without build-script output"
            )));
        }
        let mut unset = CfgValue::from(false);
        unset.assumed.insert(name.to_owned());
        Ok(unset)
    }
}

/// The value of a cfg predicate and the assumptions that it depends on.
struct CfgValue {
    value: bool,
    assumed: BTreeSet<String>,
}

impl From<bool> for CfgValue {
    /// A value that depends on no assumption.
    fn from(value: bool) -> Self {
        Self {
            value,
            assumed: BTreeSet::new(),
        }
    }
}

#[derive(Clone, Debug)]
struct PendingCrate {
    package_index: usize,
    key: String,
    target: Target,
    target_kind: TargetKind,
    root_file_id: FileId,
    root_file_raw: u32,
    edition: Edition,
    cfg: CfgOptions,
    cfg_snapshot: Vec<String>,
    test: bool,
    dev_dependencies: bool,
    sysroot_dependencies: BTreeSet<String>,
}

type BuiltVfs = (
    FileSet,
    FileSet,
    Vec<(FileId, String)>,
    Vec<VfsFileSnapshot>,
    BTreeMap<String, FileId>,
    BTreeMap<String, FileId>,
    Vec<usize>,
);

/// Builds an atomic, inventory-only rust-analyzer database.
///
/// Failure returns no partial database. rust-analyzer's required proc-macro
/// cwd field receives a fixed inert absolute sentinel; no proc macro is
/// registered and the sentinel is never inspected.
#[cfg(test)]
pub(crate) fn build_safe_project_model(
    packages: &[Package],
    inventory: &[InventorySource],
    profile: &HirProjectProfile,
    neutral_cwd: &Path,
) -> std::result::Result<SafeProjectModel, ProjectModelError> {
    build_safe_project_model_with_sysroot(packages, inventory, None, profile, neutral_cwd)
}

#[cfg(test)]
pub(crate) fn build_safe_project_model_with_sysroot(
    packages: &[Package],
    inventory: &[InventorySource],
    sysroot: Option<&AttestedSysroot>,
    profile: &HirProjectProfile,
    neutral_cwd: &Path,
) -> std::result::Result<SafeProjectModel, ProjectModelError> {
    build_safe_project_model_with_sysroot_owned(
        packages,
        inventory.to_vec(),
        sysroot.cloned(),
        profile,
        neutral_cwd,
    )
}

pub(crate) fn build_safe_project_model_with_sysroot_owned(
    packages: &[Package],
    mut inventory: Vec<InventorySource>,
    sysroot: Option<AttestedSysroot>,
    profile: &HirProjectProfile,
    _neutral_cwd: &Path,
) -> std::result::Result<SafeProjectModel, ProjectModelError> {
    let total_started = Instant::now();
    let planning_started = Instant::now();
    let target_cfg = supported_target_cfg(&profile.target_triple)?;
    if packages.is_empty() {
        return Err(ProjectModelError::incomplete(
            None,
            "confined Cargo metadata contains no packages",
        ));
    }
    let cargo_profile = if profile.mode == HirProjectMode::Test {
        "test"
    } else {
        "dev"
    };
    if let Some(package) = packages.iter().find(|package| {
        package.is_analysis_root && package.cfg_profile_overrides.contains(cargo_profile)
    }) {
        return Err(ProjectModelError::unsupported(
            Some(&package.manifest_path),
            format!("Cargo profile {cargo_profile} overrides cfg-affecting compiler settings"),
        ));
    }

    let forbidden_roots: BTreeSet<_> = packages
        .iter()
        .flat_map(|package| package.targets.iter())
        .filter(|target| target.kind == "custom-build" || target.proc_macro)
        .map(|target| target.src_path.clone())
        .collect();
    let proc_macro_packages: BTreeSet<_> = packages
        .iter()
        .enumerate()
        .filter(|(_, package)| {
            package.targets.iter().any(|target| target.proc_macro)
                && !package
                    .targets
                    .iter()
                    .any(|target| hir_target_kind(&target.kind).is_some() && !target.proc_macro)
        })
        .map(|(index, _)| index)
        .collect();
    let (package_features, active_packages) = resolve_package_features(
        packages,
        &profile.requested_features,
        profile,
        &target_cfg,
        &proc_macro_packages,
    )?;
    let mut excluded_packages: BTreeSet<_> = (0..packages.len())
        .filter(|index| proc_macro_packages.contains(index) || !active_packages.contains(index))
        .collect();
    for source in &mut inventory {
        source
            .syntax_facts
            .get_or_insert_with(|| HirSyntaxFacts::parse_str(&source.text));
    }
    let mut performance = vec![ProjectModelPhaseMetric {
        phase: "rust_hir_model_planning",
        duration_ms: elapsed_ms(planning_started),
        items: packages.len() as u64,
        bytes: 0,
    }];
    let has_sysroot = sysroot.is_some();
    let vfs_started = Instant::now();
    let (
        file_set,
        mut library_file_set,
        mut file_text,
        file_snapshots,
        files_by_path,
        sysroot_files_by_path,
        admitted_inventory_indices,
    ) = build_vfs(
        &mut inventory,
        sysroot,
        packages.len(),
        &forbidden_roots,
        &excluded_packages,
    )?;
    let vfs_bytes = file_text.iter().map(|(_, text)| text.len() as u64).sum();
    performance.push(ProjectModelPhaseMetric {
        phase: "rust_hir_vfs",
        duration_ms: elapsed_ms(vfs_started),
        items: file_text.len() as u64,
        bytes: vfs_bytes,
    });
    let desugar_items_file = if has_sysroot {
        None
    } else {
        Some(add_desugar_items_file(
            &mut library_file_set,
            &mut file_text,
        )?)
    };
    let crate_graph_started = Instant::now();
    let inputs = CrateGraphInputs {
        packages,
        inventory: &inventory,
        profile,
        target_cfg: &target_cfg,
        package_features: &package_features,
        has_sysroot,
        desugar_items_file,
        file_snapshots: &file_snapshots,
        files_by_path: &files_by_path,
        sysroot_files_by_path: &sysroot_files_by_path,
        admitted_inventory_indices: &admitted_inventory_indices,
    };
    let mut undetermined_packages = BTreeMap::new();
    let mut assembly = assemble_crates(&inputs, &excluded_packages, &undetermined_packages)?;
    performance.push(ProjectModelPhaseMetric {
        phase: "rust_hir_crate_graph",
        duration_ms: elapsed_ms(crate_graph_started),
        items: (assembly.crates.len() + assembly.sysroot_crates.len()) as u64,
        bytes: 0,
    });
    let database_apply_started = Instant::now();
    let mut change = ChangeWithProcMacros::default();
    change.set_roots(vec![
        SourceRoot::new_local(file_set),
        SourceRoot::new_library(library_file_set),
    ]);
    let mut original_texts = FileChange::default();
    for ((file_id, text), inventory_index) in file_text.iter_mut().zip(&admitted_inventory_indices)
    {
        if file_cfg_is_uncertain(&inputs, &assembly.pending, &inventory[*inventory_index]) {
            let module_text = without_file_cfg(text);
            original_texts.change_file(*file_id, Some(std::mem::replace(text, module_text)));
        }
    }
    for (file_id, text) in file_text {
        change.change_file(file_id, Some(text));
    }
    let mut database = RootDatabase::default();
    let mut instances = install_crates(&mut database, change, &mut assembly);
    // An item behind an undetermined cfg can shadow or replace any other item
    // of its crate, so no resolution inside that crate would be exact. For
    // simplicity the whole package of such a crate is left out.
    // Only rust-analyzer knows which files a crate compiles, so the crate
    // graph is installed first and then again without those packages. It lists
    // no file that its own `#![cfg(..)]` disables, so such an attribute with an
    // uncertain value is taken out of the text until all files are known.
    let assumed_cfgs = loop {
        let report = inspect_compiled_cfgs(&inputs, &database, &assembly, &instances)?;
        if report.undetermined.is_empty() {
            break report.assumed;
        }
        for (package_index, undetermined) in report.undetermined {
            excluded_packages.insert(package_index);
            undetermined_packages.insert(package_index, undetermined);
        }
        assembly = assemble_crates(&inputs, &excluded_packages, &undetermined_packages)?;
        instances = install_crates(
            &mut database,
            ChangeWithProcMacros::default(),
            &mut assembly,
        );
    };
    original_texts.apply(&mut database);
    let CrateAssembly {
        crates,
        sysroot_crates,
        externals,
        mut issues,
        ..
    } = assembly;
    issues.extend(
        undetermined_packages
            .iter()
            .map(|(package_index, undetermined)| ProjectModelIssue {
                code: PACKAGE_CFG_UNDETERMINED.into(),
                path: Some(undetermined.path.clone()),
                reason: format!(
                    "package {} was not loaded by the safe project model: {}",
                    packages[*package_index].name, undetermined.reason
                ),
            }),
    );
    issues.extend(assumed_cfg_issues(
        &inputs,
        &excluded_packages,
        assumed_cfgs,
    ));
    issues.sort();
    issues.dedup();
    let snapshot = ProjectModelSnapshot {
        target_triple: profile.target_triple.clone(),
        mode: profile.mode,
        files: file_snapshots,
        crates,
        sysroot_crates,
        externals,
        issues,
    };
    performance.push(ProjectModelPhaseMetric {
        phase: "rust_hir_database_apply",
        duration_ms: elapsed_ms(database_apply_started),
        items: snapshot.files.len() as u64,
        bytes: vfs_bytes,
    });
    performance.push(ProjectModelPhaseMetric {
        phase: "rust_hir_project_total",
        duration_ms: elapsed_ms(total_started),
        items: (snapshot.files.len() + snapshot.crates.len() + snapshot.sysroot_crates.len())
            as u64,
        bytes: vfs_bytes,
    });
    Ok(SafeProjectModel {
        database,
        snapshot,
        crate_instances: instances.local,
        sysroot_crate_instances: instances.sysroot,
        performance,
    })
}

/// The parts of the project model that stay the same when a package is left out.
struct CrateGraphInputs<'a> {
    packages: &'a [Package],
    inventory: &'a [InventorySource],
    profile: &'a HirProjectProfile,
    target_cfg: &'a TargetCfg,
    package_features: &'a [BTreeSet<String>],
    has_sysroot: bool,
    /// Where the lang item declarations are, for a model without a sysroot.
    desugar_items_file: Option<FileId>,
    file_snapshots: &'a [VfsFileSnapshot],
    files_by_path: &'a BTreeMap<String, FileId>,
    sysroot_files_by_path: &'a BTreeMap<String, FileId>,
    admitted_inventory_indices: &'a [usize],
}

impl CrateGraphInputs<'_> {
    fn cfg_scope(&self, krate: &PendingCrate) -> CfgScope<'_> {
        CfgScope {
            target_cfg: self.target_cfg,
            features: &self.package_features[krate.package_index],
            test: krate.test,
            build_script: self.packages[krate.package_index].build_script.is_some(),
        }
    }
}

/// The crates of every package that is not excluded.
struct CrateAssembly {
    graph: CrateGraphBuilder,
    pending: Vec<PendingCrate>,
    builder_ids: BTreeMap<String, CrateBuilderId>,
    sysroot_builder_ids: BTreeMap<String, CrateBuilderId>,
    crates: Vec<CrateSnapshot>,
    sysroot_crates: Vec<SysrootCrateSnapshot>,
    externals: Vec<ExternalCrateSnapshot>,
    issues: Vec<ProjectModelIssue>,
}

/// The installed rust-analyzer crates by crate key.
struct CrateInstances {
    local: BTreeMap<String, BaseCrate>,
    sysroot: BTreeMap<String, BaseCrate>,
}

/// Installs the crate graph in place of an earlier one.
fn install_crates(
    database: &mut RootDatabase,
    mut change: ChangeWithProcMacros,
    assembly: &mut CrateAssembly,
) -> CrateInstances {
    change.set_crate_graph(std::mem::take(&mut assembly.graph));
    debug_assert!(change.proc_macros.is_none());
    let crate_id_map = change
        .source_change
        .apply(database)
        .expect("safe project model always installs a crate graph");
    let instances = |builder_ids: &BTreeMap<String, CrateBuilderId>| {
        builder_ids
            .iter()
            .map(|(key, builder_id)| {
                let krate = crate_id_map
                    .get(builder_id)
                    .copied()
                    .expect("every crate builder ID is installed");
                (key.clone(), krate)
            })
            .collect()
    };
    CrateInstances {
        local: instances(&assembly.builder_ids),
        sysroot: instances(&assembly.sysroot_builder_ids),
    }
}

fn assemble_crates(
    inputs: &CrateGraphInputs<'_>,
    excluded_packages: &BTreeSet<usize>,
    undetermined_packages: &BTreeMap<usize, UndeterminedCfg>,
) -> std::result::Result<CrateAssembly, ProjectModelError> {
    let CrateGraphInputs {
        packages,
        inventory,
        profile,
        target_cfg,
        package_features,
        has_sysroot,
        desugar_items_file,
        file_snapshots,
        files_by_path,
        sysroot_files_by_path,
        admitted_inventory_indices,
    } = *inputs;
    let proc_macro_cwd = inert_proc_macro_cwd();
    let mut issues = Vec::new();
    let mut externals = Vec::new();
    let mut pending = Vec::new();
    for (package_index, package) in packages.iter().enumerate() {
        if excluded_packages.contains(&package_index) {
            continue;
        }
        let features = &package_features[package_index];
        for target in sorted_targets(package) {
            if !package.is_analysis_root && target.kind != "lib" {
                continue;
            }
            if target.kind == "custom-build" {
                issues.push(ProjectModelIssue {
                    code: "BUILD_SCRIPT_NOT_EXECUTED".into(),
                    path: Some(target.src_path.clone()),
                    reason: "custom build target was not loaded by the safe project model".into(),
                });
                continue;
            }
            if target.proc_macro {
                issues.push(ProjectModelIssue {
                    code: "PROC_MACRO_NOT_EXECUTED".into(),
                    path: Some(target.src_path.clone()),
                    reason: "procedural macro target was not loaded by the safe project model"
                        .into(),
                });
                continue;
            }
            let Some(target_kind) = hir_target_kind(&target.kind) else {
                issues.push(ProjectModelIssue {
                    code: TARGET_KIND_UNSUPPORTED.into(),
                    path: Some(target.src_path.clone()),
                    reason: format!(
                        "Cargo target kind {} was not loaded by the safe project model",
                        target.kind
                    ),
                });
                continue;
            };
            if !target_selected_for_profile(package, target, profile)
                || !target_required_features_are_enabled(target, features)
            {
                continue;
            }
            let edition = target.edition.parse::<Edition>().map_err(|_| {
                ProjectModelError::unsupported(
                    Some(&target.src_path),
                    format!("Rust edition {} is not supported", target.edition),
                )
            })?;
            let root_file_id = files_by_path
                .get(&target.src_path)
                .copied()
                .ok_or_else(|| {
                    ProjectModelError::incomplete(
                        Some(&target.src_path),
                        "Cargo target crate root is missing from the admitted source inventory",
                    )
                })?;
            let key = crate_key(package, target);
            let root_file_index = root_file_id.index() as usize;
            let inventory_index = admitted_inventory_indices[root_file_index];
            let root_file_raw = file_snapshots[root_file_index].file_id;
            debug_assert_eq!(file_snapshots[root_file_index].path, target.src_path);
            for CrateTestMode {
                test,
                unit_test_harness,
                dev_dependencies,
            } in crate_test_modes(package, target, profile)
            {
                let sysroot_dependencies = crate_sysroot_dependencies(
                    &inventory[inventory_index],
                    package_index,
                    &target.src_path,
                    CfgScope {
                        target_cfg,
                        features,
                        test,
                        build_script: package.build_script.is_some(),
                    },
                )?;
                pending.push(PendingCrate {
                    package_index,
                    key: if unit_test_harness {
                        format!("{key}#unit-test")
                    } else {
                        key.clone()
                    },
                    target: target.clone(),
                    target_kind,
                    root_file_id,
                    root_file_raw,
                    edition,
                    cfg: target_cfg.ra_options(features, test),
                    cfg_snapshot: target_cfg.snapshot(features, test),
                    test,
                    dev_dependencies,
                    sysroot_dependencies,
                });
            }
        }
    }
    if pending.is_empty() {
        if let Some(undetermined) = undetermined_packages.values().next() {
            return Err(ProjectModelError::unsupported(
                Some(&undetermined.path),
                undetermined.reason.clone(),
            ));
        }
        return Err(ProjectModelError::incomplete(
            None,
            "confined Cargo metadata contains no supported crate targets",
        ));
    }
    pending.sort_by(|left, right| left.key.cmp(&right.key));

    let mut graph = CrateGraphBuilder::default();
    let workspace_data = Arc::new(CrateWorkspaceData {
        target: Err("safe project model does not load a target layout".into()),
        toolchain: Some(
            ra_ap_ide_db::base_db::Version::parse(RUST_TOOLCHAIN_BASELINE)
                .expect("verified Rust baseline is valid semver"),
        ),
    });
    let mut sysroot_builder_ids = BTreeMap::new();
    let mut sysroot_crates = Vec::new();
    if has_sysroot {
        let empty_features = BTreeSet::new();
        let cfg = target_cfg.ra_options(&empty_features, false);
        for (name, origin, dependencies) in [
            ("core", LangCrateOrigin::Core, Vec::<String>::new()),
            ("alloc", LangCrateOrigin::Alloc, vec!["core".into()]),
            (
                "std",
                LangCrateOrigin::Std,
                vec!["alloc".into(), "core".into()],
            ),
        ] {
            let root_path = format!("library/{name}/src/lib.rs");
            let root_file_id = sysroot_files_by_path
                .get(&root_path)
                .copied()
                .ok_or_else(|| {
                    ProjectModelError::incomplete(
                        Some(&root_path),
                        "attested sysroot crate root is missing from its inventory",
                    )
                })?;
            let snapshot_path = format!("rust-sysroot/{root_path}");
            let root_file_raw = file_snapshots[root_file_id.index() as usize].file_id;
            debug_assert_eq!(
                file_snapshots[root_file_id.index() as usize].path,
                snapshot_path
            );
            let builder_id = graph.add_crate_root(
                root_file_id,
                Edition::Edition2024,
                Some(CrateDisplayName::from_canonical_name(name)),
                Some(RUST_TOOLCHAIN_BASELINE.into()),
                cfg.clone(),
                Some(cfg.clone()),
                Env::default(),
                CrateOrigin::Lang(origin),
                Vec::new(),
                LIBRARY_TARGET,
                proc_macro_cwd.clone(),
                workspace_data.clone(),
            );
            let key = format!("rust-sysroot#{name}");
            sysroot_builder_ids.insert(name.to_owned(), builder_id);
            sysroot_crates.push(SysrootCrateSnapshot {
                name: name.into(),
                key,
                root_path: snapshot_path,
                root_file_id: root_file_raw,
                dependencies,
            });
        }
        for (from_name, dependency_name) in [("alloc", "core"), ("std", "alloc"), ("std", "core")] {
            graph
                .add_dep(
                    sysroot_builder_ids[from_name],
                    DependencyBuilder::new(
                        CrateName::normalize_dashes(dependency_name),
                        sysroot_builder_ids[dependency_name],
                    ),
                )
                .map_err(|_| {
                    ProjectModelError::incomplete(
                        None,
                        "attested sysroot crate dependency graph contains a cycle",
                    )
                })?;
        }
    }
    let desugar_items = desugar_items_file.map(|file_id| {
        add_desugar_items_crate(&mut graph, file_id, &proc_macro_cwd, &workspace_data)
    });
    let mut builder_ids = BTreeMap::new();
    for krate in &pending {
        let package = &packages[krate.package_index];
        let builder_id = graph.add_crate_root(
            krate.root_file_id,
            krate.edition,
            Some(CrateDisplayName::from_canonical_name(&krate.target.name)),
            Some(package.version.clone()),
            krate.cfg.clone(),
            Some(krate.cfg.clone()),
            Env::default(),
            CrateOrigin::Local {
                repo: None,
                name: Some(Symbol::intern(&package.name)),
            },
            Vec::new(),
            krate.target_kind,
            proc_macro_cwd.clone(),
            workspace_data.clone(),
        );
        builder_ids.insert(krate.key.clone(), builder_id);
    }

    let packages_by_dir: BTreeMap<_, _> = packages
        .iter()
        .enumerate()
        .map(|(index, package)| (package.dir.clone(), index))
        .collect();
    let lib_crates = linkable_library_crates(&pending);
    let mut dependencies_by_crate: BTreeMap<String, BTreeSet<CrateDependencySnapshot>> =
        BTreeMap::new();
    for krate in &pending {
        let package = &packages[krate.package_index];
        let mut dependencies = BTreeSet::new();

        if krate.target.kind != "lib"
            && let Some(lib_key) = lib_crates.get(&krate.package_index)
        {
            dependencies.insert(CrateDependencySnapshot {
                name: package
                    .targets
                    .iter()
                    .find(|target| crate_key(package, target) == *lib_key)
                    .map(|target| target.name.replace('-', "_"))
                    .unwrap_or_else(|| package.name.replace('-', "_")),
                crate_key: lib_key.clone(),
            });
        }

        for dependency in sorted_dependencies(package) {
            if dependency.kind == DependencyKind::Build {
                externals.push(ExternalCrateSnapshot {
                    from_crate: krate.key.clone(),
                    name: dependency.alias.clone(),
                    kind: ExternalCrateKind::BuildDependency,
                });
                continue;
            }
            if dependency.kind == DependencyKind::Development
                && (!package.is_analysis_root || !krate.dev_dependencies)
            {
                continue;
            }
            let active_features = &package_features[krate.package_index];
            if dependency.optional
                && !optional_dependency_enabled(package, dependency, active_features)
            {
                continue;
            }
            match dependency_applies(dependency, &profile.target_triple, target_cfg) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(reason) => {
                    return Err(ProjectModelError::unsupported(
                        Some(&package.manifest_path),
                        reason,
                    ));
                }
            }
            let Some(path) = dependency.path.as_ref() else {
                externals.push(ExternalCrateSnapshot {
                    from_crate: krate.key.clone(),
                    name: dependency.alias.clone(),
                    kind: if dependency
                        .source
                        .as_deref()
                        .is_some_and(|source| source.starts_with("git+"))
                    {
                        ExternalCrateKind::Git
                    } else {
                        ExternalCrateKind::Registry
                    },
                });
                continue;
            };
            let Some(dependency_package) = packages_by_dir.get(path).copied() else {
                externals.push(ExternalCrateSnapshot {
                    from_crate: krate.key.clone(),
                    name: dependency.alias.clone(),
                    kind: ExternalCrateKind::OutsideOrUnmodeledPath,
                });
                continue;
            };
            let Some(dependency_key) = lib_crates.get(&dependency_package) else {
                let proc_macro = packages[dependency_package]
                    .targets
                    .iter()
                    .any(|target| target.proc_macro);
                externals.push(ExternalCrateSnapshot {
                    from_crate: krate.key.clone(),
                    name: dependency.alias.clone(),
                    kind: if proc_macro {
                        ExternalCrateKind::ProcMacro
                    } else if undetermined_packages.contains_key(&dependency_package) {
                        ExternalCrateKind::LeftOutPackage
                    } else {
                        ExternalCrateKind::OutsideOrUnmodeledPath
                    },
                });
                continue;
            };
            dependencies.insert(CrateDependencySnapshot {
                name: dependency.alias.replace('-', "_"),
                crate_key: dependency_key.clone(),
            });
        }
        dependencies_by_crate.insert(krate.key.clone(), dependencies);
        if !has_sysroot {
            for name in &krate.sysroot_dependencies {
                externals.push(ExternalCrateSnapshot {
                    from_crate: krate.key.clone(),
                    name: name.clone(),
                    kind: ExternalCrateKind::Sysroot,
                });
            }
        }
    }

    for krate in &pending {
        let from = builder_ids[&krate.key];
        for dependency in &dependencies_by_crate[&krate.key] {
            let to = builder_ids[&dependency.crate_key];
            graph
                .add_dep(
                    from,
                    DependencyBuilder::new(CrateName::normalize_dashes(&dependency.name), to),
                )
                .map_err(|_| {
                    ProjectModelError::incomplete(
                        Some(&krate.target.src_path),
                        "local crate dependency graph contains a cycle",
                    )
                })?;
        }
        if let Some(to) = desugar_items {
            graph
                .add_dep(
                    from,
                    DependencyBuilder::new(CrateName::normalize_dashes(DESUGAR_ITEMS_CRATE), to),
                )
                .expect("a crate without dependencies cannot close a cycle");
        }
        for name in &krate.sysroot_dependencies {
            if let Some(to) = sysroot_builder_ids.get(name) {
                graph
                    .add_dep(
                        from,
                        DependencyBuilder::new(CrateName::normalize_dashes(name), *to),
                    )
                    .map_err(|_| {
                        ProjectModelError::incomplete(
                            Some(&krate.target.src_path),
                            "local-to-sysroot crate dependency graph contains a cycle",
                        )
                    })?;
            }
        }
    }

    externals.sort();
    externals.dedup();
    if !externals.is_empty() {
        issues.push(ProjectModelIssue {
            code: "RUST_HIR_EXTERNAL_DEFINITION_UNAVAILABLE".into(),
            path: None,
            reason: if has_sysroot {
                "external dependency definitions were not loaded".into()
            } else {
                "external crate definitions and sysroot source were not loaded".into()
            },
        });
    }
    if !has_sysroot {
        issues.push(ProjectModelIssue {
            code: "RUST_HIR_SYSROOT_UNAVAILABLE".into(),
            path: None,
            reason: "no core-attested bundled Rust sysroot was available".into(),
        });
    }

    let crates = pending
        .iter()
        .map(|krate| {
            let package = &packages[krate.package_index];
            let mut dependencies: Vec<_> =
                dependencies_by_crate[&krate.key].iter().cloned().collect();
            if has_sysroot {
                dependencies.extend(krate.sysroot_dependencies.iter().map(|name| {
                    CrateDependencySnapshot {
                        name: name.clone(),
                        crate_key: format!("rust-sysroot#{name}"),
                    }
                }));
                dependencies.sort();
            }
            CrateSnapshot {
                key: krate.key.clone(),
                package: package.name.clone(),
                target_name: krate.target.name.clone(),
                target_kind: krate.target.kind.clone(),
                root_path: krate.target.src_path.clone(),
                root_file_id: krate.root_file_raw,
                edition: krate.target.edition.clone(),
                feature_resolver: package.feature_resolver,
                cfg: krate.cfg_snapshot.clone(),
                dependencies,
            }
        })
        .collect();
    Ok(CrateAssembly {
        graph,
        pending,
        builder_ids,
        sysroot_builder_ids,
        crates,
        sysroot_crates,
        externals,
        issues,
    })
}

pub(crate) const LIBRARY_TARGET: TargetKind = TargetKind::Lib {
    is_proc_macro: false,
};
const DESUGAR_ITEMS_CRATE: &str = "depgraph-desugar-items";

/// The pinned rust-analyzer drops `for`, `?`, and most range expressions, with
/// the calls inside, when the crate graph lacks the lang items of `core`.
/// This worker-owned file declares those items for runs without an attested
/// sysroot. It comes after every other file, so their indices stay the same.
fn add_desugar_items_file(
    file_set: &mut FileSet,
    file_text: &mut Vec<(FileId, String)>,
) -> std::result::Result<FileId, ProjectModelError> {
    let file_id = FileId::from_raw(u32::try_from(file_text.len()).map_err(|_| {
        ProjectModelError::incomplete(None, "source inventory contains too many files")
    })?);
    file_set.insert(
        file_id,
        VfsPath::new_virtual_path("/desugar-items/lib.rs".into()),
    );
    file_text.push((file_id, include_str!("hir_desugar_items.rs").to_owned()));
    Ok(file_id)
}

/// Adds the crate of [`add_desugar_items_file`]. No source names it, and the
/// reported model leaves it out.
fn add_desugar_items_crate(
    graph: &mut CrateGraphBuilder,
    file_id: FileId,
    proc_macro_cwd: &Arc<AbsPathBuf>,
    workspace_data: &Arc<CrateWorkspaceData>,
) -> CrateBuilderId {
    graph.add_crate_root(
        file_id,
        Edition::Edition2024,
        None,
        None,
        CfgOptions::default(),
        None,
        Env::default(),
        CrateOrigin::Library {
            repo: None,
            name: Symbol::intern(DESUGAR_ITEMS_CRATE),
        },
        Vec::new(),
        LIBRARY_TARGET,
        proc_macro_cwd.clone(),
        workspace_data.clone(),
    )
}

fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis().try_into().unwrap_or(u64::MAX)
}

fn crate_sysroot_dependencies(
    source: &InventorySource,
    package_index: usize,
    root_path: &str,
    scope: CfgScope<'_>,
) -> std::result::Result<BTreeSet<String>, ProjectModelError> {
    if source.package_index != Some(package_index) || source.rel_path != root_path {
        return Err(ProjectModelError::incomplete(
            Some(root_path),
            "Cargo target crate root is missing from the admitted source inventory",
        ));
    }
    let Some(HirSyntaxFacts::Parsed {
        condition, sysroot, ..
    }) = &source.syntax_facts
    else {
        return Err(ProjectModelError::incomplete(
            Some(root_path),
            "Rust crate root attributes could not be safely inventoried",
        ));
    };
    if evaluate_cfg_predicate(condition, scope) == Ok(false) {
        // The crate is empty, so its other attributes have no effect.
        return Ok(BTreeSet::from(["core".to_owned(), "std".to_owned()]));
    }
    let mut no_std = false;
    let mut no_core = false;
    for attribute in &sysroot.crate_attrs {
        apply_sysroot_crate_attr(attribute, scope, &mut no_std, &mut no_core).map_err(|error| {
            ProjectModelError::unsupported(Some(root_path), error.into_reason())
        })?;
    }
    if no_core {
        return Err(ProjectModelError::unsupported(
            Some(root_path),
            "no_core crates are not supported by the attested sysroot dependency model",
        ));
    }

    let mut dependencies = BTreeSet::from(["core".to_owned()]);
    if !no_std {
        dependencies.insert("std".into());
    }
    for extern_crate in &sysroot.sysroot_extern_crates {
        if provisional_cfg_value(&extern_crate.condition, scope)
            .map_err(|error| ProjectModelError::unsupported(Some(root_path), error.into_reason()))?
        {
            dependencies.insert(extern_crate.name.clone());
        }
    }
    Ok(dependencies)
}

fn apply_sysroot_crate_attr(
    attr: &SysrootCrateAttr,
    scope: CfgScope<'_>,
    no_std: &mut bool,
    no_core: &mut bool,
) -> CfgResult<()> {
    match attr {
        SysrootCrateAttr::NoCore => {
            *no_core = true;
            Ok(())
        }
        SysrootCrateAttr::NoStd => {
            *no_std = true;
            Ok(())
        }
        SysrootCrateAttr::Invalid(reason) => Err(CfgEvaluationError::Malformed(reason.clone())),
        SysrootCrateAttr::CfgAttr { predicate, nested } => {
            if provisional_cfg_value(predicate, scope)? {
                for nested_attribute in nested {
                    apply_sysroot_crate_attr(nested_attribute, scope, no_std, no_core)?;
                }
            }
            Ok(())
        }
    }
}

/// The value of a predicate in a crate root. `inspect_compiled_cfgs` leaves out
/// the package if that value is undetermined, so until then any value will do.
fn provisional_cfg_value(predicate: &CfgPredicate, scope: CfgScope<'_>) -> CfgResult<bool> {
    match evaluate_cfg_predicate(predicate, scope) {
        Err(CfgEvaluationError::Undetermined(_)) => Ok(false),
        value => value,
    }
}

fn inert_proc_macro_cwd() -> Arc<AbsPathBuf> {
    let path = if cfg!(windows) {
        "C:/__depgraph_inert_proc_macro__"
    } else {
        "/__depgraph_inert_proc_macro__"
    };
    Arc::new(AbsPathBuf::try_from(path).expect("fixed proc-macro sentinel path is absolute"))
}

#[cfg(test)]
fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

/// Whether the value of the file's own `#![cfg(..)]` attributes is undetermined
/// or assumed for one of the crates.
fn file_cfg_is_uncertain(
    inputs: &CrateGraphInputs<'_>,
    crates: &[PendingCrate],
    source: &InventorySource,
) -> bool {
    let Some(HirSyntaxFacts::Parsed { condition, .. }) = &source.syntax_facts else {
        return false;
    };
    // Most files have no cfg of their own.
    if matches!(condition, CfgPredicate::All(predicates) if predicates.is_empty()) {
        return false;
    }
    crates.iter().any(|krate| {
        evaluate_cfg(condition, inputs.cfg_scope(krate))
            .map_or(true, |result| !result.assumed.is_empty())
    })
}

/// Removes the `#![cfg(..)]` and `#![cfg_attr(..)]` attributes of a file.
fn without_file_cfg(text: &str) -> String {
    let file = ra_ap_syntax::SourceFile::parse(text, Edition::CURRENT).tree();
    let mut text = text.to_owned();
    let cfg_attributes: Vec<_> = file
        .attrs()
        .filter(|attribute| matches!(attribute.simple_name().as_deref(), Some("cfg" | "cfg_attr")))
        .map(|attribute| attribute.syntax().text_range())
        .collect();
    for range in cfg_attributes.into_iter().rev() {
        text.replace_range(std::ops::Range::<usize>::from(range), "");
    }
    text
}

fn build_vfs(
    inventory: &mut [InventorySource],
    sysroot: Option<AttestedSysroot>,
    package_count: usize,
    forbidden_roots: &BTreeSet<String>,
    excluded_packages: &BTreeSet<usize>,
) -> std::result::Result<BuiltVfs, ProjectModelError> {
    let mut admitted = BTreeMap::new();
    for (inventory_index, source) in inventory.iter_mut().enumerate() {
        validate_inventory_path(&source.rel_path)?;
        let Some(package_index) = source.package_index else {
            continue;
        };
        if package_index >= package_count {
            return Err(ProjectModelError::incomplete(
                Some(&source.rel_path),
                "source inventory refers to an unknown Cargo package",
            ));
        }
        if excluded_packages.contains(&package_index) {
            continue;
        }
        if forbidden_roots.contains(&source.rel_path) {
            continue;
        }
        let text = std::mem::take(&mut source.text);
        if admitted
            .insert(source.rel_path.clone(), (inventory_index, text))
            .is_some()
        {
            return Err(ProjectModelError::incomplete(
                Some(&source.rel_path),
                "source inventory contains a duplicate path",
            ));
        }
    }
    let mut file_set = FileSet::default();
    let sysroot_file_count = sysroot.as_ref().map_or(0, |sysroot| sysroot.files.len());
    let mut file_text = Vec::with_capacity(admitted.len() + sysroot_file_count);
    let mut snapshots = Vec::with_capacity(admitted.len() + sysroot_file_count);
    let mut admitted_inventory_indices = Vec::with_capacity(admitted.len());
    let mut files_by_path = BTreeMap::new();
    for (index, (path, (inventory_index, text))) in admitted.into_iter().enumerate() {
        let raw = u32::try_from(index).map_err(|_| {
            ProjectModelError::incomplete(None, "source inventory contains too many files")
        })?;
        let file_id = FileId::from_raw(raw);
        file_set.insert(
            file_id,
            VfsPath::new_virtual_path(format!("/inventory/{path}")),
        );
        snapshots.push(VfsFileSnapshot {
            file_id: raw,
            path: path.clone(),
            bytes: text.len(),
            #[cfg(test)]
            sha256: sha256_hex(text.as_bytes()),
        });
        admitted_inventory_indices.push(inventory_index);
        files_by_path.insert(path, file_id);
        file_text.push((file_id, text));
    }
    let mut sysroot_file_set = FileSet::default();
    let mut sysroot_files_by_path = BTreeMap::new();
    if let Some(sysroot) = sysroot {
        let offset = u32::try_from(snapshots.len()).map_err(|_| {
            ProjectModelError::incomplete(None, "source inventory contains too many files")
        })?;
        for (index, source) in sysroot.files.into_iter().enumerate() {
            validate_inventory_path(&source.rel_path)?;
            let index = u32::try_from(index).map_err(|_| {
                ProjectModelError::incomplete(None, "sysroot inventory contains too many files")
            })?;
            let raw = offset.checked_add(index).ok_or_else(|| {
                ProjectModelError::incomplete(None, "combined source inventory is too large")
            })?;
            let file_id = FileId::from_raw(raw);
            sysroot_file_set.insert(
                file_id,
                VfsPath::new_virtual_path(format!("/rust-sysroot/{}", source.rel_path)),
            );
            snapshots.push(VfsFileSnapshot {
                file_id: raw,
                path: format!("rust-sysroot/{}", source.rel_path),
                bytes: source.text.len(),
                #[cfg(test)]
                sha256: sha256_hex(source.text.as_bytes()),
            });
            if sysroot_files_by_path
                .insert(source.rel_path.clone(), file_id)
                .is_some()
            {
                return Err(ProjectModelError::incomplete(
                    Some(&source.rel_path),
                    "sysroot inventory contains a duplicate path",
                ));
            }
            file_text.push((file_id, source.text));
        }
    }
    Ok((
        file_set,
        sysroot_file_set,
        file_text,
        snapshots,
        files_by_path,
        sysroot_files_by_path,
        admitted_inventory_indices,
    ))
}

fn validate_inventory_path(path: &str) -> std::result::Result<(), ProjectModelError> {
    if path.is_empty() || path.contains('\\') || Path::new(path).is_absolute() {
        return Err(ProjectModelError::incomplete(
            Some(path),
            "source inventory path is not a canonical relative path",
        ));
    }
    if Path::new(path)
        .components()
        .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(ProjectModelError::incomplete(
            Some(path),
            "source inventory path is not a canonical relative path",
        ));
    }
    Ok(())
}

fn sorted_targets(package: &Package) -> Vec<&Target> {
    let mut targets: Vec<_> = package.targets.iter().collect();
    targets.sort_by(|left, right| {
        (&left.kind, &left.name, &left.src_path).cmp(&(&right.kind, &right.name, &right.src_path))
    });
    targets
}

fn sorted_dependencies(package: &Package) -> Vec<&Dependency> {
    let mut dependencies: Vec<_> = package.dependencies.iter().collect();
    dependencies.sort_by(|left, right| {
        (
            left.kind.as_str(),
            left.target.as_deref(),
            left.alias.as_str(),
            left.package.as_str(),
        )
            .cmp(&(
                right.kind.as_str(),
                right.target.as_deref(),
                right.alias.as_str(),
                right.package.as_str(),
            ))
    });
    dependencies
}

fn hir_target_kind(kind: &str) -> Option<TargetKind> {
    match kind {
        kind if is_library_kind(kind) => Some(LIBRARY_TARGET),
        "bin" => Some(TargetKind::Bin),
        "example" => Some(TargetKind::Example),
        "test" => Some(TargetKind::Test),
        "bench" => Some(TargetKind::Bench),
        _ => None,
    }
}

/// Whether Cargo builds the target a second time to run its unit tests.
fn has_unit_test_harness(kind: &str) -> bool {
    kind == "bin" || is_library_kind(kind)
}

fn is_test_unit_kind(kind: &str) -> bool {
    matches!(kind, "example" | "test" | "bench")
}

/// How one crate instance of a target is built.
struct CrateTestMode {
    /// `cfg(test)` is set.
    test: bool,
    /// The instance is the unit-test harness of a library or binary, which
    /// Cargo builds in addition to the target itself.
    unit_test_harness: bool,
    dev_dependencies: bool,
}

/// The crate instances that the model adds for a loaded target.
fn crate_test_modes(
    package: &Package,
    target: &Target,
    profile: &HirProjectProfile,
) -> Vec<CrateTestMode> {
    let test_enabled = profile.mode == HirProjectMode::Test && target.test;
    let is_test_unit = is_test_unit_kind(&target.kind);
    let mut modes = vec![CrateTestMode {
        test: test_enabled && is_test_unit,
        unit_test_harness: false,
        dev_dependencies: profile.mode == HirProjectMode::Test
            && package.is_analysis_root
            && is_test_unit,
    }];
    if test_enabled && package.is_analysis_root && has_unit_test_harness(&target.kind) {
        modes.push(CrateTestMode {
            test: true,
            unit_test_harness: true,
            dev_dependencies: true,
        });
    }
    modes
}

fn target_selected_for_profile(
    package: &Package,
    target: &Target,
    profile: &HirProjectProfile,
) -> bool {
    if !package.is_analysis_root && target.kind != "lib" {
        return false;
    }
    match profile.mode {
        HirProjectMode::Check | HirProjectMode::Build => !is_test_unit_kind(&target.kind),
        HirProjectMode::Test => !matches!(target.kind.as_str(), "test" | "bench") || target.test,
    }
}

fn target_required_features_are_enabled(target: &Target, features: &BTreeSet<String>) -> bool {
    target
        .required_features
        .iter()
        .all(|required| features.contains(required))
}

fn workspace_package_has_selected_target(
    package: &Package,
    features: &BTreeSet<String>,
    profile: &HirProjectProfile,
) -> bool {
    package.is_analysis_root
        && package.targets.iter().any(|target| {
            target.kind != "custom-build"
                && !target.proc_macro
                && target_selected_for_profile(package, target, profile)
                && target_required_features_are_enabled(target, features)
        })
}

fn workspace_package_uses_dev_dependencies(
    package: &Package,
    features: &BTreeSet<String>,
    profile: &HirProjectProfile,
) -> bool {
    profile.mode == HirProjectMode::Test
        && package.is_analysis_root
        && package.targets.iter().any(|target| {
            target.kind != "custom-build"
                && !target.proc_macro
                && target_selected_for_profile(package, target, profile)
                && target_required_features_are_enabled(target, features)
                && (is_test_unit_kind(&target.kind)
                    || (has_unit_test_harness(&target.kind) && target.test))
        })
}

/// The package whose targets `crate_key` names with this key.
pub(crate) fn package_index_of_crate(packages: &[Package], crate_key: &str) -> Option<usize> {
    packages.iter().position(|package| {
        crate_key
            .strip_prefix(&package.manifest_path)
            .is_some_and(|suffix| suffix.starts_with('#'))
    })
}

fn crate_key(package: &Package, target: &Target) -> String {
    format!(
        "{}#{}:{}:{}",
        package.manifest_path, target.kind, target.name, target.src_path
    )
}

fn linkable_library_crates(pending: &[PendingCrate]) -> BTreeMap<usize, String> {
    pending
        .iter()
        .filter(|krate| krate.target.kind == "lib" && !krate.test)
        .map(|krate| (krate.package_index, krate.key.clone()))
        .collect()
}

fn resolve_package_features(
    packages: &[Package],
    requested: &[String],
    profile: &HirProjectProfile,
    target_cfg: &TargetCfg,
    proc_macro_packages: &BTreeSet<usize>,
) -> std::result::Result<(Vec<BTreeSet<String>>, BTreeSet<usize>), ProjectModelError> {
    let seed_features: Vec<_> = packages
        .iter()
        .enumerate()
        .map(|(index, package)| {
            let selected = package.is_analysis_root && !proc_macro_packages.contains(&index);
            let requested = if selected {
                requested_for_package(package, requested)
            } else {
                Vec::new()
            };
            let mut features = expanded_named_features(package, &requested, selected);
            let declared = declared_features(package);
            features.retain(|feature| declared.contains(feature));
            features
        })
        .collect();
    let selected_workspace_packages: BTreeSet<_> = packages
        .iter()
        .enumerate()
        .filter(|(index, package)| {
            !proc_macro_packages.contains(index)
                && workspace_package_has_selected_target(package, &seed_features[*index], profile)
        })
        .map(|(index, _)| index)
        .collect();
    for feature in requested {
        let feature = feature.trim();
        if feature.is_empty() {
            continue;
        }
        let admitted = selected_workspace_packages
            .iter()
            .any(|index| declares_requested_feature(&packages[*index], feature));
        if !admitted {
            return Err(ProjectModelError::unsupported(
                None,
                format!(
                    "requested Cargo feature {feature} is not declared by a selected workspace crate"
                ),
            ));
        }
    }
    let mut resolved: Vec<_> = packages
        .iter()
        .enumerate()
        .map(|(index, package)| {
            // Cargo selects every workspace member for this scan profile, but
            // root-confined non-member path packages are dependency units.
            // Their defaults and requested features must come only from an
            // active incoming dependency edge.
            let selected = selected_workspace_packages.contains(&index);
            let requested = if selected {
                requested_for_package(package, requested)
            } else {
                Vec::new()
            };
            let mut features = expanded_named_features(package, &requested, selected);
            let declared = declared_features(package);
            features.retain(|feature| declared.contains(feature));
            features
        })
        .collect();
    let mut active_packages = selected_workspace_packages;
    let packages_by_dir: BTreeMap<_, _> = packages
        .iter()
        .enumerate()
        .map(|(index, package)| (package.dir.clone(), index))
        .collect();
    // The plain dependencies that the primary workspace builds. They are known
    // once the features are settled from its edges alone.
    let mut primary_dependencies: Option<BTreeSet<usize>> = None;
    loop {
        let before_features = resolved.clone();
        let before_active = active_packages.clone();
        let source_packages: Vec<_> = active_packages.iter().copied().collect();
        for package_index in source_packages {
            let package = &packages[package_index];
            for dependency in &package.dependencies {
                let Some(path) = dependency.path.as_ref() else {
                    continue;
                };
                let Some(dependency_index) = packages_by_dir.get(path).copied() else {
                    continue;
                };
                if dependency.kind == DependencyKind::Development && !package.is_analysis_root {
                    continue;
                }
                let is_primary_edge = edge_workspaces(package, dependency)
                    .contains(&PRIMARY_WORKSPACE_INDEX)
                    && package.is_in_primary_workspace;
                if primary_dependencies.is_none() && !is_primary_edge {
                    continue;
                }
                if proc_macro_packages.contains(&dependency_index) {
                    continue;
                }
                if dependency.optional
                    && !optional_dependency_enabled(package, dependency, &resolved[package_index])
                {
                    continue;
                }
                let applies = if dependency.kind == DependencyKind::Build {
                    false
                } else {
                    dependency_applies(dependency, &profile.target_triple, target_cfg).map_err(
                        |reason| {
                            ProjectModelError::unsupported(Some(&package.manifest_path), reason)
                        },
                    )?
                };
                let runtime_edge = match dependency.kind {
                    DependencyKind::Normal => applies,
                    DependencyKind::Development => {
                        workspace_package_uses_dev_dependencies(
                            package,
                            &resolved[package_index],
                            profile,
                        ) && applies
                    }
                    DependencyKind::Build => false,
                };
                if runtime_edge {
                    active_packages.insert(dependency_index);
                }

                // Resolver 1 unifies target/build/dev features only when the
                // dependency package is also an active target unit. Resolver
                // 2/3 isolate build and inactive target/dev feature sets.
                if !active_packages.contains(&dependency_index) {
                    continue;
                }
                // The package is analyzed as its own workspace builds it, or
                // else as the primary one does. An edge of another workspace
                // must not change its cfg, unless the package is shared. The
                // edges of the primary workspace always count, so that the
                // calls it makes with the features it turns on are resolved.
                let dependency_package = &packages[dependency_index];
                let is_built_without_this_edge = if dependency_package.is_analysis_root {
                    !edge_workspaces(package, dependency)
                        .contains(&dependency_package.workspace_index)
                } else {
                    primary_dependencies
                        .as_ref()
                        .is_some_and(|built| built.contains(&dependency_index))
                };
                if is_built_without_this_edge && !is_primary_edge && !dependency_package.is_shared {
                    continue;
                }
                let feature_edge = match dependency.kind {
                    DependencyKind::Build => package.feature_resolver == 1,
                    DependencyKind::Development if !package.is_analysis_root => false,
                    DependencyKind::Development => {
                        package.feature_resolver == 1
                            || workspace_package_uses_dev_dependencies(
                                package,
                                &resolved[package_index],
                                profile,
                            )
                    }
                    DependencyKind::Normal => package.feature_resolver == 1 || applies,
                };
                if !feature_edge {
                    continue;
                }
                let mut features = dependency.features.clone();
                features.extend(forwarded_dependency_features(
                    package,
                    dependency,
                    &resolved[package_index],
                ));
                let declared = declared_features(&packages[dependency_index]);
                if let Some(feature) = features.iter().find(|feature| !declared.contains(*feature))
                {
                    return Err(ProjectModelError::incomplete(
                        Some(&package.manifest_path),
                        format!(
                            "local dependency {} requests undeclared feature {feature}",
                            dependency.alias
                        ),
                    ));
                }
                let mut expanded = expanded_named_features(
                    &packages[dependency_index],
                    &features,
                    dependency.uses_default_features,
                );
                expanded.retain(|feature| declared.contains(feature));
                resolved[dependency_index].extend(expanded);
            }
        }
        if resolved == before_features && active_packages == before_active {
            if primary_dependencies.is_some() {
                break;
            }
            primary_dependencies = Some(
                active_packages
                    .iter()
                    .copied()
                    .filter(|index| {
                        packages[*index].is_in_primary_workspace
                            && !packages[*index].is_analysis_root
                    })
                    .collect(),
            );
        }
    }
    Ok((resolved, active_packages))
}

/// The workspaces that build a dependency of a package. Only the workspace that
/// has the package as a member builds its development dependencies.
fn edge_workspaces<'a>(package: &'a Package, dependency: &Dependency) -> &'a [usize] {
    if dependency.kind == DependencyKind::Development {
        std::slice::from_ref(&package.workspace_index)
    } else {
        &package.user_workspaces
    }
}

/// Whether a requested `feature` or `package/feature` is one of the package.
pub(crate) fn declares_requested_feature(package: &Package, requested: &str) -> bool {
    match requested.split_once('/') {
        Some((name, feature)) => {
            package.name == name && declared_features(package).contains(feature)
        }
        None => declared_features(package).contains(requested),
    }
}

fn declared_features(package: &Package) -> BTreeSet<String> {
    let mut declared: BTreeSet<_> = package.features.keys().cloned().collect();
    let explicitly_named_dependencies: BTreeSet<_> = package
        .features
        .values()
        .flatten()
        .filter_map(|member| member.strip_prefix("dep:"))
        .map(str::to_owned)
        .collect();
    for dependency in package
        .dependencies
        .iter()
        .filter(|dependency| dependency.optional)
    {
        if !explicitly_named_dependencies.contains(&dependency.alias) {
            declared.insert(dependency.alias.clone());
        }
    }
    declared
}

fn requested_for_package(package: &Package, requested: &[String]) -> Vec<String> {
    requested
        .iter()
        .filter_map(|feature| match feature.split_once('/') {
            Some((owner, feature)) if owner == package.name => Some(feature.to_owned()),
            Some(_) => None,
            None => Some(feature.clone()),
        })
        .collect()
}

struct UndeterminedCfg {
    path: String,
    reason: String,
}

/// What the source cfg predicates say about each package.
#[derive(Default)]
struct SourceCfgReport {
    /// The first predicate whose value is undetermined. Which items such a
    /// package compiles is unknown.
    undetermined: BTreeMap<usize, UndeterminedCfg>,
    assumed: BTreeMap<usize, BTreeSet<String>>,
}

/// Validates the cfg predicates of the files that the installed crates compile.
fn inspect_compiled_cfgs(
    inputs: &CrateGraphInputs<'_>,
    database: &RootDatabase,
    assembly: &CrateAssembly,
    instances: &CrateInstances,
) -> std::result::Result<SourceCfgReport, ProjectModelError> {
    let mut report = SourceCfgReport::default();
    let crates_by_base: BTreeMap<_, _> = Crate::all(database)
        .into_iter()
        .map(|krate| (krate.base(), krate))
        .collect();
    for krate in &assembly.pending {
        let hir_crate = crates_by_base[&instances.local[&krate.key]];
        let scope = inputs.cfg_scope(krate);
        for source_index in compiled_files(inputs, database, hir_crate, scope) {
            let source = &inputs.inventory[source_index];
            // Only the compiling package cannot be loaded with a file of another
            // package. Its owner has a model without the file.
            let is_own_file = source.package_index == Some(krate.package_index);
            let mut leave_out_package = |reason: String| {
                report
                    .undetermined
                    .entry(krate.package_index)
                    .or_insert_with(|| UndeterminedCfg {
                        path: source.rel_path.clone(),
                        reason,
                    });
            };
            let Some(HirSyntaxFacts::Parsed { cfg_items, .. }) = &source.syntax_facts else {
                let reason = "Rust source cfg could not be safely inventoried";
                if is_own_file {
                    return Err(ProjectModelError::incomplete(
                        Some(&source.rel_path),
                        reason,
                    ));
                }
                leave_out_package(reason.into());
                continue;
            };
            let assumed = report.assumed.entry(krate.package_index).or_default();
            for item in cfg_items {
                match validate_cfg_item(item, scope, assumed) {
                    Ok(()) => {}
                    Err(CfgEvaluationError::Malformed(reason)) if is_own_file => {
                        return Err(ProjectModelError::unsupported(
                            Some(&source.rel_path),
                            reason,
                        ));
                    }
                    Err(error) => leave_out_package(error.into_reason()),
                }
            }
        }
    }
    Ok(report)
}

/// The inventory indexes of the files that a crate compiles: those of its
/// modules, and those that `include!` calls and function bodies name. A file
/// that only its own `#![cfg(..)]` disables is listed too, because that
/// predicate is evaluated.
fn compiled_files(
    inputs: &CrateGraphInputs<'_>,
    database: &RootDatabase,
    krate: Crate,
    scope: CfgScope<'_>,
) -> BTreeSet<usize> {
    let inventory_index = |file_id: FileId| {
        inputs
            .admitted_inventory_indices
            .get(file_id.index() as usize)
            .copied()
    };
    let is_disabled = |source_index: usize| {
        matches!(
            &inputs.inventory[source_index].syntax_facts,
            Some(HirSyntaxFacts::Parsed { condition, .. })
                if evaluate_cfg_predicate(condition, scope) == Ok(false)
        )
    };
    let module_file = |module: Module| {
        let file_id = module
            .definition_source_file_id(database)
            .original_file(database)
            .file_id(database);
        inventory_index(file_id)
    };
    // Two files can each provide a module of the same name and choose between
    // themselves with `#![cfg(..)]`. `Module::children` keeps only one of them.
    let module_files = krate.modules(database).into_iter().filter_map(|module| {
        let source_index = module_file(module)?;
        let below_disabled_file = module
            .path_to_root(database)
            .into_iter()
            .filter_map(module_file)
            .any(|ancestor| ancestor != source_index && is_disabled(ancestor));
        (!below_disabled_file).then_some(source_index)
    });
    let modules = krate.modules(database);
    let included_files = modules
        .iter()
        .flat_map(|module| module.included_files(database))
        .filter_map(|file_id| inventory_index(file_id.file_id(database)));
    let mut pending: Vec<usize> = module_files.chain(included_files).collect();
    let mut compiled = BTreeSet::new();
    while let Some(source_index) = pending.pop() {
        if !compiled.insert(source_index) || is_disabled(source_index) {
            continue;
        }
        pending.extend(
            inputs.inventory[source_index]
                .referenced_files
                .iter()
                .filter(|file| evaluate_cfg_predicate(&file.condition, scope) != Ok(false))
                .filter_map(|file| inputs.files_by_path.get(&file.path))
                .filter_map(|file_id| inventory_index(*file_id)),
        );
    }
    compiled
}

fn collect_assumed_dependency_cfgs(
    package: &Package,
    features: &BTreeSet<String>,
    profile: &HirProjectProfile,
    target_cfg: &TargetCfg,
    assumed: &mut BTreeSet<String>,
) {
    let uses_dev_dependencies = workspace_package_uses_dev_dependencies(package, features, profile);
    for dependency in &package.dependencies {
        let used = match dependency.kind {
            DependencyKind::Normal => true,
            DependencyKind::Development => uses_dev_dependencies,
            DependencyKind::Build => false,
        };
        if !used || !optional_dependency_enabled(package, dependency, features) {
            continue;
        }
        // Malformed predicates are rejected where the dependency is used.
        if let Some(Ok(Some(predicate))) = dependency
            .target
            .as_deref()
            .map(parse_cargo_target_predicate)
            && let Ok(result) = evaluate_cfg(&predicate, dependency_cfg_scope(target_cfg))
        {
            assumed.extend(result.assumed);
        }
    }
}

/// Reports the cfg names that each loaded package assumes a value of, in its
/// sources or in its dependency conditions.
fn assumed_cfg_issues(
    inputs: &CrateGraphInputs<'_>,
    excluded_packages: &BTreeSet<usize>,
    mut assumed_cfgs: BTreeMap<usize, BTreeSet<String>>,
) -> Vec<ProjectModelIssue> {
    let mut issues = Vec::new();
    for (package_index, package) in inputs.packages.iter().enumerate() {
        if excluded_packages.contains(&package_index) {
            continue;
        }
        let mut assumed = assumed_cfgs.remove(&package_index).unwrap_or_default();
        collect_assumed_dependency_cfgs(
            package,
            &inputs.package_features[package_index],
            inputs.profile,
            inputs.target_cfg,
            &mut assumed,
        );
        if !assumed.is_empty() {
            issues.push(ProjectModelIssue {
                code: CUSTOM_CFG_UNSET.into(),
                path: Some(package.manifest_path.clone()),
                reason: format!(
                    "package {}: custom cfg names are evaluated as unset, because RUSTFLAGS and Cargo configuration are not read: {}",
                    package.name,
                    assumed.into_iter().collect::<Vec<_>>().join(", ")
                ),
            });
        }
    }
    issues
}

/// Checks the predicates of an item and adds the assumptions they depend on.
fn validate_cfg_item(
    item: &CfgValidationItem,
    scope: CfgScope<'_>,
    assumed: &mut BTreeSet<String>,
) -> CfgResult<()> {
    match item {
        CfgValidationItem::Cfg(predicate) => {
            assumed.extend(evaluate_cfg(predicate, scope)?.assumed);
            Ok(())
        }
        CfgValidationItem::CfgAttr { predicate, nested } => {
            let result = evaluate_cfg(predicate, scope)?;
            assumed.extend(result.assumed);
            if result.value {
                for nested_item in nested {
                    validate_cfg_item(nested_item, scope, assumed)?;
                }
            }
            Ok(())
        }
        CfgValidationItem::Invalid(reason) => Err(CfgEvaluationError::Malformed(reason.clone())),
    }
}

fn evaluate_cfg_predicate(predicate: &CfgPredicate, scope: CfgScope<'_>) -> CfgResult<bool> {
    evaluate_cfg(predicate, scope).map(|result| result.value)
}

fn evaluate_cfg(predicate: &CfgPredicate, scope: CfgScope<'_>) -> CfgResult<CfgValue> {
    match predicate {
        CfgPredicate::Flag(key) => scope.flag_value(key),
        CfgPredicate::KeyValue { key, value } => scope.key_value(key, value),
        CfgPredicate::All(predicates) => evaluate_cfg_operands(predicates, false, scope),
        CfgPredicate::Any(predicates) => evaluate_cfg_operands(predicates, true, scope),
        CfgPredicate::Not(predicate) => evaluate_cfg(predicate, scope).map(|result| CfgValue {
            value: !result.value,
            ..result
        }),
        CfgPredicate::Invalid(reason) => Err(CfgEvaluationError::Malformed(reason.clone())),
    }
}

/// Evaluates the operands of `all` (`deciding` is `false`) or `any`
/// (`deciding` is `true`). One operand with the deciding value settles the
/// operator, even when an earlier operand is undetermined. When that operand
/// depends on no assumption, neither does the operator.
fn evaluate_cfg_operands(
    predicates: &[CfgPredicate],
    deciding: bool,
    scope: CfgScope<'_>,
) -> CfgResult<CfgValue> {
    let mut undetermined = None;
    let mut operator = CfgValue::from(!deciding);
    for predicate in predicates {
        match evaluate_cfg(predicate, scope) {
            Ok(operand) => {
                if operand.value == deciding {
                    if operand.assumed.is_empty() {
                        return Ok(operand);
                    }
                    operator.value = deciding;
                }
                operator.assumed.extend(operand.assumed);
            }
            Err(error @ CfgEvaluationError::Undetermined(_)) => {
                undetermined.get_or_insert(error);
            }
            Err(error @ CfgEvaluationError::Malformed(_)) => return Err(error),
        }
    }
    match undetermined {
        Some(error) if operator.value != deciding => Err(error),
        _ => Ok(operator),
    }
}

fn optional_dependency_enabled(
    package: &Package,
    dependency: &Dependency,
    active_features: &BTreeSet<String>,
) -> bool {
    if !dependency.optional {
        return true;
    }
    let explicit = format!("dep:{}", dependency.alias);
    let strong_prefix = format!("{}/", dependency.alias);
    let explicit_dependency_feature = package
        .features
        .values()
        .flatten()
        .any(|member| member == &explicit);
    if !explicit_dependency_feature && active_features.contains(&dependency.alias) {
        return true;
    }
    package.features.iter().any(|(feature, members)| {
        active_features.contains(feature)
            && members.iter().any(|member| {
                member == &explicit
                    || (member.starts_with(&strong_prefix)
                        && !member.starts_with(&format!("{}?/", dependency.alias)))
            })
    })
}

fn forwarded_dependency_features(
    package: &Package,
    dependency: &Dependency,
    active_features: &BTreeSet<String>,
) -> BTreeSet<String> {
    let strong_prefix = format!("{}/", dependency.alias);
    let weak_prefix = format!("{}?/", dependency.alias);
    let dependency_active = optional_dependency_enabled(package, dependency, active_features);
    package
        .features
        .iter()
        .filter(|(feature, _)| active_features.contains(*feature))
        .flat_map(|(_, members)| members)
        .filter_map(|member| {
            member
                .strip_prefix(&strong_prefix)
                .or_else(|| {
                    dependency_active
                        .then(|| member.strip_prefix(&weak_prefix))
                        .flatten()
                })
                .map(str::to_owned)
        })
        .collect()
}

fn dependency_applies(
    dependency: &Dependency,
    target_triple: &str,
    target_cfg: &TargetCfg,
) -> std::result::Result<bool, String> {
    let Some(target) = dependency.target.as_deref() else {
        return Ok(true);
    };
    let Some(predicate) = parse_cargo_target_predicate(target)? else {
        return Ok(target == target_triple);
    };
    evaluate_cfg_predicate(&predicate, dependency_cfg_scope(target_cfg))
        .map_err(CfgEvaluationError::into_reason)
}

/// Cargo evaluates dependency conditions with the compiler's own cfg values
/// and `RUSTFLAGS`, never with features, `test`, or build-script output.
fn dependency_cfg_scope(target_cfg: &TargetCfg) -> CfgScope<'_> {
    static NO_FEATURES: BTreeSet<String> = BTreeSet::new();
    CfgScope {
        target_cfg,
        features: &NO_FEATURES,
        test: false,
        build_script: false,
    }
}

/// The predicate of a `cfg(...)` dependency target, or `None` for a triple.
fn parse_cargo_target_predicate(target: &str) -> std::result::Result<Option<CfgPredicate>, String> {
    if !target.starts_with("cfg(") {
        return Ok(None);
    }
    let inner = target
        .strip_prefix("cfg(")
        .and_then(|target| target.strip_suffix(')'))
        .ok_or_else(|| format!("target predicate {target} is malformed"))?;
    let meta = syn::parse_str::<Meta>(inner)
        .map_err(|_| format!("target predicate {target} is malformed"))?;
    validate_cargo_target_predicate(&meta)?;
    Ok(Some(parse_cfg_predicate(&meta)))
}

fn validate_cargo_target_predicate(meta: &Meta) -> std::result::Result<(), String> {
    match meta {
        Meta::Path(path) => {
            let key = path
                .get_ident()
                .map(ToString::to_string)
                .ok_or_else(|| "qualified Cargo target cfg paths are not supported".to_owned())?;
            if matches!(key.as_str(), "debug_assertions" | "proc_macro" | "test") {
                Err(format!(
                    "Cargo target dependency predicate cfg({key}) is not a target-only cfg"
                ))
            } else {
                Ok(())
            }
        }
        Meta::NameValue(name_value) => {
            let key = name_value
                .path
                .get_ident()
                .map(ToString::to_string)
                .ok_or_else(|| "qualified Cargo target cfg keys are not supported".to_owned())?;
            if key == "feature" {
                Err(format!(
                    "Cargo target dependency cfg key {key} is not target-only"
                ))
            } else {
                Ok(())
            }
        }
        Meta::List(list) => {
            let operator = list
                .path
                .get_ident()
                .map(ToString::to_string)
                .ok_or_else(|| {
                    "qualified Cargo target cfg operators are not supported".to_owned()
                })?;
            if !matches!(operator.as_str(), "all" | "any" | "not") {
                return Err(format!(
                    "Cargo target cfg operator {operator} is not supported"
                ));
            }
            let nested = list
                .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                .map_err(|_| format!("Cargo target cfg operator {operator} is malformed"))?;
            if operator == "not" && nested.len() != 1 {
                return Err("Cargo target cfg not() requires exactly one argument".into());
            }
            for meta in &nested {
                validate_cargo_target_predicate(meta)?;
            }
            Ok(())
        }
    }
}

fn supported_target_cfg(target: &str) -> std::result::Result<TargetCfg, ProjectModelError> {
    let (arch, vendor, os, env, family, pointer_width, target_features, atomic_128) = match target {
        "x86_64-unknown-linux-gnu" => (
            "x86_64",
            "unknown",
            "linux",
            "gnu",
            "unix",
            "64",
            &["fxsr", "sse", "sse2"][..],
            false,
        ),
        "aarch64-unknown-linux-gnu" => (
            "aarch64",
            "unknown",
            "linux",
            "gnu",
            "unix",
            "64",
            &["neon"][..],
            true,
        ),
        "x86_64-apple-darwin" => (
            "x86_64",
            "apple",
            "macos",
            "",
            "unix",
            "64",
            &[
                "cmpxchg16b",
                "fxsr",
                "sse",
                "sse2",
                "sse3",
                "sse4.1",
                "ssse3",
            ][..],
            true,
        ),
        "aarch64-apple-darwin" => (
            "aarch64",
            "apple",
            "macos",
            "",
            "unix",
            "64",
            &[
                "aes", "crc", "dit", "dotprod", "dpb", "dpb2", "fcma", "fhm", "flagm", "fp16",
                "frintts", "jsconv", "lor", "lse", "neon", "paca", "pacg", "pan", "pmuv3", "ras",
                "rcpc", "rcpc2", "rdm", "sb", "sha2", "sha3", "ssbs", "vh",
            ][..],
            true,
        ),
        "x86_64-pc-windows-msvc" => (
            "x86_64",
            "pc",
            "windows",
            "msvc",
            "windows",
            "64",
            &["cmpxchg16b", "fxsr", "sse", "sse2", "sse3"][..],
            true,
        ),
        _ => {
            return Err(ProjectModelError::unsupported(
                None,
                "effective Rust target is outside the verified safe project-model matrix",
            ));
        }
    };
    let mut flags = BTreeSet::from([family.to_owned(), "debug_assertions".to_owned()]);
    if family == "unix" {
        flags.insert("unix".into());
    } else if family == "windows" {
        flags.insert("windows".into());
    }
    let mut atomic_values = BTreeSet::from([
        "8".into(),
        "16".into(),
        "32".into(),
        "64".into(),
        "ptr".into(),
    ]);
    if atomic_128 {
        atomic_values.insert("128".into());
    }
    let values = BTreeMap::from([
        ("target_arch".into(), BTreeSet::from([arch.into()])),
        ("target_vendor".into(), BTreeSet::from([vendor.into()])),
        ("target_os".into(), BTreeSet::from([os.into()])),
        ("target_env".into(), BTreeSet::from([env.into()])),
        ("target_family".into(), BTreeSet::from([family.into()])),
        (
            "target_pointer_width".into(),
            BTreeSet::from([pointer_width.into()]),
        ),
        ("target_endian".into(), BTreeSet::from(["little".into()])),
        ("target_abi".into(), BTreeSet::from([String::new()])),
        ("target_has_atomic".into(), atomic_values.clone()),
        // The compiler no longer sets this earlier name of the next key, so every
        // value is false. The key is here because its name is known.
        ("target_has_atomic_equal_alignment".into(), BTreeSet::new()),
        // Every supported target aligns its atomics like the primitive types.
        (
            "target_has_atomic_primitive_alignment".into(),
            atomic_values,
        ),
        (
            "target_feature".into(),
            target_features
                .iter()
                .map(|feature| (*feature).into())
                .collect(),
        ),
        ("panic".into(), BTreeSet::from(["unwind".into()])),
    ]);
    Ok(TargetCfg { flags, values })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hir_sysroot::SysrootSource;
    use depgraph_protocol::Condition;
    use std::path::PathBuf;

    fn target(name: &str, kind: &str, path: &str) -> Target {
        Target {
            name: name.into(),
            kind: kind.into(),
            src_path: path.into(),
            edition: String::new(),
            required_features: Vec::new(),
            test: matches!(kind, "lib" | "bin" | "test"),
            proc_macro: false,
        }
    }

    fn dependency(
        alias: &str,
        path: Option<&str>,
        kind: DependencyKind,
        target: Option<&str>,
    ) -> Dependency {
        Dependency {
            alias: alias.into(),
            package: alias.into(),
            version: Some("1.0.0".into()),
            path: path.map(PathBuf::from),
            optional: false,
            features: Vec::new(),
            uses_default_features: true,
            kind,
            condition: Condition::default(),
            target: target.map(str::to_owned),
            source: path
                .is_none()
                .then(|| "registry+https://example.invalid/index".into()),
            locked: true,
        }
    }

    fn package(name: &str, edition: &str, dir: &str, mut targets: Vec<Target>) -> Package {
        for target in &mut targets {
            if target.edition.is_empty() {
                target.edition = edition.into();
            }
        }
        Package {
            name: name.into(),
            version: "0.1.0".into(),
            edition: edition.into(),
            feature_resolver: 2,
            manifest_path: format!("{dir}/Cargo.toml"),
            dir: PathBuf::from(dir),
            rel_dir: dir.into(),
            features: BTreeMap::new(),
            dependencies: Vec::new(),
            targets,
            build_script: None,
            proc_macro: false,
            cfg_profile_overrides: BTreeSet::new(),
            workspace_member: true,
            user_workspaces: vec![0],
            workspace_index: 0,
            is_shared: false,
            is_analysis_root: true,
            is_in_primary_workspace: true,
            from_metadata: true,
        }
    }

    fn flag_value(scope: CfgScope<'_>, name: &str) -> CfgResult<bool> {
        scope.flag_value(name).map(|result| result.value)
    }

    fn key_value(scope: CfgScope<'_>, key: &str, value: &str) -> CfgResult<bool> {
        scope.key_value(key, value).map(|result| result.value)
    }

    fn source(package_index: Option<usize>, path: &str, text: &str) -> InventorySource {
        InventorySource {
            rel_path: path.into(),
            package_index,
            referenced_files: Vec::new(),
            text: text.into(),
            syntax_facts: None,
        }
    }

    fn fixture() -> (Vec<Package>, Vec<InventorySource>) {
        let mut app = package(
            "app",
            "2018",
            "app",
            vec![
                target("app_lib", "lib", "app/src/lib.rs"),
                target("app_bin", "bin", "app/src/main.rs"),
                target("app_test", "test", "app/tests/api.rs"),
                target("build-script-app", "custom-build", "app/build.rs"),
                Target {
                    name: "macros".into(),
                    kind: "lib".into(),
                    src_path: "app/src/macros.rs".into(),
                    edition: "2018".into(),
                    required_features: Vec::new(),
                    test: true,
                    proc_macro: true,
                },
            ],
        );
        app.build_script = Some("app/build.rs".into());
        app.features = BTreeMap::from([
            ("default".into(), vec!["base".into()]),
            ("base".into(), Vec::new()),
            (
                "fancy".into(),
                vec!["dep:dep_alias".into(), "dep_alias/serde".into()],
            ),
        ]);
        let mut local = dependency(
            "dep_alias",
            Some("dep"),
            DependencyKind::Normal,
            Some("cfg(unix)"),
        );
        local.package = "dep".into();
        local.optional = true;
        local.features = vec!["explicit".into()];
        local.uses_default_features = false;
        let mut git = dependency("git_dep", None, DependencyKind::Normal, None);
        git.source = Some("git+https://example.invalid/repo".into());
        let mut windows_local = dependency(
            "windows_local",
            Some("dep"),
            DependencyKind::Normal,
            Some("cfg(windows)"),
        );
        windows_local.features = vec!["windows_feature".into()];
        let mut build_dependency =
            dependency("build_dep", Some("dep"), DependencyKind::Build, None);
        build_dependency.features = vec!["build_feature".into()];
        app.dependencies = vec![
            local,
            dependency("registry_dep", None, DependencyKind::Normal, None),
            git,
            dependency("dev_dep", Some("dep"), DependencyKind::Development, None),
            build_dependency,
            windows_local,
            dependency(
                "outside_path",
                Some("../outside"),
                DependencyKind::Normal,
                None,
            ),
            dependency(
                "windows_only",
                None,
                DependencyKind::Normal,
                Some("cfg(windows)"),
            ),
        ];

        let mut dep = package(
            "dep",
            "2024",
            "dep",
            vec![target("dep_lib", "lib", "dep/src/lib.rs")],
        );
        dep.features = BTreeMap::from([
            ("default".into(), vec!["dep_default".into()]),
            ("dep_default".into(), Vec::new()),
            ("explicit".into(), Vec::new()),
            ("serde".into(), Vec::new()),
            ("fancy".into(), Vec::new()),
            ("windows_feature".into(), Vec::new()),
            ("build_feature".into(), Vec::new()),
        ]);

        let inventory = vec![
            source(
                Some(0),
                "app/src/lib.rs",
                "#[cfg(feature = \"fancy\")] pub fn enabled() -> dep_alias::Thing { dep_alias::Thing }\n",
            ),
            source(Some(0), "app/src/main.rs", "fn main() {}\n"),
            source(Some(0), "app/tests/api.rs", "#[test] fn api() {}\n"),
            source(
                Some(0),
                "app/build.rs",
                "fn main() { panic!(\"must not execute\") }\n",
            ),
            source(
                Some(0),
                "app/src/macros.rs",
                "compile_error!(\"must not load proc macro target\");\n",
            ),
            source(Some(1), "dep/src/lib.rs", "pub struct Thing;\n"),
            source(
                None,
                "fake-sysroot/library/std/src/lib.rs",
                "compile_error!(\"must not load sysroot\");\n",
            ),
        ];
        (vec![app, dep], inventory)
    }

    fn attested_sysroot_fixture() -> AttestedSysroot {
        AttestedSysroot {
            files: ["alloc", "core", "std"]
                .into_iter()
                .map(|name| SysrootSource {
                    rel_path: format!("library/{name}/src/lib.rs"),
                    text: format!("pub struct {name};\n"),
                })
                .collect(),
        }
    }

    #[test]
    fn builds_confined_vfs_crate_graph_and_crate_scoped_cfg() {
        let (packages, inventory) = fixture();
        let neutral = tempfile::tempdir().unwrap();
        let marker = neutral.path().join("executed");
        std::fs::write(
            neutral.path().join("rust-project.json"),
            r#"{"sysroot":"fake-sysroot"}"#,
        )
        .unwrap();
        std::fs::create_dir(neutral.path().join(".cargo")).unwrap();
        std::fs::write(
            neutral.path().join(".cargo/config.toml"),
            format!(
                "[build]\nrustc-wrapper = {:?}\n",
                neutral.path().join("must-not-run")
            ),
        )
        .unwrap();
        std::fs::write(
            neutral.path().join("build.rs"),
            format!("fn main() {{ std::fs::write({marker:?}, b\"executed\").unwrap(); }}"),
        )
        .unwrap();
        let profile = HirProjectProfile {
            target_triple: "x86_64-unknown-linux-gnu".into(),
            mode: HirProjectMode::Test,
            requested_features: vec!["app/fancy".into()],
        };

        let model = build_safe_project_model(&packages, &inventory, &profile, neutral.path())
            .expect("safe project model");
        let snapshot = model.snapshot();

        assert!(!marker.exists());
        assert_eq!(snapshot.target_triple, "x86_64-unknown-linux-gnu");
        assert_eq!(snapshot.crates.len(), 7);
        // The worker-owned desugar items crate is the only one beside them.
        assert_eq!(ra_ap_hir::Crate::all(model.database()).len(), 8);
        assert!(snapshot.files.iter().all(|file| file.path != "app/build.rs"
            && file.path != "app/src/macros.rs"
            && !file.path.starts_with("fake-sysroot/")));
        assert_eq!(
            snapshot
                .files
                .iter()
                .map(|file| file.path.as_str())
                .collect::<Vec<_>>(),
            [
                "app/src/lib.rs",
                "app/src/main.rs",
                "app/tests/api.rs",
                "dep/src/lib.rs"
            ]
        );

        let app_lib = snapshot
            .crates
            .iter()
            .find(|krate| krate.target_name == "app_lib" && !krate.cfg.contains(&"test".into()))
            .unwrap();
        assert_eq!(app_lib.edition, "2018");
        assert!(app_lib.cfg.contains(&r#"feature="fancy""#.into()));
        assert!(app_lib.cfg.contains(&r#"target_os="linux""#.into()));
        assert!(app_lib.cfg.contains(&r#"target_feature="sse2""#.into()));
        assert!(!app_lib.cfg.contains(&r#"target_has_atomic="128""#.into()));
        assert!(app_lib.cfg.contains(&"unix".into()));
        assert!(!app_lib.cfg.contains(&"test".into()));
        assert!(
            app_lib
                .dependencies
                .iter()
                .any(|dependency| dependency.name == "dep_alias")
        );
        assert!(
            !app_lib
                .dependencies
                .iter()
                .any(|dependency| dependency.name == "dev_dep")
        );
        let app_lib_test = snapshot
            .crates
            .iter()
            .find(|krate| krate.target_name == "app_lib" && krate.cfg.contains(&"test".into()))
            .unwrap();
        assert!(
            app_lib_test
                .dependencies
                .iter()
                .any(|dependency| dependency.name == "dev_dep")
        );
        let app_test = snapshot
            .crates
            .iter()
            .find(|krate| krate.target_name == "app_test")
            .unwrap();
        assert!(app_test.cfg.contains(&"test".into()));
        assert!(
            app_test
                .dependencies
                .iter()
                .any(|dependency| dependency.name == "dev_dep")
        );
        let dep = snapshot
            .crates
            .iter()
            .find(|krate| krate.target_name == "dep_lib")
            .unwrap();
        assert_eq!(dep.edition, "2024");
        assert!(dep.cfg.contains(&r#"feature="explicit""#.into()));
        assert!(dep.cfg.contains(&r#"feature="serde""#.into()));
        assert!(!dep.cfg.contains(&r#"feature="fancy""#.into()));
        assert!(!dep.cfg.contains(&r#"feature="windows_feature""#.into()));
        assert!(!dep.cfg.contains(&r#"feature="build_feature""#.into()));
        assert!(snapshot.externals.iter().any(|external| {
            external.name == "registry_dep" && external.kind == ExternalCrateKind::Registry
        }));
        assert!(snapshot.externals.iter().any(|external| {
            external.name == "git_dep" && external.kind == ExternalCrateKind::Git
        }));
        assert!(snapshot.externals.iter().any(|external| {
            external.name == "std" && external.kind == ExternalCrateKind::Sysroot
        }));
        assert!(snapshot.externals.iter().any(|external| {
            external.name == "core" && external.kind == ExternalCrateKind::Sysroot
        }));
        assert!(!snapshot.externals.iter().any(|external| {
            external.name == "alloc" && external.kind == ExternalCrateKind::Sysroot
        }));
        assert!(snapshot.externals.iter().any(|external| {
            external.name == "outside_path"
                && external.kind == ExternalCrateKind::OutsideOrUnmodeledPath
        }));
        assert!(
            !snapshot
                .externals
                .iter()
                .any(|external| { external.name == "windows_only" })
        );
        assert!(
            snapshot
                .issues
                .iter()
                .any(|issue| { issue.code == "RUST_HIR_EXTERNAL_DEFINITION_UNAVAILABLE" })
        );
        assert!(
            snapshot
                .issues
                .iter()
                .any(|issue| issue.code == "BUILD_SCRIPT_NOT_EXECUTED")
        );
        assert!(
            snapshot
                .issues
                .iter()
                .any(|issue| issue.code == "PROC_MACRO_NOT_EXECUTED")
        );
    }

    #[test]
    fn maps_attested_sysroot_into_a_separate_library_vfs_and_crate_graph() {
        let (packages, inventory) = fixture();
        let sysroot = attested_sysroot_fixture();
        let neutral = tempfile::tempdir().unwrap();
        let profile = HirProjectProfile {
            target_triple: "x86_64-unknown-linux-gnu".into(),
            mode: HirProjectMode::Test,
            requested_features: vec!["app/fancy".into()],
        };

        let model = build_safe_project_model_with_sysroot(
            &packages,
            &inventory,
            Some(&sysroot),
            &profile,
            neutral.path(),
        )
        .expect("safe project model with attested sysroot");
        let snapshot = model.snapshot();

        assert_eq!(snapshot.crates.len(), 7);
        assert_eq!(snapshot.sysroot_crates.len(), 3);
        assert_eq!(model.sysroot_crate_instances().len(), 3);
        assert_eq!(ra_ap_hir::Crate::all(model.database()).len(), 10);
        assert_eq!(
            snapshot
                .sysroot_crates
                .iter()
                .map(|krate| krate.name.as_str())
                .collect::<Vec<_>>(),
            ["core", "alloc", "std"]
        );
        assert_eq!(
            snapshot.sysroot_crates[0].dependencies,
            Vec::<String>::new()
        );
        assert_eq!(snapshot.sysroot_crates[1].dependencies, ["core"]);
        assert_eq!(snapshot.sysroot_crates[2].dependencies, ["alloc", "core"]);
        for krate in &snapshot.sysroot_crates {
            assert!(
                snapshot.files.iter().any(|file| {
                    file.file_id == krate.root_file_id && file.path == krate.root_path
                }),
                "sysroot crate {} has no canonical VFS root mapping",
                krate.name
            );
        }
        assert!(snapshot.crates.iter().all(|krate| {
            ["core", "std"].iter().all(|name| {
                krate.dependencies.iter().any(|dependency| {
                    dependency.name == *name
                        && dependency.crate_key == format!("rust-sysroot#{name}")
                })
            })
        }));
        assert!(snapshot.crates.iter().all(|krate| {
            !krate
                .dependencies
                .iter()
                .any(|dependency| dependency.name == "alloc")
        }));
        assert!(!snapshot.externals.iter().any(|external| {
            external.kind == ExternalCrateKind::Sysroot
                && matches!(external.name.as_str(), "alloc" | "core" | "std")
        }));
        assert!(
            !snapshot
                .issues
                .iter()
                .any(|issue| { issue.code == "RUST_HIR_SYSROOT_UNAVAILABLE" })
        );
    }

    #[test]
    fn crate_root_attributes_control_attested_sysroot_dependencies() {
        let (packages, mut inventory) = fixture();
        inventory
            .iter_mut()
            .find(|source| source.rel_path == "app/src/lib.rs")
            .unwrap()
            .text = "#![cfg_attr(unix, no_std)]\nextern crate alloc;\npub fn enabled() {}\n".into();
        let model = build_safe_project_model_with_sysroot(
            &packages,
            &inventory,
            Some(&attested_sysroot_fixture()),
            &HirProjectProfile {
                target_triple: "x86_64-unknown-linux-gnu".into(),
                mode: HirProjectMode::Check,
                requested_features: Vec::new(),
            },
            Path::new(""),
        )
        .expect("active no_std cfg_attr must produce a confined crate graph");
        let app = model
            .snapshot()
            .crates
            .iter()
            .find(|krate| krate.target_name == "app_lib")
            .expect("app library crate");
        assert_eq!(
            app.dependencies
                .iter()
                .filter(|dependency| dependency.crate_key.starts_with("rust-sysroot#"))
                .map(|dependency| dependency.name.as_str())
                .collect::<Vec<_>>(),
            ["alloc", "core"]
        );

        inventory
            .iter_mut()
            .find(|source| source.rel_path == "app/src/lib.rs")
            .unwrap()
            .text = "#![no_core]\npub fn enabled() {}\n".into();
        let error = build_safe_project_model_with_sysroot(
            &packages,
            &inventory,
            Some(&attested_sysroot_fixture()),
            &HirProjectProfile {
                target_triple: "x86_64-unknown-linux-gnu".into(),
                mode: HirProjectMode::Check,
                requested_features: Vec::new(),
            },
            Path::new(""),
        )
        .err()
        .expect("no_core must fail closed instead of receiving fabricated sysroot edges");
        assert_eq!(error.kind, ProjectModelErrorKind::UnsupportedInput);
        assert!(error.reason.contains("no_core"));
    }

    #[test]
    fn target_specific_feature_propagation_follows_the_selected_cfg() {
        let (packages, inventory) = fixture();
        let neutral = tempfile::tempdir().unwrap();
        let model = build_safe_project_model(
            &packages,
            &inventory,
            &HirProjectProfile {
                target_triple: "x86_64-pc-windows-msvc".into(),
                mode: HirProjectMode::Build,
                requested_features: vec!["app/fancy".into()],
            },
            neutral.path(),
        )
        .unwrap();
        let dependency = model
            .snapshot()
            .crates
            .iter()
            .find(|krate| krate.target_name == "dep_lib")
            .unwrap();

        assert!(
            dependency
                .cfg
                .contains(&r#"feature="windows_feature""#.into())
        );
        assert!(!dependency.cfg.contains(&r#"feature="explicit""#.into()));
        assert!(!dependency.cfg.contains(&r#"feature="serde""#.into()));
        assert!(
            !dependency
                .cfg
                .contains(&r#"feature="build_feature""#.into())
        );
    }

    #[test]
    fn dependency_closure_starts_only_from_targets_selected_by_the_mode() {
        let mut active = package(
            "active",
            "2021",
            "active",
            vec![target("active", "lib", "active/src/lib.rs")],
        );
        active.targets[0].test = false;
        active.dependencies.push(dependency(
            "dep",
            Some("dep"),
            DependencyKind::Development,
            None,
        ));
        let mut inactive = package(
            "inactive",
            "2021",
            "inactive",
            vec![target("inactive_test", "test", "inactive/tests/only.rs")],
        );
        inactive.targets[0].test = false;
        inactive
            .dependencies
            .push(dependency("dep", Some("dep"), DependencyKind::Normal, None));
        let mut dep = package(
            "dep",
            "2021",
            "dep",
            vec![target("dep", "lib", "dep/src/lib.rs")],
        );
        dep.is_analysis_root = false;
        let packages = vec![active, inactive, dep];
        let inventory = vec![
            source(Some(0), "active/src/lib.rs", "pub fn active() {}\n"),
            source(Some(1), "inactive/tests/only.rs", "#[test] fn only() {}\n"),
            source(Some(2), "dep/src/lib.rs", "pub fn dep() {}\n"),
        ];
        let neutral = tempfile::tempdir().unwrap();

        for mode in [HirProjectMode::Check, HirProjectMode::Test] {
            let model = build_safe_project_model(
                &packages,
                &inventory,
                &HirProjectProfile {
                    target_triple: "x86_64-unknown-linux-gnu".into(),
                    mode,
                    requested_features: Vec::new(),
                },
                neutral.path(),
            )
            .expect("selected target closure");
            assert_eq!(
                model
                    .snapshot()
                    .crates
                    .iter()
                    .map(|krate| krate.package.as_str())
                    .collect::<Vec<_>>(),
                ["active"],
                "mode {mode:?} retained an orphan dependency crate"
            );
            assert_eq!(
                model
                    .snapshot()
                    .files
                    .iter()
                    .map(|file| file.path.as_str())
                    .collect::<Vec<_>>(),
                ["active/src/lib.rs"]
            );
        }
    }

    #[test]
    fn target_metadata_controls_edition_feature_gating_and_test_harnesses() {
        let mut app = package(
            "app",
            "2018",
            "app",
            vec![
                target("app_lib", "lib", "app/src/lib.rs"),
                target("tool", "bin", "app/src/tool.rs"),
                target("disabled_test", "test", "app/tests/disabled.rs"),
                target("plain_example", "example", "app/examples/plain.rs"),
                target("tested_example", "example", "app/examples/tested.rs"),
            ],
        );
        app.features.insert("tooling".into(), Vec::new());
        app.targets
            .iter_mut()
            .find(|target| target.name == "tool")
            .unwrap()
            .edition = "2024".into();
        app.targets
            .iter_mut()
            .find(|target| target.name == "tool")
            .unwrap()
            .required_features = vec!["tooling".into()];
        app.targets
            .iter_mut()
            .find(|target| target.name == "disabled_test")
            .unwrap()
            .test = false;
        app.targets
            .iter_mut()
            .find(|target| target.name == "tested_example")
            .unwrap()
            .test = true;
        let inventory = vec![
            source(Some(0), "app/src/lib.rs", "pub fn lib() {}\n"),
            source(Some(0), "app/src/tool.rs", "fn main() {}\n"),
            source(
                Some(0),
                "app/tests/disabled.rs",
                "#[test] fn disabled() {}\n",
            ),
            source(Some(0), "app/examples/plain.rs", "fn main() {}\n"),
            source(
                Some(0),
                "app/examples/tested.rs",
                "#[test] fn tested() {}\n",
            ),
        ];
        let neutral = tempfile::tempdir().unwrap();

        let without_feature = build_safe_project_model(
            std::slice::from_ref(&app),
            &inventory,
            &HirProjectProfile {
                target_triple: "x86_64-unknown-linux-gnu".into(),
                mode: HirProjectMode::Test,
                requested_features: Vec::new(),
            },
            neutral.path(),
        )
        .expect("ungated targets remain available");
        assert!(
            !without_feature
                .snapshot()
                .crates
                .iter()
                .any(|krate| krate.target_name == "tool")
        );
        assert!(
            !without_feature
                .snapshot()
                .crates
                .iter()
                .any(|krate| krate.target_name == "disabled_test")
        );
        let plain_example = without_feature
            .snapshot()
            .crates
            .iter()
            .find(|krate| krate.target_name == "plain_example")
            .unwrap();
        assert!(!plain_example.cfg.contains(&"test".into()));
        let tested_example = without_feature
            .snapshot()
            .crates
            .iter()
            .find(|krate| krate.target_name == "tested_example")
            .unwrap();
        assert!(tested_example.cfg.contains(&"test".into()));
        assert_eq!(
            without_feature
                .snapshot()
                .crates
                .iter()
                .filter(|krate| krate.target_name == "app_lib")
                .count(),
            2
        );

        let with_feature = build_safe_project_model(
            &[app],
            &inventory,
            &HirProjectProfile {
                target_triple: "x86_64-unknown-linux-gnu".into(),
                mode: HirProjectMode::Test,
                requested_features: vec!["app/tooling".into()],
            },
            neutral.path(),
        )
        .expect("required target feature is enabled");
        let tool = with_feature
            .snapshot()
            .crates
            .iter()
            .find(|krate| krate.target_name == "tool" && !krate.cfg.contains(&"test".into()))
            .unwrap();
        assert_eq!(tool.edition, "2024");
    }

    #[test]
    fn resolver_one_unifies_inactive_target_and_build_dependency_features() {
        let (mut packages, inventory) = fixture();
        for package in &mut packages {
            package.feature_resolver = 1;
        }
        let neutral = tempfile::tempdir().unwrap();
        let model = build_safe_project_model(
            &packages,
            &inventory,
            &HirProjectProfile {
                target_triple: "x86_64-unknown-linux-gnu".into(),
                mode: HirProjectMode::Build,
                requested_features: vec!["app/fancy".into()],
            },
            neutral.path(),
        )
        .unwrap();
        let dependency = model
            .snapshot()
            .crates
            .iter()
            .find(|krate| krate.target_name == "dep_lib")
            .unwrap();

        assert!(
            dependency
                .cfg
                .contains(&r#"feature="windows_feature""#.into())
        );
        assert!(
            dependency
                .cfg
                .contains(&r#"feature="build_feature""#.into())
        );
    }

    #[test]
    fn nonmember_path_dependency_defaults_follow_the_incoming_edge() {
        let (mut packages, inventory) = fixture();
        packages[1].from_metadata = false;
        packages[1].is_analysis_root = false;
        packages[0]
            .dependencies
            .iter_mut()
            .find(|dependency| dependency.alias == "dev_dep")
            .unwrap()
            .uses_default_features = false;
        packages[0].features.insert("dev_leak".into(), Vec::new());
        let mut ignored_dev_dependency =
            dependency("app_dev", Some("app"), DependencyKind::Development, None);
        ignored_dev_dependency.features = vec!["dev_leak".into()];
        ignored_dev_dependency.uses_default_features = false;
        packages[1].dependencies.push(ignored_dev_dependency);
        let neutral = tempfile::tempdir().unwrap();
        let profile = HirProjectProfile {
            target_triple: "x86_64-unknown-linux-gnu".into(),
            mode: HirProjectMode::Test,
            requested_features: vec!["app/fancy".into()],
        };

        let without_defaults =
            build_safe_project_model(&packages, &inventory, &profile, neutral.path()).unwrap();
        let dependency = without_defaults
            .snapshot()
            .crates
            .iter()
            .find(|krate| krate.target_name == "dep_lib")
            .unwrap();
        assert!(!dependency.cfg.contains(&r#"feature="default""#.into()));
        assert!(!dependency.cfg.contains(&r#"feature="dep_default""#.into()));
        let app = without_defaults
            .snapshot()
            .crates
            .iter()
            .find(|krate| krate.target_name == "app_lib")
            .unwrap();
        assert!(!app.cfg.contains(&r#"feature="dev_leak""#.into()));

        packages[0]
            .dependencies
            .iter_mut()
            .find(|dependency| dependency.alias == "dep_alias")
            .unwrap()
            .uses_default_features = true;
        let with_defaults =
            build_safe_project_model(&packages, &inventory, &profile, neutral.path()).unwrap();
        let dependency = with_defaults
            .snapshot()
            .crates
            .iter()
            .find(|krate| krate.target_name == "dep_lib")
            .unwrap();
        assert!(dependency.cfg.contains(&r#"feature="default""#.into()));
        assert!(dependency.cfg.contains(&r#"feature="dep_default""#.into()));
    }

    #[test]
    fn inactive_nonmember_path_packages_are_not_loaded() {
        let (mut packages, mut inventory) = fixture();
        let mut inactive = package(
            "inactive",
            "2024",
            "inactive",
            vec![target("inactive_lib", "lib", "inactive/src/lib.rs")],
        );
        inactive.is_analysis_root = false;
        inactive.from_metadata = false;
        packages.push(inactive);
        inventory.push(source(
            Some(2),
            "inactive/src/lib.rs",
            "#[cfg(project_generated)] compile_error!(\"must not load inactive package\");\n",
        ));

        let mut optional = dependency(
            "inactive_optional",
            Some("inactive"),
            DependencyKind::Normal,
            None,
        );
        optional.optional = true;
        let build = dependency(
            "inactive_build",
            Some("inactive"),
            DependencyKind::Build,
            None,
        );
        let target_only = dependency(
            "inactive_windows",
            Some("inactive"),
            DependencyKind::Normal,
            Some("cfg(windows)"),
        );
        packages[0]
            .dependencies
            .extend([optional, build, target_only]);

        let neutral = tempfile::tempdir().unwrap();
        let model = build_safe_project_model(
            &packages,
            &inventory,
            &HirProjectProfile {
                target_triple: "x86_64-unknown-linux-gnu".into(),
                mode: HirProjectMode::Build,
                requested_features: vec!["app/fancy".into()],
            },
            neutral.path(),
        )
        .unwrap();

        assert!(
            model
                .snapshot()
                .files
                .iter()
                .all(|file| !file.path.starts_with("inactive/"))
        );
        assert!(
            model
                .snapshot()
                .crates
                .iter()
                .all(|krate| krate.package != "inactive")
        );
        assert!(model.snapshot().externals.iter().any(|external| {
            external.name == "inactive_build" && external.kind == ExternalCrateKind::BuildDependency
        }));
    }

    #[test]
    fn canonical_snapshot_is_independent_of_inventory_order_and_neutral_path() {
        let (packages, inventory) = fixture();
        let first_neutral = tempfile::tempdir().unwrap();
        let second_neutral = tempfile::tempdir().unwrap();
        let first = build_safe_project_model(
            &packages,
            &inventory,
            &HirProjectProfile {
                target_triple: "aarch64-apple-darwin".into(),
                mode: HirProjectMode::Test,
                requested_features: vec!["app/fancy".into()],
            },
            first_neutral.path(),
        )
        .unwrap();
        let mut reversed = inventory;
        reversed.reverse();
        let second = build_safe_project_model(
            &packages,
            &reversed,
            &HirProjectProfile {
                target_triple: "aarch64-apple-darwin".into(),
                mode: HirProjectMode::Test,
                requested_features: vec!["app/fancy".into()],
            },
            second_neutral.path(),
        )
        .unwrap();

        assert_eq!(first.snapshot(), second.snapshot());
        let first_proc_macro_cwds: BTreeSet<_> = ra_ap_hir::Crate::all(first.database())
            .into_iter()
            .map(|krate| {
                krate
                    .base()
                    .data(first.database())
                    .proc_macro_cwd
                    .as_str()
                    .to_owned()
            })
            .collect();
        let second_proc_macro_cwds: BTreeSet<_> = ra_ap_hir::Crate::all(second.database())
            .into_iter()
            .map(|krate| {
                krate
                    .base()
                    .data(second.database())
                    .proc_macro_cwd
                    .as_str()
                    .to_owned()
            })
            .collect();
        assert_eq!(first_proc_macro_cwds, second_proc_macro_cwds);
        assert_eq!(
            first_proc_macro_cwds,
            BTreeSet::from([if cfg!(windows) {
                "C:/__depgraph_inert_proc_macro__".to_owned()
            } else {
                "/__depgraph_inert_proc_macro__".to_owned()
            }])
        );
        assert!(first.snapshot().crates.iter().any(|krate| {
            krate.target_name == "app_test" && krate.cfg.contains(&"test".into())
        }));
        assert!(first.snapshot().crates.iter().any(|krate| {
            krate.target_name == "dep_lib" && !krate.cfg.contains(&"test".into())
        }));
        assert!(first.snapshot().crates.iter().all(|krate| {
            krate.cfg.contains(&r#"target_feature="neon""#.into())
                && krate.cfg.contains(&r#"target_has_atomic="128""#.into())
        }));
        let serialized = serde_json::to_string(first.snapshot()).unwrap();
        assert!(!serialized.contains(first_neutral.path().to_string_lossy().as_ref()));
        assert!(!serialized.contains(second_neutral.path().to_string_lossy().as_ref()));
    }

    #[test]
    fn rejects_unsupported_or_incomplete_input_atomically() {
        let (packages, inventory) = fixture();
        let neutral = tempfile::tempdir().unwrap();
        let unsupported = build_safe_project_model(
            &packages,
            &inventory,
            &HirProjectProfile {
                target_triple: "custom-target.json".into(),
                mode: HirProjectMode::Build,
                requested_features: Vec::new(),
            },
            neutral.path(),
        )
        .err()
        .unwrap();
        assert_eq!(unsupported.kind, ProjectModelErrorKind::UnsupportedInput);
        let unsupported_with_sysroot = build_safe_project_model_with_sysroot(
            &packages,
            &inventory,
            Some(&attested_sysroot_fixture()),
            &HirProjectProfile {
                target_triple: "custom-target.json".into(),
                mode: HirProjectMode::Build,
                requested_features: Vec::new(),
            },
            neutral.path(),
        )
        .err()
        .unwrap();
        assert_eq!(
            unsupported_with_sysroot.kind,
            ProjectModelErrorKind::UnsupportedInput
        );

        let mut profile_override_packages = packages.clone();
        profile_override_packages[0]
            .cfg_profile_overrides
            .insert("dev".into());
        let profile_override = build_safe_project_model(
            &profile_override_packages,
            &inventory,
            &HirProjectProfile {
                target_triple: "x86_64-unknown-linux-gnu".into(),
                mode: HirProjectMode::Build,
                requested_features: Vec::new(),
            },
            neutral.path(),
        )
        .err()
        .unwrap();
        assert_eq!(
            profile_override.kind,
            ProjectModelErrorKind::UnsupportedInput
        );
        assert!(profile_override.reason.contains("profile dev"));

        let mut inactive_cfg = inventory.clone();
        inactive_cfg
            .iter_mut()
            .find(|source| source.rel_path == "app/src/lib.rs")
            .unwrap()
            .text
            .push_str(
                "#[cfg_attr(windows, cfg(project_generated))] fn portable() {}\n\
                 #[cfg(all(windows, project_generated))] fn also_portable() {}\n",
            );
        build_safe_project_model(
            &packages,
            &inactive_cfg,
            &HirProjectProfile {
                target_triple: "x86_64-unknown-linux-gnu".into(),
                mode: HirProjectMode::Check,
                requested_features: Vec::new(),
            },
            neutral.path(),
        )
        .expect("inactive cfg branches must not require unavailable custom cfg values");

        let mut mixed_test_cfg = inventory.clone();
        mixed_test_cfg
            .iter_mut()
            .find(|source| source.rel_path == "app/src/lib.rs")
            .unwrap()
            .text
            .push_str("#[cfg_attr(not(test), cfg(non_test_generated))] fn mixed() {}\n");
        let mixed_test_cfg = build_safe_project_model(
            &packages,
            &mixed_test_cfg,
            &HirProjectProfile {
                target_triple: "x86_64-unknown-linux-gnu".into(),
                mode: HirProjectMode::Test,
                requested_features: Vec::new(),
            },
            neutral.path(),
        )
        .unwrap();
        assert_only_app_is_left_out(&mixed_test_cfg, "app/src/lib.rs", "non_test_generated");

        for malformed in [
            "#[cfg_attr(unix)] fn malformed() {}\n",
            "#[cfg_attr(unix, cfg_attr(unix))] fn malformed() {}\n",
        ] {
            let mut malformed_cfg_attr = inventory.clone();
            malformed_cfg_attr
                .iter_mut()
                .find(|source| source.rel_path == "app/src/lib.rs")
                .unwrap()
                .text
                .push_str(malformed);
            let error = build_safe_project_model(
                &packages,
                &malformed_cfg_attr,
                &HirProjectProfile {
                    target_triple: "x86_64-unknown-linux-gnu".into(),
                    mode: HirProjectMode::Check,
                    requested_features: Vec::new(),
                },
                neutral.path(),
            )
            .err()
            .unwrap();
            assert_eq!(error.kind, ProjectModelErrorKind::UnsupportedInput);
            assert!(error.reason.contains("requires a predicate and attribute"));
        }

        let mut custom_cfg = inventory.clone();
        custom_cfg
            .iter_mut()
            .find(|source| source.rel_path == "app/src/lib.rs")
            .unwrap()
            .text
            .push_str("#[cfg(project_generated)] fn generated() {}\n");
        let undetermined_cfg = build_safe_project_model(
            &packages,
            &custom_cfg,
            &HirProjectProfile {
                target_triple: "x86_64-unknown-linux-gnu".into(),
                mode: HirProjectMode::Check,
                requested_features: Vec::new(),
            },
            neutral.path(),
        )
        .unwrap();
        assert_only_app_is_left_out(&undetermined_cfg, "app/src/lib.rs", "project_generated");

        let mut macro_cfg = inventory.clone();
        macro_cfg
            .iter_mut()
            .find(|source| source.rel_path == "app/src/lib.rs")
            .unwrap()
            .text
            .push_str("const _: bool = cfg!(expression_generated);\n");
        let undetermined_macro_cfg = build_safe_project_model(
            &packages,
            &macro_cfg,
            &HirProjectProfile {
                target_triple: "x86_64-unknown-linux-gnu".into(),
                mode: HirProjectMode::Check,
                requested_features: Vec::new(),
            },
            neutral.path(),
        )
        .unwrap();
        assert_only_app_is_left_out(
            &undetermined_macro_cfg,
            "app/src/lib.rs",
            "expression_generated",
        );

        let mut missing_root = inventory.clone();
        missing_root.retain(|source| source.rel_path != "app/src/lib.rs");
        let incomplete = build_safe_project_model(
            &packages,
            &missing_root,
            &HirProjectProfile {
                target_triple: "x86_64-pc-windows-msvc".into(),
                mode: HirProjectMode::Check,
                requested_features: Vec::new(),
            },
            neutral.path(),
        )
        .err()
        .unwrap();
        assert_eq!(incomplete.kind, ProjectModelErrorKind::Incomplete);

        let mut duplicate = inventory;
        duplicate.push(duplicate[0].clone());
        let duplicate = build_safe_project_model(
            &packages,
            &duplicate,
            &HirProjectProfile {
                target_triple: "x86_64-unknown-linux-gnu".into(),
                mode: HirProjectMode::Check,
                requested_features: Vec::new(),
            },
            neutral.path(),
        )
        .err()
        .unwrap();
        assert_eq!(duplicate.kind, ProjectModelErrorKind::Incomplete);
        assert!(duplicate.reason.contains("duplicate"));
    }

    #[test]
    fn pre_extracted_syntax_facts_match_raw_parse_for_cfg_and_sysroot() {
        let (packages, base_inventory) = fixture();
        let with_facts = |inventory: &[InventorySource]| -> Vec<InventorySource> {
            inventory
                .iter()
                .map(|source| {
                    let mut cloned = source.clone();
                    cloned.syntax_facts = Some(HirSyntaxFacts::parse_str(&cloned.text));
                    cloned
                })
                .collect()
        };
        let profile = HirProjectProfile {
            target_triple: "x86_64-unknown-linux-gnu".into(),
            mode: HirProjectMode::Test,
            requested_features: vec!["app/fancy".into()],
        };
        let neutral = tempfile::tempdir().unwrap();
        let sysroot = attested_sysroot_fixture();

        let from_raw = build_safe_project_model_with_sysroot(
            &packages,
            &base_inventory,
            Some(&sysroot),
            &profile,
            neutral.path(),
        )
        .expect("raw model");
        let from_facts = build_safe_project_model_with_sysroot(
            &packages,
            &with_facts(&base_inventory),
            Some(&sysroot),
            &profile,
            neutral.path(),
        )
        .expect("pre-extracted model");
        assert_eq!(from_raw.snapshot(), from_facts.snapshot());

        // Pre-extracted facts must preserve `#![cfg_attr(unix, no_std)]` + `extern crate alloc`,
        // inactive cfg short-circuiting, and fail-closed rejection of custom cfg / `no_core`.
        let mut no_std_inv = base_inventory.clone();
        no_std_inv
            .iter_mut()
            .find(|source| source.rel_path == "app/src/lib.rs")
            .expect("app lib")
            .text = "#![cfg_attr(unix, no_std)]\nextern crate alloc;\n#[cfg_attr(windows, cfg(custom_win_cfg))]\npub fn enabled() {}\n".into();
        let no_std_model = build_safe_project_model_with_sysroot(
            &packages,
            &with_facts(&no_std_inv),
            Some(&sysroot),
            &HirProjectProfile {
                target_triple: "x86_64-unknown-linux-gnu".into(),
                mode: HirProjectMode::Check,
                requested_features: Vec::new(),
            },
            neutral.path(),
        )
        .expect("pre-extracted no_std model");
        let app_crate = no_std_model
            .snapshot()
            .crates
            .iter()
            .find(|krate| krate.target_name == "app_lib")
            .expect("app_lib crate");
        let sysroot_deps: Vec<_> = app_crate
            .dependencies
            .iter()
            .filter(|dep| dep.crate_key.starts_with("rust-sysroot#"))
            .map(|dep| dep.name.as_str())
            .collect();
        assert_eq!(sysroot_deps, ["alloc", "core"]);

        let mut custom_cfg_inv = base_inventory;
        custom_cfg_inv
            .iter_mut()
            .find(|source| source.rel_path == "app/src/lib.rs")
            .expect("app lib")
            .text
            .push_str("const _: bool = cfg!(pre_extracted_custom);\n");
        let model = build_safe_project_model(
            &packages,
            &with_facts(&custom_cfg_inv),
            &HirProjectProfile {
                target_triple: "x86_64-unknown-linux-gnu".into(),
                mode: HirProjectMode::Check,
                requested_features: Vec::new(),
            },
            neutral.path(),
        )
        .unwrap();
        assert_only_app_is_left_out(&model, "app/src/lib.rs", "pre_extracted_custom");
    }

    fn check_profile() -> HirProjectProfile {
        HirProjectProfile {
            target_triple: "x86_64-unknown-linux-gnu".into(),
            mode: HirProjectMode::Check,
            requested_features: Vec::new(),
        }
    }

    fn build_model(
        packages: &[Package],
        inventory: &[InventorySource],
        profile: &HirProjectProfile,
    ) -> std::result::Result<SafeProjectModel, ProjectModelError> {
        build_safe_project_model(packages, inventory, profile, Path::new(""))
    }

    fn loaded_packages(model: &SafeProjectModel) -> BTreeSet<&str> {
        model
            .snapshot()
            .crates
            .iter()
            .map(|krate| krate.package.as_str())
            .collect()
    }

    fn assert_only_app_is_left_out(model: &SafeProjectModel, path: &str, cfg_name: &str) {
        assert_eq!(loaded_packages(model), BTreeSet::from(["dep"]));
        let left_out: Vec<_> = model
            .snapshot()
            .issues
            .iter()
            .filter(|issue| issue.code == PACKAGE_CFG_UNDETERMINED)
            .collect();
        assert_eq!(left_out.len(), 1);
        assert_eq!(left_out[0].path.as_deref(), Some(path));
        assert!(left_out[0].reason.contains(cfg_name));
    }

    /// `user` depends on `provided`; neither has a build script.
    fn user_and_provided(
        user_source: &str,
        provided_kind: &str,
    ) -> (Vec<Package>, Vec<InventorySource>) {
        let mut user = package(
            "user",
            "2024",
            "user",
            vec![target("user", "lib", "user/src/lib.rs")],
        );
        user.dependencies = vec![dependency(
            "provided",
            Some("provided"),
            DependencyKind::Normal,
            None,
        )];
        let provided = package(
            "provided",
            "2024",
            "provided",
            vec![target("provided", provided_kind, "provided/src/lib.rs")],
        );
        let inventory = vec![
            source(Some(0), "user/src/lib.rs", user_source),
            source(Some(1), "provided/src/lib.rs", "pub fn f() {}\n"),
        ];
        (vec![user, provided], inventory)
    }

    #[test]
    fn issue_797_known_tool_flags_are_unset_even_with_a_build_script() {
        let target_cfg = supported_target_cfg("x86_64-unknown-linux-gnu").unwrap();
        let features = BTreeSet::new();
        for build_script in [false, true] {
            let scope = CfgScope {
                target_cfg: &target_cfg,
                features: &features,
                test: false,
                build_script,
            };
            for flag in [
                "clippy",
                "doc",
                "docsrs",
                "doctest",
                "miri",
                "proc_macro",
                "rust_analyzer",
                "rustfmt",
                "sanitize",
            ] {
                assert_eq!(flag_value(scope, flag), Ok(false), "{flag}");
            }
            assert_eq!(key_value(scope, "sanitize", "address"), Ok(false));
            assert_eq!(flag_value(scope, "unix"), Ok(true));
            assert_eq!(flag_value(scope, "debug_assertions"), Ok(true));
        }
    }

    #[test]
    fn issue_797_custom_cfg_is_unset_only_without_a_build_script() {
        let target_cfg = supported_target_cfg("x86_64-unknown-linux-gnu").unwrap();
        let features = BTreeSet::new();
        let scope = |build_script| CfgScope {
            target_cfg: &target_cfg,
            features: &features,
            test: false,
            build_script,
        };
        assert_eq!(flag_value(scope(false), "loom"), Ok(false));
        assert_eq!(key_value(scope(false), "backend", "fast"), Ok(false));
        assert!(matches!(
            flag_value(scope(true), "loom"),
            Err(CfgEvaluationError::Undetermined(reason)) if reason.contains("loom")
        ));
        assert!(matches!(
            key_value(scope(true), "backend", "fast"),
            Err(CfgEvaluationError::Undetermined(reason)) if reason.contains("backend")
        ));
        // rustc sets these itself, so the missing build script proves nothing.
        for name in ["ub_checks", "overflow_checks", "target_thread_local"] {
            assert!(matches!(
                flag_value(scope(false), name),
                Err(CfgEvaluationError::Undetermined(_))
            ));
        }
        assert!(matches!(
            key_value(scope(false), "target_object_format", "elf"),
            Err(CfgEvaluationError::Undetermined(_))
        ));
    }

    #[test]
    fn issue_797_atomic_alignment_cfg_follows_the_target_table() {
        let features = BTreeSet::new();
        for (triple, has_128) in [
            ("x86_64-unknown-linux-gnu", false),
            ("aarch64-unknown-linux-gnu", true),
            ("x86_64-apple-darwin", true),
            ("aarch64-apple-darwin", true),
            ("x86_64-pc-windows-msvc", true),
        ] {
            let target_cfg = supported_target_cfg(triple).unwrap();
            let scope = CfgScope {
                target_cfg: &target_cfg,
                features: &features,
                test: false,
                build_script: true,
            };
            let key = "target_has_atomic_primitive_alignment";
            for width in ["8", "16", "32", "64", "ptr"] {
                assert_eq!(key_value(scope, key, width), Ok(true), "{triple} {width}");
            }
            assert_eq!(key_value(scope, key, "128"), Ok(has_128), "{triple} 128");
        }
    }

    #[test]
    fn issue_797_a_deciding_operand_settles_an_undetermined_predicate() {
        let target_cfg = supported_target_cfg("x86_64-unknown-linux-gnu").unwrap();
        let features = BTreeSet::new();
        let scope = CfgScope {
            target_cfg: &target_cfg,
            features: &features,
            test: false,
            build_script: true,
        };
        let evaluate = |predicate: &str| {
            evaluate_cfg_predicate(
                &parse_cfg_predicate(&syn::parse_str::<Meta>(predicate).unwrap()),
                scope,
            )
        };
        assert_eq!(evaluate("all(generated, windows)"), Ok(false));
        assert_eq!(evaluate("any(generated, unix)"), Ok(true));
        assert_eq!(evaluate("not(all(generated, windows))"), Ok(true));
        for undetermined in [
            "all(generated, unix)",
            "any(generated, windows)",
            "not(generated)",
        ] {
            assert!(
                matches!(
                    evaluate(undetermined),
                    Err(CfgEvaluationError::Undetermined(reason)) if reason.contains("generated")
                ),
                "{undetermined}"
            );
        }
        assert!(matches!(
            evaluate("all(generated, version(\"1\"))"),
            Err(CfgEvaluationError::Malformed(_))
        ));
    }

    #[test]
    fn issue_797_packages_without_build_scripts_record_their_unset_custom_cfg() {
        let (mut packages, inventory) = user_and_provided(
            "#[cfg(loom)] pub fn g() {}\n#[cfg(any(backend = \"fast\", docsrs))] pub fn h() {}\n",
            "lib",
        );
        packages[0].dependencies.push(dependency(
            "loom",
            None,
            DependencyKind::Normal,
            Some("cfg(loom)"),
        ));
        let model = build_model(&packages, &inventory, &check_profile()).unwrap();
        assert_eq!(
            loaded_packages(&model),
            BTreeSet::from(["provided", "user"])
        );
        assert!(
            model
                .snapshot()
                .externals
                .iter()
                .all(|external| external.name != "loom")
        );
        let unset: Vec<_> = model
            .snapshot()
            .issues
            .iter()
            .filter(|issue| issue.code == CUSTOM_CFG_UNSET)
            .collect();
        assert_eq!(unset.len(), 1);
        assert_eq!(unset[0].path.as_deref(), Some("user/Cargo.toml"));
        assert!(unset[0].reason.ends_with(": backend, loom"));
    }

    #[test]
    fn issue_797_dependents_of_a_left_out_package_keep_a_sentinel() {
        let (mut packages, mut inventory) = user_and_provided("pub fn u() {}\n", "lib");
        packages[1].build_script = Some("provided/build.rs".into());
        inventory[1]
            .text
            .push_str("#[cfg(generated)] pub fn g() {}\n");
        let model = build_model(&packages, &inventory, &check_profile()).unwrap();
        assert_eq!(loaded_packages(&model), BTreeSet::from(["user"]));
        assert_eq!(
            model
                .snapshot()
                .externals
                .iter()
                .filter(|external| external.kind == ExternalCrateKind::LeftOutPackage)
                .map(|external| external.name.as_str())
                .collect::<Vec<_>>(),
            ["provided"]
        );

        packages.truncate(1);
        packages[0].build_script = Some("user/build.rs".into());
        packages[0].dependencies.clear();
        inventory.truncate(1);
        inventory[0].text = "#[cfg(generated)] pub fn g() {}\n".into();
        let error = build_model(&packages, &inventory, &check_profile())
            .err()
            .expect("a model without any loaded package is unsupported");
        assert_eq!(error.kind, ProjectModelErrorKind::UnsupportedInput);
        assert!(error.reason.contains("generated"));
    }

    #[test]
    fn issue_797_a_shared_file_is_checked_for_every_package_that_compiles_it() {
        let (mut packages, mut inventory) = user_and_provided(
            "#[path = \"../../provided/src/shared.rs\"] mod shared;\n",
            "lib",
        );
        let shared = source(
            Some(1),
            "provided/src/shared.rs",
            "#[cfg(generated)] pub fn g() {}\n",
        );
        inventory[1] = source(Some(1), "provided/src/lib.rs", "mod shared;\n");
        inventory.push(shared);

        let mut user_has_build_script = packages.clone();
        user_has_build_script[0].build_script = Some("user/build.rs".into());
        let model = build_model(&user_has_build_script, &inventory, &check_profile()).unwrap();
        assert_eq!(loaded_packages(&model), BTreeSet::from(["provided"]));

        packages[1].build_script = Some("provided/build.rs".into());
        let model = build_model(&packages, &inventory, &check_profile()).unwrap();
        assert_eq!(loaded_packages(&model), BTreeSet::from(["user"]));
    }

    #[test]
    fn issue_797_files_that_choose_themselves_for_one_module_are_both_followed() {
        let (packages, mut inventory) = user_and_provided(
            "#[path = \"native.rs\"] mod imp;\n#[path = \"fallback.rs\"] mod imp;\n",
            "lib",
        );
        for (path, text) in [
            ("user/src/native.rs", "#![cfg(not(loom))]\nmod detail;\n"),
            ("user/src/fallback.rs", "#![cfg(loom)]\n"),
            ("user/src/detail.rs", "#[cfg(has_x)] pub fn x() {}\n"),
        ] {
            inventory.push(source(Some(0), path, text));
        }
        let model = build_model(&packages, &inventory, &check_profile()).unwrap();
        let unset: Vec<_> = model
            .snapshot()
            .issues
            .iter()
            .filter(|issue| issue.code == CUSTOM_CFG_UNSET)
            .map(|issue| issue.reason.rsplit(": ").next().unwrap())
            .collect();
        assert_eq!(unset, ["has_x, loom"]);
    }

    fn is_desugar_items(origin: &CrateOrigin) -> bool {
        matches!(origin, CrateOrigin::Library { name, .. } if name.as_str() == DESUGAR_ITEMS_CRATE)
    }

    #[test]
    fn issue_797_a_file_that_its_own_cfg_disables_is_no_module_of_the_model() {
        let (packages, mut inventory) = user_and_provided("mod imp;\n", "lib");
        inventory.push(source(
            Some(0),
            "user/src/imp.rs",
            "#![cfg(loom)]\npub fn x() {}\n",
        ));
        let model = build_model(&packages, &inventory, &check_profile()).unwrap();
        assert!(
            model
                .snapshot()
                .issues
                .iter()
                .any(|issue| issue.code == CUSTOM_CFG_UNSET && issue.reason.ends_with(": loom"))
        );
        let module_counts: Vec<_> = Crate::all(model.database())
            .into_iter()
            .filter(|krate| !is_desugar_items(&krate.origin(model.database())))
            .map(|krate| krate.modules(model.database()).len())
            .collect();
        assert_eq!(module_counts, [1, 1]);
    }

    #[test]
    fn issue_798_unlinkable_libraries_are_loaded_without_dependents() {
        for kind in ["cdylib", "staticlib"] {
            let (packages, inventory) = user_and_provided("pub fn u() {}\n", kind);
            for (mode, crate_count) in [(HirProjectMode::Check, 2), (HirProjectMode::Test, 4)] {
                let profile = HirProjectProfile {
                    mode,
                    ..check_profile()
                };
                let mut packages = packages.clone();
                packages[1].targets[0].test = true;
                let model = build_model(&packages, &inventory, &profile).unwrap();
                assert_eq!(model.snapshot().crates.len(), crate_count, "{kind}");
                assert_eq!(
                    model
                        .snapshot()
                        .crates
                        .iter()
                        .filter(|krate| krate.target_kind == kind)
                        .count(),
                    crate_count / 2
                );
                assert!(
                    model
                        .snapshot()
                        .crates
                        .iter()
                        .all(|krate| krate.dependencies.is_empty())
                );
                assert!(model.snapshot().externals.iter().any(|external| {
                    external.name == "provided"
                        && external.kind == ExternalCrateKind::OutsideOrUnmodeledPath
                }));
            }
        }
    }

    #[test]
    fn issue_798_an_unknown_target_kind_leaves_out_only_that_target() {
        let (packages, inventory) = user_and_provided("pub fn u() {}\n", "future-kind");
        let model = build_model(&packages, &inventory, &check_profile()).unwrap();
        assert_eq!(loaded_packages(&model), BTreeSet::from(["user"]));
        let left_out: Vec<_> = model
            .snapshot()
            .issues
            .iter()
            .filter(|issue| issue.code == TARGET_KIND_UNSUPPORTED)
            .collect();
        assert_eq!(left_out.len(), 1);
        assert_eq!(left_out[0].path.as_deref(), Some("provided/src/lib.rs"));
        assert!(left_out[0].reason.contains("future-kind"));
    }
}
