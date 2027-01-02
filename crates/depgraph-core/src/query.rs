use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    io,
};

use anyhow::{Context, Result, bail};
#[cfg(test)]
use depgraph_protocol::canonical_json;
use depgraph_protocol::{Condition, stable_id_from_value};
use depgraph_store::{
    DiagnosticRecord, EdgeRecord, EvidenceRecord, GraphSnapshot, GraphTopology, ListedSite,
    NodeCandidates, NodeColumns, NodeRecord, PhaseCoverageRecord, ProfileCorrelationRecord,
    ProfileMatrixRecord, QueryGraphSource, SiteRecord, phase_coverage_for_effective_profile,
    runtime_context_for_edge,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::edge_kind_selection::EdgeKindFilter;
use crate::policy_engine::UNLOCATED_TARGETS_PROPERTY;
use crate::service::{
    DepgraphServiceError, DepgraphServiceResult, RepositoryPathError, RepositoryRelativePath,
};
use crate::service_limits::{
    MAX_GRAPH_EVIDENCE_ITEMS, MAX_GRAPH_PHASE_COVERAGE_ITEMS,
    MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS, MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS,
    MAX_UNRESOLVED_CORRELATION_REASONS,
};

pub const INTERACTIVE_QUERY_PAGE_CONTRACT_VERSION: &str = "depgraph-interactive-query-page-v1";
pub const DEFAULT_INTERACTIVE_QUERY_MAX_ITEMS: usize = 100;
pub const DEFAULT_INTERACTIVE_QUERY_MAX_BYTES: usize = 1024 * 1024;
pub const DEFAULT_INTERACTIVE_QUERY_MAX_TRAVERSAL: usize = 50_000;
pub const MAX_INTERACTIVE_QUERY_ITEMS: usize = 10_000;
pub const MAX_INTERACTIVE_QUERY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_INTERACTIVE_QUERY_TRAVERSAL: usize = 1_000_000;
const MIN_INTERACTIVE_QUERY_BYTES: usize = 4 * 1024;
const MAX_QUERY_SUMMARY_GROUPS: usize = 64;
const INTERACTIVE_QUERY_CURSOR_PREFIX: &str = "depgraph-query-cursor-v1";

type CanonicalAdjacency<'a> = BTreeMap<&'a str, BTreeMap<(&'a str, &'a str), &'a EdgeRecord>>;

#[derive(Debug, thiserror::Error)]
#[error("graph selector preprocessing exceeded its service bound")]
struct SelectorPreprocessingExhausted {
    maximum: usize,
}

/// Why a selector could not be resolved to exactly one node.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectorFailureKind {
    /// No node matched the selector.
    NoMatch,
    /// More than one node matched the selector.
    Ambiguous,
}

/// Selector failure classified from a graph query error chain (Issue #565).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SelectorFailure {
    pub kind: SelectorFailureKind,
    /// Request field that carried the selector, once the service entry point
    /// tagged it (`selector`, `from`, or `to`).
    pub argument: Option<&'static str>,
}

/// Typed selector resolution failure. Its message is the diagnostic the CLI
/// has always printed, so classifying it does not change human output.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
struct SelectorResolutionFailure {
    kind: SelectorFailureKind,
    argument: Option<&'static str>,
    message: String,
}

/// Classifies a graph query error as a selector resolution failure.
#[must_use]
pub fn selector_failure(error: &anyhow::Error) -> Option<SelectorFailure> {
    error
        .downcast_ref::<SelectorResolutionFailure>()
        .map(|failure| SelectorFailure {
            kind: failure.kind,
            argument: failure.argument,
        })
}

/// Records which request field carried the selector that failed to resolve.
pub(crate) fn tag_selector_argument(
    mut error: anyhow::Error,
    argument: &'static str,
) -> anyhow::Error {
    if let Some(failure) = error.downcast_mut::<SelectorResolutionFailure>() {
        failure.argument.get_or_insert(argument);
    }
    error
}

/// Work-item bound that selector resolution or traversal postprocessing
/// exhausted, if that is why the query failed.
pub(crate) fn preprocessing_work_limit(error: &anyhow::Error) -> Option<usize> {
    error
        .downcast_ref::<SelectorPreprocessingExhausted>()
        .map(|exhausted| exhausted.maximum)
        .or_else(|| {
            error
                .downcast_ref::<QueryPostprocessingWorkExhausted>()
                .map(|exhausted| exhausted.maximum)
        })
}

#[derive(Debug, thiserror::Error)]
#[error("graph selector preprocessing was cancelled")]
struct SelectorPreprocessingCancelled;

#[derive(Debug, thiserror::Error)]
#[error("graph path-step postprocessing exceeded its service bound")]
struct QueryPostprocessingExhausted;

/// Path-step postprocessing used up one of its work budgets: the work that
/// grows with the selected edges, or the fixed ceiling of the snapshot-wide
/// evidence and profile scans. `maximum` names the budget that was hit.
#[derive(Debug, thiserror::Error)]
#[error("graph path-step postprocessing exceeded {maximum} work items")]
struct QueryPostprocessingWorkExhausted {
    maximum: usize,
}

#[derive(Debug, thiserror::Error)]
#[error("graph path-step postprocessing was cancelled")]
struct QueryPostprocessingCancelled;

/// Work budget error of a graph postprocessing step outside path-step
/// materialization, such as the symbol rollup (Issue #623). It reports the
/// same `preprocessing_work_items` limit.
pub(crate) fn postprocessing_work_exhausted(maximum: usize) -> anyhow::Error {
    QueryPostprocessingWorkExhausted { maximum }.into()
}

/// Cancellation error of a graph postprocessing step.
pub(crate) fn postprocessing_cancelled() -> anyhow::Error {
    QueryPostprocessingCancelled.into()
}

#[derive(Debug, thiserror::Error)]
#[error("graph path-step postprocessing found inconsistent correlation data")]
struct QueryPostprocessingIntegrity;

pub(crate) fn is_resource_exhausted(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<SelectorPreprocessingExhausted>()
        .is_some()
        || error
            .downcast_ref::<QueryPostprocessingExhausted>()
            .is_some()
        || error
            .downcast_ref::<QueryPostprocessingWorkExhausted>()
            .is_some()
}

pub(crate) fn is_cancelled(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<SelectorPreprocessingCancelled>()
        .is_some()
        || error
            .downcast_ref::<QueryPostprocessingCancelled>()
            .is_some()
}

pub(crate) fn is_integrity(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<QueryPostprocessingIntegrity>()
        .is_some()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryPageDiagnostic {
    pub code: String,
    pub message: String,
    pub remediation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryCountGroup {
    pub key: String,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryCountSummary {
    pub groups: Vec<QueryCountGroup>,
    pub omitted_groups: u64,
    pub omitted_items: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractiveQuerySummary {
    pub total_items: u64,
    pub by_status: QueryCountSummary,
    pub by_phase: QueryCountSummary,
    pub by_profile: QueryCountSummary,
    pub by_kind: QueryCountSummary,
    pub by_reason: QueryCountSummary,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InteractiveQueryPage<T> {
    pub schema_version: String,
    pub contract_version: String,
    pub command: String,
    pub scan_id: String,
    pub snapshot_id: String,
    pub complete: bool,
    pub returned_items: u64,
    pub total_items: u64,
    pub traversed_items: u64,
    pub serialized_output_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<NodeRecord>,
    pub summary: InteractiveQuerySummary,
    pub diagnostics: Vec<QueryPageDiagnostic>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub items: Vec<T>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoundedTraversalResult {
    pub result: TraversalResult,
    pub complete: bool,
    pub traversed_edges: u64,
    pub diagnostics: Vec<QueryPageDiagnostic>,
}

#[derive(Debug, Clone)]
pub struct InteractiveQueryPageRequest<'a> {
    pub command: &'a str,
    pub scan_id: &'a str,
    pub snapshot_id: &'a str,
    pub context: &'a Value,
    pub cursor: Option<&'a str>,
    pub max_items: usize,
    pub max_bytes: usize,
    pub traversal_complete: bool,
    pub traversed_items: u64,
    pub root: Option<&'a NodeRecord>,
    pub diagnostics: Vec<QueryPageDiagnostic>,
}

pub fn validate_interactive_query_bounds(
    max_items: usize,
    max_bytes: usize,
    max_traversal: Option<usize>,
) -> Result<()> {
    if !(1..=MAX_INTERACTIVE_QUERY_ITEMS).contains(&max_items) {
        bail!("interactive query max-items must be in 1..={MAX_INTERACTIVE_QUERY_ITEMS}");
    }
    if !(MIN_INTERACTIVE_QUERY_BYTES..=MAX_INTERACTIVE_QUERY_BYTES).contains(&max_bytes) {
        bail!(
            "interactive query max-bytes must be in {MIN_INTERACTIVE_QUERY_BYTES}..={MAX_INTERACTIVE_QUERY_BYTES}"
        );
    }
    if let Some(max_traversal) = max_traversal
        && !(1..=MAX_INTERACTIVE_QUERY_TRAVERSAL).contains(&max_traversal)
    {
        bail!("interactive query max-traversal must be in 1..={MAX_INTERACTIVE_QUERY_TRAVERSAL}");
    }
    Ok(())
}

pub fn traversal_summary(result: &TraversalResult) -> InteractiveQuerySummary {
    summarize_query_items(
        result
            .steps
            .iter()
            .map(|step| step.edge.resolution_status.as_str()),
        result.steps.iter().map(|step| step.edge.phase.as_str()),
        result
            .steps
            .iter()
            .map(|step| step.edge.profile_id.as_str()),
        result.steps.iter().map(|step| step.edge.kind.as_str()),
        std::iter::empty(),
        result.steps.len(),
    )
}

pub fn traversal_page_items(result: &TraversalResult) -> Result<Vec<TraversalPageItem>> {
    let nodes = std::iter::once(&result.root)
        .chain(result.nodes.iter())
        .map(|node| (node.id.as_str(), node))
        .collect::<BTreeMap<_, _>>();
    result
        .steps
        .iter()
        .map(|step| {
            let source = nodes.get(step.edge.source.as_str()).with_context(|| {
                format!(
                    "traversal page source node {} is unavailable",
                    step.edge.source
                )
            })?;
            let target = nodes.get(step.edge.target.as_str()).with_context(|| {
                format!(
                    "traversal page target node {} is unavailable",
                    step.edge.target
                )
            })?;
            Ok(TraversalPageItem {
                source: (*source).clone(),
                target: (*target).clone(),
                step: step.clone(),
            })
        })
        .collect()
}

/// As [`unresolved_summary`], without the complete results.
pub(crate) fn unresolved_summary_of_listed(sites: &[ListedSite]) -> InteractiveQuerySummary {
    summarize_query_items(
        sites.iter().map(|_| "unresolved"),
        sites
            .iter()
            .flat_map(|site| site.phases.iter().map(|phase| &**phase)),
        sites.iter().map(|site| site.profile_id.as_str()),
        sites.iter().map(|site| site.kind.as_str()),
        sites
            .iter()
            .map(|site| site.reason.as_deref().unwrap_or("unspecified")),
        sites.len(),
    )
}

pub fn unresolved_summary(result: &[UnresolvedResult]) -> InteractiveQuerySummary {
    summarize_query_items(
        result
            .iter()
            .map(|item| item.site.resolution_status.as_str()),
        result
            .iter()
            .flat_map(|item| item.phases.iter().map(String::as_str)),
        result.iter().map(|item| item.site.profile_id.as_str()),
        result.iter().map(|item| item.site.kind.as_str()),
        result
            .iter()
            .map(|item| item.site.reason.as_deref().unwrap_or("unspecified")),
        result.len(),
    )
}

fn summarize_query_items<'a>(
    statuses: impl Iterator<Item = &'a str>,
    phases: impl Iterator<Item = &'a str>,
    profiles: impl Iterator<Item = &'a str>,
    kinds: impl Iterator<Item = &'a str>,
    reasons: impl Iterator<Item = &'a str>,
    total_items: usize,
) -> InteractiveQuerySummary {
    InteractiveQuerySummary {
        total_items: total_items.try_into().unwrap_or(u64::MAX),
        by_status: bounded_count_summary(statuses),
        by_phase: bounded_count_summary(phases),
        by_profile: bounded_count_summary(profiles),
        by_kind: bounded_count_summary(kinds),
        by_reason: bounded_count_summary(reasons),
    }
}

fn bounded_count_summary<'a>(values: impl Iterator<Item = &'a str>) -> QueryCountSummary {
    let mut counts = BTreeMap::<String, u64>::new();
    for value in values {
        *counts.entry(value.to_owned()).or_default() += 1;
    }
    let mut groups = counts
        .into_iter()
        .map(|(key, count)| QueryCountGroup { key, count })
        .collect::<Vec<_>>();
    groups.sort_by(|left, right| right.count.cmp(&left.count).then(left.key.cmp(&right.key)));
    let omitted = groups.split_off(groups.len().min(MAX_QUERY_SUMMARY_GROUPS));
    QueryCountSummary {
        groups,
        omitted_groups: omitted.len().try_into().unwrap_or(u64::MAX),
        omitted_items: omitted.iter().map(|group| group.count).sum(),
    }
}

/// The items of a result from `offset` on. The others are only counted.
#[derive(Debug, Clone)]
pub struct InteractiveQueryWindow<'a, T> {
    pub items: &'a [T],
    pub offset: usize,
    pub total: usize,
}

impl<'a, T> InteractiveQueryWindow<'a, T> {
    #[must_use]
    pub const fn whole(items: &'a [T]) -> Self {
        Self {
            items,
            offset: 0,
            total: items.len(),
        }
    }
}

/// What a cursor of an interactive query belongs to.
fn interactive_query_context_digest(
    command: &str,
    scan_id: &str,
    snapshot_id: &str,
    context: &Value,
) -> String {
    stable_id_from_value(
        "interactive-query-context",
        &json!({
            "contract_version": INTERACTIVE_QUERY_PAGE_CONTRACT_VERSION,
            "command": command,
            "scan_id": scan_id,
            "snapshot_id": snapshot_id,
            "context": context,
        }),
    )
}

/// The number of items before the page that `cursor` claims to be of. Only
/// building the page checks the cursor and reports a wrong one.
#[must_use]
pub fn interactive_query_offset(cursor: Option<&str>) -> usize {
    cursor
        .and_then(|cursor| cursor.split('.').nth(1)?.parse().ok())
        .unwrap_or(0)
}

pub fn paginate_interactive_query<T>(
    items: &[T],
    summary: InteractiveQuerySummary,
    request: InteractiveQueryPageRequest<'_>,
) -> Result<InteractiveQueryPage<T>>
where
    T: Clone + Serialize,
{
    paginate_interactive_query_window(InteractiveQueryWindow::whole(items), summary, request)
}

/// As [`paginate_interactive_query`], for a result of which only the items of
/// the page are at hand: the window starts at the page or before it.
pub fn paginate_interactive_query_window<T>(
    window: InteractiveQueryWindow<'_, T>,
    summary: InteractiveQuerySummary,
    request: InteractiveQueryPageRequest<'_>,
) -> Result<InteractiveQueryPage<T>>
where
    T: Clone + Serialize,
{
    validate_interactive_query_bounds(request.max_items, request.max_bytes, None)?;
    let context_digest = interactive_query_context_digest(
        request.command,
        request.scan_id,
        request.snapshot_id,
        request.context,
    );
    let offset = request
        .cursor
        .map(|cursor| decode_interactive_query_cursor(cursor, &context_digest))
        .transpose()?
        .unwrap_or(0);
    let total = window.total;
    if offset > total {
        bail!("interactive query cursor is beyond the available canonical result");
    }

    let maximum_count = request.max_items.min(total - offset);
    let items = offset
        .checked_sub(window.offset)
        .and_then(|start| window.items.get(start..start + maximum_count))
        .context("the items of an interactive query page are missing")?;
    let mut item_prefix_bytes = Vec::with_capacity(maximum_count + 1);
    item_prefix_bytes.push(0_usize);
    let mut running_bytes = 0_usize;
    for item in items {
        let item_len = canonical_serialized_len(item)?;
        running_bytes = running_bytes.saturating_add(item_len);
        item_prefix_bytes.push(running_bytes);
    }
    let items_delta = |count: usize| -> usize {
        if count == 0 {
            0
        } else {
            item_prefix_bytes[count].saturating_add(count - 1)
        }
    };

    let maximum_bytes = measure_interactive_query_page_bytes(
        total,
        &summary,
        &request,
        &context_digest,
        offset,
        maximum_count,
        false,
        items_delta(maximum_count),
    )?;
    let maximum_fits = usize::try_from(maximum_bytes).unwrap_or(usize::MAX) <= request.max_bytes;
    let mut low = if maximum_fits { maximum_count } else { 0 };
    if !maximum_fits {
        let mut high = maximum_count.saturating_sub(1);
        while low < high {
            let count = low + (high - low).div_ceil(2);
            let bytes = measure_interactive_query_page_bytes(
                total,
                &summary,
                &request,
                &context_digest,
                offset,
                count,
                false,
                items_delta(count),
            )?;
            if usize::try_from(bytes).unwrap_or(usize::MAX) <= request.max_bytes {
                low = count;
            } else {
                high = count - 1;
            }
        }
    }

    let remaining_item_exceeds_budget = low == 0 && offset < total;
    let final_bytes = measure_interactive_query_page_bytes(
        total,
        &summary,
        &request,
        &context_digest,
        offset,
        low,
        remaining_item_exceeds_budget,
        items_delta(low),
    )?;
    if usize::try_from(final_bytes).unwrap_or(usize::MAX) > request.max_bytes {
        bail!(
            "interactive query max-bytes is too small for the bounded summary metadata; increase --max-bytes"
        );
    }
    let mut page = build_interactive_query_page(
        &items[..low],
        total,
        &summary,
        &request,
        &context_digest,
        offset,
        remaining_item_exceeds_budget,
    );
    page.serialized_output_bytes = final_bytes;
    Ok(page)
}

#[derive(Serialize)]
struct InteractiveQueryPageEnvelopeRef<'a> {
    schema_version: &'static str,
    contract_version: &'static str,
    command: &'a str,
    scan_id: &'a str,
    snapshot_id: &'a str,
    complete: bool,
    returned_items: u64,
    total_items: u64,
    traversed_items: u64,
    serialized_output_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    root: Option<&'a NodeRecord>,
    summary: &'a InteractiveQuerySummary,
    diagnostics: &'a [QueryPageDiagnostic],
    #[serde(skip_serializing_if = "Option::is_none")]
    next_cursor: Option<&'a str>,
    items: &'static [()],
}

struct CountingWriter(usize);

impl io::Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn write_canonical_json_value(value: &Value, writer: &mut impl io::Write) -> io::Result<()> {
    match value {
        Value::Object(map) => {
            writer.write_all(b"{")?;
            let mut entries = map.iter().collect::<Vec<_>>();
            entries.sort_unstable_by(|left, right| left.0.cmp(right.0));
            for (index, (key, child)) in entries.into_iter().enumerate() {
                if index > 0 {
                    writer.write_all(b",")?;
                }
                serde_json::to_writer(&mut *writer, key).map_err(io::Error::other)?;
                writer.write_all(b":")?;
                write_canonical_json_value(child, writer)?;
            }
            writer.write_all(b"}")
        }
        Value::Array(items) => {
            writer.write_all(b"[")?;
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    writer.write_all(b",")?;
                }
                write_canonical_json_value(item, writer)?;
            }
            writer.write_all(b"]")
        }
        other => serde_json::to_writer(writer, other).map_err(io::Error::other),
    }
}

fn canonical_serialized_len<T: Serialize>(value: &T) -> Result<usize> {
    let encoded = serde_json::to_value(value)?;
    let mut counter = CountingWriter(0);
    write_canonical_json_value(&encoded, &mut counter)?;
    Ok(counter.0)
}

#[allow(clippy::too_many_arguments)]
fn measure_interactive_query_page_bytes(
    total_len: usize,
    summary: &InteractiveQuerySummary,
    request: &InteractiveQueryPageRequest<'_>,
    context_digest: &str,
    offset: usize,
    count: usize,
    remaining_item_exceeds_budget: bool,
    items_delta: usize,
) -> Result<u64> {
    let page_end = offset + count;
    let output_truncated = page_end < total_len;
    let complete = request.traversal_complete && !output_truncated;
    let diagnostics = interactive_page_diagnostics(
        request,
        offset,
        count,
        output_truncated,
        remaining_item_exceeds_budget,
    );
    let next_cursor = (output_truncated && !remaining_item_exceeds_budget)
        .then(|| encode_interactive_query_cursor(context_digest, page_end));
    let base_envelope = InteractiveQueryPageEnvelopeRef {
        schema_version: "1.0",
        contract_version: INTERACTIVE_QUERY_PAGE_CONTRACT_VERSION,
        command: request.command,
        scan_id: request.scan_id,
        snapshot_id: request.snapshot_id,
        complete,
        returned_items: count.try_into().unwrap_or(u64::MAX),
        total_items: summary.total_items,
        traversed_items: request.traversed_items,
        serialized_output_bytes: 0,
        root: request.root,
        summary,
        diagnostics: &diagnostics,
        next_cursor: next_cursor.as_deref(),
        items: &[],
    };
    // With serialized_output_bytes == 0 (1 digit), compute the base length once
    // and adjust only for the decimal digit count of serialized_output_bytes.
    let base_len_with_zero = canonical_serialized_len(&base_envelope)?.saturating_add(items_delta);
    let mut serialized_output_bytes = 0_u64;
    for _ in 0..8 {
        let digits = decimal_digits(serialized_output_bytes);
        let length = base_len_with_zero.saturating_sub(1).saturating_add(digits);
        let length = length.try_into().unwrap_or(u64::MAX);
        if serialized_output_bytes == length {
            return Ok(length);
        }
        serialized_output_bytes = length;
    }
    bail!("interactive query output byte accounting did not converge")
}

fn decimal_digits(mut value: u64) -> usize {
    let mut digits = 1_usize;
    while value >= 10 {
        value /= 10;
        digits += 1;
    }
    digits
}

fn interactive_page_diagnostics(
    request: &InteractiveQueryPageRequest<'_>,
    offset: usize,
    count: usize,
    output_truncated: bool,
    remaining_item_exceeds_budget: bool,
) -> Vec<QueryPageDiagnostic> {
    let mut diagnostics = request.diagnostics.clone();
    if remaining_item_exceeds_budget {
        diagnostics.push(QueryPageDiagnostic {
            code: "QUERY_ITEM_EXCEEDS_BYTE_BUDGET".to_owned(),
            message: format!(
                "the next canonical item does not fit within the {}-byte output budget",
                request.max_bytes
            ),
            remediation: "rerun the same cursor with a larger --max-bytes value".to_owned(),
        });
    } else if output_truncated {
        diagnostics.push(QueryPageDiagnostic {
            code: "QUERY_OUTPUT_TRUNCATED".to_owned(),
            message: format!(
                "returned {count} canonical items from offset {offset} before the configured output limit"
            ),
            remediation: "resume with next_cursor, or use --all for an explicit full result"
                .to_owned(),
        });
    }
    diagnostics.sort_by(|left, right| {
        left.code
            .cmp(&right.code)
            .then(left.message.cmp(&right.message))
    });
    diagnostics.dedup();
    diagnostics
}

fn build_interactive_query_page<T>(
    items: &[T],
    total_len: usize,
    summary: &InteractiveQuerySummary,
    request: &InteractiveQueryPageRequest<'_>,
    context_digest: &str,
    offset: usize,
    remaining_item_exceeds_budget: bool,
) -> InteractiveQueryPage<T>
where
    T: Clone,
{
    let count = items.len();
    let page_end = offset + count;
    let output_truncated = page_end < total_len;
    let complete = request.traversal_complete && !output_truncated;
    let diagnostics = interactive_page_diagnostics(
        request,
        offset,
        count,
        output_truncated,
        remaining_item_exceeds_budget,
    );
    let next_cursor = (output_truncated && !remaining_item_exceeds_budget)
        .then(|| encode_interactive_query_cursor(context_digest, page_end));
    InteractiveQueryPage {
        schema_version: "1.0".to_owned(),
        contract_version: INTERACTIVE_QUERY_PAGE_CONTRACT_VERSION.to_owned(),
        command: request.command.to_owned(),
        scan_id: request.scan_id.to_owned(),
        snapshot_id: request.snapshot_id.to_owned(),
        complete,
        returned_items: count.try_into().unwrap_or(u64::MAX),
        total_items: summary.total_items,
        traversed_items: request.traversed_items,
        serialized_output_bytes: 0,
        root: request.root.cloned(),
        summary: summary.clone(),
        diagnostics,
        next_cursor,
        items: items.to_vec(),
    }
}

fn encode_interactive_query_cursor(context_digest: &str, offset: usize) -> String {
    let signature = stable_id_from_value(
        "interactive-query-cursor",
        &json!({
            "context_digest": context_digest,
            "offset": offset,
        }),
    );
    let signature = signature.rsplit(':').next().unwrap_or(signature.as_str());
    format!("{INTERACTIVE_QUERY_CURSOR_PREFIX}.{offset}.{signature}")
}

fn decode_interactive_query_cursor(cursor: &str, context_digest: &str) -> Result<usize> {
    let mut parts = cursor.split('.');
    let prefix = parts.next();
    let raw_offset = parts.next();
    let signature = parts.next();
    if prefix != Some(INTERACTIVE_QUERY_CURSOR_PREFIX)
        || parts.next().is_some()
        || signature.is_none_or(|value| {
            value.len() != 64
                || !value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
    {
        bail!("interactive query cursor is malformed");
    }
    let raw_offset = raw_offset.context("interactive query cursor is malformed")?;
    let offset = raw_offset
        .parse::<usize>()
        .context("interactive query cursor has an invalid offset")?;
    if offset.to_string() != raw_offset {
        bail!("interactive query cursor offset is not canonical");
    }
    let expected = encode_interactive_query_cursor(context_digest, offset);
    if expected != cursor {
        bail!("interactive query cursor does not match this snapshot and query");
    }
    Ok(offset)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CycleLevel {
    Package,
    File,
    Symbol,
    Type,
    Route,
}

impl CycleLevel {
    pub(crate) const fn node_kind(self) -> &'static str {
        match self {
            Self::Package => "package_instance",
            Self::File => "file",
            Self::Symbol => "symbol",
            Self::Type => "type",
            Self::Route => "route",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TraversalResult {
    pub root: NodeRecord,
    pub nodes: Vec<NodeRecord>,
    pub edges: Vec<EdgeRecord>,
    pub steps: Vec<PathStep>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TraversalPageItem {
    pub source: NodeRecord,
    pub target: NodeRecord,
    pub step: PathStep,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathStep {
    pub edge: EdgeRecord,
    pub condition_text: String,
    pub evidence: Vec<EvidenceRecord>,
    pub effective_profile_id: Option<String>,
    pub correlation_status: Option<String>,
    pub observed_difference_reasons: Vec<String>,
    pub phase_coverage: BTreeMap<String, PhaseCoverageRecord>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WhyResult {
    pub from: NodeRecord,
    pub to: NodeRecord,
    pub path_found: bool,
    pub steps: Vec<PathStep>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CycleResult {
    pub level: String,
    pub node_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UnresolvedResult {
    pub site: SiteRecord,
    pub evidence: Vec<EvidenceRecord>,
    #[serde(skip_serializing)]
    pub phases: Vec<String>,
    pub effective_profile_id: Option<String>,
    pub correlation_status: Option<String>,
    pub observed_difference_reasons: Vec<String>,
    pub phase_coverage: BTreeMap<String, PhaseCoverageRecord>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GraphQueryFilter {
    pub phases: Vec<String>,
    pub profiles: Vec<String>,
    pub sessions: Vec<String>,
    pub environments: Vec<String>,
}

impl GraphQueryFilter {
    pub fn new(
        phases: Vec<String>,
        profiles: Vec<String>,
        sessions: Vec<String>,
        environments: Vec<String>,
    ) -> Result<Self> {
        Ok(Self {
            phases: normalize_query_filter("phase", phases)?,
            profiles: normalize_query_filter("profile", profiles)?,
            sessions: normalize_query_filter("session", sessions)?,
            environments: normalize_query_filter("environment", environments)?,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.phases.is_empty()
            && self.profiles.is_empty()
            && self.sessions.is_empty()
            && self.environments.is_empty()
    }

    /// Whether an edge of this phase and profile can match the filter.
    pub(crate) fn allows_phase_and_profile(&self, phase: &str, profile_id: &str) -> bool {
        filter_allows(&self.phases, phase) && filter_allows(&self.profiles, profile_id)
    }

    /// Whether the filter reads the runtime evidence of an edge.
    pub(crate) fn needs_runtime_context(&self) -> bool {
        !self.sessions.is_empty() || !self.environments.is_empty()
    }

    pub fn matches_edge(&self, snapshot: &GraphSnapshot, edge: &EdgeRecord) -> bool {
        if !self.allows_phase_and_profile(&edge.phase, &edge.profile_id) {
            return false;
        }
        if !self.needs_runtime_context() {
            return true;
        }
        if edge.phase != "runtime" {
            return false;
        }
        let context = runtime_context_for_edge(snapshot, edge);
        let session_matches = self.sessions.is_empty()
            || context
                .session_ids
                .iter()
                .chain(context.source_session_ids.iter())
                .any(|value| self.sessions.binary_search(value).is_ok());
        let environment_matches = self.environments.is_empty()
            || context
                .environment_names
                .iter()
                .chain(context.runtimes.iter())
                .chain(context.regions.iter())
                .any(|value| self.environments.binary_search(value).is_ok());
        session_matches && environment_matches
    }

    pub fn matches_evidence(&self, evidence: &EvidenceRecord) -> bool {
        if evidence.kind != "runtime" {
            return self.sessions.is_empty() && self.environments.is_empty();
        }
        let session_matches = self.sessions.is_empty()
            || ["session_id", "source_session_id"].iter().any(|key| {
                evidence
                    .properties
                    .get(key)
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|value| self.sessions.iter().any(|item| item == value))
            });
        let environment_matches = self.environments.is_empty()
            || evidence
                .properties
                .get("environment")
                .and_then(serde_json::Value::as_object)
                .is_some_and(|environment| {
                    ["name", "runtime", "region"].iter().any(|key| {
                        environment
                            .get(*key)
                            .and_then(serde_json::Value::as_str)
                            .is_some_and(|value| self.environments.iter().any(|item| item == value))
                    })
                });
        session_matches && environment_matches
    }

    pub fn matches_diagnostic(&self, diagnostic: &DiagnosticRecord) -> bool {
        let string_property_matches = |key: &str, values: &[String]| {
            values.is_empty()
                || diagnostic
                    .properties
                    .get(key)
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|value| values.iter().any(|item| item == value))
        };
        let phase_matches = string_property_matches("phase", &self.phases);
        let profile_matches = string_property_matches("profile_id", &self.profiles);
        let session_matches = self.sessions.is_empty()
            || ["session_id", "source_session_id"].iter().any(|key| {
                diagnostic
                    .properties
                    .get(key)
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|value| self.sessions.iter().any(|item| item == value))
            });
        let environment_matches = self.environments.is_empty()
            || diagnostic
                .properties
                .get("environment")
                .and_then(serde_json::Value::as_object)
                .is_some_and(|environment| {
                    ["name", "runtime", "region"].iter().any(|key| {
                        environment
                            .get(*key)
                            .and_then(serde_json::Value::as_str)
                            .is_some_and(|value| self.environments.iter().any(|item| item == value))
                    })
                });
        phase_matches && profile_matches && session_matches && environment_matches
    }
}

fn normalize_query_filter(name: &str, values: Vec<String>) -> Result<Vec<String>> {
    let mut normalized = Vec::with_capacity(values.len());
    for value in values {
        let value = value.trim();
        if value.is_empty() {
            return Err(DepgraphServiceError::graph_query(anyhow::anyhow!(
                "{name} filter must not be empty"
            ))
            .into());
        }
        normalized.push(value.to_owned());
    }
    normalized.sort();
    normalized.dedup();
    Ok(normalized)
}

pub fn resolve_selector(snapshot: &GraphSnapshot, selector: &str) -> Result<NodeRecord> {
    resolve_selector_bounded_cancellable(
        snapshot,
        selector,
        MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
        &mut || false,
    )
}

/// Agent の repository_path と同様に、有効な path、source_path の順に優先する。
/// ワーカー固有の相対パスや旧スナップショットの locator も扱う。
fn file_node_path(node: &NodeRecord) -> Option<RepositoryRelativePath> {
    fn property(value: &Value) -> Option<RepositoryRelativePath> {
        ["path", "source_path", "relative_path"]
            .into_iter()
            .filter_map(|key| value.get(key)?.as_str())
            .find_map(|path| RepositoryRelativePath::parse(path).ok())
    }
    property(&node.properties)
        .or_else(|| property(node.properties.get("canonical_identity")?))
        .or_else(|| {
            let path = node
                .locator
                .strip_prefix("file://")
                .or_else(|| node.locator.strip_prefix("file:"))
                .or_else(|| node.locator.strip_prefix("repo://"))
                .unwrap_or(&node.locator);
            RepositoryRelativePath::parse(path).ok()
        })
}

fn is_file_id_component(part: &str) -> bool {
    !part.is_empty()
        && !matches!(part, "." | "..")
        && part.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'@' | b'+' | b'-')
        })
}

/// None は file:sha256:… など、パスにはならず ID としてだけ照合できる値。
/// パス区切りやドライブ接頭辞を含む値を ID として受理しない。
pub(crate) fn file_selector_path(
    value: &str,
) -> DepgraphServiceResult<Option<RepositoryRelativePath>> {
    if value.chars().any(char::is_control) {
        return Err(DepgraphServiceError::InvalidInput);
    }
    match RepositoryRelativePath::parse(value.strip_prefix("//").unwrap_or(value)) {
        Ok(path) => Ok(Some(path)),
        Err(DepgraphServiceError::InvalidRepositoryPath {
            reason: RepositoryPathError::PlatformStream,
        }) if value.split(':').all(is_file_id_component) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Whether the sorted `values` of a filter name `value`.
pub(crate) fn filter_names(values: &[String], value: &str) -> bool {
    values
        .binary_search_by(|item| item.as_str().cmp(value))
        .is_ok()
}

/// Like [`filter_names`], for a filter that allows everything when it is empty.
pub(crate) fn filter_allows(values: &[String], value: &str) -> bool {
    values.is_empty() || filter_names(values, value)
}

/// The kind of a selector (`bare` without a prefix) and what follows it.
fn split_selector(selector: &str) -> (&str, &str) {
    selector
        .split_once(':')
        .filter(|(prefix, _)| {
            matches!(
                *prefix,
                "id" | "path" | "file" | "package" | "route" | "symbol" | "type"
            )
        })
        .unwrap_or(("bare", selector))
}

/// The kinds of the nodes that a selector of this kind names, or `None` for
/// every kind.
fn selector_node_kinds(selector_kind: &str) -> Option<&'static [&'static str]> {
    match selector_kind {
        "package" => Some(&["package_instance", "external_system"]),
        "route" => Some(&["route"]),
        "path" | "file" => Some(&["file"]),
        "symbol" => Some(&["symbol"]),
        "type" => Some(&["type"]),
        _ => None,
    }
}

/// Every node that [`resolve_selector_among`] can choose or name for `selector`,
/// and possibly others. So what matches there has to be kept here.
pub(crate) fn load_selector_candidates(
    source: &QueryGraphSource<'_>,
    selector: &str,
) -> Result<Vec<NodeRecord>> {
    let (kind, query) = split_selector(selector);
    let query = query.trim();
    if query.is_empty() {
        return Ok(Vec::new());
    }
    if kind == "id" {
        return source.nodes_by_id([query]);
    }
    let is_named = |node: &NodeColumns<'_>| {
        [node.id, node.locator, node.display_name]
            .iter()
            .any(|name| name.contains(query))
    };
    let Some(kinds) = selector_node_kinds(kind) else {
        return source.nodes(NodeCandidates::Any, is_named);
    };
    let locator = selector.trim();
    let property = match kind {
        "package" => query.rsplit_once('@').map_or(query, |(name, _)| name),
        _ => query,
    };
    source.nodes(NodeCandidates::OfKinds { kinds, locator }, |node| {
        kind == "file"
            || node.locator == locator
            || is_named(node)
            // An equal property is stored either literally or with escapes.
            || node.properties_json.contains(property)
            || node.properties_json.contains('\\')
    })
}

pub(crate) fn resolve_selector_bounded_cancellable(
    snapshot: &GraphSnapshot,
    selector: &str,
    maximum_work: usize,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<NodeRecord> {
    resolve_selector_among(&snapshot.nodes, selector, maximum_work, is_cancelled)
}

pub(crate) fn resolve_selector_among(
    nodes: &[NodeRecord],
    selector: &str,
    maximum_work: usize,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<NodeRecord> {
    let (kind, query) = split_selector(selector);
    let file_path = if kind == "file" {
        file_selector_path(query)?
    } else {
        None
    };
    let query = query.trim();
    if query.is_empty() {
        bail!("selector must not be empty");
    }

    // Why: a full locator such as `package://npm:stripe@18.0.0#...` also splits
    // as prefix `package` + query `//npm:...`, which never matches the
    // kind-scoped values. Whole-selector locator equality is checked in the
    // same scan and wins before the prefix interpretation is applied.
    let locator_selector = (!matches!(kind, "bare" | "id" | "file") && query.starts_with("//"))
        .then(|| selector.trim());

    let node_kinds = selector_node_kinds(kind);
    let mut work = SelectorWork::new(maximum_work);
    let mut exact = SelectorCandidates::default();
    let mut partial = SelectorCandidates::default();
    let mut identity_exact = SelectorCandidates::default();
    for (ordinal, node) in nodes.iter().enumerate() {
        work.step(is_cancelled)?;
        #[cfg(test)]
        SELECTOR_NODE_SCAN_VISITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // 生のファイル ID と別ノードの相対パスが衝突した場合は ID を優先する。
        let file_id_matches = kind == "file" && node.kind == "file" && node.id == selector;
        if file_id_matches || locator_selector.is_some_and(|locator| node.locator == locator) {
            work.step(is_cancelled)?;
            identity_exact.insert(node, ordinal)?;
            #[cfg(test)]
            SELECTOR_CANDIDATE_INSERT_VISITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if file_id_matches {
                continue;
            }
        }
        let kind_matches = node_kinds.is_none_or(|kinds| kinds.contains(&node.kind.as_str()))
            && (kind != "package"
                || node.kind != "external_system"
                || is_external_package_node(node));
        if !kind_matches {
            continue;
        }
        let values = [&node.id, &node.locator, &node.display_name];
        let path_matches = kind == "path"
            && node
                .properties
                .get("path")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|path| path == query);
        let resolver_identity_matches = matches!(kind, "symbol" | "type")
            && node
                .properties
                .get("canonical_identity")
                .and_then(|identity| identity.get("resolver_identity"))
                .and_then(serde_json::Value::as_str)
                .is_some_and(|identity| identity == query);
        let package_identity_matches = kind == "package" && package_identity_matches(node, query);
        let exact_match = if kind == "file" {
            file_path
                .as_ref()
                .is_some_and(|path| file_node_path(node).as_ref() == Some(path))
        } else if kind == "id" {
            node.id == query
        } else {
            path_matches
                || resolver_identity_matches
                || package_identity_matches
                || values.iter().any(|value| value.as_str() == query)
        };
        if exact_match {
            work.step(is_cancelled)?;
            exact.insert(node, ordinal)?;
            #[cfg(test)]
            SELECTOR_CANDIDATE_INSERT_VISITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        } else if kind != "file" && values.iter().any(|value| value.contains(query)) {
            work.step(is_cancelled)?;
            partial.insert(node, ordinal)?;
            #[cfg(test)]
            SELECTOR_CANDIDATE_INSERT_VISITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    let candidates = if !identity_exact.is_empty() {
        identity_exact
    } else if exact.is_empty() && !matches!(kind, "id" | "file") {
        partial
    } else {
        exact
    };
    choose_unique_bounded_cancellable(selector, candidates, &mut work, is_cancelled)
}

/// Whether `node` is an external dependency package (for example an npm
/// package under `node_modules`) rather than any other `external_system`.
///
/// Why: `external_system` is shared by semantic compiler boundaries
/// (`external://typescript/...`), OpenAPI authorities, and Rust/Go externals.
/// Only package-manager dependency nodes carry both `name` and
/// `package_manager` properties, so requiring them keeps `package:` from
/// becoming ambiguous with same-named semantic externals.
fn is_external_package_node(node: &NodeRecord) -> bool {
    node.kind == "external_system"
        && ["name", "package_manager"].iter().all(|key| {
            node.properties
                .get(*key)
                .and_then(serde_json::Value::as_str)
                .is_some_and(|value| !value.is_empty())
        })
}

/// Exact `package:` match on the package `name` or `name@version`.
fn package_identity_matches(node: &NodeRecord, query: &str) -> bool {
    let property = |key: &str| node.properties.get(key).and_then(serde_json::Value::as_str);
    let Some(name) = property("name") else {
        return false;
    };
    if name == query {
        return true;
    }
    // `rsplit_once` keeps scoped names such as `@scope/pkg@1.0.0` intact.
    query
        .rsplit_once('@')
        .is_some_and(|(query_name, query_version)| {
            query_name == name && property("version") == Some(query_version)
        })
}

fn choose_unique_bounded_cancellable(
    selector: &str,
    mut candidates: SelectorCandidates<'_>,
    work: &mut SelectorWork,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<NodeRecord> {
    match candidates.count {
        0 => Err(SelectorResolutionFailure {
            kind: SelectorFailureKind::NoMatch,
            argument: None,
            message: format!("selector {selector:?} did not match any node"),
        }
        .into()),
        1 => {
            work.step(is_cancelled)?;
            candidates
                .first
                .pop_first()
                .map(|(_, node)| node.clone())
                .context("selector candidate disappeared during finalization")
        }
        _ => {
            let mut choices = Vec::with_capacity(candidates.first.len());
            for node in candidates.first.into_values() {
                work.step(is_cancelled)?;
                choices.push(format!("{} ({}, id:{})", node.locator, node.kind, node.id));
            }
            let choices = choices.join(", ");
            Err(SelectorResolutionFailure {
                kind: SelectorFailureKind::Ambiguous,
                argument: None,
                message: format!(
                    "selector {selector:?} is ambiguous; select a candidate with id:<stable-id>. candidates: {choices}"
                ),
            }
            .into())
        }
    }
}

#[derive(Default)]
struct SelectorCandidates<'a> {
    count: usize,
    first: BTreeMap<(&'a str, usize), &'a NodeRecord>,
}

impl<'a> SelectorCandidates<'a> {
    const fn is_empty(&self) -> bool {
        self.count == 0
    }

    fn insert(&mut self, node: &'a NodeRecord, ordinal: usize) -> Result<()> {
        self.count = self
            .count
            .checked_add(1)
            .ok_or(SelectorPreprocessingExhausted {
                maximum: usize::MAX,
            })?;
        let key = (node.id.as_str(), ordinal);
        if self.first.len() < 10 {
            self.first.insert(key, node);
        } else if self
            .first
            .last_key_value()
            .is_some_and(|(last, _)| key < *last)
        {
            self.first.pop_last();
            self.first.insert(key, node);
        }
        Ok(())
    }
}

struct SelectorWork {
    used: usize,
    maximum: usize,
}

impl SelectorWork {
    const fn new(maximum: usize) -> Self {
        Self { used: 0, maximum }
    }

    fn step(&mut self, is_cancelled: &mut impl FnMut() -> bool) -> Result<()> {
        if is_cancelled() {
            return Err(SelectorPreprocessingCancelled.into());
        }
        if self.used >= self.maximum {
            return Err(SelectorPreprocessingExhausted {
                maximum: self.maximum,
            }
            .into());
        }
        self.used += 1;
        #[cfg(test)]
        SELECTOR_WORK_ITEMS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
}

#[cfg(test)]
static SELECTOR_WORK_ITEMS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static SELECTOR_NODE_SCAN_VISITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static SELECTOR_CANDIDATE_INSERT_VISITS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

pub fn traverse(
    snapshot: &GraphSnapshot,
    selector: &str,
    transitive: bool,
    reverse: bool,
) -> Result<TraversalResult> {
    traverse_filtered(
        snapshot,
        selector,
        transitive,
        reverse,
        &GraphQueryFilter::default(),
    )
}

pub fn traverse_filtered(
    snapshot: &GraphSnapshot,
    selector: &str,
    transitive: bool,
    reverse: bool,
    filter: &GraphQueryFilter,
) -> Result<TraversalResult> {
    Ok(
        traverse_bounded_filtered(snapshot, selector, transitive, reverse, filter, usize::MAX)?
            .result,
    )
}

pub fn traverse_bounded_filtered(
    snapshot: &GraphSnapshot,
    selector: &str,
    transitive: bool,
    reverse: bool,
    filter: &GraphQueryFilter,
    max_traversal: usize,
) -> Result<BoundedTraversalResult> {
    traverse_bounded_filtered_cancellable(
        snapshot,
        selector,
        transitive,
        reverse,
        filter,
        &EdgeKindFilter::unrestricted(),
        max_traversal,
        || false,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn traverse_bounded_filtered_cancellable(
    snapshot: &GraphSnapshot,
    selector: &str,
    transitive: bool,
    reverse: bool,
    filter: &GraphQueryFilter,
    edge_kinds: &EdgeKindFilter,
    max_traversal: usize,
    is_cancelled: impl FnMut() -> bool,
) -> Result<BoundedTraversalResult> {
    traverse_bounded_filtered_cancellable_with_adjacency_limit(
        snapshot,
        selector,
        transitive,
        reverse,
        filter,
        edge_kinds,
        max_traversal,
        MAX_INTERACTIVE_QUERY_TRAVERSAL,
        is_cancelled,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn traverse_bounded_filtered_cancellable_with_adjacency_limit(
    snapshot: &GraphSnapshot,
    selector: &str,
    transitive: bool,
    reverse: bool,
    filter: &GraphQueryFilter,
    edge_kinds: &EdgeKindFilter,
    max_traversal: usize,
    max_adjacency_inspection: usize,
    mut is_cancelled: impl FnMut() -> bool,
) -> Result<BoundedTraversalResult> {
    if is_cancelled() {
        bail!("dependency traversal was cancelled");
    }
    let root = resolve_selector_bounded_cancellable(
        snapshot,
        selector,
        MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
        &mut is_cancelled,
    )?;
    let mut visited = BTreeSet::from([root.id.as_str()]);
    let mut selected_edges = BTreeMap::<&str, &EdgeRecord>::new();
    let mut traversed_edges = 0_usize;
    let (adjacency_complete, complete) = if !transitive {
        let mut direct_edges = BTreeMap::<(&str, &str), &EdgeRecord>::new();
        let mut adj_complete = true;
        for (inspected_edges, edge) in snapshot.edges.iter().enumerate() {
            if is_cancelled() {
                bail!("dependency traversal was cancelled");
            }
            if inspected_edges >= max_adjacency_inspection {
                adj_complete = false;
                break;
            }
            let (key, next) = if reverse {
                (edge.target.as_str(), edge.source.as_str())
            } else {
                (edge.source.as_str(), edge.target.as_str())
            };
            if key != root.id.as_str()
                || !edge_kinds.allows(&edge.kind)
                || !filter.matches_edge(snapshot, edge)
            {
                continue;
            }
            direct_edges.insert((next, edge.id.as_str()), edge);
        }
        if is_cancelled() {
            bail!("dependency traversal was cancelled");
        }
        let mut comp = adj_complete;
        for edge in direct_edges.into_values() {
            if is_cancelled() {
                bail!("dependency traversal was cancelled");
            }
            if traversed_edges >= max_traversal {
                comp = false;
                break;
            }
            traversed_edges += 1;
            selected_edges.insert(edge.id.as_str(), edge);
            let next = if reverse {
                edge.source.as_str()
            } else {
                edge.target.as_str()
            };
            visited.insert(next);
        }
        (adj_complete, comp)
    } else {
        let (adjacency, adj_complete) = adjacency_cancellable(
            snapshot,
            reverse,
            filter,
            edge_kinds,
            max_adjacency_inspection,
            &mut is_cancelled,
        )?;
        let mut queue = VecDeque::from([root.id.as_str()]);
        let mut comp = adj_complete;
        'traversal: while let Some(node_id) = queue.pop_front() {
            if is_cancelled() {
                bail!("dependency traversal was cancelled");
            }
            if let Some(edges) = adjacency.get(node_id) {
                for &edge in edges.values() {
                    if is_cancelled() {
                        bail!("dependency traversal was cancelled");
                    }
                    if traversed_edges >= max_traversal {
                        comp = false;
                        break 'traversal;
                    }
                    traversed_edges += 1;
                    selected_edges.insert(edge.id.as_str(), edge);
                    let next = if reverse {
                        edge.source.as_str()
                    } else {
                        edge.target.as_str()
                    };
                    if visited.insert(next) {
                        queue.push_back(next);
                    }
                }
            }
        }
        (adj_complete, comp)
    };

    let mut node_work = SelectorWork::new(MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS);
    let mut selected_nodes = BTreeMap::new();
    for node in &snapshot.nodes {
        node_work.step(&mut is_cancelled)?;
        if node.id != root.id && visited.contains(node.id.as_str()) {
            node_work.step(&mut is_cancelled)?;
            selected_nodes.insert(node.id.as_str(), node);
        }
    }
    let mut nodes = Vec::with_capacity(selected_nodes.len());
    for node in selected_nodes.into_values() {
        node_work.step(&mut is_cancelled)?;
        nodes.push(node.clone());
    }
    let mut materializer = PathStepMaterializer::new(
        snapshot,
        filter,
        selected_edges.values().copied(),
        MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
        &mut is_cancelled,
    )?;
    let mut edges = Vec::with_capacity(selected_edges.len());
    let mut steps = Vec::with_capacity(selected_edges.len());
    for edge in selected_edges.into_values() {
        steps.push(materializer.materialize(edge, &mut is_cancelled)?);
        edges.push(materializer.clone_edge_output(edge, &mut is_cancelled)?);
    }
    let diagnostics = (!complete)
        .then(|| QueryPageDiagnostic {
            code: "QUERY_TRAVERSAL_LIMIT_REACHED".to_owned(),
            message: if adjacency_complete {
                format!(
                    "dependency traversal stopped after {traversed_edges} edge visits (limit {max_traversal})"
                )
            } else {
                format!(
                    "dependency adjacency preprocessing stopped after inspecting {} snapshot edges; result is partial",
                    max_adjacency_inspection
                )
            },
            remediation: if adjacency_complete {
                "rerun with a larger --max-traversal value or narrow the query filters".to_owned()
            } else {
                "reduce the snapshot size or narrow the configured scan scope".to_owned()
            },
        })
        .into_iter()
        .collect();
    Ok(BoundedTraversalResult {
        result: TraversalResult {
            root,
            nodes,
            edges,
            steps,
        },
        complete,
        traversed_edges: traversed_edges.try_into().unwrap_or(u64::MAX),
        diagnostics,
    })
}

pub fn why(snapshot: &GraphSnapshot, from: &str, to: &str) -> Result<WhyResult> {
    why_filtered(snapshot, from, to, &GraphQueryFilter::default())
}

pub fn why_filtered(
    snapshot: &GraphSnapshot,
    from: &str,
    to: &str,
    filter: &GraphQueryFilter,
) -> Result<WhyResult> {
    let from = resolve_selector(snapshot, from)?;
    let to = resolve_selector(snapshot, to)?;
    if from.id == to.id {
        return Ok(WhyResult {
            from,
            to,
            path_found: true,
            steps: Vec::new(),
        });
    }
    let (adjacency, complete) = adjacency_cancellable(
        snapshot,
        false,
        filter,
        &EdgeKindFilter::unrestricted(),
        MAX_INTERACTIVE_QUERY_TRAVERSAL,
        &mut || false,
    )?;
    if !complete {
        return Err(QueryPostprocessingExhausted.into());
    }
    let mut queue = VecDeque::from([from.id.clone()]);
    let mut seen = BTreeSet::from([from.id.clone()]);
    let mut predecessor: HashMap<String, &EdgeRecord> = HashMap::new();
    while let Some(node_id) = queue.pop_front() {
        if let Some(edges) = adjacency.get(node_id.as_str()) {
            for edge in edges.values() {
                if seen.insert(edge.target.clone()) {
                    predecessor.insert(edge.target.clone(), edge);
                    if edge.target == to.id {
                        queue.clear();
                        break;
                    }
                    queue.push_back(edge.target.clone());
                }
            }
        }
    }
    if !predecessor.contains_key(&to.id) {
        return Ok(WhyResult {
            from,
            to,
            path_found: false,
            steps: Vec::new(),
        });
    }
    let mut current = to.id.clone();
    let mut reversed_edges = Vec::new();
    while current != from.id {
        if reversed_edges.len() >= crate::service_limits::MAX_DEPENDENCY_PATH_STEPS {
            return Err(QueryPostprocessingExhausted.into());
        }
        let edge = predecessor
            .get(&current)
            .with_context(|| format!("path reconstruction failed at {current}"))?;
        reversed_edges.push(*edge);
        current = edge.source.clone();
    }
    reversed_edges.reverse();
    let steps = materialize_path_steps_bounded_cancellable(
        snapshot,
        filter,
        &reversed_edges,
        MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
        &mut || false,
    )?;
    Ok(WhyResult {
        from,
        to,
        path_found: true,
        steps,
    })
}

pub fn cycles(snapshot: &GraphSnapshot, level: CycleLevel) -> Vec<CycleResult> {
    cycles_from_parts(
        snapshot
            .nodes
            .iter()
            .map(|node| (node.id.as_str(), node.kind.as_str())),
        snapshot
            .edges
            .iter()
            .map(|edge| (edge.source.as_str(), edge.target.as_str())),
        level,
    )
}

pub fn cycles_from_topology(topology: &GraphTopology, level: CycleLevel) -> Vec<CycleResult> {
    cycles_from_parts(
        topology
            .nodes
            .iter()
            .map(|node| (node.id.as_str(), node.kind.as_str())),
        topology
            .edges
            .iter()
            .map(|edge| (edge.source.as_str(), edge.target.as_str())),
        level,
    )
}

fn cycles_from_parts<'a>(
    nodes: impl IntoIterator<Item = (&'a str, &'a str)>,
    edges: impl IntoIterator<Item = (&'a str, &'a str)>,
    level: CycleLevel,
) -> Vec<CycleResult> {
    let target_kind = level.node_kind();
    let mut id_list: Vec<&'a str> = nodes
        .into_iter()
        .filter(|(_, kind)| *kind == target_kind)
        .map(|(id, _)| id)
        .collect();
    id_list.sort_unstable();
    id_list.dedup();
    let vertex_count = id_list.len();
    if vertex_count == 0 {
        return Vec::new();
    }
    let mut id_to_index = HashMap::<&'a str, u32>::with_capacity(vertex_count);
    for (index, &id) in id_list.iter().enumerate() {
        id_to_index.insert(id, u32::try_from(index).expect("vertex count fits u32"));
    }

    let mut adj = vec![Vec::<u32>::new(); vertex_count];
    let mut rev = vec![Vec::<u32>::new(); vertex_count];
    for (source, target) in edges {
        if let (Some(&src), Some(&dst)) = (id_to_index.get(source), id_to_index.get(target)) {
            adj[src as usize].push(dst);
            rev[dst as usize].push(src);
        }
    }
    for neighbors in &mut adj {
        neighbors.sort_unstable();
        neighbors.dedup();
    }
    for neighbors in &mut rev {
        neighbors.sort_unstable();
        neighbors.dedup();
    }

    // Kosaraju SCC on dense 0..V indices (already sorted in lex order).
    let mut seen = vec![false; vertex_count];
    let mut finish = Vec::with_capacity(vertex_count);
    let mut dfs_stack = Vec::<(u32, usize)>::new();
    for start in 0..vertex_count as u32 {
        if seen[start as usize] {
            continue;
        }
        seen[start as usize] = true;
        dfs_stack.push((start, 0));
        while let Some((node, cursor)) = dfs_stack.last_mut() {
            let neighbors = &adj[*node as usize];
            if *cursor < neighbors.len() {
                let next = neighbors[*cursor];
                *cursor += 1;
                if !seen[next as usize] {
                    seen[next as usize] = true;
                    dfs_stack.push((next, 0));
                }
            } else {
                let (node, _) = dfs_stack.pop().expect("stack non-empty");
                finish.push(node);
            }
        }
    }

    let mut assigned = vec![false; vertex_count];
    let mut rev_stack = Vec::<u32>::new();
    let mut in_component = vec![0_u32; vertex_count];
    let mut predecessor = vec![0_u32; vertex_count];
    let mut pred_stamp = vec![0_u32; vertex_count];
    let mut queue = VecDeque::<u32>::new();
    let mut stamp = 0_u32;
    let mut cycles_dense = Vec::<Vec<u32>>::new();

    while let Some(start) = finish.pop() {
        if assigned[start as usize] {
            continue;
        }
        assigned[start as usize] = true;
        let mut component = Vec::new();
        rev_stack.push(start);
        while let Some(node) = rev_stack.pop() {
            component.push(node);
            for &next in &rev[node as usize] {
                if !assigned[next as usize] {
                    assigned[next as usize] = true;
                    rev_stack.push(next);
                }
            }
        }
        component.sort_unstable();
        let min_node = component[0];
        let self_loop =
            component.len() == 1 && adj[min_node as usize].binary_search(&min_node).is_ok();
        if component.len() < 2 && !self_loop {
            continue;
        }
        stamp += 1;
        for &node in &component {
            in_component[node as usize] = stamp;
        }
        let cycle = representative_cycle_dense(
            min_node,
            stamp,
            &in_component,
            &adj,
            &mut queue,
            &mut predecessor,
            &mut pred_stamp,
        )
        .unwrap_or_else(|| {
            let mut fallback = component;
            fallback.push(min_node);
            fallback
        });
        cycles_dense.push(cycle);
    }

    cycles_dense.sort_unstable();
    cycles_dense
        .into_iter()
        .map(|cycle| CycleResult {
            level: target_kind.to_owned(),
            node_ids: cycle
                .into_iter()
                .map(|index| id_list[index as usize].to_owned())
                .collect(),
        })
        .collect()
}

fn representative_cycle_dense(
    start: u32,
    stamp: u32,
    in_component: &[u32],
    adjacency: &[Vec<u32>],
    queue: &mut VecDeque<u32>,
    predecessor: &mut [u32],
    pred_stamp: &mut [u32],
) -> Option<Vec<u32>> {
    queue.clear();
    for &next in &adjacency[start as usize] {
        if in_component[next as usize] != stamp {
            continue;
        }
        if next == start {
            return Some(vec![start, start]);
        }
        predecessor[next as usize] = start;
        pred_stamp[next as usize] = stamp;
        queue.push_back(next);
    }
    while let Some(node) = queue.pop_front() {
        for &next in &adjacency[node as usize] {
            if in_component[next as usize] != stamp {
                continue;
            }
            if next == start {
                let mut path = vec![node];
                let mut current = node;
                while current != start {
                    if pred_stamp[current as usize] != stamp {
                        return None;
                    }
                    current = predecessor[current as usize];
                    path.push(current);
                }
                path.reverse();
                path.push(start);
                return Some(path);
            }
            if pred_stamp[next as usize] != stamp {
                predecessor[next as usize] = node;
                pred_stamp[next as usize] = stamp;
                queue.push_back(next);
            }
        }
    }
    None
}

/// A copy without the property that only the policy evaluation reads. With up to
/// 16 KiB of paths, one item would be larger than a small page.
pub(crate) fn evidence_without_unlocated_targets(record: &EvidenceRecord) -> EvidenceRecord {
    let mut record = record.clone();
    if let Some(properties) = record.properties.as_object_mut() {
        properties.remove(UNLOCATED_TARGETS_PROPERTY);
    }
    record
}

pub fn unresolved(snapshot: &GraphSnapshot) -> Vec<UnresolvedResult> {
    let unresolved_sites: Vec<&SiteRecord> = snapshot
        .sites
        .iter()
        .filter(|site| site.resolution_status == "unresolved")
        .collect();
    if unresolved_sites.is_empty() {
        return Vec::new();
    }
    let unresolved_ids: HashSet<&str> = unresolved_sites
        .iter()
        .map(|site| site.id.as_str())
        .collect();
    let mut evidence = HashMap::<&str, Vec<&EvidenceRecord>>::new();
    for item in &snapshot.evidence {
        if item.owner_type == "site" && unresolved_ids.contains(item.owner_id.as_str()) {
            evidence
                .entry(item.owner_id.as_str())
                .or_default()
                .push(item);
        }
    }
    let mut phases = HashMap::<&str, BTreeSet<&str>>::new();
    for edge in &snapshot.edges {
        if let Some(site_id) = edge.site_id.as_deref()
            && unresolved_ids.contains(site_id)
        {
            phases
                .entry(site_id)
                .or_default()
                .insert(edge.phase.as_str());
        }
    }
    let correlations = site_correlation_map(&snapshot.profile_matrix);
    unresolved_sites
        .into_iter()
        .map(|site| {
            let correlation = correlations.get(site.id.as_str()).copied();
            UnresolvedResult {
                site: site.clone(),
                evidence: evidence
                    .get(site.id.as_str())
                    .map(|records| {
                        records
                            .iter()
                            .copied()
                            .map(evidence_without_unlocated_targets)
                            .collect()
                    })
                    .unwrap_or_default(),
                phases: phases
                    .get(site.id.as_str())
                    .map(|values| values.iter().map(|value| (*value).to_owned()).collect())
                    .unwrap_or_default(),
                effective_profile_id: correlation
                    .map(|correlation| correlation.effective_profile_id.clone()),
                correlation_status: correlation.map(|correlation| correlation.status.clone()),
                observed_difference_reasons: correlation
                    .map(|correlation| correlation.difference_reasons.clone())
                    .unwrap_or_default(),
                phase_coverage: correlation
                    .map(|correlation| {
                        phase_coverage_for_effective_profile(
                            &snapshot.profile_matrix,
                            &correlation.effective_profile_id,
                        )
                    })
                    .unwrap_or_default(),
            }
        })
        .collect()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(usize)]
pub(crate) enum QueryPostprocessingStage {
    EdgeSelection,
    EvidenceScan,
    EvidenceOwnerInsertion,
    EvidenceOwnerFinalization,
    EvidenceClone,
    CorrelationRecord,
    CorrelationPhase,
    CorrelationEdge,
    CorrelationInsertion,
    ProfileEntry,
    ProfileInsertion,
    EdgeLookup,
    PathStep,
    ReasonClone,
    PhaseEntryClone,
    PhaseProfileClone,
    PhaseCompletenessClone,
    EdgeOutput,
}

const QUERY_POSTPROCESSING_STAGE_COUNT: usize = 18;

impl QueryPostprocessingStage {
    /// Stages that visit every evidence record, profile correlation, or
    /// profile entry of the snapshot once, whatever edges the request
    /// selected.
    const fn is_snapshot_scan(self) -> bool {
        matches!(
            self,
            Self::EvidenceScan
                | Self::CorrelationRecord
                | Self::CorrelationPhase
                | Self::CorrelationEdge
                | Self::ProfileEntry
        )
    }
}

/// Work of path-step postprocessing, counted against two budgets.
///
/// The snapshot-wide scans (every evidence record, profile correlation, and
/// profile entry, once per request) grow with the snapshot, so they count
/// against the fixed [`MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS`] ceiling, as the
/// snapshot indexing of cycle and unresolved listing does (Issues #617 /
/// #618). Every other step grows with the selected edges and what they carry,
/// and counts against the caller's `maximum`. Counting the scans against
/// `maximum` made `deps` / `dependents` fail on any selector of a Rust HIR
/// snapshot: depgraph-cli itself has 795,912 evidence records and 209,051
/// correlated edge IDs, so the scans alone used 1,245,578 of the 1,000,000
/// items (Issue #620).
pub(crate) struct QueryPostprocessingWork {
    used: usize,
    maximum: usize,
    scanned: usize,
    scan_maximum: usize,
    stage_counts: [usize; QUERY_POSTPROCESSING_STAGE_COUNT],
    #[cfg(test)]
    cancel_after: Option<(QueryPostprocessingStage, usize)>,
}

impl QueryPostprocessingWork {
    fn new(maximum: usize) -> Self {
        Self::with_scan_maximum(maximum, MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS)
    }

    fn with_scan_maximum(maximum: usize, scan_maximum: usize) -> Self {
        Self {
            used: 0,
            maximum,
            scanned: 0,
            scan_maximum,
            stage_counts: [0; QUERY_POSTPROCESSING_STAGE_COUNT],
            #[cfg(test)]
            cancel_after: None,
        }
    }

    #[cfg(test)]
    fn with_stage_cancellation(
        maximum: usize,
        stage: QueryPostprocessingStage,
        completed_steps: usize,
    ) -> Self {
        Self {
            cancel_after: Some((stage, completed_steps)),
            ..Self::new(maximum)
        }
    }

    fn step(
        &mut self,
        stage: QueryPostprocessingStage,
        is_cancelled: &mut impl FnMut() -> bool,
    ) -> Result<()> {
        if is_cancelled() {
            return Err(QueryPostprocessingCancelled.into());
        }
        #[cfg(test)]
        if self.cancel_after.is_some_and(|(cancel_stage, completed)| {
            cancel_stage == stage && self.stage_counts[stage as usize] >= completed
        }) {
            return Err(QueryPostprocessingCancelled.into());
        }
        let (used, maximum) = if stage.is_snapshot_scan() {
            (&mut self.scanned, self.scan_maximum)
        } else {
            (&mut self.used, self.maximum)
        };
        if *used >= maximum {
            return Err(QueryPostprocessingWorkExhausted { maximum }.into());
        }
        *used += 1;
        self.stage_counts[stage as usize] += 1;
        Ok(())
    }

    #[cfg(test)]
    fn used(&self) -> usize {
        self.used
    }

    #[cfg(test)]
    fn scanned(&self) -> usize {
        self.scanned
    }

    #[cfg(test)]
    fn stage_count(&self, stage: QueryPostprocessingStage) -> usize {
        self.stage_counts[stage as usize]
    }
}

/// What looking up the details of every edge counts as snapshot scans.
#[cfg(test)]
pub(crate) fn path_step_scan_work(snapshot: &GraphSnapshot) -> Result<usize> {
    let materializer = PathStepMaterializer::new(
        snapshot,
        &GraphQueryFilter::default(),
        &snapshot.edges,
        MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
        &mut || false,
    )?;
    Ok(materializer.work.scanned())
}

#[derive(Debug)]
struct PathStepProjection<'a> {
    evidence: BTreeMap<&'a str, Vec<&'a EvidenceRecord>>,
    correlations: BTreeMap<&'a str, &'a ProfileCorrelationRecord>,
    phase_coverage: BTreeMap<&'a str, &'a BTreeMap<String, PhaseCoverageRecord>>,
}

impl<'a> PathStepProjection<'a> {
    fn build(
        snapshot: &'a GraphSnapshot,
        filter: &GraphQueryFilter,
        selected_edge_ids: &BTreeSet<&str>,
        work: &mut QueryPostprocessingWork,
        is_cancelled: &mut impl FnMut() -> bool,
    ) -> Result<Self> {
        let mut evidence_refs = BTreeMap::<&str, Vec<&EvidenceRecord>>::new();
        for item in &snapshot.evidence {
            work.step(QueryPostprocessingStage::EvidenceScan, is_cancelled)?;
            if item.owner_type != "edge"
                || !selected_edge_ids.contains(item.owner_id.as_str())
                || !filter.matches_evidence(item)
            {
                continue;
            }
            work.step(
                QueryPostprocessingStage::EvidenceOwnerInsertion,
                is_cancelled,
            )?;
            let records = evidence_refs.entry(item.owner_id.as_str()).or_default();
            if records.len() >= MAX_GRAPH_EVIDENCE_ITEMS {
                return Err(QueryPostprocessingExhausted.into());
            }
            records.push(item);
        }

        for records in evidence_refs.values_mut() {
            work.step(
                QueryPostprocessingStage::EvidenceOwnerFinalization,
                is_cancelled,
            )?;
            records.sort_by(|left, right| evidence_order(left, right));
            work.step(
                QueryPostprocessingStage::EvidenceOwnerFinalization,
                is_cancelled,
            )?;
            for _ in records.iter() {
                work.step(QueryPostprocessingStage::EvidenceClone, is_cancelled)?;
            }
        }
        let evidence = evidence_refs;

        let mut correlations = BTreeMap::new();
        let mut effective_profile_ids = BTreeSet::new();
        for correlation in &snapshot.profile_matrix.correlations {
            work.step(QueryPostprocessingStage::CorrelationRecord, is_cancelled)?;
            for edge_ids in correlation.edge_ids_by_phase.values() {
                work.step(QueryPostprocessingStage::CorrelationPhase, is_cancelled)?;
                for edge_id in edge_ids {
                    work.step(QueryPostprocessingStage::CorrelationEdge, is_cancelled)?;
                    if !selected_edge_ids.contains(edge_id.as_str()) {
                        continue;
                    }
                    if correlation.difference_reasons.len() > MAX_UNRESOLVED_CORRELATION_REASONS {
                        return Err(QueryPostprocessingExhausted.into());
                    }
                    work.step(QueryPostprocessingStage::CorrelationInsertion, is_cancelled)?;
                    if correlations.insert(edge_id.as_str(), correlation).is_some() {
                        return Err(QueryPostprocessingIntegrity.into());
                    }
                    if !effective_profile_ids.contains(correlation.effective_profile_id.as_str()) {
                        work.step(QueryPostprocessingStage::CorrelationInsertion, is_cancelled)?;
                        effective_profile_ids.insert(correlation.effective_profile_id.as_str());
                    }
                }
            }
        }

        let mut phase_coverage = BTreeMap::new();
        for entry in &snapshot.profile_matrix.entries {
            work.step(QueryPostprocessingStage::ProfileEntry, is_cancelled)?;
            if !effective_profile_ids.contains(entry.id.as_str())
                || phase_coverage.contains_key(entry.id.as_str())
            {
                continue;
            }
            if entry.phase_coverage.len() > MAX_GRAPH_PHASE_COVERAGE_ITEMS {
                return Err(QueryPostprocessingExhausted.into());
            }
            work.step(QueryPostprocessingStage::ProfileInsertion, is_cancelled)?;
            phase_coverage.insert(entry.id.as_str(), &entry.phase_coverage);
        }

        Ok(Self {
            evidence,
            correlations,
            phase_coverage,
        })
    }

    fn materialize(
        &self,
        edge: &EdgeRecord,
        work: &mut QueryPostprocessingWork,
        is_cancelled: &mut impl FnMut() -> bool,
    ) -> Result<PathStep> {
        work.step(QueryPostprocessingStage::EdgeLookup, is_cancelled)?;
        let evidence = self.evidence.get(edge.id.as_str());
        let correlation = self.correlations.get(edge.id.as_str()).copied();

        work.step(QueryPostprocessingStage::PathStep, is_cancelled)?;
        let mut cloned_evidence = Vec::with_capacity(evidence.map_or(0, Vec::len));
        if let Some(evidence) = evidence {
            for record in evidence {
                work.step(QueryPostprocessingStage::EvidenceClone, is_cancelled)?;
                cloned_evidence.push((*record).clone());
            }
        }

        let mut observed_difference_reasons = Vec::new();
        let mut phase_coverage = BTreeMap::new();
        if let Some(correlation) = correlation {
            if correlation.difference_reasons.len() > MAX_UNRESOLVED_CORRELATION_REASONS {
                return Err(QueryPostprocessingExhausted.into());
            }
            for reason in &correlation.difference_reasons {
                work.step(QueryPostprocessingStage::ReasonClone, is_cancelled)?;
                observed_difference_reasons.push(reason.clone());
            }
            if let Some(coverage) = self
                .phase_coverage
                .get(correlation.effective_profile_id.as_str())
            {
                if coverage.len() > MAX_GRAPH_PHASE_COVERAGE_ITEMS {
                    return Err(QueryPostprocessingExhausted.into());
                }
                for (phase, record) in *coverage {
                    work.step(QueryPostprocessingStage::PhaseEntryClone, is_cancelled)?;
                    let mut profile_ids = Vec::new();
                    for profile_id in &record.profile_ids {
                        work.step(QueryPostprocessingStage::PhaseProfileClone, is_cancelled)?;
                        profile_ids.push(profile_id.clone());
                    }
                    let mut completeness = Vec::new();
                    for value in &record.completeness {
                        work.step(
                            QueryPostprocessingStage::PhaseCompletenessClone,
                            is_cancelled,
                        )?;
                        completeness.push(value.clone());
                    }
                    phase_coverage.insert(
                        phase.clone(),
                        PhaseCoverageRecord {
                            profile_ids,
                            sites: record.sites,
                            edges: record.edges,
                            evidence: record.evidence,
                            resolved: record.resolved,
                            candidates: record.candidates,
                            external: record.external,
                            unresolved: record.unresolved,
                            completeness,
                        },
                    );
                }
            }
        }
        work.step(QueryPostprocessingStage::PathStep, is_cancelled)?;
        Ok(PathStep {
            edge: edge.clone(),
            condition_text: render_condition(&edge.condition),
            evidence: cloned_evidence,
            effective_profile_id: correlation
                .map(|correlation| correlation.effective_profile_id.clone()),
            correlation_status: correlation.map(|correlation| correlation.status.clone()),
            observed_difference_reasons,
            phase_coverage,
        })
    }
}

pub(crate) struct PathStepMaterializer<'a> {
    projection: PathStepProjection<'a>,
    work: QueryPostprocessingWork,
}

impl<'a> PathStepMaterializer<'a> {
    /// `maximum_work` bounds the work that grows with `edges`; the
    /// snapshot-wide scans count against [`MAX_GRAPH_SNAPSHOT_SCAN_WORK_ITEMS`].
    pub(crate) fn new<I>(
        snapshot: &'a GraphSnapshot,
        filter: &GraphQueryFilter,
        edges: I,
        maximum_work: usize,
        is_cancelled: &mut impl FnMut() -> bool,
    ) -> Result<Self>
    where
        I: IntoIterator<Item = &'a EdgeRecord>,
    {
        Self::with_work(
            snapshot,
            filter,
            edges,
            QueryPostprocessingWork::new(maximum_work),
            is_cancelled,
        )
    }

    fn with_work<I>(
        snapshot: &'a GraphSnapshot,
        filter: &GraphQueryFilter,
        edges: I,
        mut work: QueryPostprocessingWork,
        is_cancelled: &mut impl FnMut() -> bool,
    ) -> Result<Self>
    where
        I: IntoIterator<Item = &'a EdgeRecord>,
    {
        let mut selected_edge_ids = BTreeSet::new();
        for edge in edges {
            work.step(QueryPostprocessingStage::EdgeSelection, is_cancelled)?;
            selected_edge_ids.insert(edge.id.as_str());
        }
        let projection = PathStepProjection::build(
            snapshot,
            filter,
            &selected_edge_ids,
            &mut work,
            is_cancelled,
        )?;
        Ok(Self { projection, work })
    }

    pub(crate) fn materialize(
        &mut self,
        edge: &EdgeRecord,
        is_cancelled: &mut impl FnMut() -> bool,
    ) -> Result<PathStep> {
        self.projection
            .materialize(edge, &mut self.work, is_cancelled)
    }

    pub(crate) fn clone_edge_output(
        &mut self,
        edge: &EdgeRecord,
        is_cancelled: &mut impl FnMut() -> bool,
    ) -> Result<EdgeRecord> {
        self.work
            .step(QueryPostprocessingStage::EdgeOutput, is_cancelled)?;
        Ok(edge.clone())
    }
}

pub(crate) fn materialize_path_steps_bounded_cancellable(
    snapshot: &GraphSnapshot,
    filter: &GraphQueryFilter,
    edges: &[&EdgeRecord],
    maximum_work: usize,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<Vec<PathStep>> {
    if edges.len() > crate::service_limits::MAX_DEPENDENCY_PATH_STEPS {
        return Err(QueryPostprocessingExhausted.into());
    }
    let mut materializer = PathStepMaterializer::new(
        snapshot,
        filter,
        edges.iter().copied(),
        maximum_work,
        is_cancelled,
    )?;
    let mut steps = Vec::with_capacity(edges.len());
    for edge in edges {
        steps.push(materializer.materialize(edge, is_cancelled)?);
    }
    Ok(steps)
}

fn evidence_order(left: &EvidenceRecord, right: &EvidenceRecord) -> std::cmp::Ordering {
    left.ordinal
        .cmp(&right.ordinal)
        .then(left.kind.cmp(&right.kind))
        .then(left.path.cmp(&right.path))
        .then(left.start_line.cmp(&right.start_line))
        .then(left.start_column.cmp(&right.start_column))
        .then(left.end_line.cmp(&right.end_line))
        .then(left.end_column.cmp(&right.end_column))
        .then(left.extractor.cmp(&right.extractor))
        .then(left.extractor_version.cmp(&right.extractor_version))
        .then(left.detail.cmp(&right.detail))
        .then_with(|| {
            left.properties
                .to_string()
                .cmp(&right.properties.to_string())
        })
}

fn site_correlation_map(matrix: &ProfileMatrixRecord) -> BTreeMap<&str, &ProfileCorrelationRecord> {
    matrix
        .correlations
        .iter()
        .flat_map(|correlation| {
            correlation
                .site_ids_by_phase
                .values()
                .flatten()
                .map(move |site_id| (site_id.as_str(), correlation))
        })
        .collect()
}

pub fn render_condition(value: &serde_json::Value) -> String {
    if let Value::Object(map) = value
        && map.len() == 2
        && let Some(Value::Array(items)) = map.get("conditions")
        && items.is_empty()
    {
        match map.get("op").and_then(Value::as_str) {
            Some("all") => return "true".to_owned(),
            Some("any") => return "false".to_owned(),
            _ => {}
        }
    }
    Condition::deserialize(value)
        .map(|condition| condition.render())
        .unwrap_or_else(|_| value.to_string())
}

fn adjacency_cancellable<'a>(
    snapshot: &'a GraphSnapshot,
    reverse: bool,
    filter: &GraphQueryFilter,
    edge_kinds: &EdgeKindFilter,
    max_inspected_edges: usize,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<(CanonicalAdjacency<'a>, bool)> {
    let mut ordered = BTreeMap::<&str, BTreeMap<(&str, &str), &EdgeRecord>>::new();
    for (inspected_edges, edge) in snapshot.edges.iter().enumerate() {
        if is_cancelled() {
            bail!("dependency traversal was cancelled");
        }
        if inspected_edges >= max_inspected_edges {
            return Ok((ordered, false));
        }
        // Unselected kinds never enter the adjacency, so traversal counters
        // and materialized results cover only the selected edges.
        if !edge_kinds.allows(&edge.kind) || !filter.matches_edge(snapshot, edge) {
            continue;
        }
        let (key, next) = if reverse {
            (edge.target.as_str(), edge.source.as_str())
        } else {
            (edge.source.as_str(), edge.target.as_str())
        };
        ordered
            .entry(key)
            .or_default()
            .insert((next, edge.id.as_str()), edge);
    }
    if is_cancelled() {
        bail!("dependency traversal was cancelled");
    }
    Ok((ordered, true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use depgraph_store::{CoverageRecord, ScanRecord};
    use serde_json::json;

    fn node(id: &str, kind: &str, locator: &str, display_name: &str) -> NodeRecord {
        NodeRecord {
            id: id.to_owned(),
            kind: kind.to_owned(),
            locator: locator.to_owned(),
            display_name: display_name.to_owned(),
            properties: json!({}),
        }
    }

    fn evidence(owner_type: &str, owner_id: &str, ordinal: i64, path: &str) -> EvidenceRecord {
        EvidenceRecord {
            owner_type: owner_type.to_owned(),
            owner_id: owner_id.to_owned(),
            ordinal,
            kind: "semantic".to_owned(),
            extractor: "go-types".to_owned(),
            extractor_version: "1".to_owned(),
            path: path.to_owned(),
            start_line: 1,
            start_column: 1,
            end_line: 1,
            end_column: 2,
            detail: None,
            properties: json!({}),
        }
    }

    fn correlation(edge_ids: Vec<String>, reason_count: usize) -> ProfileCorrelationRecord {
        ProfileCorrelationRecord {
            id: "correlation:test".to_owned(),
            effective_profile_id: "effective:test".to_owned(),
            source: "a".to_owned(),
            kind: "imports".to_owned(),
            specifier: "b".to_owned(),
            status: "matched".to_owned(),
            condition_union: json!({"op":"all","conditions":[]}),
            conditions_by_phase: BTreeMap::new(),
            targets_by_phase: BTreeMap::new(),
            resolutions_by_phase: BTreeMap::new(),
            site_ids_by_phase: BTreeMap::new(),
            edge_ids_by_phase: BTreeMap::from([("semantic".to_owned(), edge_ids)]),
            difference_reasons: (0..reason_count)
                .map(|index| format!("reason-{index:03}"))
                .collect(),
            diagnostic_id: None,
        }
    }

    fn profile_entry(
        phase_count: usize,
        profile_ids_per_phase: usize,
        completeness_per_phase: usize,
    ) -> depgraph_store::ProfileMatrixEntryRecord {
        let mut phase_coverage = BTreeMap::new();
        for index in 0..phase_count {
            phase_coverage.insert(
                format!("phase-{index:03}"),
                PhaseCoverageRecord {
                    profile_ids: (0..profile_ids_per_phase)
                        .map(|item| format!("profile-{item:03}"))
                        .collect(),
                    completeness: (0..completeness_per_phase)
                        .map(|item| format!("complete-{item:03}"))
                        .collect(),
                    ..PhaseCoverageRecord::default()
                },
            );
        }
        depgraph_store::ProfileMatrixEntryRecord {
            id: "effective:test".to_owned(),
            effective_input_id: "effective-input:test".to_owned(),
            language: "rust".to_owned(),
            profile_ids: Vec::new(),
            parent_profile_ids: Vec::new(),
            phases: Vec::new(),
            condition_union: json!({"op":"all","conditions":[]}),
            phase_coverage,
            selection_reasons: Vec::new(),
            axis_conflicts: Vec::new(),
        }
    }

    fn snapshot() -> GraphSnapshot {
        let nodes = ["a", "b", "c"]
            .into_iter()
            .map(|id| NodeRecord {
                id: id.to_owned(),
                kind: "file".to_owned(),
                locator: format!("file://{id}"),
                display_name: id.to_owned(),
                properties: json!({}),
            })
            .collect();
        let edges = [("a", "b"), ("b", "c"), ("c", "a")]
            .into_iter()
            .enumerate()
            .map(|(index, (source, target))| EdgeRecord {
                id: format!("e{index}"),
                site_id: Some(format!("s{index}")),
                source: source.to_owned(),
                target: target.to_owned(),
                kind: "imports".to_owned(),
                phase: "syntax".to_owned(),
                environment: "any".to_owned(),
                profile_id: "test".to_owned(),
                resolution_status: "resolved".to_owned(),
                precision: "exact".to_owned(),
                condition: json!({"op":"all","conditions":[]}),
                generated: false,
            })
            .collect();
        GraphSnapshot {
            scan: ScanRecord {
                id: "scan".to_owned(),
                root: "/tmp".to_owned(),
                status: "completed".to_owned(),
                strict: false,
                started_at: String::new(),
                completed_at: None,
                project_code_executed: false,
                error: None,
                parent_snapshot_id: None,
                source_revision: None,
                health_policy_config_digest: None,
                health_analyzer_version: None,
                health_finding_contract_version: None,
            },
            profiles: Vec::new(),
            nodes,
            sites: Vec::new(),
            edges,
            evidence: Vec::new(),
            diagnostics: Vec::new(),
            file_coverage: Vec::new(),
            adapter_logs: Vec::new(),
            coverage: CoverageRecord::default(),
            profile_matrix: depgraph_store::ProfileMatrixRecord::default(),
            analysis_dependency_coverage: None,
        }
    }

    #[test]
    fn adjacency_construction_is_cancellable_during_scanning() {
        let graph = snapshot();
        let mut checks = 0_usize;
        let error = adjacency_cancellable(
            &graph,
            false,
            &GraphQueryFilter::default(),
            &EdgeKindFilter::unrestricted(),
            usize::MAX,
            &mut || {
                checks += 1;
                checks > 1
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("cancelled"));
    }

    #[test]
    fn adjacency_construction_is_cancellable_after_scanning() {
        let graph = snapshot();
        let mut checks = 0_usize;
        let error = adjacency_cancellable(
            &graph,
            false,
            &GraphQueryFilter::default(),
            &EdgeKindFilter::unrestricted(),
            usize::MAX,
            &mut || {
                checks += 1;
                checks > graph.edges.len()
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("cancelled"));
    }

    #[test]
    fn adjacency_construction_honors_its_independent_inspection_cap() -> Result<()> {
        let graph = snapshot();
        let (adjacency, complete) = adjacency_cancellable(
            &graph,
            false,
            &GraphQueryFilter::default(),
            &EdgeKindFilter::unrestricted(),
            1,
            &mut || false,
        )?;
        assert!(!complete);
        assert_eq!(adjacency.values().map(BTreeMap::len).sum::<usize>(), 1);
        Ok(())
    }

    #[test]
    fn adjacency_scan_overflow_marks_the_complete_execution_fail_closed() -> Result<()> {
        let graph = snapshot();
        let execution = traverse_bounded_filtered_cancellable_with_adjacency_limit(
            &graph,
            "id:a",
            true,
            false,
            &GraphQueryFilter::default(),
            &EdgeKindFilter::unrestricted(),
            100,
            1,
            || false,
        )?;
        assert!(!execution.complete);
        assert_eq!(execution.result.steps.len(), 1);
        assert_eq!(execution.diagnostics.len(), 1);
        Ok(())
    }

    #[test]
    fn shortest_path_is_deterministic() -> Result<()> {
        let result = why(&snapshot(), "id:a", "id:c")?;
        assert!(result.path_found);
        assert_eq!(result.steps.len(), 2);
        assert_eq!(result.steps[0].edge.id, "e0");
        Ok(())
    }

    #[test]
    fn unreachable_nodes_are_a_deterministic_query_result() -> Result<()> {
        let mut disconnected = snapshot();
        disconnected.edges.clear();
        let result = why(&disconnected, "id:c", "id:a")?;
        assert!(!result.path_found);
        assert!(result.steps.is_empty());
        assert_eq!(result.from.id, "c");
        assert_eq!(result.to.id, "a");
        Ok(())
    }

    #[test]
    fn finds_representative_file_cycle() {
        let result = cycles(&snapshot(), CycleLevel::File);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].node_ids.first(), result[0].node_ids.last());
    }

    #[test]
    fn semantic_selectors_only_match_their_node_kind() -> Result<()> {
        let mut graph = snapshot();
        let mut type_node = node(
            "type:sha256:222",
            "type",
            "example.com/module.Common",
            "Common",
        );
        type_node.properties = json!({
            "canonical_identity": {"resolver_identity": 42}
        });
        graph.nodes = vec![
            node(
                "symbol:sha256:111",
                "symbol",
                "example.com/module.Common",
                "Common",
            ),
            type_node,
            node("file:sha256:333", "file", "file://Common", "Common"),
        ];

        assert_eq!(
            resolve_selector(&graph, "symbol:Common")?.id,
            "symbol:sha256:111"
        );
        assert_eq!(
            resolve_selector(&graph, "type:Common")?.id,
            "type:sha256:222"
        );
        assert_eq!(
            resolve_selector(&graph, "id:symbol:sha256:111")?.kind,
            "symbol"
        );
        Ok(())
    }

    #[test]
    fn semantic_selector_prefers_exact_resolver_identity_over_locator_partial_matches() -> Result<()>
    {
        let mut graph = snapshot();
        let symbol_resolver = "example.com/semantic/model.InferredCall";
        let type_resolver = "example.com/semantic/model.GenericMatcher";
        let semantic_node = |id: &str, kind: &str, resolver: &str, display_name: &str| NodeRecord {
            id: id.to_owned(),
            kind: kind.to_owned(),
            locator: format!("go-{kind}:{resolver}"),
            display_name: display_name.to_owned(),
            properties: json!({
                "language": "go",
                "package_locator": "go-package:example.com/semantic/model",
                "canonical_identity": {
                    "language": "go",
                    "package_locator": "go-package:example.com/semantic/model",
                    "identity_kind": "named",
                    "resolver_identity": resolver,
                }
            }),
        };
        graph.nodes = vec![
            semantic_node("symbol:origin", "symbol", symbol_resolver, "InferredCall"),
            semantic_node(
                "symbol:instance",
                "symbol",
                &format!("{symbol_resolver}[int]"),
                "InferredCall[int]",
            ),
            semantic_node("type:origin", "type", type_resolver, "GenericMatcher"),
            semantic_node(
                "type:instance",
                "type",
                &format!("{type_resolver}[string]"),
                "GenericMatcher[string]",
            ),
        ];

        assert_eq!(
            resolve_selector(&graph, &format!("symbol:{symbol_resolver}"))?.id,
            "symbol:origin"
        );
        assert_eq!(
            resolve_selector(&graph, &format!("type:{type_resolver}"))?.id,
            "type:origin"
        );
        Ok(())
    }

    #[test]
    fn file_selector_accepts_only_exact_file_ids_or_safe_exact_paths() -> Result<()> {
        let mut graph = snapshot();
        graph.nodes = vec![
            node("file:partial", "file", "file:src/a.rs", "a.rs"),
            node("file:a.rs", "symbol", "file:a.rs", "a.rs"),
            node("file:other", "file", "file:partial", "partial"),
        ];
        assert_eq!(resolve_selector(&graph, "file:partial")?.id, "file:partial");
        assert_eq!(
            resolve_selector(&graph, "file:src/a.rs")?.id,
            "file:partial"
        );
        assert_eq!(resolve_selector(&graph, "path:a.rs")?.id, "file:partial");
        for selector in ["file:a.rs", "file:part", "file:sha256:0001"] {
            let error = resolve_selector(&graph, selector).expect_err("完全一致なし");
            assert_eq!(
                selector_failure(&error).expect("未一致").kind,
                SelectorFailureKind::NoMatch
            );
        }
        for selector in [
            "file:../secret.rs",
            "file:/etc/passwd",
            "file:///etc/passwd",
            r"file:src\a.rs",
            "file:C:/secret.rs",
            "file:src/../a.rs",
            "file:src/a\n.rs",
            "file:sha256:../a.rs",
            "file:src/a.rs:private",
        ] {
            graph
                .nodes
                .push(node(selector, "file", "file:safe", "safe"));
            let error =
                resolve_selector(&graph, selector).expect_err("不正なパスは ID にも使えない");
            assert!(
                error.is::<crate::DepgraphServiceError>(),
                "{selector:?}: {error}"
            );
        }
        Ok(())
    }

    #[test]
    fn exact_file_paths_use_valid_properties_before_worker_locators() -> Result<()> {
        let mut graph = snapshot();
        let mut rust = node("rs", "file", "file:lib.rs", "lib.rs");
        rust.properties = json!({"canonical_identity": {"path": "crate/src/lib.rs"}});
        let mut legacy = node("legacy", "file", "file:a.rs", "a.rs");
        legacy.properties =
            json!({"path":"../invalid", "source_path":"lib/a.rs", "relative_path":"other/a.rs"});
        graph.nodes = vec![
            legacy,
            node("go", "file", "file:pkg/main.go", "main.go"),
            node("web", "file", "file://src/web.ts", "web.ts"),
            node("repo", "file", "repo://src/main.rs", "main.rs"),
            rust,
            node("other", "symbol", "file:pkg/main.go", "main.go"),
        ];
        assert_eq!(resolve_selector(&graph, "file:lib/a.rs")?.id, "legacy");
        assert_eq!(resolve_selector(&graph, "file:pkg/main.go")?.id, "go");
        assert_eq!(resolve_selector(&graph, "file:src/web.ts")?.id, "web");
        assert_eq!(resolve_selector(&graph, "file://src/web.ts")?.id, "web");
        assert_eq!(resolve_selector(&graph, "file:src/main.rs")?.id, "repo");
        assert_eq!(resolve_selector(&graph, "file:crate/src/lib.rs")?.id, "rs");
        assert_eq!(resolve_selector(&graph, "path:ain.go")?.id, "go");
        for selector in [
            "file:a.rs",
            "file:other/a.rs",
            "file:ain.go",
            "file:main.go",
            "file:lib.rs",
            "file:go",
            "file:src/web",
        ] {
            let error = resolve_selector(&graph, selector).expect_err("完全一致しない");
            assert_eq!(
                selector_failure(&error).expect("未一致").kind,
                SelectorFailureKind::NoMatch
            );
        }
        graph
            .nodes
            .push(node("dup", "file", "file://pkg/main.go", "main.go"));
        let error = resolve_selector(&graph, "file:pkg/main.go").expect_err("同じパスが2件");
        assert_eq!(
            selector_failure(&error).expect("重複").kind,
            SelectorFailureKind::Ambiguous
        );
        Ok(())
    }

    #[test]
    fn legacy_selector_prefixes_remain_compatible() -> Result<()> {
        let mut graph = snapshot();
        let mut file = node("file:id", "file", "file://src/lib.rs", "lib.rs");
        file.properties = json!({"path": "src/lib.rs"});
        graph.nodes = vec![
            file,
            node("package:id", "package_instance", "pkg://demo", "demo"),
            node(
                "route:id",
                "route",
                "route:///products/$id",
                "/products/$id",
            ),
        ];

        assert_eq!(resolve_selector(&graph, "id:file:id")?.id, "file:id");
        assert_eq!(resolve_selector(&graph, "path:src/lib.rs")?.id, "file:id");
        assert_eq!(resolve_selector(&graph, "package:demo")?.id, "package:id");
        assert_eq!(
            resolve_selector(&graph, "route:/products/$id")?.id,
            "route:id"
        );
        Ok(())
    }

    fn external_package_selector_graph() -> GraphSnapshot {
        let mut graph = snapshot();
        let mut workspace_package = node(
            "package:workspace-demo",
            "package_instance",
            "package://web:demo",
            "demo",
        );
        workspace_package.properties = json!({"name": "demo", "workspace": true});
        let mut stripe = node(
            "package:sha256:stripe",
            "external_system",
            "package://npm:stripe@18.0.0#node_modules/stripe",
            "stripe",
        );
        stripe.properties = json!({
            "name": "stripe",
            "version": "18.0.0",
            "package_manager": "npm",
            "locator": "npm:stripe@18.0.0#node_modules/stripe",
            "workspace": false,
            "external": true,
        });
        let mut semantic_external = node(
            "external:sha256:stripe",
            "external_system",
            "external://typescript/stripe",
            "stripe",
        );
        semantic_external.properties = json!({
            "language": "typescript",
            "external": true,
            "canonical_identity": {"language": "typescript", "locator": "stripe"},
        });
        let mut scoped = node(
            "package:sha256:scoped",
            "external_system",
            "package://npm:@scope/pkg@2.0.0#node_modules/@scope/pkg",
            "@scope/pkg",
        );
        scoped.properties = json!({
            "name": "@scope/pkg",
            "version": "2.0.0",
            "package_manager": "npm",
        });
        graph.nodes = vec![
            workspace_package,
            stripe,
            scoped,
            semantic_external,
            node(
                "symbol:stripe",
                "symbol",
                "ts://src/pay.ts#stripe",
                "stripe",
            ),
            node(
                "route:id",
                "route",
                "route:///products/$id",
                "/products/$id",
            ),
        ];
        graph
    }

    #[test]
    fn package_selector_resolves_external_dependency_packages() -> Result<()> {
        let graph = external_package_selector_graph();

        assert_eq!(
            resolve_selector(&graph, "package:stripe")?.id,
            "package:sha256:stripe"
        );
        assert_eq!(
            resolve_selector(&graph, "package:stripe@18.0.0")?.id,
            "package:sha256:stripe"
        );
        assert_eq!(
            resolve_selector(&graph, "package:@scope/pkg@2.0.0")?.id,
            "package:sha256:scoped"
        );
        assert_eq!(
            resolve_selector(&graph, "package:demo")?.id,
            "package:workspace-demo"
        );
        Ok(())
    }

    #[test]
    fn full_locator_selector_with_known_scheme_resolves_before_prefix_split() -> Result<()> {
        let graph = external_package_selector_graph();

        assert_eq!(
            resolve_selector(&graph, "package://npm:stripe@18.0.0#node_modules/stripe")?.id,
            "package:sha256:stripe"
        );
        assert_eq!(
            resolve_selector(&graph, "route:///products/$id")?.id,
            "route:id"
        );
        Ok(())
    }

    #[test]
    fn package_selector_excludes_semantic_external_systems() {
        let graph = external_package_selector_graph();

        let error = resolve_selector(&graph, "package:typescript")
            .expect_err("semantic external systems are not packages");
        assert_eq!(
            error.to_string(),
            "selector \"package:typescript\" did not match any node"
        );
    }

    #[test]
    fn bare_selector_shared_by_package_symbol_and_semantic_external_stays_ambiguous() {
        let graph = external_package_selector_graph();

        let message = resolve_selector(&graph, "stripe")
            .expect_err("bare selector must stay ambiguous")
            .to_string();
        assert!(message.contains("is ambiguous"), "{message}");
        for id in [
            "package:sha256:stripe",
            "external:sha256:stripe",
            "symbol:stripe",
        ] {
            assert!(message.contains(&format!("id:{id}")), "{message}");
        }
    }

    #[test]
    fn ambiguous_selector_lists_stable_ids_in_deterministic_order() {
        let mut graph = snapshot();
        graph.nodes = vec![
            node("symbol:z", "symbol", "go://z.Shared", "Shared"),
            node("symbol:a", "symbol", "go://a.Shared", "Shared"),
        ];

        let message = resolve_selector(&graph, "symbol:Shared")
            .expect_err("selector must be ambiguous")
            .to_string();
        assert_eq!(
            message,
            "selector \"symbol:Shared\" is ambiguous; select a candidate with id:<stable-id>. candidates: go://a.Shared (symbol, id:symbol:a), go://z.Shared (symbol, id:symbol:z)"
        );
    }

    #[test]
    fn selector_resolution_is_incrementally_ordered_tightly_bounded_and_cancellable() {
        let node_count = 64_usize;
        let mut graph = snapshot();
        graph.nodes = (0..node_count)
            .rev()
            .map(|index| NodeRecord {
                id: format!("node:{index:04}"),
                kind: "file".to_owned(),
                locator: format!("repo://src/{index:04}.rs"),
                display_name: if index == node_count - 1 {
                    "unique-target".to_owned()
                } else {
                    format!("unrelated-{index:04}")
                },
                properties: json!({"path":format!("src/{index:04}.rs")}),
            })
            .collect();
        let exact_work = node_count + 2;
        let resolved =
            resolve_selector_bounded_cancellable(&graph, "unique-target", exact_work, &mut || {
                false
            })
            .expect("the exact selector work bound succeeds");
        assert_eq!(resolved.id, format!("node:{:04}", node_count - 1));

        let error = resolve_selector_bounded_cancellable(
            &graph,
            "unique-target",
            exact_work - 1,
            &mut || false,
        )
        .expect_err("one selector work item above the bound must fail closed");
        assert!(is_resource_exhausted(&error));

        let mut checks = 0_usize;
        let error = resolve_selector_bounded_cancellable(
            &graph,
            "id:does-not-match",
            exact_work,
            &mut || {
                checks += 1;
                checks >= 4
            },
        )
        .expect_err("cancellation during the node scan must return no selector");
        assert!(is_cancelled(&error));
        assert_eq!(checks, 4);

        for (index, node) in graph.nodes.iter_mut().take(3).enumerate() {
            node.id = ["node:c", "node:a", "node:b"][index].to_owned();
            node.display_name = "ambiguous-target".to_owned();
        }
        let error =
            resolve_selector_bounded_cancellable(&graph, "ambiguous-target", 1_000, &mut || false)
                .expect_err("ambiguous selector remains a domain error");
        assert!(!is_resource_exhausted(&error));
        assert!(!is_cancelled(&error));
        let message = error.to_string();
        let a = message.find("id:node:a").expect("candidate a");
        let b = message.find("id:node:b").expect("candidate b");
        let c = message.find("id:node:c").expect("candidate c");
        assert!(a < b && b < c, "ambiguous candidates remain ID-ordered");
    }

    #[test]
    fn traversal_steps_include_only_owned_edge_evidence_in_canonical_order() -> Result<()> {
        let mut graph = snapshot();
        graph.edges[0].phase = "semantic".to_owned();
        graph.evidence = vec![
            evidence("edge", "e0", 2, "second.go"),
            evidence("site", "e0", 0, "site.go"),
            evidence("edge", "e1", 0, "other-edge.go"),
            evidence("edge", "e0", 0, "first.go"),
        ];

        let deps = traverse(&graph, "id:a", false, false)?;
        assert_eq!(deps.edges.len(), 1);
        assert_eq!(deps.steps.len(), 1);
        assert_eq!(deps.steps[0].edge.id, "e0");
        assert_eq!(
            deps.steps[0]
                .evidence
                .iter()
                .map(|item| (item.ordinal, item.path.as_str()))
                .collect::<Vec<_>>(),
            vec![(0, "first.go"), (2, "second.go")]
        );

        let dependents = traverse(&graph, "id:b", false, true)?;
        assert_eq!(dependents.steps.len(), 1);
        assert_eq!(dependents.steps[0].edge.id, "e0");
        assert_eq!(dependents.steps[0].evidence.len(), 2);
        Ok(())
    }

    #[test]
    fn edge_evidence_materialization_accepts_exact_bound_and_rejects_one_over() -> Result<()> {
        let mut graph = snapshot();
        graph.evidence = (0..MAX_GRAPH_EVIDENCE_ITEMS)
            .map(|ordinal| evidence("edge", "e0", ordinal as i64, "src/a.rs"))
            .collect();
        let exact = traverse(&graph, "id:a", false, false)?;
        assert_eq!(exact.steps.len(), 1);
        assert_eq!(exact.steps[0].evidence.len(), MAX_GRAPH_EVIDENCE_ITEMS);

        graph.evidence.push(evidence(
            "edge",
            "e0",
            MAX_GRAPH_EVIDENCE_ITEMS as i64,
            "src/a.rs",
        ));
        let error = traverse(&graph, "id:a", false, false)
            .expect_err("evidence item 65 must reject the complete traversal");
        assert!(is_resource_exhausted(&error));

        let selected = BTreeSet::from(["e0"]);
        let mut work = QueryPostprocessingWork::with_stage_cancellation(
            MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
            QueryPostprocessingStage::EvidenceScan,
            3,
        );
        let error = PathStepProjection::build(
            &graph,
            &GraphQueryFilter::default(),
            &selected,
            &mut work,
            &mut || false,
        )
        .expect_err("cancellation during evidence aggregation must fail closed");
        assert!(is_cancelled(&error));
        assert_eq!(work.stage_count(QueryPostprocessingStage::EvidenceScan), 3);

        // The two evidence scan steps count against the snapshot scan
        // ceiling, so the request work is the 12 steps of selecting,
        // collecting, and cloning the edge's two records (Issue #620).
        graph.evidence.truncate(2);
        let exact = materialize_path_steps_bounded_cancellable(
            &graph,
            &GraphQueryFilter::default(),
            &[&graph.edges[0]],
            12,
            &mut || false,
        )?;
        assert_eq!(exact[0].evidence.len(), 2);
        let error = materialize_path_steps_bounded_cancellable(
            &graph,
            &GraphQueryFilter::default(),
            &[&graph.edges[0]],
            11,
            &mut || false,
        )
        .expect_err("one less than the exact evidence postprocessing work must reject");
        assert!(is_resource_exhausted(&error));
        Ok(())
    }

    #[test]
    fn path_step_postprocessing_has_one_exact_cumulative_budget() -> Result<()> {
        let graph = snapshot();
        let selected = BTreeSet::from(["e0"]);
        let mut work = QueryPostprocessingWork::new(3);
        let projection = PathStepProjection::build(
            &graph,
            &GraphQueryFilter::default(),
            &selected,
            &mut work,
            &mut || false,
        )?;
        let step = projection.materialize(&graph.edges[0], &mut work, &mut || false)?;
        assert_eq!(step.edge.id, "e0");
        assert_eq!(work.used(), 3);

        let error = materialize_path_steps_bounded_cancellable(
            &graph,
            &GraphQueryFilter::default(),
            &[&graph.edges[0]],
            3,
            &mut || false,
        )
        .expect_err("one less than the exact four-step materialization work must reject");
        assert!(is_resource_exhausted(&error));
        let exact = materialize_path_steps_bounded_cancellable(
            &graph,
            &GraphQueryFilter::default(),
            &[&graph.edges[0]],
            4,
            &mut || false,
        )?;
        assert_eq!(exact.len(), 1);
        Ok(())
    }

    #[test]
    fn path_step_evidence_insertion_finalization_and_output_are_cancellable() {
        let mut graph = snapshot();
        graph.evidence = vec![
            evidence("edge", "e0", 2, "two.rs"),
            evidence("edge", "e0", 1, "one.rs"),
        ];
        let selected = BTreeSet::from(["e0"]);
        for (stage, completed, label) in [
            (
                QueryPostprocessingStage::EvidenceOwnerInsertion,
                1,
                "evidence insertion",
            ),
            (
                QueryPostprocessingStage::EvidenceOwnerFinalization,
                1,
                "evidence finalization",
            ),
            (
                QueryPostprocessingStage::EvidenceClone,
                1,
                "retained evidence clone",
            ),
        ] {
            let mut work = QueryPostprocessingWork::with_stage_cancellation(100, stage, completed);
            let error = PathStepProjection::build(
                &graph,
                &GraphQueryFilter::default(),
                &selected,
                &mut work,
                &mut || false,
            )
            .expect_err(label);
            assert!(is_cancelled(&error), "{label}");
            assert_eq!(work.stage_count(stage), completed);
        }

        for (stage, completed, label) in [
            (QueryPostprocessingStage::EdgeLookup, 0, "edge lookup"),
            (QueryPostprocessingStage::PathStep, 1, "path-step output"),
        ] {
            let mut work = QueryPostprocessingWork::with_stage_cancellation(100, stage, completed);
            let projection = PathStepProjection::build(
                &graph,
                &GraphQueryFilter::default(),
                &selected,
                &mut work,
                &mut || false,
            )
            .expect("projection builds before output cancellation");
            let error = projection
                .materialize(&graph.edges[0], &mut work, &mut || false)
                .expect_err(label);
            assert!(is_cancelled(&error), "{label}");
            assert_eq!(work.stage_count(stage), completed, "{label}");
        }
    }

    #[test]
    fn path_correlation_caps_and_single_phase_index_are_fail_closed() -> Result<()> {
        let mut graph = snapshot();
        graph.profile_matrix.correlations = vec![correlation(
            vec!["e0".to_owned(), "e1".to_owned()],
            MAX_UNRESOLVED_CORRELATION_REASONS,
        )];
        graph.profile_matrix.entries = vec![profile_entry(MAX_GRAPH_PHASE_COVERAGE_ITEMS, 0, 0)];
        let selected = BTreeSet::from(["e0", "e1"]);
        let mut work = QueryPostprocessingWork::new(10_000);
        let projection = PathStepProjection::build(
            &graph,
            &GraphQueryFilter::default(),
            &selected,
            &mut work,
            &mut || false,
        )?;
        let first = projection.materialize(&graph.edges[0], &mut work, &mut || false)?;
        let second = projection.materialize(&graph.edges[1], &mut work, &mut || false)?;
        assert_eq!(
            first.observed_difference_reasons.len(),
            MAX_UNRESOLVED_CORRELATION_REASONS
        );
        assert_eq!(first.phase_coverage.len(), MAX_GRAPH_PHASE_COVERAGE_ITEMS);
        assert_eq!(second.phase_coverage, first.phase_coverage);
        assert_eq!(
            work.stage_count(QueryPostprocessingStage::ProfileEntry),
            1,
            "the profile matrix is indexed once for the complete path"
        );

        graph.profile_matrix.correlations[0]
            .difference_reasons
            .push("one-over".to_owned());
        let error = materialize_path_steps_bounded_cancellable(
            &graph,
            &GraphQueryFilter::default(),
            &[&graph.edges[0]],
            10_000,
            &mut || false,
        )
        .expect_err("reason 17 must reject the complete path");
        assert!(is_resource_exhausted(&error));

        graph.profile_matrix.correlations[0]
            .difference_reasons
            .pop();
        graph.profile_matrix.entries[0]
            .phase_coverage
            .insert("phase-over".to_owned(), PhaseCoverageRecord::default());
        let error = materialize_path_steps_bounded_cancellable(
            &graph,
            &GraphQueryFilter::default(),
            &[&graph.edges[0]],
            10_000,
            &mut || false,
        )
        .expect_err("phase coverage item 65 must reject the complete path");
        assert!(is_resource_exhausted(&error));
        Ok(())
    }

    #[test]
    fn path_correlation_nested_scans_and_clones_are_cancellable_without_partial_steps() {
        let mut graph = snapshot();
        let mut nested_ids = (0..8)
            .map(|index| format!("unselected:{index}"))
            .collect::<Vec<_>>();
        nested_ids.push("e0".to_owned());
        graph.profile_matrix.correlations =
            vec![correlation(nested_ids, MAX_UNRESOLVED_CORRELATION_REASONS)];
        graph.profile_matrix.entries = vec![profile_entry(2, 4, 4)];
        let selected = BTreeSet::from(["e0"]);

        for (stage, completed, label) in [
            (
                QueryPostprocessingStage::CorrelationPhase,
                0,
                "correlation phase scan",
            ),
            (
                QueryPostprocessingStage::CorrelationEdge,
                3,
                "nested edge expansion",
            ),
            (
                QueryPostprocessingStage::CorrelationInsertion,
                0,
                "edge correlation insertion",
            ),
            (
                QueryPostprocessingStage::ProfileEntry,
                0,
                "phase index scan",
            ),
            (
                QueryPostprocessingStage::ProfileInsertion,
                0,
                "phase index insertion",
            ),
        ] {
            let mut work =
                QueryPostprocessingWork::with_stage_cancellation(1_000, stage, completed);
            let error = PathStepProjection::build(
                &graph,
                &GraphQueryFilter::default(),
                &selected,
                &mut work,
                &mut || false,
            )
            .expect_err(label);
            assert!(is_cancelled(&error), "{label}");
            assert_eq!(work.stage_count(stage), completed, "{label}");
        }

        for (stage, completed, label) in [
            (QueryPostprocessingStage::ReasonClone, 3, "reason clone"),
            (
                QueryPostprocessingStage::PhaseEntryClone,
                1,
                "phase entry clone",
            ),
            (
                QueryPostprocessingStage::PhaseProfileClone,
                2,
                "profile ID clone",
            ),
            (
                QueryPostprocessingStage::PhaseCompletenessClone,
                2,
                "completeness clone",
            ),
        ] {
            let mut work =
                QueryPostprocessingWork::with_stage_cancellation(1_000, stage, completed);
            let projection = PathStepProjection::build(
                &graph,
                &GraphQueryFilter::default(),
                &selected,
                &mut work,
                &mut || false,
            )
            .expect("projection builds before clone cancellation");
            let error = projection
                .materialize(&graph.edges[0], &mut work, &mut || false)
                .expect_err(label);
            assert!(is_cancelled(&error), "{label}");
            assert_eq!(work.stage_count(stage), completed, "{label}");
        }
    }

    #[test]
    fn duplicate_selected_edge_correlation_is_integrity() {
        let mut graph = snapshot();
        graph.profile_matrix.correlations =
            vec![correlation(vec!["e0".to_owned(), "e0".to_owned()], 0)];
        let error = materialize_path_steps_bounded_cancellable(
            &graph,
            &GraphQueryFilter::default(),
            &[&graph.edges[0]],
            100,
            &mut || false,
        )
        .expect_err("duplicate edge correlation mapping must fail closed");
        assert!(is_integrity(&error));
    }

    #[test]
    fn interactive_pages_are_canonical_bounded_and_lossless() -> Result<()> {
        let graph = snapshot();
        let traversal = traverse_bounded_filtered(
            &graph,
            "id:a",
            true,
            false,
            &GraphQueryFilter::default(),
            100,
        )?;
        assert!(traversal.complete);
        let summary = traversal_summary(&traversal.result);
        let context = json!({"selector":"id:a","transitive":true,"reverse":false});
        let mut cursor = None;
        let mut observed = Vec::new();
        loop {
            let page = paginate_interactive_query(
                &traversal.result.steps,
                summary.clone(),
                InteractiveQueryPageRequest {
                    command: "deps",
                    scan_id: "scan",
                    snapshot_id: "snapshot:scan",
                    context: &context,
                    cursor: cursor.as_deref(),
                    max_items: 1,
                    max_bytes: 64 * 1024,
                    traversal_complete: traversal.complete,
                    traversed_items: traversal.traversed_edges,
                    root: Some(&traversal.result.root),
                    diagnostics: traversal.diagnostics.clone(),
                },
            )?;
            assert_eq!(
                usize::try_from(page.serialized_output_bytes).unwrap(),
                canonical_json(&serde_json::to_value(&page)?).len()
            );
            assert!(usize::try_from(page.serialized_output_bytes).unwrap() <= 64 * 1024);
            observed.extend(page.items.iter().map(|step| step.edge.id.clone()));
            if page.complete {
                assert!(page.next_cursor.is_none());
                break;
            }
            assert_eq!(
                page.diagnostics
                    .iter()
                    .filter(|diagnostic| diagnostic.code == "QUERY_OUTPUT_TRUNCATED")
                    .count(),
                1
            );
            cursor = page.next_cursor;
        }
        assert_eq!(
            observed,
            traversal
                .result
                .steps
                .iter()
                .map(|step| step.edge.id.clone())
                .collect::<Vec<_>>()
        );
        Ok(())
    }

    #[test]
    fn complete_final_page_is_admitted_when_partial_page_metadata_is_larger() -> Result<()> {
        let graph = snapshot();
        let items = vec!["a".to_owned(), "b".to_owned()];
        let summary = summarize_query_items(
            std::iter::empty(),
            std::iter::empty(),
            std::iter::empty(),
            std::iter::empty(),
            std::iter::empty(),
            items.len(),
        );
        let context = json!({"selector":"id:a","final_page_boundary":true});
        let mut root = graph.nodes[0].clone();
        root.properties = json!({"padding":"x".repeat(4 * 1024)});
        let request = |max_bytes| InteractiveQueryPageRequest {
            command: "deps",
            scan_id: "scan",
            snapshot_id: "snapshot:scan",
            context: &context,
            cursor: None,
            max_items: items.len(),
            max_bytes,
            traversal_complete: true,
            traversed_items: 2,
            root: Some(&root),
            diagnostics: Vec::new(),
        };
        let unconstrained = paginate_interactive_query(
            &items,
            summary.clone(),
            request(MAX_INTERACTIVE_QUERY_BYTES),
        )?;
        assert!(unconstrained.complete);
        let exact_budget = usize::try_from(unconstrained.serialized_output_bytes)?;
        let page = paginate_interactive_query(&items, summary, request(exact_budget))?;
        assert!(page.complete);
        assert_eq!(page.items, items);
        assert_eq!(page.serialized_output_bytes, exact_budget as u64);
        Ok(())
    }

    #[test]
    fn large_bounded_fixture_pages_without_duplicates_or_gaps() -> Result<()> {
        let mut graph = snapshot();
        graph.nodes = (0..=512)
            .map(|index| {
                node(
                    &format!("node:{index:04}"),
                    "file",
                    &format!("file://{index:04}"),
                    &format!("{index:04}"),
                )
            })
            .collect();
        graph.edges = (0..512)
            .map(|index| EdgeRecord {
                id: format!("edge:{index:04}"),
                site_id: Some(format!("site:{index:04}")),
                source: format!("node:{index:04}"),
                target: format!("node:{:04}", index + 1),
                kind: "imports".to_owned(),
                phase: if index % 2 == 0 {
                    "static".to_owned()
                } else {
                    "semantic".to_owned()
                },
                environment: "host".to_owned(),
                profile_id: format!("fixture:{}", index % 4),
                resolution_status: "resolved".to_owned(),
                precision: "exact".to_owned(),
                condition: json!({"op":"all","conditions":[]}),
                generated: false,
            })
            .collect();
        graph.evidence = graph
            .edges
            .iter()
            .map(|edge| {
                let mut item = evidence("edge", &edge.id, 0, "src/large.rs");
                item.properties = json!({"bounded_fixture":"x".repeat(128)});
                item
            })
            .collect();
        let traversal = traverse_bounded_filtered(
            &graph,
            "id:node:0000",
            true,
            false,
            &GraphQueryFilter::default(),
            1_000,
        )?;
        assert!(traversal.complete);
        assert_eq!(traversal.result.steps.len(), 512);
        let summary = traversal_summary(&traversal.result);
        let context = json!({"selector":"id:node:0000","fixture":"large"});
        let mut cursor = None;
        let mut observed = Vec::new();
        loop {
            let page = paginate_interactive_query(
                &traversal.result.steps,
                summary.clone(),
                InteractiveQueryPageRequest {
                    command: "deps",
                    scan_id: "scan-large",
                    snapshot_id: "snapshot:scan-large",
                    context: &context,
                    cursor: cursor.as_deref(),
                    max_items: 17,
                    max_bytes: 16 * 1024,
                    traversal_complete: true,
                    traversed_items: traversal.traversed_edges,
                    root: Some(&traversal.result.root),
                    diagnostics: Vec::new(),
                },
            )?;
            assert!(page.serialized_output_bytes <= 16 * 1024);
            observed.extend(page.items.iter().map(|step| step.edge.id.clone()));
            cursor = page.next_cursor;
            if page.complete {
                break;
            }
        }
        assert_eq!(observed.len(), 512);
        assert_eq!(
            observed.iter().collect::<BTreeSet<_>>().len(),
            observed.len()
        );
        assert_eq!(
            observed,
            traversal
                .result
                .steps
                .iter()
                .map(|step| step.edge.id.clone())
                .collect::<Vec<_>>()
        );
        Ok(())
    }

    #[test]
    fn a_window_makes_the_same_pages_as_the_whole_result() -> Result<()> {
        let items = (0..20).collect::<Vec<_>>();
        let summary = traversal_summary(&TraversalResult {
            root: snapshot().nodes[0].clone(),
            nodes: Vec::new(),
            edges: Vec::new(),
            steps: Vec::new(),
        });
        let context = json!({});
        fn request<'a>(
            cursor: Option<&'a str>,
            context: &'a Value,
        ) -> InteractiveQueryPageRequest<'a> {
            InteractiveQueryPageRequest {
                command: "test",
                scan_id: "scan",
                snapshot_id: "snapshot:scan",
                context,
                cursor,
                max_items: 6,
                max_bytes: 64 * 1024,
                traversal_complete: true,
                traversed_items: 20,
                root: None,
                diagnostics: Vec::new(),
            }
        }
        let mut cursor = None::<String>;
        let mut seen = Vec::new();
        loop {
            let cursor_of_page = cursor.as_deref();
            let offset = interactive_query_offset(cursor_of_page);
            let window = InteractiveQueryWindow {
                items: &items[offset..items.len().min(offset + 6)],
                offset,
                total: items.len(),
            };
            let whole = paginate_interactive_query(
                &items,
                summary.clone(),
                request(cursor_of_page, &context),
            )?;
            let page = paginate_interactive_query_window(
                window,
                summary.clone(),
                request(cursor_of_page, &context),
            )?;
            assert_eq!(page, whole);
            seen.extend(page.items);
            let next_cursor = page.next_cursor;
            if next_cursor.is_none() {
                break;
            }
            cursor = next_cursor;
        }
        assert_eq!(seen, items);
        for wrong in ["", "a.b.c", "iqc1.7.0", "x.99999999999999999999.y"] {
            let offset = interactive_query_offset(Some(wrong)).min(items.len());
            let window = InteractiveQueryWindow {
                items: &items[offset..],
                offset,
                total: items.len(),
            };
            let error = |page: Result<InteractiveQueryPage<i32>>| page.unwrap_err().to_string();
            assert_eq!(
                error(paginate_interactive_query_window(
                    window,
                    summary.clone(),
                    request(Some(wrong), &context)
                )),
                error(paginate_interactive_query(
                    &items,
                    summary.clone(),
                    request(Some(wrong), &context)
                ))
            );
        }
        Ok(())
    }

    #[test]
    fn interactive_cursor_and_traversal_limits_fail_closed() -> Result<()> {
        let graph = snapshot();
        let traversal = traverse_bounded_filtered(
            &graph,
            "id:a",
            true,
            false,
            &GraphQueryFilter::default(),
            1,
        )?;
        assert!(!traversal.complete);
        assert_eq!(traversal.traversed_edges, 1);
        assert_eq!(
            traversal.diagnostics[0].code,
            "QUERY_TRAVERSAL_LIMIT_REACHED"
        );

        let context = json!({"selector":"id:a"});
        let first = paginate_interactive_query(
            &traversal.result.steps,
            traversal_summary(&traversal.result),
            InteractiveQueryPageRequest {
                command: "deps",
                scan_id: "scan",
                snapshot_id: "snapshot:scan",
                context: &context,
                cursor: None,
                max_items: 1,
                max_bytes: 64 * 1024,
                traversal_complete: traversal.complete,
                traversed_items: traversal.traversed_edges,
                root: Some(&traversal.result.root),
                diagnostics: traversal.diagnostics,
            },
        )?;
        assert!(!first.complete);
        assert!(first.next_cursor.is_none());
        let error = paginate_interactive_query(
            &first.items,
            first.summary.clone(),
            InteractiveQueryPageRequest {
                command: "deps",
                scan_id: "other-scan",
                snapshot_id: "snapshot:other-scan",
                context: &context,
                cursor: Some("depgraph-query-cursor-v1.1.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                max_items: 1,
                max_bytes: 64 * 1024,
                traversal_complete: true,
                traversed_items: 1,
                root: None,
                diagnostics: Vec::new(),
            },
        )
        .expect_err("tampered cursor must fail");
        assert!(
            error
                .to_string()
                .contains("cursor does not match this snapshot and query")
        );
        Ok(())
    }

    #[test]
    fn interactive_cursor_is_bound_to_the_immutable_snapshot_identity() -> Result<()> {
        let items = vec!["first".to_owned(), "second".to_owned()];
        let summary = summarize_query_items(
            std::iter::empty(),
            std::iter::empty(),
            std::iter::empty(),
            std::iter::empty(),
            std::iter::empty(),
            items.len(),
        );
        let context = json!({"selector":"id:a"});
        let first = paginate_interactive_query(
            &items,
            summary.clone(),
            InteractiveQueryPageRequest {
                command: "deps",
                scan_id: "scan",
                snapshot_id: "snapshot:before-build",
                context: &context,
                cursor: None,
                max_items: 1,
                max_bytes: 64 * 1024,
                traversal_complete: true,
                traversed_items: 2,
                root: None,
                diagnostics: Vec::new(),
            },
        )?;
        let cursor = first.next_cursor.context("first page cursor")?;
        let error = paginate_interactive_query(
            &items,
            summary,
            InteractiveQueryPageRequest {
                command: "deps",
                scan_id: "scan",
                snapshot_id: "snapshot:after-build",
                context: &context,
                cursor: Some(&cursor),
                max_items: 1,
                max_bytes: 64 * 1024,
                traversal_complete: true,
                traversed_items: 2,
                root: None,
                diagnostics: Vec::new(),
            },
        )
        .expect_err("a cursor from another immutable snapshot must fail");
        assert!(
            error
                .to_string()
                .contains("cursor does not match this snapshot and query")
        );
        Ok(())
    }

    #[test]
    fn oversized_next_item_returns_a_stable_byte_budget_diagnostic() -> Result<()> {
        let mut graph = snapshot();
        graph.evidence.push(EvidenceRecord {
            properties: json!({"large":"x".repeat(8 * 1024)}),
            ..evidence("edge", "e0", 0, "large.go")
        });
        let traversal = traverse(&graph, "id:a", false, false)?;
        let context = json!({"selector":"id:a"});
        let page = paginate_interactive_query(
            &traversal.steps,
            traversal_summary(&traversal),
            InteractiveQueryPageRequest {
                command: "deps",
                scan_id: "scan",
                snapshot_id: "snapshot:scan",
                context: &context,
                cursor: None,
                max_items: 1,
                max_bytes: 4 * 1024,
                traversal_complete: true,
                traversed_items: 1,
                root: Some(&traversal.root),
                diagnostics: Vec::new(),
            },
        )?;
        assert!(!page.complete);
        assert!(page.items.is_empty());
        assert!(page.next_cursor.is_none());
        assert_eq!(page.diagnostics[0].code, "QUERY_ITEM_EXCEEDS_BYTE_BUDGET");
        assert!(page.serialized_output_bytes <= 4 * 1024);
        Ok(())
    }

    #[test]
    fn diagnostic_filters_match_source_session_phase_profile_and_environment() -> Result<()> {
        let diagnostic = DiagnosticRecord {
            ordinal: 0,
            id: "diagnostic:runtime".to_owned(),
            severity: "warning".to_owned(),
            code: "RUNTIME_TARGET_UNMATCHED".to_owned(),
            message: "unmatched".to_owned(),
            path: None,
            adapter: Some("runtime-trace".to_owned()),
            start_line: None,
            start_column: None,
            end_line: None,
            end_column: None,
            properties: json!({
                "session_id":"runtime-session:stable",
                "source_session_id":"collector-session",
                "phase":"runtime",
                "profile_id":"profile:runtime",
                "environment":{
                    "name":"production",
                    "runtime":"nodejs-24",
                    "region":"test-region-1"
                }
            }),
        };
        let matching = GraphQueryFilter::new(
            vec!["runtime".to_owned()],
            vec!["profile:runtime".to_owned()],
            vec!["collector-session".to_owned()],
            vec!["nodejs-24".to_owned()],
        )?;
        assert!(matching.matches_diagnostic(&diagnostic));
        assert!(
            !GraphQueryFilter::new(vec!["build".to_owned()], Vec::new(), Vec::new(), Vec::new())?
                .matches_diagnostic(&diagnostic)
        );
        assert!(
            !GraphQueryFilter::new(
                Vec::new(),
                Vec::new(),
                vec!["another-session".to_owned()],
                Vec::new()
            )?
            .matches_diagnostic(&diagnostic)
        );
        Ok(())
    }

    #[test]
    fn environment_filter_is_scoped_to_runtime_evidence_context() -> Result<()> {
        let mut graph = snapshot();
        graph.edges[0].environment = "production".to_owned();
        let filter = GraphQueryFilter::new(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            vec!["production".to_owned()],
        )?;
        assert!(!filter.matches_edge(&graph, &graph.edges[0]));

        graph.edges[0].phase = "runtime".to_owned();
        assert!(!filter.matches_edge(&graph, &graph.edges[0]));
        let mut runtime_evidence = evidence("edge", "e0", 0, "");
        runtime_evidence.kind = "runtime".to_owned();
        runtime_evidence.properties = json!({
            "session_id":"runtime-session",
            "source_session_id":"collector-session",
            "environment":{"name":"production"}
        });
        graph.evidence.push(runtime_evidence);
        assert!(filter.matches_edge(&graph, &graph.edges[0]));
        Ok(())
    }

    #[test]
    fn representative_symbol_cycle_is_deterministic() {
        let mut graph = snapshot();
        for node in &mut graph.nodes {
            node.kind = "symbol".to_owned();
        }
        let expected_node_ids = vec![
            "a".to_owned(),
            "b".to_owned(),
            "c".to_owned(),
            "a".to_owned(),
        ];

        let first = cycles(&graph, CycleLevel::Symbol);
        graph.edges.reverse();
        let reversed = cycles(&graph, CycleLevel::Symbol);

        assert_eq!(first[0].level, "symbol");
        assert_eq!(first[0].node_ids, expected_node_ids);
        assert_eq!(reversed[0].node_ids, expected_node_ids);
    }

    #[test]
    fn topology_projection_preserves_cycle_results() {
        let graph = snapshot();
        let topology = GraphTopology {
            nodes: graph
                .nodes
                .iter()
                .map(|node| depgraph_store::GraphTopologyNode {
                    id: node.id.clone(),
                    kind: node.kind.clone(),
                })
                .collect(),
            edges: graph
                .edges
                .iter()
                .map(|edge| depgraph_store::GraphTopologyEdge {
                    source: edge.source.clone(),
                    target: edge.target.clone(),
                })
                .collect(),
        };

        assert_eq!(
            serde_json::to_value(cycles(&graph, CycleLevel::File)).unwrap(),
            serde_json::to_value(cycles_from_topology(&topology, CycleLevel::File)).unwrap()
        );
    }

    /// Issue #620: a Rust HIR snapshot of depgraph-cli itself has 795,912
    /// evidence records and 209,051 correlated edge IDs, so the snapshot-wide
    /// scans of path-step postprocessing alone used 1,245,578 work items and
    /// every `deps` / `dependents` failed against the 1,000,000 budget. The
    /// generated snapshot below scans more than that budget; the steps of the
    /// selected edges stay identical to those of the same graph without the
    /// unrelated records.
    #[test]
    fn issue_620_snapshot_wide_scans_do_not_count_against_the_request_work() -> Result<()> {
        const UNRELATED_EVIDENCE: usize = 600_000;
        const UNRELATED_CORRELATED_EDGES: usize = 420_000;
        let mut small = snapshot();
        small.evidence = vec![
            evidence("edge", "e0", 1, "a.rs"),
            evidence("edge", "e0", 0, "a.rs"),
            evidence("site", "s0", 0, "a.rs"),
        ];
        small.profile_matrix.correlations = vec![correlation(vec!["e0".to_owned()], 2)];
        small.profile_matrix.entries = vec![profile_entry(2, 1, 1)];

        let mut large = small.clone();
        // Records of other owners, shaped only by what the scans visit; empty
        // strings keep the fixture's memory proportional to the record count.
        let unrelated = EvidenceRecord {
            owner_type: "site".to_owned(),
            ..evidence("", "", 0, "")
        };
        large
            .evidence
            .extend(std::iter::repeat_n(unrelated, UNRELATED_EVIDENCE));
        let mut unrelated_correlation = correlation(Vec::new(), 0);
        unrelated_correlation.id = "correlation:unrelated".to_owned();
        unrelated_correlation.edge_ids_by_phase = BTreeMap::from([(
            "semantic".to_owned(),
            vec![String::new(); UNRELATED_CORRELATED_EDGES],
        )]);
        large
            .profile_matrix
            .correlations
            .insert(0, unrelated_correlation);

        let scans = large.evidence.len()
            + large.profile_matrix.correlations.len() * 2
            + 1
            + UNRELATED_CORRELATED_EDGES
            + large.profile_matrix.entries.len();
        assert!(scans > MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS);

        for reverse in [false, true] {
            let selector = if reverse { "id:b" } else { "id:a" };
            let expected = traverse_bounded_filtered(
                &small,
                selector,
                false,
                reverse,
                &Default::default(),
                1,
            )?;
            let actual = traverse_bounded_filtered(
                &large,
                selector,
                false,
                reverse,
                &Default::default(),
                1,
            )?;
            assert!(actual.complete);
            assert_eq!(
                serde_json::to_value(&actual.result)?,
                serde_json::to_value(&expected.result)?
            );
            assert_eq!(actual.result.steps[0].evidence.len(), 2);
            assert_eq!(actual.result.steps[0].observed_difference_reasons.len(), 2);
            assert_eq!(actual.result.steps[0].phase_coverage.len(), 2);
        }

        // The request work is what the one selected edge carries; the scans
        // count against the fixed snapshot scan ceiling, exactly.
        let materialize = |work: QueryPostprocessingWork| -> Result<(PathStep, usize, usize)> {
            let mut materializer = PathStepMaterializer::with_work(
                &large,
                &GraphQueryFilter::default(),
                [&large.edges[0]],
                work,
                &mut || false,
            )?;
            let step = materializer.materialize(&large.edges[0], &mut || false)?;
            Ok((step, materializer.work.used(), materializer.work.scanned()))
        };
        let (_, used, scanned) = materialize(QueryPostprocessingWork::new(
            MAX_GRAPH_SERVICE_PREPROCESSING_WORK_ITEMS,
        ))?;
        assert_eq!(scanned, scans);
        assert!(used < 32, "request work {used}");
        let (step, _, _) = materialize(QueryPostprocessingWork::with_scan_maximum(used, scans))?;
        assert_eq!(step.edge.id, "e0");
        for (maximum, scan_maximum, exhausted) in
            [(used - 1, scans, used - 1), (used, scans - 1, scans - 1)]
        {
            let error = materialize(QueryPostprocessingWork::with_scan_maximum(
                maximum,
                scan_maximum,
            ))
            .expect_err("one item under either budget rejects the complete path");
            assert!(is_resource_exhausted(&error));
            assert_eq!(preprocessing_work_limit(&error), Some(exhausted));
        }
        Ok(())
    }
}
