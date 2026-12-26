//! Range-scheduled unused analysis over the Store's bounded read API.
//!
//! The whole-snapshot path materializes every node, edge, site, and evidence
//! record before the first subject is analyzed, so its work is bounded only by
//! one budget covering the whole graph. This scheduler instead:
//!
//! 1. asks the Store for a [`HealthRangePlan`] computed from SQL aggregates
//!    (no graph row is materialized),
//! 2. loads the snapshot-wide context once under its own budget and builds
//!    the shared [`GlobalIndex`],
//! 3. loads and analyzes each range under its own budget, keyed by target so
//!    a subject sees every inbound edge and site regardless of which range the
//!    sources live in, re-splitting a range that overruns its estimate,
//! 4. checkpoints each completed range so an interrupted request resumes from
//!    the ranges that finished,
//! 5. merges the per-range findings into the same sorted collection the
//!    whole-snapshot path produces.
//!
//! A collection is only published when every range completed; the opt-in
//! partial view returns completed ranges with an `IncompleteCoverage` blocker
//! on every finding so nothing can be read as `Confirmed`.

use std::collections::{BTreeMap, HashSet, VecDeque};

use depgraph_store::{
    CoverageRecord, GraphSnapshot, HealthInputIdentity, HealthLayer, HealthRange, HealthRangeInput,
    HealthRangeLimits, HealthRangePlan, HealthRangeReader, HealthWorkBudget, HealthWorkError,
    ScanRecord, Store, health_work_error,
};
use serde::{Deserialize, Serialize};

use super::{
    BlockerKind, Confidence, FindingBlocker, HealthAnalysisError, HealthFinding, ManifestIdentity,
    budget::HealthAnalysisBudget,
    dependency::analyze_dependencies_with_budget,
    finding_fingerprint,
    range_checkpoint::{
        HealthRangeCheckpointKey, HealthRangeCheckpointPayload, HealthRangeCheckpointStore,
    },
    unused::{GlobalIndex, GlobalSource, LocalIndex, analyze_subjects},
};

/// Processing order of the planned ranges.
///
/// Findings never depend on the order; the option exists so callers (and the
/// determinism tests) can prove that.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RangeOrder {
    Forward,
    Reverse,
    /// Deterministic Fisher–Yates shuffle with the given seed.
    Seeded(u64),
}

/// Progress of the range phase, reported after every range.
#[derive(Clone, Copy, Debug)]
pub struct HealthRangeProgress<'a> {
    pub range: &'a HealthRange,
    pub completed: u32,
    pub planned: u32,
    pub reused: bool,
}

pub struct RangedUnusedOptions<'o> {
    pub limits: HealthRangeLimits,
    pub maximum_findings: usize,
    pub allow_partial: bool,
    pub order: RangeOrder,
    pub checkpoints: Option<HealthRangeCheckpointStore>,
    pub progress: Option<&'o mut dyn FnMut(HealthRangeProgress<'_>)>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HealthRangeCounts {
    /// Ranges in the final plan, including re-split halves.
    pub total: u32,
    /// Ranges whose findings are available (computed now or reused).
    pub completed: u32,
    /// Ranges whose findings came from a valid checkpoint.
    pub reused: u32,
    /// Ranges that overran their budget and were split in half.
    pub resplit: u32,
    /// Ranges that could not complete even after the maximum re-split depth.
    pub failed: u32,
    /// Ranges left unanalysed because the request was cancelled or stopped
    /// after a failure.
    pub interrupted: u32,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HealthWorkReport {
    /// Rows the planner read (aggregates and sorted index scans only).
    pub planner: u64,
    /// Steps of the snapshot-wide context (load + index build).
    pub global_context: u64,
    /// Sum of the per-range steps (load + index + analysis) of computed ranges.
    pub ranges_total: u64,
    /// Largest single-range step count; must stay within `range_limit`.
    pub ranges_max: u64,
    /// The unchanged per-phase/per-range budget.
    pub range_limit: u64,
    /// Steps spent loading the dependency projection.
    pub dependencies_load: u64,
    /// Steps spent in dependency matching.
    pub dependencies: u64,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HealthCheckpointReport {
    pub enabled: bool,
    pub written: u32,
    pub reused: u32,
    pub write_failures: u32,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthExecutionMode {
    /// Planned ranges over one scan's tables.
    Ranged,
    /// Whole-snapshot path (layered inputs: build deltas, runtime sessions,
    /// semantic no-op overlays).
    WholeSnapshot,
}

/// Execution diagnostics of one snapshot-scoped health request.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HealthRangeDiagnostics {
    pub mode: HealthExecutionMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_digest: Option<String>,
    pub layers: Vec<HealthLayer>,
    pub ranges: HealthRangeCounts,
    pub work: HealthWorkReport,
    pub checkpoints: HealthCheckpointReport,
    /// `true` only for the opt-in partial view of an incomplete range set.
    pub partial: bool,
    /// Peak resident set size of this process (Linux `VmHWM`), when readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_rss_kib: Option<u64>,
}

impl HealthRangeDiagnostics {
    #[must_use]
    pub fn whole_snapshot(layers: Vec<HealthLayer>, range_limit: u64) -> Self {
        Self {
            mode: HealthExecutionMode::WholeSnapshot,
            plan_digest: None,
            layers,
            ranges: HealthRangeCounts::default(),
            work: HealthWorkReport {
                range_limit,
                ..HealthWorkReport::default()
            },
            checkpoints: HealthCheckpointReport::default(),
            partial: false,
            peak_rss_kib: peak_rss_kib(),
        }
    }

    /// Stable summary of the range status, bound into the collection digest of
    /// a partial view so it never shares a digest with a complete collection.
    #[must_use]
    pub fn partial_range_status(&self) -> Option<String> {
        self.partial.then(|| {
            format!(
                "ranges:{}/{} failed:{} interrupted:{}",
                self.ranges.completed,
                self.ranges.total,
                self.ranges.failed,
                self.ranges.interrupted
            )
        })
    }
}

pub struct RangedUnusedOutcome {
    pub findings: Vec<HealthFinding>,
    pub diagnostics: HealthRangeDiagnostics,
    pub scan: ScanRecord,
    pub coverage: CoverageRecord,
}

/// A bounded-work failure together with what did complete.
#[derive(Debug)]
pub struct RangedHealthFailure {
    pub error: HealthAnalysisError,
    pub diagnostics: HealthRangeDiagnostics,
}

#[derive(Debug, thiserror::Error)]
pub enum RangedHealthError {
    #[error("{}", .0.error)]
    Analysis(Box<RangedHealthFailure>),
    #[error(transparent)]
    Store(anyhow::Error),
}

impl RangedHealthError {
    #[must_use]
    pub fn diagnostics(&self) -> Option<&HealthRangeDiagnostics> {
        match self {
            Self::Analysis(failure) => Some(&failure.diagnostics),
            Self::Store(_) => None,
        }
    }
}

/// Bridge between the core budget/cancellation pair and the store's trait.
struct RangeBudget<'c, F: FnMut() -> bool> {
    inner: HealthAnalysisBudget,
    is_cancelled: &'c mut F,
}

impl<F: FnMut() -> bool> HealthWorkBudget for RangeBudget<'_, F> {
    fn step(&mut self) -> Result<(), HealthWorkError> {
        self.inner
            .step(self.is_cancelled)
            .map_err(|error| match error {
                HealthAnalysisError::Cancelled => HealthWorkError::Cancelled,
                HealthAnalysisError::ResourceExhausted
                | HealthAnalysisError::FindingLimit
                | HealthAnalysisError::Integrity => HealthWorkError::ResourceExhausted,
            })
    }
}

fn analysis_error(error: &anyhow::Error) -> Option<HealthAnalysisError> {
    health_work_error(error).map(|error| match error {
        HealthWorkError::Cancelled => HealthAnalysisError::Cancelled,
        HealthWorkError::ResourceExhausted => HealthAnalysisError::ResourceExhausted,
    })
}

/// Peak resident set size in KiB from `/proc/self/status` (Linux only).
#[must_use]
pub fn peak_rss_kib() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        status.lines().find_map(|line| {
            line.strip_prefix("VmHWM:")?
                .trim()
                .trim_end_matches("kB")
                .trim()
                .parse()
                .ok()
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn order_ranges(mut ranges: Vec<HealthRange>, order: RangeOrder) -> Vec<HealthRange> {
    match order {
        RangeOrder::Forward => {}
        RangeOrder::Reverse => ranges.reverse(),
        RangeOrder::Seeded(seed) => {
            // xorshift64* keeps the permutation deterministic without a
            // random-number dependency.
            let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            let mut next = move || {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                state.wrapping_mul(0x2545_F491_4F6C_DD1D)
            };
            for index in (1..ranges.len()).rev() {
                let swap = (next() % (index as u64 + 1)) as usize;
                ranges.swap(index, swap);
            }
        }
    }
    ranges
}

enum RangeStep {
    Completed(HealthRangeCheckpointPayload),
    /// The range needs more than its budget. Its records are kept unless
    /// already loading them did.
    Overrun(Option<HealthRangeInput>),
    Cancelled,
    Integrity,
}

/// Analyzes the records that `load` loads.
fn run_range(
    load: impl FnOnce(&mut dyn HealthWorkBudget) -> anyhow::Result<HealthRangeInput>,
    global: &GlobalIndex<'_>,
    limits: &HealthRangeLimits,
    maximum_findings: usize,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<RangeStep, anyhow::Error> {
    let mut budget = RangeBudget {
        inner: HealthAnalysisBudget::new(
            usize::try_from(limits.per_range_work).unwrap_or(usize::MAX),
        ),
        is_cancelled,
    };
    let input = match load(&mut budget) {
        Ok(input) => input,
        Err(error) => {
            return match analysis_error(&error) {
                Some(HealthAnalysisError::Cancelled) => Ok(RangeStep::Cancelled),
                Some(_) => Ok(RangeStep::Overrun(None)),
                None => Err(error),
            };
        }
    };
    let RangeBudget {
        mut inner,
        is_cancelled,
    } = budget;
    let dynamic_site_ids = input
        .dynamic_site_ids
        .iter()
        .map(String::as_str)
        .collect::<HashSet<_>>();
    let analysed = LocalIndex::build(
        global,
        &input.subjects,
        &input.inbound_edges,
        &input.inbound_sites,
        dynamic_site_ids,
        &mut inner,
        is_cancelled,
    )
    .and_then(|local| {
        analyze_subjects(
            global,
            &local,
            &input.subjects,
            maximum_findings,
            &mut inner,
            is_cancelled,
        )
    });
    Ok(match analysed {
        Ok(findings) => RangeStep::Completed(HealthRangeCheckpointPayload {
            findings,
            subjects_analyzed: input.subjects.len() as u64,
            work_used: inner.used() as u64,
        }),
        Err(HealthAnalysisError::Cancelled) => RangeStep::Cancelled,
        // A range that overran its work or finding share is re-split.
        Err(HealthAnalysisError::ResourceExhausted | HealthAnalysisError::FindingLimit) => {
            RangeStep::Overrun(Some(input))
        }
        Err(HealthAnalysisError::Integrity) => RangeStep::Integrity,
    })
}

/// Plan, load, and analyze the unused findings of `identity` in bounded ranges.
///
/// `identity` must be plain (a single `Scan` layer); layered inputs take the
/// whole-snapshot path in `service_health`.
pub fn analyze_unused_ranged(
    store: &Store,
    identity: &HealthInputIdentity,
    options: RangedUnusedOptions<'_>,
    is_cancelled: impl FnMut() -> bool,
) -> Result<RangedUnusedOutcome, RangedHealthError> {
    let maximum_findings = options.maximum_findings;
    let mut findings = Vec::new();
    let mut outcome = analyze_unused_ranged_to(store, identity, options, is_cancelled, |batch| {
        findings.extend(batch);
        Ok(())
    })?;
    findings.sort_by(|left, right| left.id.cmp(&right.id));
    let error = if findings.windows(2).any(|pair| pair[0].id == pair[1].id) {
        Some(HealthAnalysisError::Integrity)
    } else if findings.len() > maximum_findings {
        Some(HealthAnalysisError::FindingLimit)
    } else {
        None
    };
    if let Some(error) = error {
        return Err(RangedHealthError::Analysis(Box::new(RangedHealthFailure {
            error,
            diagnostics: outcome.diagnostics,
        })));
    }
    if outcome.diagnostics.partial {
        mark_partial(&mut findings, &outcome.diagnostics);
    }
    outcome.findings = findings;
    Ok(outcome)
}

/// Consume each completed range before loading the next. The consumer must
/// reject duplicate IDs and apply the final partial status before publishing.
/// `maximum_findings` still bounds every analyzed range; the returned findings
/// are empty because their ownership has transferred to the sink.
pub(crate) fn analyze_unused_ranged_to(
    store: &Store,
    identity: &HealthInputIdentity,
    options: RangedUnusedOptions<'_>,
    mut is_cancelled: impl FnMut() -> bool,
    mut sink: impl FnMut(Vec<HealthFinding>) -> anyhow::Result<()>,
) -> Result<RangedUnusedOutcome, RangedHealthError> {
    let RangedUnusedOptions {
        limits,
        maximum_findings,
        allow_partial,
        order,
        checkpoints,
        mut progress,
    } = options;
    let mut diagnostics = HealthRangeDiagnostics {
        mode: HealthExecutionMode::Ranged,
        plan_digest: None,
        layers: identity.layers.clone(),
        ranges: HealthRangeCounts::default(),
        work: HealthWorkReport {
            range_limit: limits.per_range_work,
            ..HealthWorkReport::default()
        },
        checkpoints: HealthCheckpointReport {
            enabled: checkpoints.is_some(),
            ..HealthCheckpointReport::default()
        },
        partial: false,
        peak_rss_kib: None,
    };
    let fail = |error: HealthAnalysisError, mut diagnostics: HealthRangeDiagnostics| {
        diagnostics.peak_rss_kib = peak_rss_kib();
        RangedHealthError::Analysis(Box::new(RangedHealthFailure { error, diagnostics }))
    };

    // Phase 0: plan from aggregates only.
    let plan = match store.health_range_plan(identity, &limits, &mut || is_cancelled()) {
        Ok(plan) => plan,
        Err(error) => {
            return Err(match analysis_error(&error) {
                Some(error) => fail(error, diagnostics),
                None => RangedHealthError::Store(error),
            });
        }
    };
    diagnostics.plan_digest = Some(plan.plan_digest.clone());
    diagnostics.work.planner = plan.planner_work_used;
    diagnostics.ranges.total = plan.ranges.len() as u32;

    // Phase 1: snapshot-wide context under its own budget.
    let per_range_work = usize::try_from(limits.per_range_work).unwrap_or(usize::MAX);
    let mut global_budget = RangeBudget {
        inner: HealthAnalysisBudget::new(per_range_work),
        is_cancelled: &mut is_cancelled,
    };
    let global_input = match store.load_health_global_context(&plan, &mut global_budget) {
        Ok(input) => input,
        Err(error) => {
            return Err(match analysis_error(&error) {
                Some(error) => fail(error, diagnostics),
                None => RangedHealthError::Store(error),
            });
        }
    };
    let RangeBudget {
        inner: mut global_work,
        ..
    } = global_budget;
    let global_source = GlobalSource::from_health_input(&global_input);
    let global = GlobalIndex::build(&global_source, &mut global_work, &mut is_cancelled)
        .map_err(|error| fail(error, diagnostics.clone()))?;
    diagnostics.work.global_context = global_work.used() as u64;
    let global_context_digest = global_input.digest();

    // Phase 2: ranges, in the requested order, re-splitting overruns.
    let mut queue = order_ranges(plan.ranges.clone(), order)
        .into_iter()
        .map(|range| (range, 0_u8))
        .collect::<VecDeque<_>>();
    let mut reader = HealthRangeReader::new(store, &plan);
    let key_of = |range: &HealthRange| {
        HealthRangeCheckpointKey::new(
            &plan.plan_digest,
            &range.first_subject_id,
            &range.last_subject_id,
            &global_context_digest,
        )
    };
    let has_overrun = |key: &HealthRangeCheckpointKey| {
        checkpoints
            .as_ref()
            .is_some_and(|store| store.has_overrun(key, maximum_findings))
    };
    let mut next_index = plan.ranges.len() as u32;
    let mut stop = None::<HealthAnalysisError>;
    while let Some((range, depth)) = queue.pop_front() {
        if is_cancelled() {
            stop = Some(HealthAnalysisError::Cancelled);
            diagnostics.ranges.interrupted += 1;
            continue;
        }
        if let Some(error) = stop
            && (error == HealthAnalysisError::Cancelled || !allow_partial)
        {
            diagnostics.ranges.interrupted += 1;
            continue;
        }
        let key = key_of(&range);
        if let Some(store) = &checkpoints
            && let Ok(Some(payload)) = store.read(&key)
        {
            reader.skip(&range);
            diagnostics.ranges.completed += 1;
            diagnostics.ranges.reused += 1;
            diagnostics.checkpoints.reused += 1;
            if let Some(progress) = progress.as_deref_mut() {
                progress(HealthRangeProgress {
                    range: &range,
                    completed: diagnostics.ranges.completed,
                    planned: diagnostics.ranges.total,
                    reused: true,
                });
            }
            sink(payload.findings).map_err(RangedHealthError::Store)?;
            continue;
        }
        let is_known_overrun = has_overrun(&key);
        let step = if is_known_overrun {
            RangeStep::Overrun(None)
        } else {
            let upcoming = queue.iter().map(|(range, _)| range).filter(|range| {
                let key = key_of(range);
                let has_result = checkpoints
                    .as_ref()
                    .is_some_and(|store| store.may_have(&key));
                !has_result && !has_overrun(&key)
            });
            run_range(
                |budget| reader.load(&range, upcoming, budget),
                &global,
                &limits,
                maximum_findings,
                &mut is_cancelled,
            )
            .map_err(RangedHealthError::Store)?
        };
        match step {
            RangeStep::Completed(run) => {
                diagnostics.work.ranges_total += run.work_used;
                diagnostics.work.ranges_max = diagnostics.work.ranges_max.max(run.work_used);
                diagnostics.ranges.completed += 1;
                if let Some(store) = &checkpoints {
                    match store.write(&key, &run) {
                        Ok(true) => diagnostics.checkpoints.written += 1,
                        Ok(false) | Err(_) => diagnostics.checkpoints.write_failures += 1,
                    }
                }
                if let Some(progress) = progress.as_deref_mut() {
                    progress(HealthRangeProgress {
                        range: &range,
                        completed: diagnostics.ranges.completed,
                        planned: diagnostics.ranges.total,
                        reused: false,
                    });
                }
                sink(run.findings).map_err(RangedHealthError::Store)?;
            }
            RangeStep::Overrun(input) => {
                let halves = if depth < limits.max_resplit_depth
                    && diagnostics.ranges.total < limits.max_ranges
                {
                    reader
                        .split(&range, input, next_index, depth + 1)
                        .map_err(RangedHealthError::Store)?
                } else {
                    None
                };
                match halves {
                    Some((left, right)) => {
                        // The parent is replaced by its halves: it no longer
                        // counts as a planned range, the halves do.
                        if let Some(store) = &checkpoints
                            && !is_known_overrun
                        {
                            // Only the next request takes longer without it.
                            let _ = store.write_overrun(&key, maximum_findings);
                        }
                        diagnostics.ranges.resplit += 1;
                        diagnostics.ranges.total += 1;
                        next_index += 2;
                        queue.push_front((right, depth + 1));
                        queue.push_front((left, depth + 1));
                    }
                    None => {
                        diagnostics.ranges.failed += 1;
                        stop.get_or_insert(HealthAnalysisError::ResourceExhausted);
                    }
                }
            }
            RangeStep::Cancelled => {
                diagnostics.ranges.interrupted += 1;
                stop = Some(HealthAnalysisError::Cancelled);
            }
            RangeStep::Integrity => {
                return Err(fail(HealthAnalysisError::Integrity, diagnostics));
            }
        }
    }

    let incomplete = diagnostics.ranges.failed + diagnostics.ranges.interrupted;
    if incomplete > 0 {
        let error = stop.unwrap_or(HealthAnalysisError::ResourceExhausted);
        if !allow_partial || error == HealthAnalysisError::Cancelled {
            return Err(fail(error, diagnostics));
        }
        diagnostics.partial = true;
    }
    diagnostics.peak_rss_kib = peak_rss_kib();
    Ok(RangedUnusedOutcome {
        findings: Vec::new(),
        diagnostics,
        scan: global_input.scan,
        coverage: global_input.coverage,
    })
}

/// Demote every finding of a partial view: the individual finding is exact,
/// but the set it belongs to is not, so an `incomplete_coverage` blocker keeps
/// `counts_by_confidence` from being read as complete.
pub fn mark_partial(findings: &mut [HealthFinding], diagnostics: &HealthRangeDiagnostics) {
    let incomplete = diagnostics.ranges.failed + diagnostics.ranges.interrupted;
    let detail = format!(
        "{incomplete} of {} health ranges were not analysed; usage from those ranges is unknown",
        diagnostics.ranges.total
    );
    for finding in findings {
        finding.blockers.push(FindingBlocker {
            kind: BlockerKind::IncompleteCoverage,
            detail: detail.clone(),
        });
        finding.blockers.sort_by(|left, right| {
            left.kind
                .as_str()
                .cmp(right.kind.as_str())
                .then(left.detail.cmp(&right.detail))
        });
        finding.blockers.dedup();
        finding.confidence = Confidence::Indeterminate;
        finding.fingerprint = finding_fingerprint(finding);
    }
}

/// Declaration usage, structural ownership, and manifest observations loaded
/// under the dependency phase's unchanged budget.
pub struct RangedDependencyProjection {
    pub snapshot: GraphSnapshot,
    pub work_used: u64,
}

/// Load the lossless dependency projection of a plain input under one range budget.
///
/// `diagnostics` is the ranged execution state so far (the unused phase that
/// preceded this load); a budget failure reports it unchanged so the failure
/// is attributed to the ranged run, not to a whole-snapshot pass.
pub fn load_dependency_projection(
    store: &Store,
    identity: &HealthInputIdentity,
    limits: &HealthRangeLimits,
    diagnostics: &HealthRangeDiagnostics,
    mut is_cancelled: impl FnMut() -> bool,
) -> Result<RangedDependencyProjection, RangedHealthError> {
    let mut budget = RangeBudget {
        inner: HealthAnalysisBudget::new(
            usize::try_from(limits.per_range_work).unwrap_or(usize::MAX),
        ),
        is_cancelled: &mut is_cancelled,
    };
    match super::dependency_projection::load(store, identity, &mut budget) {
        Ok(snapshot) => Ok(RangedDependencyProjection {
            snapshot,
            work_used: budget.inner.used() as u64,
        }),
        Err(error) => Err(match analysis_error(&error) {
            Some(error) => RangedHealthError::Analysis(Box::new(RangedHealthFailure {
                error,
                diagnostics: diagnostics.clone(),
            })),
            None => RangedHealthError::Store(error),
        }),
    }
}

/// Dependency analysis under one range budget; returns the findings and the
/// steps consumed so the caller can report them.
pub fn analyze_dependencies_ranged(
    snapshot: &GraphSnapshot,
    manifests: &[ManifestIdentity],
    maximum_findings: usize,
    limits: &HealthRangeLimits,
    is_cancelled: impl FnMut() -> bool,
) -> Result<(Vec<HealthFinding>, u64), HealthAnalysisError> {
    let mut budget =
        HealthAnalysisBudget::new(usize::try_from(limits.per_range_work).unwrap_or(usize::MAX));
    let findings = analyze_dependencies_with_budget(
        snapshot,
        manifests,
        maximum_findings,
        &mut budget,
        is_cancelled,
    )?;
    Ok((findings, budget.used() as u64))
}

/// Group the ranges of a plan by split reason, for diagnostics and tests.
#[must_use]
pub fn ranges_by_split_reason(plan: &HealthRangePlan) -> BTreeMap<String, u32> {
    let mut counts = BTreeMap::new();
    for range in &plan.ranges {
        let key = match range.split_reason {
            depgraph_store::RangeSplitReason::BudgetReached => "budget_reached",
            depgraph_store::RangeSplitReason::Tail => "tail",
            depgraph_store::RangeSplitReason::ResplitAfterOverrun { .. } => "resplit",
        };
        *counts.entry(key.to_owned()).or_insert(0) += 1;
    }
    counts
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use depgraph_store::{CountingHealthWorkBudget, HealthInputSelector};
    use serde_json::{Value, json};

    use super::*;
    use crate::{
        health::{analyze_dependencies, analyze_unused_cancellable, dependency_projection},
        property_testing::{Choices, check},
        random_graph::random_graph,
    };

    const MAXIMUM_FINDINGS: usize = 10_000;

    /// A random graph whose nodes, sites, and evidence say what health findings
    /// depend on: languages, manifests, declarations, imports, and crates.
    fn random_health_graph(random: &mut Choices) -> Vec<Value> {
        let mut events = random_graph(random);
        for event in &mut events {
            if let Some(node) = event.get_mut("node") {
                if node["kind"] == "route" {
                    node["kind"] = json!(random.pick(&["route", "module", "package"]));
                }
                let properties = &mut node["properties"];
                for (key, values) in [
                    ("language", ["", "go", "rust", "typescript"]),
                    ("ecosystem", ["", "", "", "cargo"]),
                    ("external_name", ["", "", "name1", "name-2"]),
                    ("target_kind", ["", "", "", "call"]),
                    ("specifier", ["", "", "name1", "name1::call"]),
                    ("manifest_path", ["", "Cargo.toml", "go.mod", "sub/go.mod"]),
                    ("path", ["", "", "go.mod", "sub/go.mod"]),
                    ("content_hash", ["", "", "sha256:1", "sha256:2"]),
                    ("import_path", ["", "", "example.com/a", "example.com/a/b"]),
                    ("module_path", ["", "", "example.com/a", "example.com/c"]),
                    ("name", ["", "", "example.com/a", "example.com/a/b"]),
                ] {
                    let value = *random.pick(&values);
                    if !value.is_empty() {
                        properties[key] = json!(value);
                    }
                }
            } else if let Some(site) = event.get_mut("site") {
                let status = &site["resolution_status"];
                if random.chance(30) && status == "external" {
                    site["kind"] = json!("cargo_dependency");
                } else if random.chance(30) && (status == "resolved" || status == "candidates") {
                    site["kind"] = json!(random.pick(&[
                        "module_requirement",
                        "cargo_dependency",
                        "package_dependency"
                    ]));
                }
                if random.chance(60) {
                    site["specifier"] = json!(random.pick(&[
                        "example.com/a",
                        "example.com/a/b",
                        "name1",
                        "name-2",
                        "name1/sub",
                    ]));
                }
                if random.chance(20) {
                    site["kind"] = json!(random.pick(&["macro_expansion", "proc_macro_expansion"]));
                    site["specifier"] =
                        json!(random.pick(&["name1::info", "::r#name_2::Derive", "name1", "a::b"]));
                }
                if random.chance(20) {
                    site["evidence"][0]["properties"] = json!({"occurrence_kind":"dynamic_import"});
                }
            }
        }
        events
    }

    struct RandomStore {
        directory: tempfile::TempDir,
        store: Store,
        identity: HealthInputIdentity,
        snapshot: GraphSnapshot,
    }

    fn random_store(random: &mut Choices) -> anyhow::Result<RandomStore> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("graph.db");
        let mut store = Store::open(&path)?;
        store.start_scan("scan", directory.path(), false)?;
        store.ingest_events(&random_health_graph(random).iter().collect::<Vec<_>>())?;
        store.finish_scan("scan", "completed", None, true)?;
        drop(store);
        let store = Store::open_read_only(&path)?;
        let snapshot_id = store.current_snapshot_id()?.expect("a completed snapshot");
        Ok(RandomStore {
            identity: store
                .resolve_health_input(HealthInputSelector::CompletedSnapshot(&snapshot_id))?,
            snapshot: store.load_completed_snapshot(&snapshot_id)?,
            directory,
            store,
        })
    }

    fn limits(per_range_work: u64) -> HealthRangeLimits {
        HealthRangeLimits {
            per_range_work,
            max_ranges: 4_096,
            planner_rows: 1_000_000,
            max_resplit_depth: 8,
        }
    }

    /// The records of `snapshot` that belong to `range`.
    fn expected_input(snapshot: &GraphSnapshot, range: &HealthRange) -> HealthRangeInput {
        let subjects = snapshot
            .nodes
            .iter()
            .filter(|node| matches!(node.kind.as_str(), "file" | "symbol" | "type"))
            .filter(|node| (&range.first_subject_id..=&range.last_subject_id).contains(&&node.id))
            .cloned()
            .collect::<Vec<_>>();
        let is_subject = |id: &String| subjects.iter().any(|subject| subject.id == *id);
        let inbound_edges = snapshot
            .edges
            .iter()
            .filter(|edge| is_subject(&edge.target))
            .cloned()
            .collect::<Vec<_>>();
        let inbound_sites = snapshot
            .sites
            .iter()
            .filter(|site| site.target_ids.iter().any(is_subject))
            .cloned()
            .collect::<Vec<_>>();
        let dynamic_site_ids = snapshot
            .evidence
            .iter()
            .filter(|evidence| {
                evidence.owner_type == "site"
                    && evidence.properties["occurrence_kind"] == "dynamic_import"
                    && inbound_sites
                        .iter()
                        .any(|site| site.id == evidence.owner_id)
            })
            .map(|evidence| evidence.owner_id.clone())
            .collect::<std::collections::BTreeSet<_>>();
        let rows =
            subjects.len() + inbound_edges.len() + inbound_sites.len() + dynamic_site_ids.len();
        HealthRangeInput {
            range: range.clone(),
            subjects,
            inbound_edges,
            inbound_sites,
            dynamic_site_ids,
            work_used: rows as u64,
        }
    }

    #[test]
    fn a_range_holds_everything_that_reaches_its_subjects() {
        let (split, overrun) = (Cell::new(0), Cell::new(0));
        check("health-range-input", 40, |random| {
            let RandomStore {
                store,
                identity,
                snapshot,
                directory: _directory,
            } = random_store(random)?;
            let per_range_work = 6 + random.below(150) as u64;
            let plan =
                store.health_range_plan(&identity, &limits(per_range_work), &mut || false)?;
            let mut ranges = plan.ranges.iter().collect::<Vec<_>>();
            random.shuffle(&mut ranges);
            // Reads the ranges together, and each alone.
            for reads_together in [true, false] {
                let reader = HealthRangeReader::new(&store, &plan);
                let mut reader = match random.below(3) {
                    0 => reader,
                    most_kibibytes => reader.with_most_waiting_bytes(most_kibibytes * 1024),
                };
                for (at, &range) in ranges.iter().enumerate() {
                    let upcoming = if reads_together {
                        &ranges[at + 1..]
                    } else {
                        &[]
                    };
                    let expected = expected_input(&snapshot, range);
                    let work = *random.pick(&[per_range_work, per_range_work / 4]);
                    let mut budget = CountingHealthWorkBudget::new(work);
                    let loaded = reader.load(range, upcoming.iter().copied(), &mut budget);
                    if expected.work_used > work {
                        let error = loaded.expect_err("more rows than the budget covers");
                        assert_eq!(
                            health_work_error(&error),
                            Some(HealthWorkError::ResourceExhausted)
                        );
                        overrun.set(overrun.get() + 1);
                        continue;
                    }
                    let loaded = loaded?;
                    assert_eq!(loaded, expected);
                    let halves = reader.split(range, Some(loaded), 9_000, 1)?;
                    assert_eq!(reader.split(range, None, 9_000, 1)?, halves);
                    if let Some((left, right)) = halves {
                        for half in [&left, &right] {
                            let mut budget = CountingHealthWorkBudget::new(work);
                            assert_eq!(
                                reader.load(half, std::iter::empty(), &mut budget)?,
                                expected_input(&snapshot, half)
                            );
                        }
                        split.set(split.get() + 1);
                    }
                }
            }
            Ok(())
        });
        assert!(
            split.get() > 100 && overrun.get() > 10,
            "{split:?} {overrun:?}"
        );
    }

    #[test]
    fn ranges_and_checkpoints_do_not_change_the_findings() {
        let (compared, resplit) = (Cell::new(0), Cell::new(0));
        check("ranged-unused-findings", 40, |random| {
            let RandomStore {
                store,
                identity,
                snapshot,
                directory,
            } = random_store(random)?;
            let expected =
                analyze_unused_cancellable(&snapshot, MAXIMUM_FINDINGS, usize::MAX, || false)?;
            let limits = limits(400 + random.below(400) as u64);
            // A range with more findings overruns too.
            let maximum_findings = 1 + random.below(12);
            let run = |checkpoints| {
                let mut findings = Vec::new();
                let options = RangedUnusedOptions {
                    limits,
                    maximum_findings,
                    allow_partial: false,
                    order: RangeOrder::Forward,
                    checkpoints,
                    progress: None,
                };
                let outcome = analyze_unused_ranged_to(
                    &store,
                    &identity,
                    options,
                    || false,
                    |batch| {
                        findings.extend(batch);
                        Ok(())
                    },
                )?;
                findings.sort_by(|left, right| left.id.cmp(&right.id));
                Ok::<_, RangedHealthError>((findings, outcome.diagnostics))
            };
            let checkpoints = || {
                HealthRangeCheckpointStore::open(&directory.path().join("graph.db"), 1 << 20)
                    .map(Some)
            };
            let outcomes = [run(None), run(checkpoints()?), run(checkpoints()?)];
            let [Ok(plain), Ok(first), Ok(second)] = outcomes else {
                // The budget is too small for some subject or the whole context.
                assert!(outcomes.iter().all(Result::is_err));
                return Ok(());
            };
            for (findings, _) in [&plain, &first, &second] {
                assert_eq!(*findings, expected);
            }
            let [plain, first, second] = [plain, first, second].map(|(_, diagnostics)| diagnostics);
            assert_eq!(plain.work, first.work);
            let ranges = plain.ranges;
            assert_eq!(first.ranges, ranges);
            assert_eq!(
                second.ranges,
                HealthRangeCounts {
                    reused: ranges.completed,
                    ..ranges
                }
            );
            compared.set(compared.get() + usize::from(!expected.is_empty()));
            resplit.set(resplit.get() + ranges.resplit);
            Ok(())
        });
        assert!(
            compared.get() > 10 && resplit.get() > 10,
            "{compared:?} {resplit:?}"
        );
    }

    #[test]
    fn a_dependency_projection_gives_the_findings_of_the_whole_graph() {
        let compared = Cell::new(0);
        check("dependency-projection", 60, |random| {
            let RandomStore {
                store,
                identity,
                snapshot,
                directory: _directory,
            } = random_store(random)?;
            let manifests = ["Cargo.toml", "go.mod", "sub/go.mod"].map(|path| ManifestIdentity {
                path: path.to_owned(),
                digest: "sha256:1".to_owned(),
                declared: ["example.com/a".to_owned(), "name1".to_owned()].into(),
                drifted: false,
            });
            let expected = analyze_dependencies(&snapshot, &manifests);
            let projected = dependency_projection::load(
                &store,
                &identity,
                &mut CountingHealthWorkBudget::new(1_000_000),
            )?;
            assert_eq!(analyze_dependencies(&projected, &manifests), expected);
            compared.set(compared.get() + usize::from(!expected.is_empty()));
            Ok(())
        });
        assert!(compared.get() > 20, "{compared:?}");
    }
}
