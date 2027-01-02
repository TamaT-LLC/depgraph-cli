# ADR: Analysis units, source batches, and resumable execution

- Status: Implemented
- Date: 2026-09-06
- Related issues: #459, #462, #463, #464, #465, #466, #467, #482

The acceptance matrix in
[resumable-analysis-validation.md](resumable-analysis-validation.md) records
the passing pinned local gate, public integration fixture, and separate
benchmark measurements. CI verification is required before merge. Public
fixture evidence is necessary and not sufficient for parent #464: the
original trial target must complete a fresh scan, ordinary health, and
same-input resume before that epic closes.

## Decision

Scans discover the repository structure first and save validated work as it finishes.
Go modules and Web projects keep their compiler context while source batches bound each worker's output.
The repository root stays fixed throughout discovery, analysis, and queries.

`depgraph scan <root> --plan --json` exposes the static plan without launching workers or opening a Store.
Nested Web workspace declarations use their declaring directory as the glob and configuration base.
The nearest workspace governs membership and package-name lookup; excluded packages have independent name scopes.
Workspace membership remains in the plan graph without making every sibling's source an input to every other project.

## Worker contract

Workers advertise `analysis-source-batch-v1` to accept `depgraph-analysis-unit-v2` requests.
Requests bind a logical unit, stage, chunk ID/index/count, context fingerprint, and three path sets:

| Field | Meaning |
| --- | --- |
| `context_paths` | All source files owned by the logical module or project; a Web request adds the static configs that can declare virtual routes |
| `source_paths` | Source files whose records this request may emit |
| `auxiliary_paths` | Metadata or assembly records emitted by this request only |
| `split` (optional) | Loader target and execution-unit identity from the [pre-split plan](adr-presplit-analysis-planning.md); sent only to workers advertising `analysis-loader-scope-v1` |

The scheduler derives every batch from the pre-split plan before any worker starts and emits syntax work before semantic work.
Go workers also advertising `analysis-unit-typed-v1` receive a separate `typed` stage between them.
A later stage waits for the output of the last chunk of the stage before it in its own unit; other units can proceed concurrently.
The Go semantic stage waits longer, until every typed chunk of its unit has been saved and ingested.
When the next result in schedule order has at least 50,000 events, its nodes, sites, edges and diagnostics enter Store while the worker still writes them, in a transaction that stays open until the result is complete, validated and accepted. A result that fails, or that differs from what arrived, rolls them back and is ingested as a whole. Web results and attempts that may copy the current snapshot are always ingested as a whole.
Web stages use source batches; TypeScript retains the project context while AST transfer and dependency extraction select the current batch.
Side-effect imports retain direct file-target AST witnesses without recursively
collecting unused declarations. A later named reference upgrades a witness to
the declaration closure. Ambient/global declaration candidates remain selected,
and the native compiler still checks every context source, including syntax and
type errors in sources outside the transferred declaration batch.
Go syntax parses selected files. Typed and semantic requests that carry a
`split` binding with `loader.kind=package` use the hybrid loader: only the
named package roots are parsed and type-checked with bodies, and in-repo
dependencies are referenced from export data. Requests without that binding
(a worker that did not advertise `analysis-loader-scope-v1`, or a unit the
planner promoted to the module loader) still load one complete module
context. Each load keeps one `token.FileSet` and one `go/types` universe;
type objects never cross loads. Cross-unit references use the existing
string node identities (module-relative directory, package path, `ForTest`).
[Go validation](analysis-unit-go-validation.md) records both paths.

The typed stage saves declarations, type references, and relations that do not require SSA.
Its completed stream uses `syntax-complete` and the explicit `go_typed_stage_complete="true"` profile property; it never claims `semantic-complete` by itself.
The final semantic stage performs SSA and establishes full semantic coverage only when all required stages and contexts join.
If SSA stops, the completed typed graph remains available in the partial attempt and can be reused after restart.
Go compiler objects cannot be restored from graph records, so SSA reconstructs its type universe on restart even when the typed graph checkpoint is reused.
No checkpoint is available inside an unfinished `packages.Load` or SSA builder call.
Once the SSA packages exist, the worker drops its own `Syntax` and `TypesInfo`
references before it builds their functions, and reports `go_ssa_mapping`
progress every 64 pending call sites so a large package can extend the
inactivity deadline during mapping. Package-bounded semantic checkpoints
also fold the worker-reported `go_reference_fingerprint` into
`UnitCheckpointKey.reference_digest` without rewriting the static
`input_digest`, so typed/semantic invalidation tracks the in-repo import
closure the typed stage actually loaded. Keys without that field serialize
exactly as they did before this change; existing module-loader checkpoints
stay valid. The first scan after the snapshot source moved from the observed
NeedDeps load to the module-wide metadata listing invalidates typed and
semantic checkpoints once (syntax checkpoints are kept).

Auxiliary output belongs to one syntax chunk.
Cross-unit dependency targets are allowed, but source evidence and file coverage must belong to the request.
Each child gets a private repository inventory, which the supervisor checks for modification before accepting output.
Chunk IDs are execution metadata; canonical graph identities and logical profiles remain independent of chunk size, completion order, and reuse.
Web files retain their configured base-profile identity across projects and stages, so an ordinary `path:` query selects one file.
Shared file and semantic-definition records carry the sorted union of their verified logical `profile_ids`; `profile_id` is the first member for legacy consumers.
The join requires all other fields, including source hashes, package ownership, definition identity, and source locations, to agree.
A conflicting payload aborts that unit's ingestion instead of silently replacing an earlier result.

A Go worker advertising only `analysis-unit-v1` retains the module/stage v1 request.
Rust and workers without unit support retain repository requests.
The checkpoint of the Rust request binds the paths of all files, and the content of all but the sources of other languages, which the Rust worker does not open.
Discovery or input-proof failure also preserves this fallback and its existing diagnostics.

## Resources and progress

Progressing scans have no default aggregate deadline.
CLI, durable MCP operations, and daemon scans use the same executor.
A caller may configure an explicit total budget in `.depgraph.toml`:

```toml
[scan]
worker_timeout_seconds = 300
max_worker_memory_bytes = 6442450944
max_concurrent_units = 2
max_unit_source_files = 2048
# Pre-split byte budgets (see adr-presplit-analysis-planning.md).
max_unit_source_bytes = 8388608
max_context_source_bytes = 67108864
# Omission means no aggregate deadline.
# total_budget_seconds = 7200
```

The worker timeout measures inactivity during normal scans.
New completed phases and increasing work counters extend it; duplicate messages and phase starts do not.
It also starts anew when core holds up the worker because its output arrives faster than it is checked.
A compiler API that cannot report intermediate progress remains subject to this budget.
Standalone worker and delta requests retain their existing timeout contract.

The supervisor samples each process tree's memory every 250 ms and terminates it on excess or accounting failure.
Linux and macOS account for process-group resident memory; Windows uses [Job Object peak committed memory](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_extended_limit_information), which Windows continuously tracks.
Sampling allows a brief overshoot between observations.
Protocol, line, and retained-stderr byte limits remain per worker.

At most `max_concurrent_units` workers run at a time.
Results enter the Store in plan order, regardless of completion order.
While a slow unit holds back the results behind it, later units whose stage may start are prepared and run, in plan order.
Units that are already prepared also start while the Store takes a result.
They stop starting once the finished results that wait for the Store hold 256 MiB; then only the `max_concurrent_units` units next in plan order may start.
No unit past those is prepared while 128 units are prepared, running, or waiting for the Store.
The Web units of one scan share a private directory, which core creates outside the scan root and removes with the scan.
In it they keep the lexical facts of each source file, keyed by path and text, and the type diagnostics of a compiler context, keyed by every file and option that the compiler receives.
A unit reads an entry only where it would compute the same value, and computes it when the entry is missing or unreadable.
A killed scan leaves its directory beside the Store; a later scan with Web units removes such directories after 24 hours.
A Web worker may run several units of one stage of a scan, one at a time.
It never goes on to another stage, because the configured worker may be a script that acts on the stage it finds on its command line before it starts the real one.
Core sets `DEPGRAPH_ANALYSIS_UNIT_REQUESTS=stdin` for the first while other Web units of the stage wait; a worker that knows the variable ends the output of each unit with the line `{"analysis_unit_finished":true}` on stdout and stderr, and reads the next request from stdin.
It keeps its TypeScript compiler open, which reuses the unchanged files of the next compiler context, and the checked program when the context is the same.
What it derives from the syntax tree of a file alone, it derives once for as long as the compiler keeps that tree.
A unit extracts and validates the definitions of its whole compiler context, and builds graph records only for the ones in its files, the ones that its dependency sites name, the generic instances, and the owners of all these.
A unit with a framework route or configuration still builds all of them, because the framework collectors look definitions up across the context.
A worker that does not know the variable exits after its unit, and core starts another one.
Timeouts, output limits, and the memory limit apply to each unit as they do in a worker of its own; on Windows the measured peak covers all units of the worker.
A unit that fails in a worker that already finished another one runs again in a new worker, except after a cancellation, a security policy violation, or an exceeded output limit.
Core checks the output and the inventory after each of the two runs, before it decides whether the unit runs again.
Sending the next request counts as a part of the unit, so its time limit and a cancellation end that as well.
A waiting worker takes the place of a running one: both together are at most `max_concurrent_units`.
Core ends the longest-waiting workers of a stage when more of them wait than units of that stage, and ends a worker instead of giving it a unit while it holds a quarter of `max_worker_memory_bytes`.
In the progress, a finished unit stays `running`, and a reused one `queued`, until the Store takes its result.
Cancellation stops admission and reaps active process trees.
The Store still takes the results that already finished, at most about 256 MiB, before the scan ends as cancelled.
The total-budget guard also cancels during synchronous discovery.
Its supported range is 1 through 30,931,200 seconds, leaving seven days of terminal retention within the operation journal's existing maximum retention window.

Progress includes unit ID, adapter, stage, status, duration, protocol-event count, reuse, and failure reason.
An observer belongs to one scan future.
MCP projects completed work into operation progress; discovery may replace the initial 0/1 estimate once.
Daemon status exposes active analysis and retains final analysis with the attempt.

## Checkpoints and input changes

Validated streams are disposable sidecars beside the Store:

    .depgraph/analysis-checkpoints-v1/<store-name-digest>/<unit-key-digest>.json

Keys bind the request, inputs, worker artifact and arguments, runtime/toolchain, configuration, profiles, and checkout root.
V2 keys include the logical dependency closure and auxiliary inputs, including assembly and embedded assets.
Unrelated units can retain syntax and eligible typed/semantic checkpoints across scans.
An incomplete Web semantic stream is eligible only when every incompleteness reason derives from the key's inputs; its replay keeps the incomplete coverage and never counts as semantic-complete (see [Analysis checkpoints](../reference/analysis-checkpoints.md)).
Unknown dependencies conservatively include the adapter's input set.
A Web key leaves `pnpm-lock.yaml` bytes and installed packages out of its input digest and binds them in separate key fields, found by a two-phase lookup: the witness-neutral key selects the read sets stored runs recorded, and the current state of those reads completes the key.
A Web semantic key replaces the `pnpm-lock.yaml` bytes with the projection of the lockfile facts the run read, as reported by a worker with the `analysis-lockfile-witness-v1` capability; other lockfiles stay in the input digest.
The worker is the only lockfile parser: when the lockfile bytes are new, the unit's syntax run of the same scan answers the projection of the stored read set, and a missing or invalid answer re-runs the semantic unit.
A Web key binds the current state of the `node_modules` paths its stored run looked up, absent candidates included, and of the paths it looked up under a `node_modules` link's target elsewhere in the root; without a usable list it binds every installed declaration in the root. A result whose read files no longer hold the bytes the worker read is not stored.
Core asks for the read witness only when the cache is on, by sending the protocol line and output limits (`witness_line_bytes`, `witness_stream_bytes`) in the unit request; the worker drops witness parts that would not fit, and a staged checkpoint stores the stream without the witness.
The read sets are lookup hints only: a key that uses them still requires the checkpoint file of that exact key, and the events of every replay are validated before Store takes them.
`DEPGRAPH_VERIFY_CHECKPOINTS=1` runs units whose checkpoints would be reused and compares the results, without changing the scan result.
A per-unit key record (`unit-key-*.json`) keeps the parts of the last committed key so that a re-run can name the parts that changed; it never decides reuse.
A scan whose units all return what they returned in the scan of the current snapshot completes with that snapshot instead of storing the graph again.
`completed-scan` holds the digests to compare. The attempt checks the digest of every checkpoint, but parses and validates only those that differ from the ones the snapshot came of or whose events Store takes after all, and keeps its own unit ledger, and Store checks the snapshot's seal, root, revision, plan and units.
A result that differs, a policy, a strict failure or an input that changes during the scan gives the attempt rows of its own. A cancelled attempt gets none of the results that it still holds back.
An attempt that needs rows of its own copies those of the current snapshot when the configuration, workers and depgraph version are the same. The copy is one transaction on a second connection, made and committed while the units run. What differs is replaced in one transaction after the last unit.
Between the two, the attempt compares each result with the stored one of the scan before, removes the copied nodes, sites and edges whose events differ, and ingests from every result only the events with those IDs and the events that are no nodes, sites or edges. The Store checks the seal of the copied snapshot as well, in the state in which it was copied; a later check of it proves nothing about the copy.
Whether a record is written again depends only on its ID and events, so the copied rows equal those of a full ingestion. When a unit fails, or an earlier result is gone, the attempt removes the copy and ingests every result. A result that the Store rejects at the end loses the checkpoint that was stored in the meantime.
Go typed and semantic reuse also require a scoped dependency witness for repository-local replacements, workspace members, or external modules in the module cache. Files in `vendor` prove nothing, because the worker loads with `-mod=readonly` and leaves them out.
A checksum entry alone does not certify the bytes in an external module cache. For a unit that needs external modules, Core hashes every module that the checksum files of the unit's closure list, as `go mod verify` does, and binds the result to the typed and semantic keys. A requirement counts as proved only when the module cache holds what its checksum entries say.
A required module that is missing, changed, or only partly downloaded disables typed/semantic reuse, and so does reading more than 400,000 files or 4 GiB in one scan. So does a `go.work` at the repository root, because Go also loads modules without a checksum in a workspace. A listed module that nothing requires only changes the key, unless its files cannot be read. Syntax checkpoints never depend on the module cache.
A typed or semantic result is neither stored nor reused when its modules in the module cache changed since the plan.

Writes use a temporary file and atomic rename.
The temporary stream remains invisible to checkpoint readers until Store ingestion accepts the complete unit; rejected units discard their staged file.
Reads check envelope, checksum, limits, expected key, and the complete protocol again.
Corrupt, mismatched, or truncated entries become cache misses; unfinished streams are never reused.
`--no-cache` disables checkpoint reads and writes.

Daemon changes against an analysis-unit snapshot use this same scheduler and valid checkpoints.
For a single Web file whose dependency-relevant tokens and their positions are unchanged,
the daemon may instead commit a validated content-hash-only overlay.
That overlay inherits the parent's immutable analysis ledger and coverage; returned unit
rows retain their original execution scan IDs and input fingerprints.
It creates no new execution evidence or checkpoint inputs.
Missing or unfinished ledger rows and unsupported changes retain the scheduler path.
Legacy graph deltas cannot carry the immutable unit ledger and are rejected by Store before staging or publication.
The check follows sparse semantic-noop overlays to their effective parent snapshot; legacy repository snapshots retain their existing delta path.
Entry count and total size are bounded, with older entries pruned.

A shared content witness is checked before reuse, before saving new results, and before publication.
Changed input or plans prevent publication of a mixed completed snapshot.
The Store writer lock and operation lease retain scan ownership and publication authority.
Removing sidecars does not affect published snapshots.

## Partial results and compatibility

`current` still selects the latest completed snapshot.
A terminal partial result is selected explicitly with `attempt:<scan_id>`.
Its metadata identifies the attempt, input/plan identity, coverage, and incomplete work.
Active staging results are not immutable selections, and partial attempts cannot be named as completed snapshots.
Incomplete analysis blocks confirmed unused findings.

Graph exports selected with `attempt:<scan_id>` carry the same bounded partial
metadata in every format: JSON uses a `partial` object, DOT and Mermaid use a
leading comment, and GraphML uses graph-level `depgraph.partial` data. The
metadata contains the attempt status, the aggregate analysis coverage, and
ledger counts; it does not copy the unbounded per-unit ledger or store paths.
Completed export bytes and the completed-only Agent graph response contract
remain unchanged.

Store schema 19 adds analysis metadata and a unit/stage/chunk ledger.
Completed snapshot integrity covers these records.
Schema 18 snapshots retain their prior integrity contract; migration does not invent historical unit coverage.
Unknown future schemas fail closed.

Journal schema 6 preserves finite deadlines when migrating schema 5.
New scans without an explicit budget use a reserved internal deadline sentinel.
The public operation v2 projection returns null deadline and null active retention instead of that sentinel.
Terminal retention starts when the operation settles.
MCP Tasks have null TTL during these scans and finite TTL afterward.
Other operation kinds keep finite deadlines and cannot use the scan sentinel.

Worker v1 requests and existing finite operation responses remain readable.
New Store/journal versions and checkpoint identities are validated before use.
Older readers must reject newer storage versions and must not interpret missing coverage as complete.

## Rejected alternatives

Increasing one repository timeout would still discard completed work.
Treating directories as independent repositories would break workspace imports and local replacements.
Splitting Go SSA into independent package universes and then claiming
whole-program RTA/VTA over them would change call-graph meaning. Package
units therefore run CHA only, declare
`go_call_graph_program_scope=package-with-declaration-deps`, and treat a
missing program-scope property as whole-program so historical streams stay
byte-identical. Mixing `go/types` objects across loads was also rejected.
Running package managers or project hooks during discovery would cross the static-analysis boundary.
