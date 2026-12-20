# Schemas

This directory contains versioned, machine-readable contracts shipped with depgraph.
Consumers should select a schema by its declared contract version and fail closed on
unknown versions or properties.

`depgraph-analysis-plan-v1.schema.json` is the closed static discovery contract
for portable analysis plans. It describes executable and context units,
repository-relative input scopes, dependency witnesses and cycles, and the
fingerprints used for conservative invalidation. The core planner remains the
semantic authority for cross-field identity, path, and graph checks; workers
must verify effective inputs before reusing a semantic checkpoint.

`depgraph-analysis-split-plan-v1.schema.json` is the closed pre-split planning
contract built on top of a discovery plan. It describes, before any worker
starts, every execution unit's ownership scope (files whose results it may
emit), loader scope (files its compiler or loader actually reads, with
`input_split` distinguishing a bounded loader from an output-only batch),
reference-only inputs and their depth, per-stage work estimate, individual
budget, split reasons, prerequisites, the parallelism decision (waves), the
budget and adapter boundaries the plan was derived from, the ordered
refinement history, and the re-split result (`AnalysisResplitPlan`) that maps
saved execution-unit results to `retained`, `superseded`, or `replacement`.
The request-level projection a worker receives is the `split` object of a
`depgraph-analysis-unit-v2` request (`$defs/splitBinding`). The core planner in
`crates/depgraph-core/src/analysis_split.rs` is the semantic authority; the
public fixture under `fixtures/analysis-split-plan-v1` and
`crates/depgraph-core/tests/it/analysis_split_contract.rs` are its evidence. See
`docs/40_arch_design/adr-presplit-analysis-planning.md`. The shipped Go worker
advertises `analysis-loader-scope-v1` and `analysis-go-package-loader-v1`;
the request `split` object is the closed `$defs/splitBinding` and the worker
echoes loader-scope and program-scope profile properties documented in
`workers/go/README.md` and `docs/40_arch_design/analysis-unit-go-validation.md`.
Absence of `go_call_graph_program_scope` means whole-program.

`agent-dogfood-report-v1.schema.json` is the closed JSON Schema 2020-12
contract for the packaged MCP real-Agent comparison. It binds the public
release and compiler-pack digests, fixed repository commits and snapshots,
host controls, all six raw samples, medians, typed failures, read-only safety,
packaged reconnect evidence, and every pass/fail gate. The deterministic runner
and corpus live under `scripts/agent-dogfood.mjs` and
`fixtures/agent-dogfood-v1`; ordinary CI verifies the checked-in evidence,
while a live six-Agent rerun is an explicit release/dogfood gate.
The fixture's closed `safety.schema.json` preserves each sample's before/after
source, Store, journal, daemon-state, and process fingerprints plus a
trace-derived project-execution observation; report verification recomputes
the safety verdicts from that digest-bound raw artifact.

`depgraph-mcp-tools-v1.schema.json` is the checked-in JSON Schema 2020-12 catalog
for the closed Agent-facing contracts implemented by `depgraph-agent-contract`. It covers
the common request and versioned envelopes, snapshot selector, bounded page/cursor,
typed errors, summarized graph DTOs, closed bounded-query row/runtime-validation
DTOs, portable `OperationAccepted`, and the Q-002 Option A additive Tasks result.
The query/runtime DTOs omit arbitrary node/path/evidence properties and raw trace
repository/session/environment input. The Tasks branch reuses the operation identity
(`taskId == operation_id`); it does not replace the three baseline recovery tool
names. Repository paths use the portable repository-relative primitive and reject
absolute, traversing, backslash, Windows drive/UNC/ADS, and reserved-device forms.
Arbitrary metadata/properties, raw evidence detail, and absolute root/store paths
are not fields in these DTOs.

The source of truth is `crates/depgraph-agent-contract`; regenerate the catalog with
`cargo run -p depgraph-agent-contract --bin generate-schema --
schemas/depgraph-mcp-tools-v1.schema.json`. The output is canonical JSON with no
trailing newline. Integration tests require byte-for-byte equality with the
checked-in catalog, its SHA-256 fixture, and the canonical contract-sample golden;
they also recursively require `additionalProperties: false` on every generated
object schema. These artifacts are the schema and golden evidence for the versioned
contract, including the Issue #304 query/runtime additions; they are not an MCP
transport/server implementation.

The catalog is a structural preflight contract, not the complete semantic validator.
Consumers **MUST** deserialize with `depgraph-agent-contract` (or enforce equivalent
semantic checks) after schema validation. JSON Schema 2020-12 cannot express the
cross-value arithmetic used by this contract: `returned_items == items.len()`,
`total_items >= returned_items`, query path depth/topology, runtime match status and
summary/page conservation, source-span ordering, task timestamp/expiry
ordering, or UTF-8 byte limits. The Rust constructors and `Deserialize`
implementations are authoritative for those invariants and fail closed. The schema
does encode representable bounds, closed fields, fixed recovery names, snapshot
availability, portable path syntax (including at most 256 components and 255
Unicode scalar values per component), and scalar ranges. Schema-only acceptance
must therefore never authorize repository or store access.

`depgraph-compiler-pack-v1.schema.json` describes the separately distributed,
target-specific `compiler-precise-rust-v1` compatibility unit. The manifest
fixes the exact nightly channel, Rust/Cargo release, rustc commit, host/target,
official component archives and extracted trees, compiler wrapper and protocol,
SPDX SBOM, license inventory, source provenance, and the complete regular-file
and directory closure. The core additionally verifies the externally supplied
release checksum, canonical ordering and digests, executable identities, and
all legal/provenance cross-references before and after supervised project code.
Missing, additional, modified, symlinked, non-regular, or host-incompatible
entries fail closed without a rustup, PATH, system, or project-toolchain
fallback.

`depgraph-rust-cargo-unit-graph-v1.schema.json` describes the bounded,
checkout-independent DTO produced from the pinned Cargo unit graph v1 stage.
The core additionally enforces root reachability, index conservation,
canonical ordering and digest recomputation, package/source confinement, and
the absence of duplicate canonical units, roots, or dependencies. Host
temporary paths and Cargo's raw numeric unit indices do not cross this
boundary. Workspace sources use `repo://...`; registry and Git sources are
first copied into the bounded run-owned Cargo home and use
`cargo-home://...`. Paths outside those two staged roots fail closed.

`depgraph-rust-compiler-precise-v1.schema.json` describes the attested
wrapper's bounded start/terminal records and the pinned compiler query child's
typed MIR plus monomorphized instance/call-graph unit DTO.
`depgraph-rust-compiler-invocation-ledger-v1.schema.json` describes the
parent-validated, checkout-independent invocation conservation ledger.
`depgraph-rust-compiler-precise-mir-ledger-v1.schema.json` describes the
validated typed MIR ledger. The parent
requires exactly one successful pair per admitted non-`run-custom-build` Cargo
unit, recomputes source/profile/argv/compiler identities, rejects extra,
missing, duplicate, partial, nested, response-file, and path-escaping
invocations, and never persists raw stdout, stderr, environment values, or
temporary absolute paths. MIR validation additionally recomputes canonical
body/type/place/constant/span/instance/call identities, enforces source
confinement, profile ownership, endpoint closure, exact/candidate/unknown
evidence rules, and count/byte/depth bounds, and rejects raw compiler IDs,
fabricated generated spans, debug/address text, dangling references, and
unknown fields. This stage remains audit-only and does not promote call edges
or modify completed snapshots.

`depgraph-protocol-v1.schema.json` contains both the repository-complete
protocol `1.0` events and the opt-in `worker-delta-v1` event family. Delta mode
is selected only after exact capability negotiation; legacy workers continue
to emit the unchanged full-snapshot stream. The delta schema binds every
mutation to an exact base snapshot and graph digest, and the Rust validator
additionally enforces canonical event ordering, stable IDs, referential
integrity, declared ownership-scope confinement, contiguous evidence ordinals,
per-record coverage conservation, aggregate/profile/file/final-graph coverage
consistency, and complete termination.

`depgraph-policy-v1.schema.json` describes the `.depgraph.toml` architecture policy
contract after conversion to JSON. The Rust validator and the JSON Schema share the
golden fixture in `crates/depgraph-core/tests/fixtures/policy-v1.golden.json`.
Suppressions must be bounded by source, target, profile, or a non-vacuous condition;
statically always-true condition-only suppressions are rejected by both validators.

`depgraph-runtime-trace-v1.schema.json` describes the collector-independent
runtime trace import contract. The contract stores environment, header, and
secret names plus redaction counts, never their values. Repository paths are
portable relative paths; absolute/root-escaping paths, unknown fields,
unsupported versions, and unbounded documents fail closed before matching or
store access. Output that declares
`session.collector_contract_version=runtime-collector-v1` additionally rejects
raw URL graph locators and HTTP targets containing anything other than a
bounded redacted authority. An optional event `http` record retains only a
canonical method/route template and bounded OpenAPI, Protobuf, or GraphQL
contract coordinate; raw URL, query, header, body, and credential fields remain
outside the contract.

`depgraph-runtime-collector-v1.schema.json` describes the production collector
SDK behavior that precedes trace import. It fixes non-throwing lifecycle,
bounded drop-newest buffering, immutable-prefix flush and retry, deterministic
sequence/clock behavior, file/stdout/OTLP transport identity, pre-buffer
redaction, and size/rate ceilings. The descriptor contains name-only policy and
never contains a sink endpoint, credential, header value, or environment value.
The canonical payload remains `depgraph-runtime-trace-v1`; vendor spans are not
a core input contract.

`depgraph-ffi-link-observation-v1.schema.json` describes sanitized native
link/export evidence produced only after an explicitly consented build
supervisor run completes. It binds every entry to a static declaration site,
language profile, target triple, architecture, link mode, ABI, requested
library/export symbol, toolchain/link-input identity, and native artifact
digest. Raw linker output, native bytes, paths, environment values, and
credentials are outside the contract. The Rust validator additionally requires
canonical entry order and one entry per declaration site.

`depgraph-default-profile-selection-v1.schema.json` describes the closed,
canonical default-profile planning input and selected/omitted/policy-excluded
ledger. The Rust validator additionally verifies canonical profile, candidate,
input, exclusion, and plan identities; one-axis alternative relationships;
baseline references; sorted unique evidence; and exact ledger/count
conservation. The shared golden and invalid mutation corpus live in
`crates/depgraph-core/tests/fixtures`.

`depgraph-profiles-file-v1.schema.json` describes an explicit all-or-error
profile set. Every entry fully declares canonical Rust, Go, or Web axes; the
file contains at most 32 unique profiles and rejects unknown fields. The Rust
reader additionally confines the file to the repository, rejects symlinks,
special files, invalid UTF-8, secret-shaped content, and documents above
64 KiB, then binds selection identity to canonical content rather than the
checkout path.

## CLI の JSON 出力

| スキーマ | 対象と形式 |
| --- | --- |
| [depgraph-cli-scan-v1.schema.json](depgraph-cli-scan-v1.schema.json) | `scan --json` は `ScanOutcome` を直接出力します。`scan_id`、`status`、`exit_code`、`coverage`、`diagnostics`、`cache_events` が必須です。 |
| [depgraph-cli-impact-v1.schema.json](depgraph-cli-impact-v1.schema.json) | `impact <selector> --json` の `data` は `root` を含み、`--changed <ref>` を併用すると `changed_set` も含みます。セレクターを省いた `impact --changed <ref> --json` では `data.mode` が `changed_set` になり、`unmapped` と各影響ノードの `changed_paths` を返します。 |
| [depgraph-cli-why-v1.schema.json](depgraph-cli-why-v1.schema.json) | `why <from> <to> --json` の `data` は始点と終点のノード、経路の有無を表す `path_found`、依存経路の `steps` を返します。 |

`impact` と `why` の最上位には `schema_version`（`"1.0"`）、`command`、`scan_id`、`data` があり、
部分解析のメタデータがある場合は `partial` も含みます。
ノードや証拠の `properties` には任意のキーと JSON 値を格納できます。
