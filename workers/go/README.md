# depgraph Go worker

`depgraph-go-worker` performs a safe, static inventory and semantic scan of Go
workspaces. It first asks the installed Go toolchain for typed syntax through
`go/packages`, then uses the standard-library parser as the authoritative source
inventory and fallback. When a confined typed load succeeds, `go/types` and
serial SSA facts are emitted as protocol semantic nodes, dependency sites, and
edges. It never runs `go generate`, cgo, project binaries, tests, or source-level
hooks.

The metadata query is deliberately constrained: external package drivers are
disabled, `GOPROXY=off`, `GOTOOLCHAIN=local`, `GOENV=off`,
`GOFLAGS=-mod=readonly`, and `CGO_ENABLED=0` are enforced. The Go command,
HOME/config/cache directories, and a sanitized `go.work` mirror are isolated
from the repository. The isolated user configuration is seeded with Go's
telemetry mode file set to `off`; `GOTELEMETRY` itself is report-only and is not
treated as a control. Repository symlinks are rejected before typed loading,
and official `x/mod` parsing verifies every module/workspace member and local
replacement before the first load. This also prevents `go.work.sum` from being
written into the repository. Missing offline cache entries or toolchain failures
produce module-scoped diagnostics while preserving the parser-derived graph.

In the whole-module loader, `NeedDeps` remains enabled so the main `go list`
query uses `-export=false` and does not build missing export data. Consequently the typed
pass may parse/type-check transitive dependency source already present in the
offline cache; only packages backed by confined module source are retained, and
a 30-second context deadline is applied per module. The Go type checker is not
context-aware while checking a file set, so completion of the current unit may
extend beyond that deadline.

```sh
go run ./cmd/depgraph-go-worker \
  --root /path/to/repository \
  --scan-id example-scan > events.ndjson
```

Protocol v1.0 NDJSON is written only to stdout; worker logs are written to
stderr. Build a release binary with:

```sh
go build -trimpath -o bin/depgraph-go-worker ./cmd/depgraph-go-worker
```

## Resumable source batches

The worker advertises `analysis-source-batch-v1` and
`analysis-unit-typed-v1`, and accepts the `depgraph-analysis-unit-v2` request
through `--analysis-unit`. The repository root and full inventory stay fixed
for every request. `context_paths` describes the complete source set owned by
the logical module or project for Store partitioning; the full repository
inventory supplies dependency closure to the compiler separately.
`source_paths` is the exact source scope whose files, definitions, sites, and
coverage the request may emit. Syntax requests may divide that scope into
sorted `chunk_id` batches.
`auxiliary_paths` assigns each module manifest, workspace file, and assembly
source to one syntax batch so metadata is not counted repeatedly. The worker
echoes `chunk_id`, its index/count, and the context fingerprint in profile
properties.

Semantic requests retain the complete owned module source scope and use the
closure only for type resolution and context-only declarations. Semantic sites
and edges remain restricted to owned source evidence. Structural package,
build-unit, file, and contains identities are independent of syntax chunk
identity, allowing the core to join batches without duplicate targets.

Workers that advertise `analysis-unit-typed-v1` also accept a single `typed`
request for a complete module. This stage keeps the full module context while
emitting type declarations, type references, implements relations, and calls
that `go/types` resolves without SSA. It emits a normal COMPLETE stream with
`syntax-complete` only and the profile property
`go_typed_stage_complete="true"` after a successful typed load and extraction.
An incomplete load or extraction emits the same stream with the property set
to `"false"` and never claims `semantic-complete`. Legacy v1 requests retain
the existing syntax/semantic behavior.

A request may carry the optional `split` object of the
`depgraph-analysis-split-plan-v1` contract (see
`docs/40_arch_design/adr-presplit-analysis-planning.md`). The worker validates
it strictly: `loader.paths` must cover `source_paths` (and, for a syntax
request whose parser reads exactly the owned files, equal them with a `files`
loader), `reference_paths` must be disjoint from loaded paths, and
`input_split` must agree with the presence of reference-only inputs. It echoes
`analysis_split_plan_id`,
`analysis_execution_unit_id`, `analysis_split_kind`, `analysis_loader_kind`,
`analysis_loader_input_split`, and `analysis_loader_scope` (`applied` when the
worker loaded exactly the requested loader scope, `widened` when it loaded the
complete module for a narrower `package` request). The worker advertises
`analysis-loader-scope-v1` and `analysis-go-package-loader-v1`, so the core
sends `split` and the hybrid loader in `go_loader.go` type-checks only the
bound package roots from source (dependencies from export data). CHA runs
only over that declared program scope; `go_call_graph_program_scope` is
omitted on whole-program streams.

Progress is reported at parsed-file, completed-package, completed-SSA-input,
and SSA-mapping (every 64 pending call sites) boundaries. A single
`go/packages` load and a single SSA program build remain atomic operations;
after `ssa.Program.Build` the worker drops `Syntax` and `TypesInfo` before
CHA and mapping. The core sets `GOMEMLIMIT` to 75% of the per-unit worker
memory budget, leaving headroom for memory outside the Go runtime and child
processes. The RSS watch enforces the full configured budget over the process
tree. Profile properties record these granularity limits and
incomplete loads retain explicit fallback diagnostics.

Dependency export-data builds use one compiler process at a time and one
Go runtime execution thread per compiler (`-p=1`, `GOMAXPROCS=1`). They disable
optimization and inlining with `-gcflags=all=-N -l`, since analysis consumes
type declarations without running the generated code. Package-scoped loads
use the worker timeout supplied by Core; direct callers retain the
30-second default. See [the resource-limit contract](../../docs/40_arch_design/analysis-unit-go-validation.md)
for the process inputs and fallback behavior.

The typed graph is the durable boundary used by the core for resumable
semantic work. Go `types.Package`, `types.Info`, and SSA objects are process
local and are not serialized. A resumed semantic stage therefore reconstructs
the compiler universe from the same repository inventory and reuses the
validated typed graph; it does not claim to reuse compiler objects. SSA must
complete before the semantic profile can claim `semantic-complete`.

## Static coverage

- `go.work` membership and workspace-level replacements; one member resolves an
  import of another without a `require`, as the Go command does
- `go.mod` module, require, and local/remote replace directives; the site of a
  requirement with an `// indirect` comment has the reason `go_indirect_requirement`
- `go.mod` tool directives, as `side_effect_import` sites of the module, which is
  what a blank import in a `tools.go` file gives its file
- `go.mod` ignore directives, as the `ignored_directories` property of the module;
  files in these directories are still scanned because they can be imported, but
  typed loading follows `./...`, which leaves them out unless they are imported
- package, normal/internal-test/external-test build units, and files
- source imports, blank imports, vendored packages, and external imports
- explicit and filename-derived build constraints as Boolean conditions
- generated-file markers, `go:embed`, cgo imports, libraries, and headers
- active package/file metadata, test variants, typed syntax, `Types`,
  `TypesInfo`, and `TypesSizes` when the constrained `go/packages` query
  completes

The `exclude`, `retract`, and `godebug` directives of `go.mod` and the `godebug`
directive of `go.work` are accepted without adding a dependency. A `go.work`
file without a `go` directive is read as Go 1.18, as the Go command does. Typed
loading of such a workspace fails when a member needs a newer version.

Imports outside the scanned workspace are represented as `external_system`
nodes. Malformed relative imports, unmatched embed patterns, and imports of a
package that a local module should contain but that has no Go files target an
`unknown_target` node. The module itself, the other `go.work` members when it is
a member, and its local replacement targets are local. When module paths overlap,
the longest one decides. An import stays external when the worker cannot tell
whether its package exists, as in a Git submodule, which can be empty until it is
checked out, or when `go.work` has a member outside the scan root. The `standard_library` property of an import comes from
the package list of the verified Go release, not from the shape of the path.

## Semantic coverage

For each confined module whose complete `go/packages` load succeeds, the worker
emits `symbol` and `type` nodes for retained declarations, local definitions,
methods, closures, package initializers, named types, and generic function/type
instances. `go/types` evidence backs `declares`, `extends`, `implements`,
`instantiates`, `type_uses`, and value-reference relations.

Variables, constants, fields, and first-class function/method uses emit a
source-spanned `value_reference` site and `references` edge. Repository objects
target their canonical `symbol`; objects outside the repository target an exact
`external_system` sentinel, and objects without a canonical identity retain an
`unknown_target` plus a stable reason. Call callee identifiers, type names, and
package qualifiers remain owned by call, type-use, and import occurrences so a
single identifier occurrence is not counted twice.

Statically resolved functions, methods, closures, and generic instances emit
`calls` edges with `resolution_status=resolved` and `precision=exact`. Builtins
and functions outside the scanned workspace emit exact `calls` edges with
`resolution_status=external`. Go conversions are treated as type uses rather
than calls.

Interface and function-value dispatch is analyzed with serial SSA using
`InstantiateGenerics`. A complete main or test program uses RTA when the call
site is reachable. Libraries, incomplete programs, and RTA-unreachable sites
use conservative CHA. Candidate sites retain `resolution_status=candidates`
and `precision=overapprox`, with one sorted `may_call` edge per candidate. A
singleton candidate is not promoted to an exact call.

VTA refinement is available only through an explicit repository profile:

```toml
[profiles]
go_call_graph = "vta"
```

The default `rta-cha` profile and its candidate topology remain unchanged. VTA
uses the worker-pinned `golang.org/x/tools/go/callgraph/vta@v0.54.0` and
requires a complete dependency-body closure plus an `InstantiateGenerics`
serial SSA program. It refines a fresh sound CHA graph;
construction failure, incomplete input, a missing site, or an empty refined set
falls back to the existing RTA/CHA selection instead of emitting a partial or
unsound set. Profile properties expose the requested mode, effective
algorithms, prerequisite contract, status, and bounded fallback reasons. VTA
site and edge evidence records the requested/effective algorithm, fallback
reason, and canonical candidate count.

Closed-world call-graph boundaries are retained as typed, source-spanned sites;
they are never silently dropped or promoted to invented exact/candidate calls.
`reflect.Value.Call` and `CallSlice` target the shared `unknown_target` with
dedicated `reflection_call_target_boundary` and
`reflection_call_slice_target_boundary` reasons. Representative reflective
lookup/construction APIs (`MethodByName`, `FieldByName`, and `MakeFunc`) keep
their exact external API call while carrying a `callgraph_boundary` and
`boundary_reason` in primary evidence.

The parser inventory also emits boundaries for `unsafe` and `plugin` imports,
`go:linkname`, bodyless Go declarations, Plan 9 assembly `TEXT` declarations,
cgo imports/directives/libraries/headers, and `//export` callbacks. Native
identities use `native-toolchain:`, `native-library:`, `native-header:`, and
`native-callback:` sentinels. Every boundary site has one correlated
`go_callgraph_limit` diagnostic with the same profile, source span, reason, and
`site_id`. Profile properties `go_callgraph_boundary_status`,
`go_callgraph_boundary_site_count`, `go_callgraph_boundary_kinds`, and
`go_callgraph_boundary_counts` summarize that ledger. Missing offline
dependency bodies, SSA failures, and unmappable SSA functions continue to use
the corresponding `go_packages_*`, `go_ssa_*`, or `go_call_unresolved`
diagnostics.

## Completeness and fallback

The parser-derived source graph is always retained. Typed packages are committed
only when the complete load for their module passes type-data and source
confinement checks. If one module fails, its typed packages are discarded while
independent successful modules may still contribute semantic nodes and edges.

The `go_packages_status` profile property is:

- `loaded`: every confined module completed its typed load
- `partial`: at least one module completed and at least one module or workspace
  load fell back
- `fallback`: no module produced retained typed packages

`partial` and `fallback` add `go-packages-parser-fallback` to the coverage
ledger. A typed stage adds `go-typed-incomplete` when its load or extraction
does not complete and never adds `semantic-complete`. Only `loaded` plus a
successful semantic/SSA pass adds `semantic-complete`; a semantic failure
after a loaded typed pass adds `go-semantic-incomplete`.
`semantic-complete` means that retained typed input was processed without an
extractor failure. It does not mean every dynamic or native call was resolved,
so it may coexist with `unresolved-sites` or `go_callgraph_limit` diagnostics.
The profile records this policy as
`go_callgraph_boundary_completeness_policy=semantic-complete-allowed-with-explicit-boundaries`.

Safe scans always report `project_code_executed=false`.

## Determinism

Stable identities use canonical SHA-256 input. Modules, packages, nodes, sites,
edges, diagnostics, file coverage, conditions, and candidate target sets are
canonically sorted, and SSA is built serially. For identical source bytes, Go
toolchain, GOOS/GOARCH, configured tags, and offline dependency availability,
two scans produce the same nodes, sites, edges, and coverage. Moving the same
source tree to another absolute checkout root preserves its semantic graph
identity.

The NDJSON envelope contains the caller-provided `scan_id`; graph payloads or
exports should be compared when scan IDs differ. Offline module-cache contents
are not currently fingerprinted into the profile identity, so changed cache
availability can change `loaded`/`partial`/`fallback` and the resulting semantic
graph. Compare toolchain, profile properties, diagnostics, and coverage before
treating two runs as the same deterministic input.

The verified baseline is Go 1.27.5. Other worker or module Go versions continue
on a best-effort basis with diagnostics. The `go` command on `PATH` can be older
than the worker, but the worker cannot type-check the syntax of a newer Go
language version, which the newer standard library also uses. When such a load is
incomplete, the scan reports `go_toolchain_newer_than_worker`.

## Verification

From the repository root:

```sh
(cd workers/go && go test -race ./...)
cargo xtask go-semantic-e2e
cargo xtask test
```
