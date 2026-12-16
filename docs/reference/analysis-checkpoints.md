# Analysis checkpoints and per-unit diagnosis

[Back to the README](../../README.en.md) · [Analysis completeness](analysis-completeness.md)

A cached `depgraph scan` stores the worker result of each analysis unit as a
checkpoint and replays it when the unit's inputs are unchanged. This page
describes what a checkpoint binds, when an incomplete result may be reused,
how to read why a unit was not reused, and what a CI job must put in its own
cache key. Everything here applies to the CLI. `--no-cache` disables
checkpoint reads and writes.

## Where checkpoints live

Checkpoints are files next to the Store, not rows in it:

```text
<directory of the Store, canonicalized>/.depgraph/analysis-checkpoints-v1/<sha256 of the Store file name>/
```

The directory holds one `<sha256 of the key>.json` file per checkpoint
(contract `depgraph-analysis-checkpoint-v1`).

## What a checkpoint key binds

A checkpoint is reused only when every part of its key is equal:

| Key part | Contents |
| --- | --- |
| `unit_id` | The execution unit. |
| `input_digest` | The unit's input fingerprint (sources, manifests, configuration files such as `tsconfig.json` and lockfiles, the profile, and the installed declaration witness of Web units) plus the owned files of its dependency closure. |
| `execution_digest` | The worker artifact and toolchain identities, the worker program path and arguments, and the scan configuration from `.depgraph.toml`. |
| `root_digest` | The SHA-256 of the scanned root path. A checkout at another path does not reuse checkpoints. |
| `reference_digest` | The reference closure, for units that bind one. |

The checkpoint file also stores the contract, the key and a digest of its
events. A file that is truncated, oversized, not JSON, of another contract or
key, or whose event digest does not match is a cache miss: the unit runs
again, and its new checkpoint replaces the file. A symbolic link or a
directory in a checkpoint's place is a miss and is never followed.

The installed declaration witness of Web units covers every `node_modules`
directory on the lookup path of the unit's Web inputs inside the root: the
absent directories, symbolic link identities, `package.json` files and
declaration files. Adding a declaration that did not exist, changing one or
removing one therefore changes the input fingerprint. JavaScript runtime files
are never read or run, and the walk never leaves the root.

## Reusing incomplete Web semantic results

A complete result is always stored. An incomplete Web semantic result is
stored as a **partial** checkpoint only when all of the following hold:

- The stream is a Web `depgraph-analysis-unit-v2` stream whose TypeScript
  project model and definition graph are `ready`, and the type checker
  emitted the definition, import, type and call graph.
- Every profile and scan completion is `syntax-complete` and reports
  `project_code_executed: false`.
- Every incompleteness reason is one of
  `typescript_definition_graph_incomplete`,
  `typescript_emitted_semantic_diagnostics_present`,
  `typescript_semantic_diagnostics_present` and
  `unresolved_dependency_sites`. These reasons depend only on the inputs the
  key binds.
- No diagnostic's code or `reason` property mentions a failure (such as
  `web.file_read_failed`), a limit, a budget, a timeout, truncation (other
  than the sorted TypeScript diagnostic emission cap) or an unreadable file. The worker keeps at most 128 external declaration issues
  per list and reports `external_declaration_issues_truncated` when it drops
  one, so a dropped issue also prevents reuse.

A replayed partial result keeps its diagnostics and its incomplete coverage.
It never counts as `semantic-complete`, so `semantic_complete_units`,
`--strict` and the exit code are the same as with `--no-cache`. Any other
incomplete result is not stored, and the unit runs on every scan.

## Lockfile updates

A lockfile is part of the input fingerprint of every unit whose inputs
include it. A Web checkpoint is reused only when the lockfile bytes are
unchanged. Any lockfile change, including an entry for a package that no
analysed import reads, re-runs those units. depgraph does not try to prove
that a lockfile change is unrelated, so a changed resolution target, type
declaration or transitive dependency is never missed.

Changes to type declarations, `tsconfig.json`, `.depgraph.toml`, the worker
or the toolchain change other key parts and also re-run the unit.

## Why a unit was not reused

`depgraph scan --json` reports `analysis.units[].diagnosis` for each
execution unit:

| Field | Meaning |
| --- | --- |
| `unknown_dependencies` | Static plan references whose resolution is unknown. They belong to the logical unit, so only the first chunk of its last stage reports them. |
| `worker.unresolved_sites` | Dependency sites the worker reported as unresolved. |
| `worker.missing_external_declarations` | `web.external_declaration_incomplete` records that name a module no declaration could be resolved for. There is one record per declaration file and reason, naming the last such module. Limit, unreadable-file and truncation records are not counted. Each of the worker's two issue lists keeps at most 128 records. |
| `worker.missing_module_declarations` | Emitted TypeScript diagnostics of the isolated program (TS2307, TS2688, TS2792, TS7016) that report a missing module or type declaration. At most 256 diagnostics are emitted per program. |
| `worker.typescript_diagnostics` | Unique TypeScript diagnostics of the isolated program, counted before the emission cap. |
| `worker.incomplete_reasons` | The completeness reasons of the unit's completions. |
| `checkpoint` | `reused-complete`, `reused-partial`, `stored-complete`, `stored-partial` or `not-stored:<reason>`. It is empty for a unit that was never started. |
| `examples` | Up to 3 examples per category (`unknown_dependency`, `unresolved_site`, `missing_external_declaration`, `missing_module_declaration`) with the specifier and the referencing path. |

`worker` is absent when the unit's worker stream did not reach
`scan_completed` (it failed, was cancelled or produced nothing); nothing is
estimated in its place.

The text output of `depgraph scan` prints, per stage, how many units were
reused. For each semantic unit that is not `semantic-complete` or has unknown
references, and for each other unit without a worker stream, it prints the
counts, reasons, checkpoint outcome and examples above.

`depgraph scan --plan` runs no worker, so it prints no worker facts and no
checkpoint outcome. Its text output lists each unit's unknown references with
up to 3 examples.

The MCP tools do not return the per-unit diagnosis.

## What an outer CI cache must key on

A CI job that saves and restores the Store must save and restore the Store
file and its checkpoint directory together, under the same Store file name.
Its cache key must include at least:

- the depgraph version (CLI binary),
- the Web worker artifact (`DEPGRAPH_WEB_WORKER`, or the bundled worker of
  the release) and the Node.js version, and the other workers and toolchains
  the scan uses,
- the operating system and CPU architecture,
- `.depgraph.toml`.

Restore the checkout at the same absolute path on every run, because the key
binds the root path. Source, lockfile, `tsconfig.json` and `node_modules`
changes do not need to be in the outer key: the inner keys invalidate the
affected units. A restored cache from another version or path is not
incorrect, only not reused.
