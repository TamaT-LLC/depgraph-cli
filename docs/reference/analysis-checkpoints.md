# Analysis checkpoints and per-unit diagnosis

[Back to the README](../../README.en.md) · [Analysis completeness](analysis-completeness.md)

A cached `depgraph scan` stores the worker result of each analysis unit as a
checkpoint and replays it when the unit's inputs are unchanged. This page
describes what a checkpoint binds and how to read why a unit was not reused. Everything here applies to the CLI. `--no-cache` disables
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
| `input_digest` | The unit's input fingerprint (sources, manifests, configuration files such as `tsconfig.json` and lockfiles, and the profile) plus the owned files of its dependency closure. |
| `execution_digest` | The worker artifact and toolchain identities, the worker program path and arguments, and the scan configuration from `.depgraph.toml`. |
| `root_digest` | The SHA-256 of the scanned root path. A checkout at another path does not reuse checkpoints. |
| `reference_digest` | The reference closure, for units that bind one. |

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
| `checkpoint` | `reused-complete`, `stored-complete` or `not-stored:<reason>`. It is empty for a unit that was never started. |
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

