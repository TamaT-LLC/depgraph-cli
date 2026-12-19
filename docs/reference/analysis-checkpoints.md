# Analysis checkpoints and per-unit diagnosis

[Back to the README](../../README.en.md) · [Analysis completeness](analysis-completeness.md)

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
| `examples` | Up to 3 examples per category (`unknown_dependency`, `unresolved_site`, `missing_external_declaration`, `missing_module_declaration`) with the specifier and the referencing path. |

`worker` is absent when the unit's worker stream did not reach
`scan_completed` (it failed, was cancelled or produced nothing); nothing is
estimated in its place.

The text output of `depgraph scan` prints, per stage, how many units were
reused. For each semantic unit that is not `semantic-complete` or has unknown
references, and for each other unit without a worker stream, it prints the
counts, reasons and examples above.

`depgraph scan --plan` runs no worker, so it prints no worker facts. Its text output lists each unit's unknown references with
up to 3 examples.

The MCP tools do not return the per-unit diagnosis.

