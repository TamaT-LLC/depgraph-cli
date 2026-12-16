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
(contract `depgraph-analysis-checkpoint-v1`), Web lockfile read indexes
(`lockfile-reads-<digest>.json`, contract `depgraph-lockfile-read-index-v1`),
and `last-scan-units.v1`, the per-unit report of the last cached scan.

## What a checkpoint key binds

A checkpoint is reused only when every part of its key is equal:

| Key part | Contents |
| --- | --- |
| `unit_id` | The execution unit. |
| `input_digest` | The unit's input fingerprint (sources, manifests, configuration files such as `tsconfig.json` and lockfiles, the profile, and the installed declaration witness of Web units) plus the owned files of its dependency closure. |
| `execution_digest` | The worker artifact and toolchain identities, the worker program path and arguments, and the scan configuration from `.depgraph.toml`. |
| `root_digest` | The SHA-256 of the scanned root path. A checkout at another path does not reuse checkpoints. |
| `reference_digest` | The reference closure, for units that bind one. |
| `lockfile_digest` | Web semantic units only: the digest of the lockfile facts the unit read (see below). |

The checkpoint file also stores the contract, the key and a digest of its
events. A file that is truncated, oversized, not JSON, of another contract or
key, or whose event digest does not match is a cache miss and is removed; the
unit runs again and writes a new checkpoint. A symbolic link in a
checkpoint's place is a miss and is removed without being followed; a
directory is a miss and is left in place. A read index that is not JSON or has
another contract, key or read shape is removed the same way.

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
- No diagnostic code or reason mentions a limit, a budget, a timeout,
  truncation (other than the sorted TypeScript diagnostic emission cap) or an
  unreadable file.

A replayed partial result keeps its diagnostics and its incomplete coverage.
It never counts as `semantic-complete`, so `semantic_complete_units`,
`--strict` and the exit code are the same as with `--no-cache`. Any other
incomplete result is not stored, and the unit runs on every scan.

## Lockfile updates that do not invalidate Web semantics

Lockfiles are part of every unit's input fingerprint. For a Web semantic unit
the checkpoint instead binds the lockfile facts the analysis read, when the
Web worker advertises `analysis-lockfile-witness-v1`:

- The witnessed lockfiles are `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`,
  `bun.lockb`, `package-lock.json` and `npm-shrinkwrap.json`. Yarn Plug'n'Play
  files (`.pnp.cjs`, `.pnp.data.json`) are not witnessed: any change to them
  re-runs the unit.
- The worker records each lockfile entry the semantic stage looks up
  (package instances per scope and pnpm importer resolutions, including
  lookups of entries that do not exist). Enumerating a lockfile map records
  all of its entries. The lockfile selection, the package manager, the scopes
  and every lockfile validity issue are always part of the digest.
- The key's `input_digest` is the input fingerprint with the witnessed
  lockfiles' contents replaced by a constant, and `lockfile_digest` is the
  digest of the recorded facts.

When the lockfile bytes are unchanged since the checkpoint was written, the
recorded digest is used. When they changed, the unit's syntax stage runs and
recomputes the digest of the same recorded entries from the current lockfile;
the semantic checkpoint is reused only if that digest is equal. If the read
index is missing or invalid, if the syntax stage was replayed rather than run,
or if its answer is malformed, the semantic unit runs again.

So an entry for a package that no analysed import reads (for example a new
transitive package of another dependency) does not invalidate the semantic
checkpoint. A changed version, integrity or importer resolution of a package
the unit reads, a new scope, a different lockfile or a new lockfile issue
does. Changes to resolution targets, type declarations, `tsconfig.json`, the
worker or the toolchain change other key parts and always re-run the unit.

## Why a unit was not reused

`depgraph scan --json` reports `analysis.units[].diagnosis` for each
execution unit:

| Field | Meaning |
| --- | --- |
| `unknown_dependencies` | Static plan references whose resolution is unknown. |
| `worker.unresolved_sites` | Dependency sites the worker reported as unresolved. |
| `worker.missing_external_declarations` | `web.external_declaration_incomplete` records (the worker keeps at most 128 per stream). |
| `worker.missing_module_declarations` | TypeScript diagnostics of the isolated program that report a missing module or type declaration. |
| `worker.typescript_diagnostics` | Unique TypeScript diagnostics of the isolated program. |
| `worker.incomplete_reasons` | The completeness reasons of the unit's completions. |
| `checkpoint` | `reused-complete`, `reused-partial`, `stored-complete`, `stored-partial` or `not-stored:<reason>`. |
| `examples` | Up to 3 examples per category (`unknown_dependency`, `unresolved_site`, `missing_external_declaration`, `missing_module_declaration`) with the specifier and the referencing path. |

`worker` is absent when the unit produced no worker stream; nothing is
estimated in its place. The text output of `depgraph scan` prints the same
facts per unit.

`depgraph scan --plan` runs no worker. Its text output lists each unit's
unknown references, and, when a cached scan recorded `last-scan-units.v1` for
the same Store, compares the unit's current input fingerprint with the
recorded one (`unchanged`, `only lockfiles changed`, `changed` or `unknown`)
and prints the diagnosis that scan recorded. These lines are labelled as facts
of that cached scan, not as a prediction of the next one.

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
