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
(contract `depgraph-analysis-checkpoint-v1`), and five kinds of side files:

- `lockfile-reads-<sha256>.json` (contract `depgraph-lockfile-read-index-v1`)
  holds the lockfile facts a Web semantic run read, once as the unit's latest
  and once per lockfile content it was valid for (see
  [Lockfile updates](#lockfile-updates)).
- `node-modules-probes-<sha256>.json` (contract
  `depgraph-node-modules-probe-index-v1`) holds the `node_modules` paths the
  last 4 stored runs of a Web unit looked up, most recent first (see
  [Installed packages](#installed-packages)).
- `unit-key-<sha256>.json` (contract `depgraph-unit-key-record-v1`) holds the
  key and key parts of the last committed or reused checkpoint of each plan
  unit and stage (see [Why a unit was not reused](#why-a-unit-was-not-reused)).
- `completed-scan` (contract `depgraph-completed-scan-v2`) holds a digest
  of what each unit returned in the scan that the current snapshot came of, and
  where that result is stored (see
  [Scans that change nothing](#scans-that-change-nothing) and
  [Scans that change something](#scans-that-change-something)).
- `returned-<sha256>.json` holds what a unit without a checkpoint, such as the
  Python unit, returned in that scan. The next scan that compares its results
  with it removes those that `completed-scan` does not name. A scan with
  `--no-cache` compares nothing.

A checkpoint stores the unit's output without the lists and read marks the
worker reported for these side files.

A side file that is unreadable, larger than 4 MiB (`completed-scan`: 64 MiB),
not JSON or of another contract is treated as absent. At the end of a scan, the
oldest checkpoints are removed beyond 4,096 files, and the oldest side files
beyond 16,384 files. Each group is also limited to 8 times the checkpoint size
limit in bytes; `completed-scan` and `returned-*.json` count in neither. Side
files never take the place of a checkpoint.

## What a checkpoint key binds

A checkpoint is reused only when every part of its key is equal:

| Key part | Contents |
| --- | --- |
| `unit_id` | The execution unit. |
| `input_digest` | The unit's input fingerprint (sources, manifests, configuration files such as `tsconfig.json` and lockfiles, and the profile) plus the owned files of its dependency closure. For a Web unit, the bytes of `pnpm-lock.yaml` files and the installed packages are left out; `lockfile_digest` and `declaration_digest` bind them. For a typed or semantic Go unit that external modules prove, it also holds those modules (see below). |
| `execution_digest` | The worker artifact and toolchain identities, the worker program path and arguments, and the scan configuration from `.depgraph.toml`. |
| `root_digest` | The SHA-256 of the scanned root path. A checkout at another path does not reuse checkpoints. |
| `reference_digest` | The reference closure, for units that bind one. |
| `lockfile_digest` | Web units only. The bytes of every `pnpm-lock.yaml` in the root; for a Web semantic unit whose worker reports lockfile reads, the projection of the lockfile facts the run read instead. |
| `declaration_digest` | Web units only. `probes:` and a digest of the current state of the `node_modules` paths the stored run looked up, or `all:` and a digest of every installed declaration in the root when that list is unavailable. |

The checkpoint file also stores the contract, the key and a digest of its
events. A file that is truncated, oversized, not JSON, of another contract or
key, or whose event digest does not match is a cache miss: the unit runs
again, and its new checkpoint replaces the file. A symbolic link or a
directory in a checkpoint's place is a miss and is never followed.

## Installed packages

The Web worker records every path with a `node_modules` segment that it looks
up while resolving imports and loading declarations, including candidates that
do not exist: package boundaries, package directories, `package.json` files,
entry and declaration files, and symbolic links. When a `node_modules` path
resolves to a directory inside the root outside any `node_modules`, such as a
link to `vendor/hono`, it also records the paths it looks up under that
directory; for a linked file, under the file's directory. It reports these paths, sorted and relative to the root, with its
result, together with which of them it read and the SHA-256 of the bytes it
read. It reports them only when core asks, which core does when the cache is
on. The TypeScript program of a
Web unit reads only files the worker loaded through these lookups, and its
`typeRoots` is empty, so a package under `node_modules/@types` takes part only
when a lookup names it.

For each path, core records whether it exists, the target of a symbolic link,
its canonical location inside the root, the bytes of a regular file, or that
it is a directory. A directory's entries are not recorded,
because the worker never lists them. A stored checkpoint is bound to the
digest of these observations, under `probes:` in `declaration_digest`. The
probe index of the unit keeps the 4 most recent lists. On a later scan, core
digests each list again, newest first, and uses the first one for which a
checkpoint file exists. That checkpoint is then validated like any other.

Before a fresh result is stored, core compares the bytes it observes for each
file the worker read with the hashes the worker reported. If one differs,
because the file changed while the unit ran, or when the worker read one file
twice and saw different bytes, the result is not stored, and
the unit's diagnosis shows `not-stored:node-modules-changed`.

Therefore:

- Installing, changing or removing a package that no lookup of the unit
  reached keeps its key.
- A package that appears where a lookup found nothing, such as a closer copy
  that now shadows a hoisted one, changes the key of each unit that looked
  there.
- Changing a declaration or `package.json` a lookup read, or the target of a
  symbolic link it followed, changes the key of each unit that read it.
- Returning to an earlier state finds its checkpoint again while the list and
  the checkpoint are still stored.

When the list is unavailable, the key uses `all:` and the digest of every
installed declaration in the root, so any such change re-runs every Web unit.
This happens when the worker reports no list, when the list takes more than
384 KiB of UTF-8 in the worker's profile event (the worker then reports none),
when the profile event with the list would exceed `scan.max_protocol_line_bytes`,
or the unit's output with it would exceed `scan.max_protocol_bytes` (the worker
then leaves the list out, and if the output still does not fit, its lockfile
reads too, so a semantic result is then not stored), when a path is not relative or
contains `.` or `..`, when a file is larger than
16 MiB or the files of one list exceed 256 MiB together, and when a path
cannot be read.
JavaScript runtime files are never run, and the observations never leave the
root.

## Reusing incomplete results

A complete result is always stored. An incomplete Web semantic result is
stored as a **partial** checkpoint only when all of the following hold:

- The stream is a Web `depgraph-analysis-unit-v2` stream whose TypeScript
  project model and definition graph are `ready`, and the type checker
  emitted the definition, import, type and call graph.
- Every profile and scan completion reports `project_code_executed: false`.
- Every profile and scan completion is `syntax-complete`, or each gap in the
  syntax follows from the sources: a construct that the parser rejects, or a
  file skipped with the reason `unsupported_file_kind`, such as a README. A
  file skipped for another reason, such as a lockfile that the worker cannot
  interpret, prevents reuse.
- Every incompleteness reason is one of
  `framework_semantic_incomplete`,
  `skipped_sites`,
  `typescript_definition_graph_incomplete`,
  `typescript_emitted_semantic_diagnostics_present`,
  `typescript_semantic_diagnostics_present`,
  `unresolved_dependency_sites`,
  `unsupported_file_kind` and
  `unsupported_syntax`. These reasons depend only on the inputs the
  key binds.
- With `framework_semantic_incomplete`, the profile's
  `web_framework_completeness_ledger` lists the reasons for each framework
  (including `relations_between_source_batches_not_emitted`, which every
  framework batch of a split package has), and none of them mentions an
  outcome that the next item excludes.
- No diagnostic's code or `reason` property mentions a failure (such as
  `web.file_read_failed`), a discarded graph, a limit, a budget, a timeout, truncation (other
  than the sorted TypeScript diagnostic emission cap) or an unreadable file. The worker keeps at most 128 external declaration issues
  per list and reports `external_declaration_issues_truncated` when it drops
  one, so a dropped issue also prevents reuse.

An incomplete Go typed or semantic result is stored as a partial checkpoint
only when all of the following hold:

- The stream is a Go `depgraph-analysis-unit-v2` stream whose
  `go_packages_status` is `loaded`: no module fell back to the parser.
- Every profile and scan completion is `syntax-complete` and reports
  `project_code_executed: false`.
- Every incompleteness reason is one of `go-typed-incomplete`,
  `go-semantic-incomplete` and `unresolved-sites`.
- Every diagnostic is one of `go_call_unresolved`, `go_callgraph_limit`,
  `go_generate_not_executed`, `go_module_version_best_effort`,
  `go_semantic_owner`, `go_ssa_candidate_incomplete` and
  `go_value_reference_unresolved`. Each names a construct in sources that were
  loaded, or a Go version that the key binds.

A semantic run that hit a file system error other than absence (for example a
symbolic link loop, an I/O error, or a type declaration that changed while it
was read) may have missed a file that exists. Its
worker reports no lockfile reads, so neither a complete nor a partial result
of that run is stored (`not-stored:lockfile-witness-missing`).

A replayed partial result keeps its diagnostics and its incomplete coverage.
It never counts as `semantic-complete`, so `semantic_complete_units`,
`--strict` and the exit code are the same as with `--no-cache`. Any other
incomplete result is not stored, and the unit runs on every scan.

## Go typed and semantic results

The key of a typed or semantic Go unit also binds the external modules that
the unit is loaded with. When the repository doesn't hold everything the unit
needs (as local replacements or workspace members), Core reads the module cache
that the worker will use. A `vendor` directory does not count, because the
worker loads with `-mod=readonly` and never reads modules from it:

- It hashes every module that the `go.sum` files of the unit and of its local
  dependencies list, as `go mod verify` does, together with the hash that Go
  recorded for it and with its `go.mod`.
- The unit has a key only when each module that a `go.mod` requires is there
  and matches `go.sum`. A module that `go.sum` lists only with its `go.mod`
  needs no source, because Go refuses to load it.
- The unit has no key, and runs on every scan, when a required module is
  missing, was changed, or is only partly downloaded, when the files of a
  listed module cannot be read, when `go.sum` files contradict each other, when
  a `go.mod` in the module cache is larger than 8 MiB, and when the modules that
  one scan reads would hold more than 400,000 files or 4 GiB together.
- A unit that needs the module cache has no key when the repository has a
  `go.work`. In a Go workspace, Go also loads modules that no checksum file
  lists.
- A result is stored, or used again, only if its modules still are what they
  were before the first unit ran. Results that are used again one after another
  share one check, and their modules are checked once more before the scan is
  published. A scan that finds a change there ends as one whose files changed. What
  Go downloaded or extracted meanwhile is no change.

The key of a syntax unit doesn't depend on the module cache.

## Rust results

The Rust worker analyzes the repository as one unit. Its key binds the paths
of all files in the root, and the bytes of each file, except for these:

- `.depgraph.toml`, whose settings the execution digest binds.
- Go, Python, JavaScript, TypeScript, Astro, Vue, Svelte, Markdown and HTML
  files. The Rust worker does not open them. It asks at most whether one
  exists, for example for `include_str!`.

An edit to such a file therefore keeps the Rust result, and adding, removing
or renaming a file runs the unit again. A file that Git ignores counts only
where the worker looks for it. The key binds the Cargo targets of each
package, and the bytes of `Cargo.lock` and of a toolchain file. The target of
an `include!`, `include_str!` or `include_bytes!` is looked up again before a
result is reused: the unit runs again when a target that the result found is
gone, or one that it missed exists. When the root contains a symbolic
link, or a Cargo target may be behind one or in an unreadable directory, the key binds the inputs of the
whole repository instead, as for a worker without unit support, and any edit
runs the unit again. On Windows, a manifest that contains an absolute path or
a `\` has the same effect.

## Lockfile updates

The syntax stage of a Web unit binds the bytes of every `pnpm-lock.yaml` in
the root, and every unit of other languages binds the bytes of the lockfiles
in its inputs: any change to one of them re-runs the unit.

A Web semantic unit binds the lockfile facts its run read instead of the
lockfile bytes, when its worker advertises the `analysis-lockfile-witness-v1`
capability. The worker records every lookup of a lockfile-derived package
instance or importer resolution, including lookups of names that are absent;
an iteration over such a map records the whole map. A read list that takes
more than 256 KiB of UTF-8 in the worker's profile event, or that holds a read
of more than 8,192 bytes of UTF-8, is reported as every fact. The projection always
includes the package manager, the selected lockfile, the workspace scopes and
the lockfile validity issues. Only `pnpm-lock.yaml` is witnessed. The bytes of every other lockfile,
Yarn Plug'n'Play files included, stay in the input fingerprint, so any change
to them re-runs the unit. When the worker reports an invalid or unsupported
lockfile, the read set is every fact, so any change to the parsed facts
re-runs the semantic unit.

On a later scan:

- If a stored run saw the current lockfile bytes, its projection is the
  current one. This also holds after the lockfile changes and changes back.
- Otherwise the unit's syntax run of this scan computes the projection of the
  stored read set over the current lockfile. The syntax checkpoint is not
  replayed in this case, so the answer always comes from the current file.
- If there is no stored read set, or the answer is missing or invalid, the
  semantic unit runs again. A syntax request carries at most 64 distinct read
  sets and stays below the worker's 4 MiB request limit; a read set that does
  not fit is not asked, and its semantic unit runs again.

The semantic checkpoint is reused only when the current projection equals the
one in its key. A lockfile change that only touches entries the run never
looked up, or only reorders them, therefore keeps the semantic checkpoint. A
change to a resolution target, a transitive dependency, the lockfile selection
or its validity changes a fact the run read, and re-runs the unit. Core never
parses lockfile text: the worker computes every projection. The read set and
the projection are removed from the stream before ingestion, so the Store
receives the same data with or without the cache.

Changes to type declarations, `tsconfig.json`, `.depgraph.toml`, the worker
or the toolchain change other key parts and also re-run the unit.

## Scans that change nothing

When every unit returns what it returned in the scan that the current snapshot
came of, the Store does not take the graph again. The scan completes with that
snapshot, and the snapshot ID stays the same. Units that ran count like those
that were reused; the time and memory a loader reports do not. The scan still
checks the digest of every checkpoint, and records its own unit ledger and logs.

`completed-scan` also notes the payload digest of each checkpoint, with the
event count, the loader observations, the diagnosis and the include targets that
the scan took from it. A checkpoint with the same key and digest is not parsed
again unless one of the include targets has changed, or the Store has to take
its events after all. With
`DEPGRAPH_VERIFY_CHECKPOINTS=1` these notes are not used.

The scan stores its graph as a new snapshot when the files, configuration,
revision, profiles or workers differ from those of the current snapshot, when a
unit returns something else, and when `[policy]` has rules.

A strict scan that fails leaves the current snapshot, and the failed attempt
keeps its own copy of the graph. A cancelled scan drops the results that
it had not stored yet.

## Scans that change something

Most scans find most of the graph as it was. The Store then copies the nodes,
sites and edges of the current snapshot, with their evidence, while the units
run. At the end the scan compares the result of each unit with the one it
returned before. It writes again only the records with an ID whose events
differ, from the events of all units that carry the ID, in the order of the
units. Everything else that a unit reports, such as profiles, coverage and
diagnostics, is taken from its result as usual. The rows, the snapshot ID and
the output are those of a scan that stores every result.

The result of a unit without a reusable checkpoint, such as the Python unit, is
kept for this comparison in `returned-<sha256>.json`. It never takes the place
of a run.

The copied rows belong to the staging scan. They are stored in one transaction
as soon as all of them are there, and what differs is replaced in another one
after the last unit. A scan that is cancelled before that, or runs out of
`total_budget_seconds`, removes the copy and drops the results that it had not
stored yet. The checkpoints of the units that had finished stay, and the next
scan uses them. A scan that is killed leaves the rows that it had stored, copied
ones included.

The scan removes the copy and stores every result when:

- a unit fails or returns an incomplete stream;
- what a changed or removed unit returned before is no longer stored, for one
  because a new checkpoint has the same key;
- more than one record in 4 events has changed;
- the stored graph of the current snapshot was damaged when it was copied, or
  the check of it did not finish.

It stores every result from the start when:

- the configuration, the workers or the version of depgraph differ from those of
  the current snapshot;
- the current snapshot holds build or runtime data;
- no second connection to the Store can be opened, as on Windows;
- the database has a trigger that depgraph did not create;
- `depgraph-mcp` runs the scan, or `--no-cache` is given;
- `completed-scan` is absent or larger than 64 MiB, or its content does not match
  the digest in it.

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
| `checkpoint` | `reused-complete`, `reused-partial`, `stored-complete`, `stored-partial` or `not-stored:<reason>`; `verified-equal` or `verified-differs` with checkpoint verification (see below). It is empty for a unit that was never started. |
| `rerun_reasons` | Why the unit ran instead of replaying a checkpoint, compared with the key of the last checkpoint of the same plan unit, stage and chunk position. See below. Absent when the unit was reused or not started, and with `--no-cache`. |
| `examples` | Up to 3 examples per category (`unknown_dependency`, `unresolved_site`, `missing_external_declaration`, `missing_module_declaration`) with the specifier and the referencing path. |

`rerun_reasons` names each part that differs from the last key:

| Reason | What changed |
| --- | --- |
| `sources`, `manifests`, `configs`, `lockfiles`, `profile`, `analyzer` | That part of the unit's own inputs. `lockfiles` is a separate part only for Web units; for other units lockfiles are inside `configs`. |
| `declarations` | `declaration_digest`: a `node_modules` path the Web run looked up changed, or the key fell back to `all:` (see [Installed packages](#installed-packages)). |
| `dependencies` | The inputs of the unit's dependency closure. |
| `execution`, `root`, `references` | The key part of the same name. |
| `lockfile-reads` | `lockfile_digest`: the `pnpm-lock.yaml` bytes of a Web unit, or the projection of the lockfile facts a Web semantic run read. |
| `go-modules` | The external Go modules that a typed or semantic unit is loaded with: what `go.sum` lists, or what the module cache holds for it. |
| `shared-metadata` | What this unit reports for other units: which lockfiles and TypeScript configs outside its root it owns, or the configs of a unit that reads a TypeScript config it owns. |
| `context` | Only the input digest, for a reason no other part names. |
| `checkpoint-unavailable` | Nothing: the key is the same, but the checkpoint file is missing, unreadable or was not stored, or a Go module changed after the scan had started. |
| `no-previous-checkpoint` | There is no record for this plan unit, stage and chunk position. |

When a re-run Web unit's output is not stored because its read witness
refuses it (`not-stored:node-modules-changed` or
`not-stored:lockfile-witness-missing`), `rerun_reasons` compares the key the
unit was looked up with: a refused witness changes no part of it.

`worker` is absent when the unit's worker stream did not reach
`scan_completed` (it failed, was cancelled or produced nothing); nothing is
estimated in its place.

The text output of `depgraph scan` prints, per stage, how many units were
reused. For each stage with re-run units it prints one `re-run <stage>:` line with
the count of each reason. For each semantic unit that is not `semantic-complete` or has unknown
references, and for each other unit without a worker stream, it prints the
counts, reasons, checkpoint outcome and examples above.

With the environment variable `DEPGRAPH_VERIFY_CHECKPOINTS=1`, `depgraph scan`
runs every unit whose checkpoint would have been reused, uses the fresh
result, and compares it with the replayed one. The unit reports
`verified-equal` or `verified-differs`, and a difference is also logged as a
warning. The comparison ignores what a replay legitimately does not
reproduce: the read witness and the echoed context fingerprint. The scan
result is that of the fresh runs, so verification never changes it.

`depgraph scan --plan` runs no worker, so it prints no worker facts, no
checkpoint outcome and no re-run reasons. Its text output lists each unit's unknown references with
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
