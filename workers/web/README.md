# depgraph web worker

The release entry point is:

```sh
node dist/worker.mjs --root <repository> --scan-id <id>
```

The worker writes protocol `1.0` NDJSON to stdout and operational logs to stderr. It performs a safe, read-only scan and reports `project_code_executed=false` in both the scan and profile metadata.

## Development quality gate

Install the pinned dependencies and run the same Web checks as CI:

```sh
pnpm install --frozen-lockfile
pnpm quality && pnpm check && pnpm test
```

`pnpm quality` runs the repository-local Biome linter and formatter check,
verifies that Fallow finds no production unused entry files, unresolved
imports, or import cycles, and rejects duplication or complexity identities
added after WEB-REFACTOR-TASK-001 through WEB-REFACTOR-TASK-004. To avoid an
unrelated rewrite of legacy source, formatting initially covers the new
quality-gate script and its regression test; linting still covers all TypeScript
source, build scripts, and top-level tests. Use `pnpm format` to apply the pinned
formatter to that reviewed scope.

`.fallowrc.jsonc` lists all seven bundle roots consumed by
`scripts/build.mjs`. Only `test/fixtures/**` is excluded because those files
deliberately model malformed, missing, and manager-specific projects. The four
ignored `../dist/*` specifiers are generated build outputs referenced before a
build exists; other missing imports still fail. The configuration has no
remote inheritance and the quality workflow does not enable telemetry.

Existing production clones and complex functions are stored by identity under
`fallow-baselines/`. A matching identity is tolerated, while a new clone group
or complex function fails. Review the finding before updating either baseline;
the regeneration commands and rationale are in
`fallow-baselines/README.md`.

## Dynamic framework build graph contract

The checksum-attested Next.js, Astro, TanStack Router, and TanStack Start
observers emit through the shared `framework-build-graph-v1` converter
contract. Generated node,
dependency-site, and edge identities include that contract version but exclude
the build attempt ID, so repeat builds and separate checkouts produce the same
graph for the same normalized observation. Base static/semantic nodes can be
reused only byte-for-byte; conflicting identities reject the complete build
delta.

The release compatibility unit additionally fixes
`dynamic-framework-evidence-release-gate-v1` and an ordered ledger for all four
frameworks: observer identity/version, observation schema, mandatory dynamic
capability, observer artifact, and shared converter artifact. The package
fixture verifies the static/semantic/build union with query, diff, impact,
policy, JSON/GraphML, checkout determinism, and rollback. All five build
artifacts are dependency-free first-party SPDX packages whose checksums must be
identical across the aggregate target set.

When a completed framework build layer becomes the next base, generated nodes
with the same identity reuse the exact stored bytes and already-promoted site,
edge, and diagnostic IDs are omitted. A stable site that points at a different
target remains a conflict, so repeat builds are idempotent without hiding drift.

Only an actually observed target is emitted as `resolved`. A computed or
otherwise unmatched dynamic target uses a versioned `unknown_target`,
`resolution_status=unresolved`, `precision=observed`, and a bounded coverage
reason. Partial builds, unsupported versions, and missing manifest/hook
boundaries do not receive `build-observed` completeness and cannot replace the
last completed snapshot. Both the converter and Rust core revalidate profile
counts, framework/observer provenance, conditions, and exact site/edge closure.

### TanStack Start production RPC manifest

TanStack Start v1 with Vite 7 or 8 emits
`tanstack-start-build-observation-v2`. The observer records the compiler-owned
`createClientRpc`, `createSsrRpc`, and `createServerRpc` transforms only when
their official runtime imports are present, then parses the provider
environment's generated server-function resolver manifest. RPC ID, handler
export, provider module, client-reference flag, resolver importer, and
manifest digest/count must form a one-to-one closure before conversion.

Client/SSR stub, provider, and resolver modules retain distinct generated
roles and environments. Production IDs are copied from compiler output and
are never recomputed. Because the compiler exposes only the final ID, a
suffix-looking ID keeps `collision_suffix=null` and
`collision_suffix_status=not-separately-observed`. A missing or ambiguous
static server function becomes an observed unresolved `observes_definition` relation to an
`unknown_target`; it is not promoted to an exact definition. Semantic
middleware relations receive build-phase `uses_middleware` evidence only when
the source and middleware are correlated by the emitted output graph.
Unsupported versions, collisions, missing manifest/provider/stub targets, and
hook failures use bounded completion reasons and discard the partial
observation.

### Next.js build manifests

Stable Next.js 16.2+ `onBuildComplete` route and output manifests are projected
to `next-build-observation-v2` under the unchanged
`next-adapter-api-16.2-v1` capability. The observation carries canonical route
and build manifest digests and counts. Normal, RSC, and `/_next/data` variants
reuse one route identity; prerenders link to the exact observed parent route.
APP_ROUTE/static metadata, traced server chunks, public client chunks, and
server/client/edge/static boundaries remain queryable through typed properties,
conditions, and observed edges.

Output IDs, edge entry keys, build IDs, absolute checkout paths, and config/env
values are not persisted. Build-ID path segments are replaced with a stable
placeholder after confined artifact reads. Missing manifest collections,
missing required route artifacts or prerender parents, unsupported versions,
malformed edge runtime metadata, and partial builds fail atomically with bounded
`web.next_build_*` reasons.

## Node.js/TypeScript runtime collector

`pnpm build` also creates the dependency-free ESM reference collector at
`dist/depgraph-runtime-collector.mjs`. It targets Node.js 24 and implements the
exact `runtime-collector-v1` descriptor and trace v1 output contract. Native
release archives install the checksum-attested module at
`libexec/depgraph-runtime-collector.mjs`; the build inventory records its
project license and proves that its bundle contains no third-party package.

```js
import {
  createFileRuntimeCollectorSink,
  createRuntimeCollector,
} from "./dist/depgraph-runtime-collector.mjs";

const collector = createRuntimeCollector({
  repository: {
    identity: "workspace://example/service",
    revision: process.env.GIT_REVISION,
  },
  session: {
    id: crypto.randomUUID(),
    profile: {
      language: "typescript",
      target: "server",
      features: ["next"],
    },
    environment: {
      name: "production",
      runtime: "nodejs-24",
      environmentKeys: ["NODE_ENV"],
    },
    redaction: {
      headerNames: ["authorization", "cookie"],
      secretNames: ["API_TOKEN"],
    },
  },
  sink: createFileRuntimeCollectorSink("/var/run/depgraph/runtime-trace.json"),
});

collector.recordRoute({
  source: {
    kind: "repository_path",
    path: "src/server.ts",
    nodeKind: "file",
  },
  target: {
    kind: "graph_locator",
    locator: "framework-route:/api/users",
    nodeKind: "route",
  },
  redaction: {
    headerNames: ["authorization"],
  },
});

collector.recordRpc({
  source: { kind: "node", nodeId: "route:users" },
  target: {
    kind: "http_url",
    url: "https://user:password@api.example.test/private?customer=42",
  },
});

await collector.shutdown();
```

`record`, `recordModule`, `recordCall`, `recordRoute`, and `recordRpc` are
synchronous and non-throwing. They accept only typed locator/redaction data;
header, environment, and secret values are not API fields. An `http_url`
target is reduced to lowercased scheme plus canonical `host[:port]` before it
can enter the buffer. Only accepted events receive sequence numbers.

The buffer retains a bounded contiguous prefix and drops newest observations
under event, byte, trace, or rate pressure. `flush()` coalesces concurrent
calls and retries the same canonical payload bytes. `shutdown()` is
idempotent, stops admission, aborts retry timers at its deadline, and never
throws a sink failure into the application. File sinks use same-directory
temporary files and atomic replacement; stdout writes one compact trace per
line and treats synchronous Writable queue acceptance as its non-blocking
handoff boundary. A shared guard contains asynchronous stream errors until all
accepted write callbacks settle. The OTLP adapter places the exact trace bytes
in a LogRecord body with only contract/media/session/prefix attributes.

Passing `enabled: false` returns a no-op handle before any clock read, sink
write, diagnostic callback, or timer installation. `descriptor` can be
published alongside deployment metadata, while `stats()` exposes only bounded
reason counters and never raw observation values.

## TypeScript compiler decision

The MVP is deliberately `bundled-only`. Project-local TypeScript is useful compatibility metadata, but importing it would execute JavaScript supplied by the repository being scanned. It is therefore never a compiler candidate in safe mode.

| Available input | Selection | Metadata and diagnostic | Fallback |
| --- | --- | --- | --- |
| Valid release-adjacent TypeScript 7.0.2 native compiler | Use the bundled compiler for syntax analysis plus the isolated Program / TypeChecker definition, import, re-export, type-use, exact direct-call, and closed candidate-call graph | `source=bundled`, `version=7.0.2`, `selection=bundled-only` | Not needed |
| Build-produced pinned TypeScript 7.0.2 artifact in development | The build verifies package identity/version and copies the compiler to `dist/typescript`; source-mode tests use only that fixed path | Same bundled metadata | Not needed |
| Project-local TypeScript declaration, lock entry, or in-root `node_modules/typescript/package.json` | Read and report the version as metadata only; continue with bundled 7.0.2 | `web.project_typescript_not_loaded` identifies the detected version and metadata source | Bundled compiler remains selected |
| No project-local TypeScript | Continue with bundled 7.0.2 | No project-local diagnostic | Bundled compiler remains selected |
| Source-mode bundled JavaScript API differs from the verified 7.0.2 baseline | Continue only when a worker-owned build artifact is available; never search the scan root | Record the actual bundled version and emit `web.best_effort_typescript_version` | No project/system fallback; the normal build/release gates reject this state |
| Missing, modified, non-executable, or identity-mismatched bundled compiler | Select nothing and fail the scan | Fatal error on stderr; release verification may reject the artifact before worker startup | `fail-closed`; never try project-local, `PATH`, a package manager, or the network |

The `profile_declared` event records the decision using these stable properties:

| Property | MVP value | Meaning |
| --- | --- | --- |
| `typescript_compiler_source` | `bundled` | Compiler code comes from the trusted worker/release artifact |
| `typescript_compiler_version` | `7.0.2` | Exact selected compiler version |
| `typescript_compiler_selection` | `bundled-only` | Project-local and ambient compilers are not candidates |
| `typescript_compiler_fallback` | `fail-closed` | Compiler failure cannot change the selected trust boundary |
| `typescript_analysis_mode` | `semantic-import-type-call-graph` | Program / TypeChecker emits the cumulative definition + import/re-export/type-use + exact/candidate-call slice |
| `typescript_project_local_policy` | `metadata-only` | Local version evidence may be read but local code may not be loaded |
| `typescript_project_local_loaded` | `false` | The local TypeScript module was not imported or executed |
| `typescript_typechecker_status` | `definition-import-type-call-graph-emitted` or `definition-import-type-call-graph-discarded` | The validated cumulative semantic delta was emitted, or a typed late failure discarded it atomically |
| `typescript_definition_graph_status` | `ready` or `failed` | Whether the definition delta passed worker-side validation and atomic union |
| `typescript_project_model_status` | `ready` | The isolated project admitted only inventory roots and bundled standard-library files |
| `typescript_project_config` | `worker-neutral-allowlist` | Static JSON/JSONC `paths` are normalized into worker-owned data using TypeScript 7 declaration-site semantics; `baseUrl`, config code, plugins, transforms, and an `extends` that leads to an installed package are not loaded; a package of the same workspace is read |
| `typescript_static_config_files` / `typescript_path_mappings` | decimal counts | Auditable counts of admitted static config files and normalized alias patterns |
| `typescript_module_resolution` | `inventory-only` | Relative and admitted static-alias resolution can see virtual inventory files but not the host or project package tree |
| `typescript_semantic_graph_emission` | `definition-import-type-call-graph-v2` | Canonical definitions plus import/re-export/type-use sites, exact `call`/`calls`, and closed candidate `call`/`may_call` edges are allowed; a detected framework additionally requires a complete framework capability ledger |
| `typescript_semantic_node_count` | decimal count | Auditable total of repository-owned `symbol` and `type` nodes; external/unknown sentinels are excluded |
| `typescript_semantic_relation_count` | decimal count | Auditable total of definition relations plus semantic dependency edges |
| `typescript_semantic_site_count` | decimal count | Auditable total of semantic-primary import, re-export, type-use, and call sites |
| `typescript_semantic_call_site_count` | decimal count | Auditable subset of semantic sites whose kind is `call` |
| `typescript_semantic_issue_count` | decimal count | Auditable bounded semantic issue total |
| `typescript_semantic_diagnostics` / `typescript_emitted_semantic_diagnostics` | decimal counts | Total and retained deterministic TypeChecker diagnostics; either nonzero count blocks `semantic-complete` |
| `typescript_release_gate` | `release-gate-pending` or `release-gate-verified` | Only a core-attested extracted archive receives the verified value |
| `project_code_executed` | `false` | No project code, hook, plugin, script, or executable config ran |

The legacy `bundled_typescript`, `typescript_syntax_compiler`, `typescript_compiler_processes`, and `typescript_project_filesystem` properties remain available for protocol compatibility.

## Safe-read and execution boundary

Safe mode may read inventory-approved source files plus a narrow allowlist of metadata. Every reader confines canonical paths to the canonical scan root; metadata reads do not grant permission to load the corresponding module or executable.

- TypeScript/JavaScript/Astro source bytes needed for lexical or syntactic analysis.
- Workspace `package.json` files, supported text lockfiles, `.pnp.data.json`, and `.git/config` repository identity data.
- `.yarnrc.yml` beside a `yarn.lock`, of which only `catalog` and `catalogs` are used.
- In-root installed-package manifests needed for package export resolution or project-local TypeScript version metadata.
- JSON/JSONC TypeScript configuration and recognized framework configuration source needed for static literal extraction.
- Existing generated evidence such as TanStack `routeTree.gen.*`.

Out-of-root symlinks and unreadable files are rejected. Source inventory failures are explicit skipped coverage; unavailable optional metadata is treated as absent or produces a role-specific diagnostic and must never cause module loading. The native TypeScript compiler receives only inventory-approved source bytes, bundled standard-library declarations, and a worker-owned project through an isolated virtual filesystem. The project fixes `moduleResolution=bundler`, `module=preserve`, `target=esnext`, `noEmit`, empty `plugins`/`types`/`typeRoots`, and normalized repository-relative `paths` data admitted from static JSON/JSONC. Each file takes `paths` from the nearest `tsconfig.json`/`jsconfig.json` and the projects in its `references` that contain the file. A child `paths` declaration replaces the complete parent option, substitutions are relative to the config that declared it, and `baseUrl`, which TypeScript 7 removed, is deliberately ignored. `web.static_config_runtime_ignored` names the config that sets it, and an import that would need it stays unresolved with the reason `tsconfig_base_url_not_applied`. `rootDirs` and `moduleSuffixes` apply to relative imports, and `moduleSuffixes` also to `paths`. When several files match, such as `button.ios.ts` and `button.ts`, all of them are candidates with the reason `tsconfig_file_lookup_not_unique`. The isolated project never gets `moduleSuffixes`, so a call through an import that needs one stays unresolved with the reason `tsconfig_module_suffix_not_followed`. It gets `rootDirs` only when every project of the scanned sources has the same ones. Raw tsconfig files, the repository root, and its `node_modules` tree are not visible to the compiler process.

Safe mode must never:

- `import`, `require`, or otherwise initialize project-local TypeScript, framework modules, loaders, or plugins;
- evaluate `.pnp.cjs`, executable configuration, package-manager hooks, lifecycle scripts, or repository commands;
- ask a package manager, `PATH`, or the network to discover or install another compiler;
- follow configuration into an executable `extends`, plugin, transform, or module-resolution hook; or
- fall back from the isolated compiler filesystem to the host or repository filesystem.

Framework configuration files may be read as text. Only supported literal fields such as Next.js `basePath`/`pageExtensions`, Astro `base`/`srcDir`, and TanStack `basepath`/`routesDirectory`/`generatedRouteTree` are applied. Dynamic expressions and executable hooks are not evaluated.

## Failure and diagnostic contract

| Condition | Safe-mode behavior | Reporting |
| --- | --- | --- |
| Project-local TypeScript is outside the verified bundled version, is a range, or cannot be selected safely | Continue with the bundled isolated scaffold; do not load the local package | `web.project_typescript_not_loaded` with the observed version/range and manifest or lockfile source |
| Bundled compiler is missing or fails artifact/identity checks | Abort before emitting a partial graph; do not use another compiler | Fatal stderr error and non-zero worker exit; release preflight can fail earlier |
| Compiler crashes, its protocol fails, or its 30-second internal deadline expires | Close or kill and reap the compiler, abort the scan, and emit no graph result | Bounded failed profile plus `web.typescript_project_model_failed`, stable `compiler_protocol_failure`/`compiler_timeout`, empty completeness, and non-zero worker exit; the core worker deadline remains an outer bound |
| Configuration contains a supported static literal | Apply that literal without evaluating the module | `web.static_config_literal_applied` |
| Configuration contains a dynamic value or executable hook | Ignore the value/hook; do not guess a resolved value | `web.static_config_unresolved` or `web.static_config_runtime_ignored`, plus `web.executable_config_not_executed`; unresolved input reduces completeness where applicable |
| A required workspace manifest, supported lockfile, recognized config, or inventoried source cannot be read or parsed safely | Skip the affected interpretation instead of assuming success | A bounded file-specific diagnostic and incomplete coverage accounting. For a lockfile or TypeScript config that several analysis units read, one unit reports the diagnostic and every unit whose package reads it records `project_metadata_unresolved` |
| Optional installed-package metadata is absent, malformed, unreadable, or outside the root | Treat the metadata as unavailable; never load package code to recover it | Resolution remains candidate/unresolved where applicable; no compiler selection change |
| Semantic issue, compiler diagnostic, unsupported/skipped/unresolved input, late semantic-delta rejection, or incomplete detected-framework capability | Retain the syntax graph and semantic ledger where valid, but do not overstate completeness | `semantic-complete` is absent and coverage records a stable incompleteness reason |

The absence of a project-local compiler is normal, not an error. A detected local compiler never changes the selected source or version. Fatal compiler or project-model failures publish a bounded failed profile and `web.typescript_project_model_failed` diagnostic, keep completeness empty, and exit non-zero. They never publish syntax-only success or a semantic graph.

## TypeChecker graph-activation acceptance matrix

The isolated Program / TypeChecker now emits the cumulative `definition-import-type-call-graph-v2` slice on every successful Web scan. Imports, re-exports, named type occurrences, and admitted non-module-loader call expressions, constructor calls, and tagged templates are classified as `resolved`, `candidates`, `external`, or `unresolved`. A call can become a candidate only when worker-owned flow analysis proves a complete, immutable local `const` function-value flow, or a `const` receiver initialized by a closed finite flow of zero-argument `new Class()` expressions (a direct expression or conditional). For the latter, every class must be non-inheriting and contain only direct methods—no decorators, constructor, fields, accessors, static blocks, or other members—and the receiver must have exactly one non-declaration use: the nonoptional direct method or tagged invocation under analysis. Every canonical target is retained in sorted order and produces a same-site `may_call` edge. A profile may claim `semantic-complete` only when syntax coverage is complete, the emitted v2 delta and worker-owned project model are ready, skipped/unsupported/unresolved/semantic-issue/compiler-diagnostic counts are all zero, and `project_code_executed=false`; candidate and external sites do not block that claim. Detected Next.js, Astro, TanStack Router, and TanStack Start profiles must additionally report every required common and framework-specific capability as complete. Semantic output does not change the `bundled-only` compiler decision; any future project-local execution mode requires a separate threat-model decision and an explicit, non-safe profile.

Named repository bindings resolve to canonical `symbol` or `type` nodes. The module-level occurrence kinds `namespace_import`, `side_effect_import`, `empty_import`, `import_equals`, `require_call`, `dynamic_import`, `import_type`, `namespace_reexport`, `empty_reexport`, and `export_star` use a repository `file` as their concrete repository target; no other occurrence may weaken a named binding to its containing file. The one exception is a file that has no definitions in the graph, such as JSON or an image: a named import, re-export, or type use of it leads to that file. The compiler receives the contents of each imported JSON file that is valid, at most 1 MiB in size, nested at most 100 levels deep, and within 8 MiB in total; a declaration such as `declare module "*.txt"` settles the other files. A present file without either is unresolved with `asset_type_declaration_unavailable`. Empty import/export clauses are preserved as their own module-level occurrences so that `type_only` remains truthful. When the current definition vocabulary cannot represent a repository export, the worker records an explicit fallback reason instead of fabricating exact symbol resolution. Existing source-phase import/re-export sites and edges remain in the graph alongside the semantic sites and are never overwritten.

Every `web_import` and `web_reexport` site uses its evidence file as the source node. A `type_use` site uses its enclosing canonical `symbol` or `type`; only an occurrence without a representable enclosing declaration may fall back to that same evidence `file`. A `call` site always uses a canonical callable symbol, or a deterministic `generated_module_initializer` symbol declared by the source file for top-level execution. This Web-only fallback does not weaken the Rust semantic source contract.

Known Node.js builtin specifiers use canonical `node:*` external identities with `external` status and `exact` precision. Explicit forms such as `node:fs` retain that locator, while valid bare forms such as `fs`, `fs/promises`, and `path` normalize to `node:fs`, `node:fs/promises`, and `node:path`. Unknown `node:*` names fail closed as unresolved and builtins are never synthesized as unknown-version npm packages. The worker carries its own list of builtins, the union of Node.js 24 and 26, so the result does not depend on the Node.js version that runs it. Modules such as `node:sqlite` and `node:ffi` are listed only with the prefix, and their bare names remain ordinary packages. When Node.js 26 cannot load a module without a CLI flag (for example `node:vfs` and `--experimental-vfs`), the evidence of the source edge to it records the flag as `node_cli_flag`.

Every TypeChecker-primary import/re-export/type-use site and edge carries a boolean `properties.type_only`. It is always `true` for `type_use` and `import_type`, always `false` for runtime-only side-effect imports, `require()` calls, and dynamic imports, and follows the syntax marker for named/default/namespace imports, `import = require()`, and re-exports. Call evidence deliberately omits import-only metadata and instead records `call_kind`, `dispatch`, the exact occurrence span, and compiler provenance. Candidate call evidence additionally records the non-empty flow `algorithm`; exact, external, and unresolved calls must omit it. Missing or contradictory metadata discards the semantic delta atomically.

The same evidence carries `module_specifier` for every import/re-export occurrence and `imported_name` for named/default/namespace bindings, `import = require()`, and type uses. Valid quoted empty module/export names remain empty strings rather than being conflated with missing or computed syntax; quoted `"*"` and `"="` names likewise remain ordinary named bindings. Module specifiers have no reserved `binding:` prefix. Their occurrences are retained as unresolved when they cannot resolve. The public site specifier must equal `module_specifier` for import/re-export sites and `imported_name` for type-use sites. A TypeScript `resolution-mode` attribute is preserved as `resolution_mode=import|require` only when it is the declaration's sole attribute and the complete declaration is type-only, including JSDoc import attributes. The implicit CommonJS phase of `import = require()` is internal resolver state and is never exposed as `resolution_mode`. Legacy `assert` syntax is retained only as an explicit `syntax_invalid` occurrence because the pinned compiler reports TS2880. The worker and core independently attest these shapes; malformed or contradictory metadata discards the semantic delta.

An exact `calls` edge is emitted only when the caller has a canonical execution scope, the resolved signature correlates to one repository declaration, and dispatch is statically closed: a direct function/constructor, static or private method, `super`, or a method invoked on a syntactically fresh expression. Closed candidates are deliberately separate: immutable local `const` aliases and complete conditional branches of direct local callables use `typescript-closed-local-call-flow-v1`; `typescript-closed-local-fresh-instance-flow-v1` requires a `const` receiver initialized by a closed finite flow of zero-argument `new Class()` branches (a direct expression or conditional). Each class must be a non-inheriting plain class declaration with only direct methods (no decorators, constructor, fields, accessors, static blocks, or other members), and the receiver must have exactly one non-declaration use: the direct nonoptional method or tagged invocation being analyzed. Both remain `candidates / overapprox` even with one target and emit one `may_call` per canonical target. Stdlib and workspace-external declarations use an `external_system` sentinel. Mutable aliases, parameters, fields, returns, incomplete branches, candidate-receiver constructor arguments or constructors, class fields/accessors/static blocks/decorators/non-method members, inheritance, every receiver alias/property read or write/argument/return/capture/escape/second use, overloads, unions, interface signatures, open receiver dispatch, missing declarations, broken source, and callable bodies without a canonical definition remain reason-bearing unresolved call sites targeting `unknown_target`.

| Fixture | Required assertion before each later semantic slice activation |
| --- | --- |
| No local TypeScript and ordinary supported sources | The pinned bundled compiler is selected; types and module targets are deterministic; `project_code_executed=false` |
| Local TypeScript exactly matches 7.0.2 | Version is reported as metadata only; the local module is not loaded; bundled compiler identity remains in the profile |
| Older, newer, prerelease, invalid, or semver-range local version | A bounded `web.project_typescript_not_loaded` diagnostic identifies the value and source; no compatibility guess or compiler fallback occurs |
| Multiple workspace packages declare different TypeScript versions | Every distinct package/version source is reported deterministically while one bundled compiler is used for the scan |
| Malicious `node_modules/typescript`, tsconfig plugin, `.pnp.cjs`, or executable framework config | Marker code is never executed and no repository-controlled module appears in the worker/compiler module graph |
| Static JSON/JSONC config with supported options | Only explicitly allowed data affects the neutral program; config plugins and executable `extends` remain disabled |
| Project references | A file uses the `paths` of the nearest config or of the projects it references directly, whichever contain the file by `files`/`include`/`exclude`; projects that disagree leave candidates, and a missing or invalid reference is reported. `tsc -b` output is not followed |
| Dynamic config, plugin-defined virtual modules, or code-based route construction | Unsupported semantics remain candidate/unresolved with diagnostics and complete ledger accounting, never guessed as exact |
| Missing/corrupt compiler, compiler crash, malformed protocol, and forced timeout | The scan fails closed, terminates its child process, emits no partial graph, and never falls back to local/system code |
| Same repository at different checkout paths and repeated runs | Profile identity, graph IDs, diagnostics, and ordering are stable apart from scan-scoped fields |

TypeChecker release acceptance additionally requires exact evidence spans, separate type and runtime targets where they differ, bounded diagnostics, coverage conservation (`discovered = emitted + skipped`), resource deadlines, and regression tests proving that no project-controlled code executed.

The semantic slice rejects inventories above 50,000 source files before any remote `getSourceFile` AST transfer. The 1,000,000-node limit is enforced while traversing transferred trees because the async compiler API exposes each source AST as one remote object rather than a count-only preflight.

## Static coverage

Static coverage includes npm/pnpm/Yarn/Bun workspace and lockfile discovery (including `.pnp.data.json` without loading `.pnp.cjs`), TypeScript/JavaScript ESM and CommonJS dependency sites, `tsconfig.json`/`jsconfig.json` path aliases, conditional workspace package exports, and filesystem routes for Next.js, Astro, TanStack Router, and TanStack Start. Existing TanStack `routeTree.gen.*` files are treated as generated evidence. Production package edges retain dependency/peer/optional kinds and exclude dev-only manifest declarations.

The bundled TypeScript 7.0.2 lexical API is used for deterministic dependency inventory and context-aware import/require recognition. In addition, one pinned native TypeScript 7.0.2 compiler process parses every `.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, and `.cjs` file per scan. Syntactic diagnostics drive unsupported-syntax coverage; bounded Program, global, and semantic diagnostics accompany the isolated TypeChecker definition/import/type/call graph. Semantic primary evidence and source supporting evidence retain the canonical source span, profile, and compiler version; candidates and all emitted events use canonical ordering.

Release archives keep the native compiler and its standard library tree under `libexec/typescript/lib`. The release manifest pins the component version, entry point, and canonical whole-tree SHA-256, so the `depgraph` core launcher rejects missing, added, symlinked, or modified files before the Web worker starts. The Web worker manifest also attests TypeScript `7.0.2`, the sorted versioned capability set, and the exact `astro-parser-wasm@4.0.0` and `typescript-native-compiler@7.0.2` runtime component identities. Its `--version` handshake must report the same TypeScript and capability unit; manifest or handshake omissions, additions, order changes, unknown fields, and version mismatches fail closed. Direct worker execution trusts its adjacent installation and is intended for protocol development; the verified safe-scan integrity contract requires launching through `depgraph`.

Astro frontmatter is parsed by the bundled Astro compiler 4.0.0; the release directory must keep the whole-tree-attested `astro/astro.wasm` component next to `worker.mjs`. If compiler positions are unavailable, the worker falls back to a source tokenizer and emits heuristic evidence plus a diagnostic.

`DEPGRAPH_PROFILE_CONFIG` accepts the core-provided JSON object `{ "web_environments": [...] }`. Values are normalized, deduplicated, and sorted into the stable profile identity and canonical edge/site conditions; the default is production browser + server.

TypeChecker semantic diagnostics and the definition/import/re-export/type-use/exact/candidate-call graph run inside the isolated compiler boundary. Candidate inference is limited to the audited closed local flows above; plugin-defined virtual modules, code-based route construction, and all other dynamic call flows remain unresolved or diagnostic-only in safe mode. A late validation failure discards the complete semantic delta, including its sites, edges, generated module-initializer symbols, and semantic-only sentinels, while retaining the source dependency graph.

Source-phase runtime syntax resolution retains target-specific browser/server/package branches: each candidate edge carries its branch condition, while the dependency site carries their canonical union. TypeChecker semantic refinement instead mirrors the pinned TypeScript Bundler resolver's neutral condition set. It selects `import` or `require` from the actual occurrence (or an accepted resolution-mode attribute), enables `types` and applicable `types@` selectors for value and type-only occurrences alike, accepts `default`, and activates browser, node, mode, or arbitrary custom conditions only when the `customConditions` of the source's project name them. Projects of one source that differ give candidates. Installed packages are read without custom conditions. A semantic site therefore does not become a browser/server candidate merely because both environments are present in the scan profile. Condition objects use declaration-order first-match semantics, so an active `default` shadows later keys. Missing type probes and malformed or nonmatching `types@` selectors continue as the pinned compiler does; terminal invalid or blocked runtime branches, incomplete runtime profile results, and traversal-budget exhaustion fail closed instead of selecting a later runtime condition. The exception is the `exports` of a workspace package that branch on a custom condition: whether it holds at runtime is unknown, so the branches that have a file stay candidates, and the reason records the missing ones.
