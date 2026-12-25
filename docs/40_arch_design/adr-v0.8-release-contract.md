# ADR: v0.8 release, Python analysis, and impact interfaces

- Status: Proposed
- Date: 2026-12-26
- Related: [v0.7 contract](adr-v0.7-release-contract.md), [Python static adapter](adr-python-static-adapter.md), #680–#711, #855–#867, #874
- Contract: `stable-release-gate-v2`

## Decision

v0.8.0 introduces a separate `refs/heads/release/0.8` maintenance line because scans now analyze Python sources, and because the CLI and MCP gain new impact interfaces. The signed tag, remote `main`, and this maintenance ref must identify the same reviewed commit after the exact twelve-job Full CI succeeds. The v0.7 maintenance ref stays at the published v0.7.8 source `5ee7b4b01ebc0f4c42779db518c69b02ee8617e6`, and published releases remain immutable history.

The Python worker is embedded in the `depgraph` binary and runs with an external `python3` 3.11 or later on POSIX systems. It keeps its own adapter version, `0.1.0`; the Rust, Go, and Web adapters use the product version. A mixed scan without `--strict` keeps the results of the other languages when only the Python worker is unavailable or fails. A Python-only scan and a scan with `--strict` report that failure.

The CLI adds `deleted-impact`, `affected-tests`, path-list and edge-kind inputs, report formats, `--fail-on`, and scan target selection. When a traversal limit stops `impact`, the CLI still exits with code 3 unless the caller passes `--allow-partial`.

MCP `graph_impact_get` accepts exactly one of `selector`, `changed_ref`, and `paths`. It returns `RESOURCE_EXHAUSTED` when a traversal limit stops the query and has no partial-result option.

## Persisted and wire contracts

Store schema `20`, operation journal schema `6`, worker protocol `1.0`, `depgraph-mcp-tools-v1`, and `depgraph-operation-v2` remain unchanged. No new storage migration is required from v0.7.7 or v0.7.8. New MCP fields and CLI JSON fields are additive, but consumers that reject unknown fields must update.

`depgraph mcp setup` and `update` place managed artifacts under the operating system's local data directory instead of its cache directory. A registration that still points to the old location is reported by `status` and repaired by `update`.

The schema-13 migration fixture, schema-17 v0.5.4 history, code-health dogfood reports, package checks, four native targets, compiler packs, SBOM, licenses, and post-publish evidence remain required. Native query and profile digest pins must come from measured semantic and cross-checkout determinism checks for v0.8.0; observation runs do not authorize publication.

## Release conditions

The release PR requires the existing local gate, green PR checks, resolved review conversations, and independent approval. The frozen main commit then passes the exact twelve-job Full CI with `extra_native_packages=true`. Only that source may create `release/0.8` and the signed annotated `v0.8.0` tag. Release publication, public-byte verification, npm Trusted Publishing, and the Homebrew update follow the existing procedures.

The `pr-impact` Action keeps `0.7.8` as its default CLI version in the release PR, because it downloads a published release. A separate change may move the default after v0.8.0 is published.

Until the official v0.8.0 Release and matching post-publish evidence exist, v0.7.8 remains the latest published stable release. See [the v0.8.0 release notes](../releases/v0.8.0.md) for user migration steps.
