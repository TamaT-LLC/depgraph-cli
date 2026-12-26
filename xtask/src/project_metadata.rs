use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::Value;

use super::{
    AGENT_DOGFOOD_CODE_HEALTH_REPORT_PATH, AGENT_DOGFOOD_CODE_HEALTH_REPORT_SHA256,
    AGENT_DOGFOOD_REPORT_PATH, AGENT_DOGFOOD_REPORT_SHA256, CURRENT_FULL_CI_RUN_FIXTURE_PATH,
    CURRENT_FULL_CI_RUN_FIXTURE_SHA256, MCP_OPERATION_CONTRACT_VERSION, MCP_TOOL_CONTRACT_VERSION,
    PROJECT_LICENSE_EXPRESSION, PROJECT_LICENSES, RELEASE_TARGETS, RUST_SOURCE_COPYRIGHT,
    RUST_SOURCE_COPYRIGHT_SHA256, RUST_SOURCE_LICENSE_MIT, RUST_SOURCE_LICENSE_MIT_SHA256,
    RUST_SYSROOT_TOOLCHAIN_VERSION, STABLE_RELEASE_BASELINE_STATUS,
    STABLE_RELEASE_GATE_SCHEMA_VERSION, STABLE_RELEASE_MAINTENANCE_BRANCH, STABLE_RELEASE_VERSION,
    STABLE_UPGRADE_SOURCE_FIXTURE_PATH, STABLE_UPGRADE_SOURCE_FIXTURE_SHA256,
    STABLE_UPGRADE_SOURCE_VERSION, V0_4_RC6_AARCH64_APPLE_ARCHIVE_SHA256,
    V0_4_RC6_AARCH64_APPLE_BINARY_SHA256, V0_4_RC6_TAG_COMMIT, V0_4_STABLE_RELEASE_BASELINE_COMMIT,
    V0_4_STABLE_RELEASE_BASELINE_DIGEST, V0_4_STABLE_RELEASE_BASELINE_TREE,
    V0_4_STABLE_RELEASE_MAINTENANCE_BRANCH, V0_5_RC6_FULL_CI_RUN_FIXTURE_PATH,
    V0_5_RC6_FULL_CI_RUN_FIXTURE_SHA256, VERSION, mcp_package_smoke, read_lf_normalized_text,
    release_compatibility, sha256_file, v0_4_stable_release_baseline_digest,
    verify_stable_release_source_guard,
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GithubActionsPolicy {
    schema_version: String,
    pub(crate) actions: Vec<GithubActionPin>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GithubActionPin {
    pub(crate) identity: String,
    pub(crate) sha: String,
    reviewed_upstream_ref: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecurityDisclosureDryRun {
    schema_version: String,
    scenario_id: String,
    candidate_digest: String,
    private_route: String,
    raw_report_retained: bool,
    phases: Vec<SecurityDisclosurePhase>,
    fork_secret_access: bool,
    release_secret_access_before_verified_release: bool,
    completed: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecurityDisclosurePhase {
    id: String,
    owner_role: String,
    evidence_digest: String,
}

pub(crate) fn verify_github_actions_security(root: &Path) -> Result<()> {
    let policy_path = root.join(".github/actions-policy.json");
    let policy: GithubActionsPolicy = serde_json::from_slice(&fs::read(&policy_path)?)
        .context("GitHub Actions policy is not closed valid JSON")?;
    if policy.schema_version != "github-actions-policy-v1" || policy.actions.is_empty() {
        bail!("GitHub Actions policy version or action inventory is invalid");
    }
    let mut pins = BTreeMap::new();
    let mut prior_identity = None;
    for action in &policy.actions {
        if prior_identity.is_some_and(|prior| prior >= action.identity.as_str())
            || !valid_action_identity(&action.identity)
            || !is_lower_hex_len(&action.sha, 40)
            || !valid_reviewed_action_ref(&action.reviewed_upstream_ref)
            || pins
                .insert(action.identity.as_str(), action.sha.as_str())
                .is_some()
        {
            bail!("GitHub Actions policy pins must be canonical, unique, and immutable");
        }
        prior_identity = Some(action.identity.as_str());
    }

    let workflow_root = root.join(".github/workflows");
    let mut workflows = fs::read_dir(&workflow_root)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    workflows.retain(|path| {
        matches!(
            path.extension().and_then(|extension| extension.to_str()),
            Some("yml" | "yaml")
        )
    });
    workflows.sort();
    if workflows.is_empty() {
        bail!("GitHub workflow inventory is empty");
    }
    let mut used_actions = BTreeSet::new();
    for path in workflows {
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
            bail!("GitHub workflow must be a regular non-symlink file");
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .context("GitHub workflow has a non-UTF-8 name")?;
        let workflow = fs::read_to_string(&path)?;
        verify_workflow_policy_text(name, &workflow, &pins, &mut used_actions)?;
    }
    if used_actions
        != pins
            .keys()
            .map(|identity| (*identity).to_owned())
            .collect::<BTreeSet<_>>()
    {
        bail!("GitHub Actions policy contains an unused or unlisted action identity");
    }

    verify_ci_affected_scope_script(root)?;

    let dry_run_bytes = fs::read(root.join("security/disclosure-dry-run-v1.json"))?;
    verify_security_disclosure_dry_run(&dry_run_bytes)?;
    let threat_model = fs::read_to_string(
        root.join("docs/40_arch_design/github-actions-security-threat-model.md"),
    )?
    .replace("\r\n", "\n")
    .replace('\r', "\n");
    for required in [
        "`github-actions-policy-v1`",
        "Pull requests, fork branches",
        "does not interpolate the `secrets` expression",
        "Only the final `publish` job receives job-scoped",
        "`release-post-publish-evidence-v1`",
        "Every one of the 42 pre-evidence public assets",
        "The stable source guard handles `workflow_run` metadata without checking out",
        "The v0.5.0 post-publish recovery workflow is an incident-specific read-only",
        "It cannot upload or replace an\nasset, move a tag, change a check conclusion, or delete a run.",
        "Only the npm publisher receives job-scoped `id-token: write`",
        "The OIDC-capable npm job performs no checkout\nand executes no repository script.",
        "Manual dispatches retain the same read-only and\nsecret-free boundary",
        "The path filter diffs with `--no-renames`",
        "skips their expensive steps only when every changed path",
        "widening what a job may skip requires a reviewed xtask\nchange.",
        "`.github/actions-policy.json` is the canonical allowlist",
        "A mutable tag or branch is never a temporary fallback.",
        "| Fork changes a workflow to print a secret |",
        "| `workflow_run` executes attacker code with write token |",
        "| Post-publish recovery rewrites release history |",
        "The Dependabot auto-merge workflow is the only `pull_request_target` workflow.",
        "The `eligible` job succeeds only for a semver patch or semver minor update.",
        "| A pull request steers the Dependabot merge token |",
    ] {
        if !threat_model.contains(required) {
            bail!("GitHub Actions threat model is missing {required:?}");
        }
    }
    Ok(())
}

pub(crate) const RECOVERY_PINNED_NODE_SETUP_STEP: &str = concat!(
    "      - uses: actions/setup-node@820762786026740c76f36085b0efc47a31fe5020 # v7.0.0\n",
    "        with:\n",
    "          node-version: 24.18.0\n",
);
const RECOVERY_PINNED_NODE_SETUP_HEADER: &str =
    "      - uses: actions/setup-node@820762786026740c76f36085b0efc47a31fe5020 # v7.0.0";
const RECOVERY_VERIFIER_HEADER: &str =
    "      - name: Verify the immutable v0.5.0 public closure and recover its Agent host canary";
pub(crate) const RECOVERY_VERIFIER_RUN: &str =
    "        run: scripts/release-post-publish-recovery.sh";
pub(crate) const NPM_POST_PUBLISH_RETRY_BLOCK: &str = concat!(
    "            published=false\n",
    "            for attempt in {1..60}; do\n",
    "              if npm view \"${package}@${version}\" dist.integrity --json >\"$view_output\" 2>\"$view_error\"; then\n",
    "                actual_integrity=\"$(jq -er '.' \"$view_output\")\"\n",
    "                if test \"$actual_integrity\" != \"$expected_integrity\"; then\n",
    "                  echo \"published npm integrity differs for ${package}@${version}\" >&2\n",
    "                  exit 1\n",
    "                fi\n",
    "                published=true\n",
    "                break\n",
    "              fi\n",
    "              if ! grep -q 'E404' \"$view_error\"; then\n",
    "                cat \"$view_error\" >&2\n",
    "                exit 1\n",
    "              fi\n",
    "              if test \"$attempt\" -lt 60; then\n",
    "                echo \"waiting for npm registry visibility: ${package}@${version} (${attempt}/60)\" >&2\n",
    "                sleep 30\n",
    "              fi\n",
    "            done\n",
    "            if test \"$published\" != \"true\"; then\n",
    "              echo \"npm registry did not expose ${package}@${version} within 30 minutes\" >&2\n",
    "              exit 1\n",
    "            fi\n",
);

const DEPENDABOT_AUTO_MERGE_WORKFLOW: &str = r#"name: Dependabot auto-merge

on:
  pull_request_target:
    types: [opened, synchronize, reopened]
    branches: [main]
  workflow_run:
    workflows: ["CI"]
    types: [completed]

permissions: {}

jobs:
  classify:
    if: ${{ github.event_name == 'pull_request_target' && github.actor == 'dependabot[bot]' && github.event.pull_request.user.login == 'dependabot[bot]' }}
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions:
      contents: read
      pull-requests: read
    outputs:
      update_type: ${{ steps.metadata.outputs.update-type }}
    steps:
      - name: Read the Dependabot update type
        id: metadata
        uses: dependabot/fetch-metadata@25dd0e34f4fe68f24cc83900b1fe3fe149efef98 # v3.1.0

  eligible:
    needs: classify
    if: ${{ github.event_name == 'pull_request_target' && (needs.classify.outputs.update_type == 'version-update:semver-patch' || needs.classify.outputs.update_type == 'version-update:semver-minor') }}
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions:
      statuses: write
    steps:
      - name: Record the eligible head on its SHA
        env:
          GH_TOKEN: ${{ github.token }}
          HEAD_SHA: ${{ github.event.pull_request.head.sha }}
          PR_NUMBER: ${{ github.event.pull_request.number }}
        run: |
          set -euo pipefail
          gh api --method POST "repos/${GITHUB_REPOSITORY}/statuses/${HEAD_SHA}" \
            -f state=success \
            -f context=dependabot-auto-merge \
            -f description="pr=${PR_NUMBER} sha=${HEAD_SHA}"

  ineligible:
    needs: classify
    if: ${{ github.event_name == 'pull_request_target' && needs.classify.outputs.update_type != '' && needs.classify.outputs.update_type != 'version-update:semver-patch' && needs.classify.outputs.update_type != 'version-update:semver-minor' }}
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions:
      statuses: write
    steps:
      - name: Record that the head is not eligible
        env:
          GH_TOKEN: ${{ github.token }}
          HEAD_SHA: ${{ github.event.pull_request.head.sha }}
          PR_NUMBER: ${{ github.event.pull_request.number }}
        run: |
          set -euo pipefail
          gh api --method POST "repos/${GITHUB_REPOSITORY}/statuses/${HEAD_SHA}" \
            -f state=failure \
            -f context=dependabot-auto-merge \
            -f description="pr=${PR_NUMBER} sha=${HEAD_SHA}"

  merge:
    if: ${{ github.event_name == 'workflow_run' && github.event.workflow_run.conclusion == 'success' && github.event.workflow_run.event == 'pull_request' && github.event.workflow_run.head_repository.full_name == github.repository }}
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    concurrency:
      group: dependabot-merge-${{ github.event.workflow_run.head_sha }}
      cancel-in-progress: false
    permissions:
      checks: read
      pull-requests: read
      statuses: read
    steps:
      - name: Decide whether the head can merge
        id: gate
        env:
          GH_TOKEN: ${{ github.token }}
          GH_REPO: ${{ github.repository }}
          EXPECTED_HEAD: ${{ github.event.workflow_run.head_sha }}
        run: |
          set -euo pipefail
          pulls="$(gh api "repos/${GITHUB_REPOSITORY}/commits/${EXPECTED_HEAD}/pulls")"
          match="$(jq -c --arg head "$EXPECTED_HEAD" '[.[] | select(.head.sha == $head and .base.ref == "main" and .user.login == "dependabot[bot]" and .state == "open")]' <<<"$pulls")"
          count="$(jq 'length' <<<"$match")"
          if [[ "$count" != 1 ]]; then
            echo "merge=false" >> "$GITHUB_OUTPUT"
            echo "found ${count} open Dependabot pull requests for ${EXPECTED_HEAD}"
            exit 0
          fi
          pr_number="$(jq -r '.[0].number' <<<"$match")"
          bad="$(gh api --paginate --slurp "repos/${GITHUB_REPOSITORY}/pulls/${pr_number}/commits" | jq '[.[][] | select(.author.login != "dependabot[bot]" or (.committer.login != "web-flow" and .committer.login != "dependabot[bot]"))] | length')"
          if [[ "$bad" != 0 ]]; then
            echo "pull request ${pr_number} has a commit Dependabot did not author" >&2
            exit 1
          fi
          deadline="$((SECONDS + 600))"
          record=""
          while true; do
            statuses="$(gh api "repos/${GITHUB_REPOSITORY}/commits/${EXPECTED_HEAD}/statuses")"
            record="$(jq -c --arg ctx dependabot-auto-merge '[.[] | select(.context == $ctx)] | .[0] // empty' <<<"$statuses")"
            if [[ -n "$record" ]]; then
              break
            fi
            if (( SECONDS >= deadline )); then
              echo "merge=false" >> "$GITHUB_OUTPUT"
              echo "classification status is missing for ${EXPECTED_HEAD}"
              exit 0
            fi
            sleep 15
          done
          state="$(jq -r '.state' <<<"$record")"
          description="$(jq -r '.description' <<<"$record")"
          creator="$(jq -r '.creator.login' <<<"$record")"
          if [[ "$state" != "success" || "$description" != "pr=${pr_number} sha=${EXPECTED_HEAD}" || "$creator" != "github-actions[bot]" ]]; then
            echo "merge=false" >> "$GITHUB_OUTPUT"
            echo "classification status is ${state} by ${creator} for ${description}"
            exit 0
          fi
          required="$(gh pr checks "$pr_number" --required --json name,bucket)"
          verdict="$(jq -r 'if any(.[]; .bucket != "pass") then "blocked" elif (["go","rust","web"] - map(.name)) != [] then "missing" else "pass" end' <<<"$required")"
          if [[ "$verdict" != "pass" ]]; then
            echo "merge=false" >> "$GITHUB_OUTPUT"
            echo "required checks are ${verdict}"
            exit 0
          fi
          {
            echo "merge=true"
            echo "pr_number=${pr_number}"
            echo "head_sha=${EXPECTED_HEAD}"
          } >> "$GITHUB_OUTPUT"
      - name: Issue a repository-scoped App token
        id: app-token
        if: ${{ steps.gate.outputs.merge == 'true' }}
        uses: actions/create-github-app-token@bcd2ba49218906704ab6c1aa796996da409d3eb1
        with:
          client-id: ${{ vars.DEPENDABOT_MERGE_APP_CLIENT_ID }}
          private-key: ${{ secrets.DEPENDABOT_MERGE_APP_PRIVATE_KEY }}
          owner: TamaT-LLC
          repositories: depgraph-cli
          permission-contents: write
          permission-pull-requests: write
      - name: Squash merge the eligible head
        if: ${{ steps.gate.outputs.merge == 'true' }}
        env:
          GH_TOKEN: ${{ steps.app-token.outputs.token }}
          GH_REPO: ${{ github.repository }}
          PR_NUMBER: ${{ steps.gate.outputs.pr_number }}
          EXPECTED_HEAD: ${{ steps.gate.outputs.head_sha }}
        run: |
          set -euo pipefail
          if response="$(gh api --method PUT "repos/${GITHUB_REPOSITORY}/pulls/${PR_NUMBER}/merge" -f merge_method=squash -f sha="$EXPECTED_HEAD")" \
            && [[ "$(jq -r '.merged' <<<"$response")" == "true" ]]; then
            exit 0
          fi
          state="$(gh pr view "$PR_NUMBER" --json state --jq .state)"
          if [[ "$state" == "MERGED" ]]; then
            echo "pull request ${PR_NUMBER} is already merged"
            exit 0
          fi
          exit 1
"#;

pub(crate) fn verify_workflow_policy_text(
    name: &str,
    workflow: &str,
    pins: &BTreeMap<&str, &str>,
    used_actions: &mut BTreeSet<String>,
) -> Result<()> {
    let normalized_workflow = workflow.replace("\r\n", "\n").replace('\r', "\n");
    let workflow = normalized_workflow.as_str();
    let write_permissions = write_permission_scopes(workflow);
    if (workflow.contains("pull_request_target") && name != "dependabot-auto-merge.yml")
        || contains_yaml_hex_escape(workflow)
        || write_permissions.contains(&"write-all")
        || has_noncanonical_permissions_declaration(workflow)
    {
        bail!("{name} enables a forbidden trigger or broad credential");
    }
    let top_permissions = top_level_permissions(workflow)?;
    if !matches!(top_permissions.as_slice(), [] | ["contents: read"]) {
        bail!("{name} has broad workflow-level permissions");
    }
    if workflow.contains("\n  pull_request:") && contains_expression_context(workflow, "secrets") {
        bail!("{name} exposes repository secrets to pull request execution");
    }
    for line in workflow.lines() {
        let trimmed = line.trim_start();
        let specification = trimmed
            .strip_prefix("- uses:")
            .or_else(|| trimmed.strip_prefix("uses:"));
        if specification.is_none() && has_workflow_uses_key(trimmed) {
            bail!("{name} contains a noncanonical uses key");
        }
        let Some(specification) = specification else {
            continue;
        };
        let specification = specification
            .split_whitespace()
            .next()
            .context("workflow uses entry is empty")?;
        if specification.starts_with("./") {
            continue;
        }
        let (identity, sha) = specification
            .rsplit_once('@')
            .context("third-party Action is missing an immutable revision")?;
        if !is_lower_hex_len(sha, 40) || pins.get(identity) != Some(&sha) {
            bail!("{name} uses unreviewed or mutable Action {specification}");
        }
        used_actions.insert(identity.to_owned());
    }

    let setup_go_steps = workflow.matches("actions/setup-go@").count();
    let setup_go_cache_paths = workflow
        .matches("          cache-dependency-path: workers/go/go.sum\n")
        .count();
    if setup_go_steps != setup_go_cache_paths {
        bail!("{name} must bind every setup-go cache to the checked-in workers/go/go.sum");
    }

    match name {
        "ci.yml" => {
            if top_level_trigger_keys(workflow)? != ["pull_request", "push", "workflow_dispatch"]
                || !workflow.contains("\n  pull_request:")
                || !workflow.contains("\n  workflow_dispatch:")
                || ![
                    "\n  benchmark:\n    needs: [rust, go, web, go-loader-scope]\n    if: github.event_name == 'workflow_dispatch'\n",
                    "\n  integration:\n    needs: [rust, go, web, go-loader-scope]\n    if: github.event_name == 'workflow_dispatch' && !inputs.benchmark_only\n",
                    "\n  windows-smoke:\n    needs: [rust, go, web, go-loader-scope]\n    if: github.event_name == 'workflow_dispatch' && !inputs.benchmark_only\n",
                ]
                .iter()
                .all(|required| workflow.contains(required))
                || !workflow_job_block(workflow, "integration")?.contains("\n      fail-fast: false\n")
                || !extra_native_package_is_manual_and_bounded(workflow)?
                || workflow
                    .matches("rustflags: -C linker-features=-lld")
                    .count()
                    != 1
                || workflow
                    .matches("RUSTFLAGS: ${{ matrix.rustflags }}")
                    .count()
                    != 1
                // compiler-precise-hostile, integration, and windows-smoke each
                // pin their own copy of the intermediate-state bound. The
                // occurrence count this replaces could not tell one job losing
                // the bound from another gaining it, so the check reads each
                // job's own env block instead. No workflow-wide count is kept
                // alongside it: a fourth job that legitimately builds twice on
                // one runner would need the same bound, and forbidding that is
                // not a policy this workflow holds.
                || !job_pins_intermediate_state_bound(workflow, "compiler-precise-hostile")?
                || !job_pins_intermediate_state_bound(workflow, "integration")?
                || !job_pins_intermediate_state_bound(workflow, "windows-smoke")?
                || !integration_job_pins_resource_policy(workflow)?
                || top_permissions != ["contents: read"]
                || contains_expression_context(workflow, "secrets")
                || !write_permissions.is_empty()
            {
                bail!(
                    "CI pull requests must remain read-only, secret-free, and pinned to the full-CI linker/resource policy"
                );
            }
            verify_ci_affected_scope_gates(workflow)?;
            verify_e2e_build_alignment(workflow)?;
        }
        "release.yml" => {
            let stable_gate = workflow_job_block(workflow, "stable-gate")?;
            let stable_gate_permissions = job_permissions(stable_gate)?;
            let package = workflow_job_block(workflow, "package")?;
            let package_node_setup = package
                .find("actions/setup-node@")
                .context("release package job is missing setup-node")?;
            let package_pnpm_setup = package
                .find("pnpm/action-setup@")
                .context("release package job is missing pnpm/action-setup")?;
            let publish = workflow_job_block(workflow, "publish")?;
            let publish_permissions = job_permissions(publish)?;
            if top_level_trigger_keys(workflow)? != ["push"]
                || !workflow.contains("tags: [\"v*\"]")
                || workflow.contains("\n  pull_request:")
                || workflow.contains("\n  workflow_run:")
                || write_permissions != ["contents"]
                || stable_gate_permissions != ["actions: read", "contents: read"]
                || publish_permissions != ["actions: read", "contents: write"]
                || package_node_setup >= package_pnpm_setup
                || package.matches("standalone: false").count() != 1
                || package.contains("standalone: true")
                || workflow
                    .matches("rustflags: -C linker-features=-lld")
                    .count()
                    != 2
                || workflow
                    .matches("RUSTFLAGS: ${{ matrix.rustflags }}")
                    .count()
                    != 2
            {
                bail!(
                    "release gate permissions must remain read-only, publish permissions must remain actions-read/contents-write, the workflow must remain tag-only, native packages must use pinned Node-backed pnpm, and native x86_64 Linux builds must retain the pinned linker policy"
                );
            }
        }
        "release-post-publish-recovery.yml" => {
            let verification = workflow_job_block(workflow, "verify-v0-5-0")?;
            let verification_permissions = job_permissions(verification)?;
            let (node_setup_offset, node_setup) =
                workflow_step_block(verification, RECOVERY_PINNED_NODE_SETUP_HEADER)?;
            let (verifier_offset, verifier) =
                workflow_step_block(verification, RECOVERY_VERIFIER_HEADER)?;
            if top_level_trigger_keys(workflow)? != ["workflow_dispatch"]
                || !workflow.contains("\n  workflow_dispatch:\n\npermissions: {}\n")
                || !top_permissions.is_empty()
                || verification_permissions != ["actions: read", "contents: read"]
                || !write_permissions.is_empty()
                || contains_expression_context(workflow, "secrets")
                || workflow.matches("actions/checkout@").count() != 1
                || workflow.matches("actions/setup-node@").count() != 1
                || node_setup != RECOVERY_PINNED_NODE_SETUP_STEP
                || verifier.matches(RECOVERY_VERIFIER_RUN).count() != 1
                || node_setup_offset >= verifier_offset
                || workflow.contains("gh release upload")
                || workflow.contains("gh release create")
                || workflow.contains("gh release delete")
                || workflow.contains("gh api --method")
            {
                bail!(
                    "release post-publish recovery must remain input-free, main-checked, read-only, pinned to Node.js 24.18.0, and pinned to its reviewed verifier"
                );
            }
        }
        "npm-release.yml" => {
            let prepare = workflow_job_block(workflow, "prepare")?;
            let prepare_permissions = job_permissions(prepare)?;
            let publish = workflow_job_block(workflow, "publish")?;
            let publish_permissions = job_permissions(publish)?;
            let retry_order_is_closed = match (
                publish.find("npm publish \"./${file}\" --access public --tag latest --provenance"),
                publish.find(NPM_POST_PUBLISH_RETRY_BLOCK),
                publish.find("          done < <(jq -r '.packages[]"),
            ) {
                (Some(publish_offset), Some(retry_offset), Some(loop_end_offset)) => {
                    publish_offset < retry_offset && retry_offset < loop_end_offset
                }
                _ => false,
            };
            if top_level_trigger_keys(workflow)? != ["workflow_dispatch"]
                || !workflow.contains("\n  workflow_dispatch:\n")
                || !top_permissions.is_empty()
                || write_permissions != ["id-token"]
                || prepare_permissions != ["actions: read", "contents: read"]
                || publish_permissions != ["id-token: write"]
                || contains_expression_context(workflow, "secrets")
                || workflow.contains("NODE_AUTH_TOKEN")
                || workflow.contains("NPM_TOKEN")
                || workflow.matches("actions/checkout@").count() != 1
                || !prepare.contains("ref: ${{ github.sha }}")
                || !prepare.contains("test \"$RELEASE_REF\" = \"refs/tags/${RELEASE_TAG}\"")
                || !prepare.contains(".schema_version == \"release-post-publish-evidence-v1\"")
                || !prepare.contains(".conclusion == \"success\"")
                || !prepare.contains("cargo xtask verify-release-assets release-assets")
                || !prepare.contains("node npm/scripts/build-packages.mjs")
                || !prepare.contains("--ignore-scripts")
                || !publish.contains("if: startsWith(github.ref, 'refs/tags/v')")
                || !publish.contains("    environment: npm\n")
                || publish.matches("    timeout-minutes: 210\n").count() != 1
                || publish.contains("actions/checkout@")
                || publish.contains("run: cargo")
                || publish.contains("npm/scripts/")
                || publish.matches("npm publish").count() != 1
                || !publish.contains("--provenance")
                || publish.matches(NPM_POST_PUBLISH_RETRY_BLOCK).count() != 1
                || !retry_order_is_closed
                || publish.matches("grep -q 'E404'").count() != 2
                || !publish.contains("sleep 30")
                || !publish.contains("npm registry did not expose")
                || publish.contains("actual_integrity=\"$(npm view")
                || !publish.contains("needs: prepare")
            {
                bail!(
                    "npm release must dispatch against an evidence-bound stable tag, prepare without OIDC, publish provenance from a tag-guarded environment-protected no-checkout OIDC job, and tolerate bounded post-publish registry propagation"
                );
            }
        }
        "homebrew-tap.yml" => {
            let update = workflow_job_block(workflow, "update-formula")?;
            let checker_ref = workflow.lines().find_map(|line| {
                line.strip_prefix("          ref: ")
                    .filter(|value| *value != "refs/heads/main")
            });
            if top_level_trigger_keys(workflow)? != ["workflow_dispatch", "workflow_run"]
                || !checker_ref.is_some_and(|value| is_lower_hex_len(value, 40))
                || top_permissions != ["contents: read"]
                || job_permissions(update)? != ["actions: read", "contents: read"]
                || write_permissions != ["permission-contents", "permission-pull-requests"]
                || workflow.matches("actions/create-github-app-token@").count() != 1
                || workflow.matches("actions/checkout@").count() != 2
                || workflow.matches("persist-credentials: false").count() != 2
                || workflow.contains("skip-token-revoke: true")
                || workflow.contains("ref: ${{ github.event.workflow_run.head_sha")
                || !workflow.contains("ref: refs/heads/main")
                || !workflow.contains("github.ref == 'refs/heads/main'")
                || !workflow.contains("github.event.workflow_run.conclusion == 'success'")
                || !workflow.contains("github.event.workflow_run.event == 'push'")
                || !workflow.contains(
                    "github.event.workflow_run.head_repository.full_name == github.repository",
                )
                || !workflow.contains("--release-run-id")
                || !workflow.contains("repository: TamaT-LLC/homebrew-tap")
                || !workflow.contains("repositories: homebrew-tap")
                || !workflow.contains("owner: TamaT-LLC")
                || !workflow.contains("depgraph_release.py render")
                || !workflow.contains("scripts/update-homebrew-tap.sh")
                || workflow.find("depgraph_release.py render")
                    >= workflow.find("actions/create-github-app-token@")
                || workflow.lines().any(|line| {
                    contains_expression_context(line, "secrets")
                        && !line.contains("secrets.HOMEBREW_TAP_APP_PRIVATE_KEY")
                })
            {
                bail!(
                    "Homebrew updates must verify stable evidence before a tap-only App token, execute trusted main code, and keep GitHub job permissions read-only"
                );
            }
        }
        "stable-release-source-guard.yml" => {
            if top_level_trigger_keys(workflow)? != ["workflow_run"]
                || !workflow.contains("\n  workflow_run:")
                || !top_permissions.is_empty()
                || workflow.contains("actions/checkout@")
                || contains_expression_context(workflow, "secrets")
                || workflow.contains("run: cargo")
                || workflow.contains("run: ./")
                || write_permissions != ["actions", "contents"]
                || !workflow.contains("permissions:\n      actions: write\n      contents: write")
            {
                bail!("stable release source guard must be metadata-only and job-scoped");
            }
        }
        "dependabot-auto-merge.yml" => {
            if workflow != DEPENDABOT_AUTO_MERGE_WORKFLOW {
                bail!("{name} must match the reviewed Dependabot auto-merge workflow bytes");
            }
        }
        "ai-review.yml" => {
            let review = workflow_job_block(workflow, "review")?;
            if top_level_trigger_keys(workflow)? != ["issue_comment", "pull_request"]
                || !top_permissions.is_empty()
                || contains_expression_context(workflow, "secrets")
                || job_permissions(review)?
                    != ["contents: read", "id-token: write", "pull-requests: write"]
                || write_permissions != ["id-token", "pull-requests"]
                || workflow.matches("actions/checkout@").count() != 1
                || workflow.matches("persist-credentials: false").count() != 1
                || !workflow
                    .contains("github.event.pull_request.head.repo.full_name == github.repository")
            {
                bail!(
                    "AI review workflow must remain secret-free (keyless OIDC), fork-guarded, and job-scoped"
                );
            }
        }
        _ => {
            if workflow.lines().any(has_write_permission) {
                bail!("{name} grants an unreviewed write permission");
            }
        }
    }
    Ok(())
}

/// The settings that bound a job's intermediate build state: no incremental
/// artifacts, and no debug symbols in either the dev or the test profile. A job
/// that builds twice on one runner without reclaiming `target/` in between
/// needs all three, so they are checked as a set.
const INTERMEDIATE_STATE_BOUND: [&str; 3] = [
    "CARGO_INCREMENTAL: \"0\"",
    "CARGO_PROFILE_DEV_DEBUG: \"0\"",
    "CARGO_PROFILE_TEST_DEBUG: \"0\"",
];

/// Whether `job_name` declares every [`INTERMEDIATE_STATE_BOUND`] setting in
/// its own job-level `env:` mapping. Only the job-level block counts: a
/// step-level `env:` would bound that one step and leave the job's second
/// build unbounded.
fn job_pins_intermediate_state_bound(workflow: &str, job_name: &str) -> Result<bool> {
    let job = workflow_job_block(workflow, job_name)?;
    let environment = job_env_entries(job)?;
    Ok(INTERMEDIATE_STATE_BOUND
        .iter()
        .all(|setting| environment.contains(setting)))
}

/// The entries of a job's own `env:` mapping, with comments and blank lines
/// dropped. A job without a job-level `env:` block has no entries.
fn job_env_entries(job: &str) -> Result<Vec<&str>> {
    let lines = job.lines().collect::<Vec<_>>();
    let declarations = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| **line == "    env:")
        .collect::<Vec<_>>();
    let Some((declaration, _)) = declarations.first() else {
        return Ok(Vec::new());
    };
    if declarations.len() != 1 {
        bail!("workflow job must declare at most one job-level env block");
    }

    let mut environment = Vec::new();
    for line in &lines[declaration + 1..] {
        let code = line.split('#').next().unwrap_or_default();
        if code.trim().is_empty() {
            continue;
        }
        let indentation = code.len() - code.trim_start_matches(' ').len();
        if indentation <= 4 {
            break;
        }
        if indentation != 6 {
            bail!("workflow job env nesting is malformed");
        }
        environment.push(code.trim());
    }
    Ok(environment)
}

const BENCHMARK_ONLY_INPUT: &str = concat!(
    "      benchmark_only:\n",
    "        description: Run the benchmark and its Rust, Go, and Web prerequisite checks\n",
    "        type: boolean\n",
    "        default: false\n",
);
const EXTRA_NATIVE_PACKAGES_INPUT: &str = concat!(
    "      extra_native_packages:\n",
    "        description: Verify the Linux ARM64 release package as well\n",
    "        type: boolean\n",
    "        default: false\n",
);

fn extra_native_package_is_manual_and_bounded(workflow: &str) -> Result<bool> {
    let job = workflow_job_block(workflow, "extra-native-package")?;
    Ok(job.contains("\n    if: github.event_name == 'workflow_dispatch' && inputs.extra_native_packages && !inputs.benchmark_only\n")
        && job.contains("\n      fail-fast: false\n")
        && job_pins_intermediate_state_bound(workflow, "extra-native-package")?
        && workflow.contains(EXTRA_NATIVE_PACKAGES_INPUT)
        && workflow.contains(BENCHMARK_ONLY_INPUT))
}

/// The integration job builds the debug graph and then the release package on
/// one hosted runner without `cargo clean` in between. Its resource policy is a
/// matrix-scoped `Swatinem/rust-cache` entry, keyed by the hash of Cargo.toml's
/// `[profile.*]` tables (the `cargo-profile` step), so the `-lld` Linux leg and
/// the incremental/debug bounds never share a cache with `rust` or
/// `compiler-precise-hostile`; that entry also keeps `cache-on-failure: true` so
/// a failed 30+ minute gate never forces the rerun to rebuild its dependencies
/// from a cold cache. Around the heaviest gates the job reports both the
/// runner's free disk (`df -h`) and the size it already spent on `target/`
/// (`du -sh target`), and the two post-gate reports carry `if: always()` so a
/// disk regression shows up in the log instead of as an opaque build failure.
fn integration_job_pins_resource_policy(workflow: &str) -> Result<bool> {
    let integration = workflow_job_block(workflow, "integration")?;
    if !cargo_profile_step_precedes_rust_cache(integration) {
        return Ok(false);
    }
    let steps = integration.split("\n      - ").skip(1).collect::<Vec<_>>();
    let cache_steps = steps
        .iter()
        .filter(|step| step.starts_with("uses: Swatinem/rust-cache@"))
        .collect::<Vec<_>>();
    let [cache_step] = cache_steps.as_slice() else {
        return Ok(false);
    };
    if !cache_step.contains(
        "\n          key: integration-${{ matrix.target }}-${{ steps.cargo-profile.outputs.hash }}\n",
    ) || !workflow_block_has_line(cache_step, "          cache-on-failure: true")
    {
        return Ok(false);
    }
    // The pre-build report runs before anything that can fail, so only the two
    // post-gate reports need `if: always()` to survive a failing gate.
    let disk_reports = [
        (
            "name: Report runner disk before the integration build\n",
            false,
        ),
        (
            "name: Report runner disk after the Rust semantic gate\n",
            true,
        ),
        ("name: Report runner disk after the package gate\n", true),
    ];
    Ok(disk_reports.iter().all(|(header, survives_failure)| {
        steps
            .iter()
            .filter(|step| {
                step.starts_with(header)
                    && workflow_block_has_line(step, "          df -h")
                    && workflow_block_has_line(step, INTEGRATION_TARGET_SIZE_REPORT)
                    && (!*survives_failure || workflow_block_has_line(step, "        if: always()"))
            })
            .count()
            == 1
    }))
}

/// The `run:` line of the `cargo-profile` step that computes
/// `steps.cargo-profile.outputs.hash` for the rust-cache keys.
const CARGO_PROFILE_HASH_RUN: &str = r#"        run: echo "hash=$(awk '/^\[/{p=/^\[profile[.]/} p' Cargo.toml | git hash-object --stdin)" >> "$GITHUB_OUTPUT""#;

/// Whether `job` runs exactly one `cargo-profile` step with
/// [`CARGO_PROFILE_HASH_RUN`] before its rust-cache step. Without that step the
/// key's `steps.cargo-profile.outputs.hash` expands to an empty string, so the
/// key stops changing when a profile changes. The step is matched by its `id`
/// and `run:` line only, since `web` also sets `working-directory: .`.
fn cargo_profile_step_precedes_rust_cache(job: &str) -> bool {
    let steps = job.split("\n      - ").skip(1).collect::<Vec<_>>();
    let profile_steps = steps
        .iter()
        .enumerate()
        .filter(|(_, step)| {
            step.starts_with("id: cargo-profile\n")
                || step.contains("\n        id: cargo-profile\n")
        })
        .collect::<Vec<_>>();
    let [(profile, profile_step)] = profile_steps.as_slice() else {
        return false;
    };
    let Some(cache) = steps
        .iter()
        .position(|step| step.starts_with("uses: Swatinem/rust-cache@"))
    else {
        return false;
    };
    workflow_block_has_line(profile_step, CARGO_PROFILE_HASH_RUN) && *profile < cache
}

/// The `target/` size line every integration disk report runs after `df -h`:
/// free space alone cannot tell a `target/` blowup from a runner image change.
const INTEGRATION_TARGET_SIZE_REPORT: &str =
    "          du -sh target 2>/dev/null || echo \"target directory is absent\"";

/// The jobs whose pull request steps `scripts/ci-affected-scope.sh` may skip:
/// (job, scope passed to `decide`, label used in the step names, whether the
/// job must always run as a whole). A required check, or a job the dispatch
/// jobs need, must never carry a job-level `if:`, or a skipped job would leave
/// the check pending or skip its dependents.
const CI_AFFECTED_SCOPE_JOBS: [(&str, &str, &str, bool); 4] = [
    ("go", "go", "go", true),
    ("go-macos", "go", "go-macos", false),
    ("web", "web", "web", true),
    ("go-loader-scope", "web", "go-loader-scope", true),
];

/// The jobs that run the e2e evidence gates from one shared rust-cache entry:
/// `web` saves it and `go-loader-scope` only restores it.
const E2E_CACHE_JOBS: [&str; 2] = ["web", "go-loader-scope"];

/// The rust-cache key both [`E2E_CACHE_JOBS`] use. A shared key replaces the
/// job-based key, and rust-cache does not hash the virtual root manifest (it
/// is not a workspace member), so the hash of Cargo.toml's `[profile.*]` tables
/// (the `cargo-profile` step), which carries the `e2e` profile, has to be part
/// of the key itself.
const E2E_CACHE_SHARED_KEY: &str =
    "          shared-key: web-e2e-${{ steps.cargo-profile.outputs.hash }}";

/// How CI invokes an e2e gate. xtask links depgraph-core, so running it under
/// the same `e2e` profile as the CLI it builds lets both share one optimized
/// build of the workspace crates instead of a dev build for xtask and an `e2e`
/// build for the CLI.
const E2E_XTASK_RUN: &str = "run: cargo run --locked --profile e2e -p xtask -- ";

/// The xtask commands [`E2E_XTASK_RUN`] may run.
const E2E_XTASK_TASKS: [&str; 3] = [
    "resumable-analysis-e2e",
    "health-range-e2e",
    "go-loader-scope-e2e",
];

/// The e2e jobs must build the same units so the entry `web` saves restores
/// in `go-loader-scope`: the same shared key, the same job-level env (every
/// `CARGO*`/`RUST*` variable is hashed into rust-cache's key), every gate run
/// through [`E2E_XTASK_RUN`], and no profile override.
fn verify_e2e_build_alignment(workflow: &str) -> Result<()> {
    let mut environments = Vec::new();
    for job_name in E2E_CACHE_JOBS {
        let job = workflow_job_block(workflow, job_name)?;
        if job.matches("shared-key:").count() != 1
            || !workflow_block_has_line(job, E2E_CACHE_SHARED_KEY)
        {
            bail!("CI {job_name} job must use the shared e2e rust-cache key");
        }
        if !cargo_profile_step_precedes_rust_cache(job) {
            bail!("CI {job_name} job must hash the Cargo.toml profiles before rust-cache");
        }
        if job.contains(crate::e2e_profile::E2E_PROFILE_ENV) {
            bail!("CI {job_name} job must build the e2e gates under the default profile");
        }
        let mut gates = 0;
        for line in job.lines() {
            let line = line.trim_start();
            let line = line.strip_prefix("- ").unwrap_or(line);
            if !line.starts_with("run:") || !line.contains("xtask") {
                continue;
            }
            let pinned = line
                .strip_prefix(E2E_XTASK_RUN)
                .is_some_and(|task| E2E_XTASK_TASKS.contains(&task));
            if !pinned {
                bail!("CI {job_name} job must run its e2e gates through {E2E_XTASK_RUN:?}");
            }
            gates += 1;
        }
        if gates == 0 {
            bail!("CI {job_name} job runs no e2e gate");
        }
        environments.push(job_env_entries(job)?);
    }
    if environments.windows(2).any(|pair| pair[0] != pair[1]) {
        bail!("CI e2e jobs must declare the same job-level env to share one rust-cache entry");
    }
    Ok(())
}

/// The script and the CI step text that invokes it.
const CI_AFFECTED_SCOPE_SCRIPT: &str = "scripts/ci-affected-scope.sh";
const CI_AFFECTED_SCOPE_DECIDE_RUN: &str = "scripts/ci-affected-scope.sh decide ";
const CI_AFFECTED_SCOPE_TEST: &str = "scripts/tests/ci-affected-scope.test.mjs";
const CI_DECIDE_GATE: &str = "        if: steps.decide.outputs.run == 'true'";
const GO_MACOS_JOB_CONDITION: &str = "    if: ${{ !inputs.benchmark_only }}";

/// Evidence uploads that run whenever their producing step ran, by job. When
/// the decide step skips that producer, its outcome is `skipped` and the upload
/// is skipped with it, so these need no decide gate of their own.
const CI_OUTCOME_GATED_UPLOADS: [(&str, &str); 2] = [
    (
        "go-loader-scope",
        "        if: \"!cancelled() && steps.go_loader_scope_e2e.outcome != 'skipped'\"",
    ),
    (
        "go-loader-scope",
        "        if: \"!cancelled() && steps.health_range_e2e.outcome != 'skipped'\"",
    ),
];

/// Decided steps that run on one matrix leg only, by job. The health-range
/// gate runs on the go-loader-scope fanout leg, which finishes well before the
/// bigpkg leg and the web job.
const CI_MATRIX_LEG_GATES: [(&str, &str); 1] = [(
    "go-loader-scope",
    "        if: steps.decide.outputs.run == 'true' && matrix.scenarios == 'fanout'",
)];

/// Paths that make every gated job run. Pinned verbatim against the arrays in
/// `scripts/ci-affected-scope.sh`.
const CI_SCOPE_FORCE_ALL: &[&str] = &[
    r"^\.github/workflows/",
    r"^\.github/actions-policy\.json$",
    r"^Cargo\.(toml|lock)$",
    r"/Cargo\.(toml|lock)$",
    r"^rust-toolchain\.toml$",
    r"^\.cargo/",
    r"^\.config/",
    r"^\.gitattributes$",
    r"^workspace-hack/",
    r"^xtask/",
    r"^scripts/",
];
const CI_SCOPE_COMMON_IGNORE: &[&str] = &[
    r"^docs/",
    r"^[^/]+\.md$",
    r"^docs\.config\.toml$",
    r"^\.github/ISSUE_TEMPLATE/",
    r"^\.github/PULL_REQUEST_TEMPLATE\.md$",
    r"^\.github/CODEOWNERS$",
    r"^\.cursor/",
    r"^security/",
];
const CI_SCOPE_GO_FORCE: &[&str] = &[r"^crates/depgraph-core/tests/fixtures/health/"];
const CI_SCOPE_GO_IGNORE: &[&str] = &[
    r"^workers/web/",
    r"^workers/rust/",
    r"^crates/",
    r"^npm/",
    r"^schemas/",
    r"^queries/",
    r"^fixtures/",
    r"^third_party/",
    r"^LICENSE-(APACHE|MIT)$",
];
const CI_SCOPE_WEB_IGNORE: &[&str] = &[
    r"^workers/rust/",
    r"^crates/depgraph-mcp/",
    r"^crates/depgraph-rustc-wrapper/",
    r"^crates/depgraph-rustc-query/",
    r"^npm/",
];

/// Fragments that keep the decision fail-closed: the rename-free diff, the
/// pull-request-only branch, the run-everything fallback for other events, the
/// pipe-free hand-off to `classify` and pattern matches, and the mandatory
/// step output file. A pipe into `grep -q` can fail under `pipefail` when grep
/// exits before the writer, which would turn a match into a miss.
const CI_SCOPE_SCRIPT_REQUIRED: [&str; 7] = [
    "git diff --no-renames --name-only \"$CI_BASE_SHA\" \"$CI_HEAD_SHA\"",
    "pull_request)",
    "*) run=true ;;",
    "classify \"$job\" <<<\"$changed\"",
    "grep -Eq -- \"$pattern\" <<<\"$path\"",
    "grep -Eq '^[0-9a-f]{40}$' <<<\"$1\"",
    "GITHUB_OUTPUT:?",
];

fn verify_ci_affected_scope_script(root: &Path) -> Result<()> {
    let script = fs::read_to_string(root.join(CI_AFFECTED_SCOPE_SCRIPT))
        .with_context(|| format!("failed to read {CI_AFFECTED_SCOPE_SCRIPT}"))?;
    verify_ci_affected_scope_script_text(&script)
}

fn verify_ci_affected_scope_script_text(script: &str) -> Result<()> {
    let script = script.replace("\r\n", "\n");
    for (name, expected) in [
        ("force_all", CI_SCOPE_FORCE_ALL),
        ("common_ignore", CI_SCOPE_COMMON_IGNORE),
        ("go_force", CI_SCOPE_GO_FORCE),
        ("go_ignore", CI_SCOPE_GO_IGNORE),
        ("web_ignore", CI_SCOPE_WEB_IGNORE),
    ] {
        if bash_array_entries(&script, name)? != expected {
            bail!("{CI_AFFECTED_SCOPE_SCRIPT} {name} differs from the reviewed path list");
        }
    }
    for required in CI_SCOPE_SCRIPT_REQUIRED {
        if !script.contains(required) {
            bail!("{CI_AFFECTED_SCOPE_SCRIPT} is missing {required:?}");
        }
    }
    if script
        .lines()
        .any(|line| !line.trim_start().starts_with('#') && line.contains("| grep"))
    {
        bail!("{CI_AFFECTED_SCOPE_SCRIPT} must not pipe into grep under pipefail");
    }
    Ok(())
}

/// The elements of a bash array declared once as `name=(` followed by one
/// single-quoted element per line and a closing `)`. Any other shape, an
/// append, or a second assignment fails closed, because the verifier could no
/// longer tell which patterns the script will actually use.
fn bash_array_entries<'a>(script: &'a str, name: &str) -> Result<Vec<&'a str>> {
    let opener = format!("{name}=(");
    let assignment = format!("{name}=");
    let append = format!("{name}+=");
    let lines = script.lines().collect::<Vec<_>>();
    let mut openers = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        if *line == opener {
            openers.push(index);
        } else if line.contains(&assignment) || line.contains(&append) {
            bail!("{CI_AFFECTED_SCOPE_SCRIPT} reassigns or extends {name}");
        }
    }
    let [start] = openers.as_slice() else {
        bail!("{CI_AFFECTED_SCOPE_SCRIPT} must declare {name} exactly once");
    };
    let mut entries = Vec::new();
    for line in &lines[start + 1..] {
        if *line == ")" {
            return Ok(entries);
        }
        let entry = line
            .strip_prefix("  '")
            .and_then(|rest| rest.strip_suffix('\''))
            .filter(|entry| !entry.contains('\''))
            .with_context(|| {
                format!("{CI_AFFECTED_SCOPE_SCRIPT} {name} has a non-canonical element {line:?}")
            })?;
        entries.push(entry);
    }
    bail!("{CI_AFFECTED_SCOPE_SCRIPT} {name} is not closed")
}

/// The canonical decide step for one gated job.
fn affected_scope_decide_step(job: &str, scope: &str) -> String {
    format!(
        concat!(
            "      - name: Decide whether the {job} checks must run\n",
            "        id: decide\n",
            "        working-directory: .\n",
            "        env:\n",
            "          CI_EVENT_NAME: ${{{{ github.event_name }}}}\n",
            "          CI_BASE_SHA: ${{{{ github.event.pull_request.base.sha }}}}\n",
            "          CI_HEAD_SHA: ${{{{ github.event.pull_request.head.sha }}}}\n",
            "        run: {run}{scope}\n",
        ),
        job = job,
        run = CI_AFFECTED_SCOPE_DECIDE_RUN,
        scope = scope,
    )
}

/// The canonical skip notice that follows the decide step.
fn affected_scope_skip_step(job: &str) -> String {
    format!(
        concat!(
            "      - name: Skip the {job} checks when unrelated\n",
            "        if: steps.decide.outputs.run != 'true'\n",
            "        run: echo \"Skipping the {job} checks (no relevant path changes)\"\n",
        ),
        job = job,
    )
}

/// The steps of a job, each without its leading `      - ` and with any
/// comment lines that follow it.
fn workflow_job_steps(job: &str) -> Vec<&str> {
    job.split("\n      - ").skip(1).collect()
}

/// Whether a step carries exactly one condition and it is one of `allowed`.
/// A step written as `- if: ...` carries its condition on the first line.
fn step_condition_is(step: &str, allowed: &[&str]) -> bool {
    let mut lines = step.lines();
    let first = lines.next().unwrap_or_default();
    let inline = first.starts_with("if:").then(|| format!("        {first}"));
    let conditions = inline
        .into_iter()
        .chain(
            lines
                .filter(|line| line.starts_with("        if:"))
                .map(str::to_owned),
        )
        .collect::<Vec<_>>();
    matches!(conditions.as_slice(), [condition] if allowed.contains(&condition.as_str()))
}

/// Pull request path filtering for the Go, macOS Go, Web, and Go loader-scope
/// jobs. Each gated job checks out full history, runs the canonical decide
/// step, prints the canonical skip notice, and gates every remaining step on
/// the decision (or, for the evidence uploads, on the producing step's outcome). The Rust job
/// stays unconditional because it owns the document-contract tests.
fn verify_ci_affected_scope_gates(workflow: &str) -> Result<()> {
    if workflow.matches(CI_AFFECTED_SCOPE_DECIDE_RUN).count() != CI_AFFECTED_SCOPE_JOBS.len() {
        bail!("CI must invoke {CI_AFFECTED_SCOPE_SCRIPT} exactly once per gated job");
    }
    for (job_name, scope, label, required) in CI_AFFECTED_SCOPE_JOBS {
        let job = workflow_job_block(workflow, job_name)?;
        let job_conditions = job
            .lines()
            .filter(|line| line.starts_with("    if:"))
            .collect::<Vec<_>>();
        let job_condition_holds = if required {
            job_conditions.is_empty()
        } else {
            job_conditions == [GO_MACOS_JOB_CONDITION]
        };
        if !job_condition_holds {
            bail!("CI {job_name} job must not be skipped as a whole");
        }
        let steps = workflow_job_steps(job);
        let [checkout, decide, skip, rest @ ..] = steps.as_slice() else {
            bail!("CI {job_name} job is missing its affected-scope steps");
        };
        if !checkout.starts_with("uses: actions/checkout@")
            || !workflow_block_has_line(checkout, "          fetch-depth: 0")
        {
            bail!("CI {job_name} job must check out full history before deciding its scope");
        }
        if format!("      - {decide}\n") != affected_scope_decide_step(label, scope) {
            bail!("CI {job_name} job must run the canonical affected-scope decide step");
        }
        if format!("      - {skip}\n") != affected_scope_skip_step(label) {
            bail!("CI {job_name} job must print the canonical affected-scope skip notice");
        }
        if rest.is_empty() {
            bail!("CI {job_name} job has no checks behind its affected-scope gate");
        }
        let mut allowed = vec![CI_DECIDE_GATE];
        allowed.extend(
            CI_OUTCOME_GATED_UPLOADS
                .iter()
                .chain(&CI_MATRIX_LEG_GATES)
                .filter(|(job, _)| *job == job_name)
                .map(|(_, condition)| *condition),
        );
        for step in rest {
            let outcome_gated = CI_OUTCOME_GATED_UPLOADS
                .iter()
                .any(|(_, condition)| workflow_block_has_line(step, condition));
            if !step_condition_is(step, &allowed)
                || (outcome_gated && !step.starts_with("uses: actions/upload-artifact@"))
            {
                bail!("CI {job_name} job runs a step outside its affected-scope gate");
            }
        }
    }

    let rust = workflow_job_block(workflow, "rust")?;
    if rust.lines().any(|line| line.starts_with("    if:"))
        || rust.contains("steps.decide")
        || !rust.contains(CI_AFFECTED_SCOPE_TEST)
        || rust
            .replace(CI_AFFECTED_SCOPE_TEST, "")
            .contains("ci-affected-scope")
    {
        bail!("CI rust job must run every step unconditionally and test the affected-scope script");
    }
    Ok(())
}

/// Whole-line containment. A step block that ends the surrounding job has no
/// trailing newline of its own, so substring checks that anchor on `\n` would
/// silently miss its last line.
fn workflow_block_has_line(block: &str, line: &str) -> bool {
    block.lines().any(|candidate| candidate == line)
}

/// Every pull request path filter in the compiler-precise-hostile job diffs
/// base..head with this exact command.
const HOSTILE_PATH_DIFF: &str = concat!(
    r#"changed="$(git diff --no-renames --name-only "${{ github.event.pull_request.base.sha }}" "#,
    r#""${{ github.event.pull_request.head.sha }}")""#,
);

/// Every path filter feeds `$changed` to `grep -q` through a here-string.
const HOSTILE_PATH_FILTER_PREFIX: &str = "          if grep -qE '";
const HOSTILE_PATH_FILTER_SUFFIX: &str = r#"' <<<"$changed"; then"#;

/// The compiler-precise-hostile job reports its required check on every pull
/// request but runs the hostile steps only when a related path changes.
fn verify_compiler_precise_hostile_ci_gate(ci_workflow: &str) -> Result<()> {
    // A Windows autocrlf checkout reads ci.yml with CRLF endings.
    let normalized_workflow = ci_workflow.replace("\r\n", "\n").replace('\r', "\n");
    let ci_workflow = normalized_workflow.as_str();
    for required in [
        "compiler-precise-hostile:",
        "sudo apt-get install --yes --no-install-recommends bubblewrap",
        "scripts/compiler-precise-hostile-e2e.sh",
        "compiler-precise-hostile-${{ github.sha }}",
        "id: decide",
        "steps.decide.outputs.run",
        r#"github.event_name }}" = "workflow_dispatch""#,
        r#"github.event_name }}" = "push""#,
        "github.event.pull_request.base.sha",
        "github.event.pull_request.head.sha",
        r#"Cargo\.(toml|lock)"#,
        "crates/depgraph-core/",
        "crates/depgraph-rustc-wrapper/",
        "crates/depgraph-rustc-query/",
        "crates/depgraph-cli/",
        "crates/depgraph-store/",
        "scripts/compiler-precise-hostile",
        "docs/50_test/compiler-precise-hostile",
        r#"\.github/workflows/ci\.yml"#,
        "if: steps.decide.outputs.run == 'true'",
        "if: steps.decide.outputs.run != 'true'",
    ] {
        if !ci_workflow.contains(required) {
            bail!("CI is missing compiler-precise hostile gate {required:?}");
        }
    }
    // Rename detection reports a moved file only under its destination, so a
    // file moved out of a related path would let the path filter skip the run.
    let hostile = workflow_job_block(ci_workflow, "compiler-precise-hostile")?;
    let path_diffs = hostile.matches("git diff").count();
    if path_diffs == 0 || hostile.matches(HOSTILE_PATH_DIFF).count() != path_diffs {
        bail!("CI compiler-precise hostile path filters must all use {HOSTILE_PATH_DIFF:?}");
    }
    // Under pipefail, `grep -q` exiting on the first match can SIGPIPE an
    // upstream writer and turn a related change into run=false.
    if hostile
        .lines()
        .any(|line| !line.trim_start().starts_with('#') && line.contains("| grep"))
    {
        bail!("CI compiler-precise hostile path filters must not pipe into grep under pipefail");
    }
    let here_string_filters = hostile
        .lines()
        .filter(|line| {
            line.starts_with(HOSTILE_PATH_FILTER_PREFIX)
                && line.ends_with(HOSTILE_PATH_FILTER_SUFFIX)
        })
        .count();
    if here_string_filters != path_diffs {
        bail!("CI compiler-precise hostile path filters must all read $changed via a here-string");
    }
    for decision in &HOSTILE_DECISIONS {
        verify_hostile_decision_step(hostile, decision)?;
    }
    // The compiler-pack smoke decision compares only this job's block of
    // ci.yml, so a top-level env or defaults would reach the smoke unseen.
    // The key is compared after YAML unquoting, so `"env":` is caught too.
    if let Some(key) = HOSTILE_UNCOMPARED_TOP_LEVEL_KEYS.iter().find(|key| {
        ci_workflow
            .lines()
            .filter(|line| !line.starts_with([' ', '\t', '#']))
            .filter_map(|line| line.split_once(':'))
            .any(|(top_level, _)| yaml_scalar(top_level) == **key)
    }) {
        bail!(
            "CI workflow must not set a top-level {key:?}: the compiler-pack smoke decision compares only the compiler-precise-hostile job"
        );
    }
    verify_hostile_compiler_pack_smoke_prebuild(hostile)?;
    Ok(())
}

const HOSTILE_XTASK_BUILD_STEP: [&str; 3] = [
    "      - name: Build xtask for the exact Linux compiler-pack smoke",
    "        if: steps.compiler-pack-smoke.outputs.run == 'true'",
    "        run: cargo build --locked -p xtask",
];
const HOSTILE_COMPILER_PACK_SMOKE_STEP: [&str; 6] = [
    "      - name: Exact Linux compiler-pack semantic release smoke",
    "        if: steps.compiler-pack-smoke.outputs.run == 'true'",
    "        env:",
    "          DEPGRAPH_TARGET: x86_64-unknown-linux-gnu",
    "          RUSTFLAGS: -C linker-features=-lld",
    "        run: target/debug/xtask compiler-pack-package --channel-manifest channel-rust-nightly-2026-07-17.toml",
];

/// The lines of a workflow step with comments and blank lines dropped.
fn workflow_step_code_lines(step: &str) -> Vec<&str> {
    step.lines()
        .filter(|line| {
            let trimmed = line.trim_start();
            !trimmed.is_empty() && !trimmed.starts_with('#')
        })
        .collect()
}

/// RUSTFLAGS is part of every unit's fingerprint, so `cargo xtask` under the
/// smoke's `-lld` flag rebuilds xtask's whole graph. xtask is built first
/// without RUSTFLAGS, and the smoke runs that binary directly so that only
/// the cargo builds it spawns inherit the linker flag.
fn verify_hostile_compiler_pack_smoke_prebuild(hostile: &str) -> Result<()> {
    if job_env_entries(hostile)?
        .iter()
        .any(|entry| entry.contains("RUSTFLAGS"))
    {
        bail!("CI compiler-precise hostile job must not set RUSTFLAGS for every step");
    }
    let (build_start, build) = workflow_step_block(hostile, HOSTILE_XTASK_BUILD_STEP[0])?;
    if workflow_step_code_lines(build) != HOSTILE_XTASK_BUILD_STEP {
        bail!(
            "CI compiler-precise hostile job must build xtask without RUSTFLAGS as {HOSTILE_XTASK_BUILD_STEP:?}"
        );
    }
    let (smoke_start, smoke) = workflow_step_block(hostile, HOSTILE_COMPILER_PACK_SMOKE_STEP[0])?;
    if workflow_step_code_lines(smoke) != HOSTILE_COMPILER_PACK_SMOKE_STEP {
        bail!(
            "CI compiler-precise hostile job must run the prebuilt xtask under -lld as {HOSTILE_COMPILER_PACK_SMOKE_STEP:?}"
        );
    }
    if build_start >= smoke_start {
        bail!("CI compiler-precise hostile job must build xtask before the compiler-pack smoke");
    }
    Ok(())
}

/// One path-filtered decision in the compiler-precise-hostile job.
struct HostileDecision {
    header: &'static str,
    id: &'static str,
    pattern: &'static str,
    /// The trimmed code lines that must follow the path filter up to the end
    /// of the step. Blank lines and comments are not compared.
    after_filter: &'static [&'static str],
}

/// Both decisions are pinned by step so that deleting one, or swapping its
/// filter, cannot leave the other to balance the job-wide filter counts.
const HOSTILE_DECISIONS: [HostileDecision; 2] = [
    HostileDecision {
        header: "      - name: Decide whether compiler-precise-hostile must run",
        id: "        id: decide",
        pattern: concat!(
            r"^(Cargo\.(toml|lock)|crates/depgraph-core/|crates/depgraph-rustc-wrapper/|",
            r"crates/depgraph-rustc-query/|crates/depgraph-cli/|crates/depgraph-store/|",
            r"crates/depgraph-mcp/|crates/depgraph-agent-contract/|crates/depgraph-operation/|",
            r"xtask/src/compiler_pack_release\.rs|scripts/compiler-precise-hostile|",
            r"docs/50_test/compiler-precise-hostile|\.github/workflows/ci\.yml)",
        ),
        after_filter: &HOSTILE_FILTER_BRANCHES,
    },
    HostileDecision {
        header: "      - name: Decide whether the exact Linux compiler-pack smoke must run",
        id: "        id: compiler-pack-smoke",
        // ci.yml is left out: the step compares the job block instead.
        pattern: concat!(
            r"^(Cargo\.(toml|lock)|crates/depgraph-core/src/build\.rs|",
            r"crates/depgraph-rustc-wrapper/|crates/depgraph-rustc-query/|",
            r"xtask/src/compiler_pack_release\.rs|scripts/compiler-precise-hostile)",
        ),
        after_filter: HOSTILE_SMOKE_AFTER_FILTER,
    },
];

const HOSTILE_RUN_TRUE: &str = r#"echo "run=true" >> "$GITHUB_OUTPUT""#;
const HOSTILE_RUN_FALSE: &str = r#"echo "run=false" >> "$GITHUB_OUTPUT""#;
const SHELL_ELSE: &str = "else";
const SHELL_FI: &str = "fi";
/// A match runs the gated steps and anything else skips them.
const HOSTILE_FILTER_BRANCHES: [&str; 4] =
    [HOSTILE_RUN_TRUE, SHELL_ELSE, HOSTILE_RUN_FALSE, SHELL_FI];

/// A ci.yml change runs the compiler-pack smoke only when the
/// compiler-precise-hostile job block differs between base and head. Reading
/// either side fails open: a missing ci.yml, a missing job, or an empty block
/// runs the smoke.
const HOSTILE_SMOKE_AFTER_FILTER: &[&str] = &[
    HOSTILE_RUN_TRUE,
    "exit 0",
    SHELL_FI,
    r#"if ! grep -qxF '.github/workflows/ci.yml' <<<"$changed"; then"#,
    HOSTILE_RUN_FALSE,
    "exit 0",
    SHELL_FI,
    "hostile_job() {",
    "local workflow block",
    r#"workflow="$(git show "$1:.github/workflows/ci.yml")" || return 1"#,
    concat!(
        r#"block="$(awk '$0 == "  compiler-precise-hostile:" { found = 1; print; next } "#,
        r#"found && (/^  [^ #].*:$/ || /^[^ #]/) { exit } found { print }' <<<"$workflow")" "#,
        "|| return 1",
    ),
    r#"[ -n "$block" ] || return 1"#,
    r#"printf '%s\n' "$block""#,
    "}",
    r#"if ! base_job="$(hostile_job "${{ github.event.pull_request.base.sha }}")" ||"#,
    r#"! head_job="$(hostile_job "${{ github.event.pull_request.head.sha }}")" ||"#,
    r#"[ "$base_job" != "$head_job" ]; then"#,
    HOSTILE_RUN_TRUE,
    SHELL_ELSE,
    HOSTILE_RUN_FALSE,
    SHELL_FI,
];

/// Top-level ci.yml keys that would reach every job's steps. The compiler-pack
/// smoke decision does not compare them, so ci.yml must not set them.
const HOSTILE_UNCOMPARED_TOP_LEVEL_KEYS: [&str; 2] = ["env", "defaults"];

fn verify_hostile_decision_step(hostile: &str, decision: &HostileDecision) -> Result<()> {
    let (_, step) = workflow_step_block(hostile, decision.header)?;
    let id = decision.id.trim_start();
    if !workflow_block_has_line(step, decision.id) {
        bail!(
            "CI compiler-precise hostile decision {:?} must carry {id:?}",
            decision.header
        );
    }
    let diff_line = format!("          {HOSTILE_PATH_DIFF}");
    if step.lines().filter(|line| *line == diff_line).count() != 1 {
        bail!("CI compiler-precise hostile step {id:?} must diff with {HOSTILE_PATH_DIFF:?}");
    }
    let filter_line = format!(
        "{HOSTILE_PATH_FILTER_PREFIX}{}{HOSTILE_PATH_FILTER_SUFFIX}",
        decision.pattern
    );
    if step.lines().filter(|line| *line == filter_line).count() != 1 {
        bail!(
            "CI compiler-precise hostile step {id:?} must filter with {:?}",
            decision.pattern
        );
    }
    for output in [HOSTILE_RUN_TRUE, HOSTILE_RUN_FALSE] {
        if !step.lines().any(|line| line.trim_start() == output) {
            bail!("CI compiler-precise hostile step {id:?} must write {output:?}");
        }
    }
    let after_filter: Vec<&str> = step
        .lines()
        .skip_while(|line| *line != filter_line)
        .skip(1)
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    if after_filter != decision.after_filter {
        bail!(
            "CI compiler-precise hostile step {id:?} must follow its filter with {:?}",
            decision.after_filter
        );
    }
    Ok(())
}

fn workflow_job_block<'a>(workflow: &'a str, job_name: &str) -> Result<&'a str> {
    let header = format!("  {job_name}:");
    if workflow.lines().filter(|line| *line == header).count() != 1 {
        bail!("workflow must contain exactly one {job_name} job");
    }

    let mut offset = 0;
    let mut start = None;
    let mut end = workflow.len();
    for line in workflow.split_inclusive('\n') {
        let code = line.strip_suffix('\n').unwrap_or(line);
        if start.is_some()
            && code.starts_with("  ")
            && !code.starts_with("    ")
            && code.ends_with(':')
        {
            end = offset;
            break;
        }
        if code == header {
            start = Some(offset);
        }
        offset += line.len();
    }
    let start = start.context("workflow job disappeared while extracting its block")?;
    Ok(&workflow[start..end])
}

fn workflow_step_block<'a>(job: &'a str, step_header: &str) -> Result<(usize, &'a str)> {
    if !step_header.starts_with("      - ") || step_header.contains('\n') {
        bail!("workflow step header is not canonical");
    }
    if job.lines().filter(|line| *line == "    steps:").count() != 1 {
        bail!("workflow job must contain exactly one canonical steps sequence");
    }

    let mut offset = 0;
    let mut steps_start = None;
    let mut steps_end = job.len();
    for line in job.split_inclusive('\n') {
        let code = line.strip_suffix('\n').unwrap_or(line);
        if steps_start.is_some() && !code.is_empty() && !code.starts_with("      ") {
            steps_end = offset;
            break;
        }
        if code == "    steps:" {
            steps_start = Some(offset + line.len());
        }
        offset += line.len();
    }
    let steps_start = steps_start.context("workflow steps disappeared while extracting them")?;
    let steps = &job[steps_start..steps_end];

    let mut relative_offset = 0;
    let mut candidates = Vec::new();
    for line in steps.split_inclusive('\n') {
        let code = line.strip_suffix('\n').unwrap_or(line);
        if code == step_header {
            candidates.push(relative_offset);
        }
        relative_offset += line.len();
    }
    if candidates.len() != 1 {
        bail!("workflow steps must contain exactly one {step_header:?}");
    }

    let step_start = candidates[0];
    let first_line_len = steps[step_start..]
        .split_inclusive('\n')
        .next()
        .context("workflow step header disappeared")?
        .len();
    let mut step_end = steps.len();
    relative_offset = step_start + first_line_len;
    for line in steps[relative_offset..].split_inclusive('\n') {
        let code = line.strip_suffix('\n').unwrap_or(line);
        if code.starts_with("      - ") {
            step_end = relative_offset;
            break;
        }
        relative_offset += line.len();
    }

    let absolute_start = steps_start + step_start;
    let absolute_end = steps_start + step_end;
    Ok((absolute_start, &job[absolute_start..absolute_end]))
}

fn job_permissions(job: &str) -> Result<Vec<&str>> {
    let lines = job.lines().collect::<Vec<_>>();
    let declarations = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| **line == "    permissions:")
        .collect::<Vec<_>>();
    if declarations.len() != 1 {
        bail!("workflow job must contain exactly one canonical permissions block");
    }

    let mut permissions = Vec::new();
    for line in &lines[declarations[0].0 + 1..] {
        let code = line.split('#').next().unwrap_or_default();
        if code.trim().is_empty() {
            continue;
        }
        let indentation = code.len() - code.trim_start_matches(' ').len();
        if indentation <= 4 {
            break;
        }
        if indentation != 6 {
            bail!("workflow job permissions nesting is malformed");
        }
        permissions.push(code.trim());
    }
    permissions.sort_unstable();
    if permissions.windows(2).any(|pair| pair[0] == pair[1]) {
        bail!("workflow job permissions contain a duplicate scope");
    }
    Ok(permissions)
}

fn contains_yaml_hex_escape(workflow: &str) -> bool {
    let bytes = workflow.as_bytes();
    (0..bytes.len()).any(|index| {
        if bytes[index] != b'\\' {
            return false;
        }
        let Some(kind) = bytes.get(index + 1).copied() else {
            return false;
        };
        let digits = match kind {
            b'x' => 2,
            b'u' => 4,
            b'U' => 8,
            _ => return false,
        };
        bytes
            .get(index + 2..index + 2 + digits)
            .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
    })
}

fn top_level_trigger_keys(workflow: &str) -> Result<Vec<&str>> {
    let lines = workflow.lines().collect::<Vec<_>>();
    let Some((index, declaration)) = lines
        .iter()
        .enumerate()
        .find(|(_, line)| line.starts_with("on:"))
    else {
        bail!("workflow is missing an explicit trigger policy");
    };
    if declaration.trim() != "on:" {
        bail!("workflow trigger declaration is malformed");
    }
    let mut triggers = Vec::new();
    for line in &lines[index + 1..] {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        if !line.starts_with("  ") {
            break;
        }
        if line.starts_with("    ") {
            continue;
        }
        let (trigger, _) = line
            .trim()
            .split_once(':')
            .context("workflow trigger entry is malformed")?;
        if !trigger
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
        {
            bail!("workflow trigger key is noncanonical");
        }
        triggers.push(trigger);
    }
    triggers.sort_unstable();
    if triggers.windows(2).any(|pair| pair[0] == pair[1]) {
        bail!("workflow trigger policy contains a duplicate event");
    }
    Ok(triggers)
}

fn write_permission_scopes(workflow: &str) -> Vec<&str> {
    let mut scopes = workflow
        .lines()
        .filter_map(|line| {
            let code = line.split('#').next().unwrap_or_default().trim();
            let (scope, value) = code.split_once(':')?;
            let scope = scope.trim();
            let value = yaml_scalar(value);
            if scope == "permissions" && value == "write-all" {
                Some("write-all")
            } else if value == "write" {
                Some(scope)
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    scopes.sort_unstable();
    scopes
}

fn yaml_scalar(value: &str) -> &str {
    let value = value.trim();
    if value.len() >= 2
        && matches!(
            (value.as_bytes().first(), value.as_bytes().last()),
            (Some(b'"'), Some(b'"')) | (Some(b'\''), Some(b'\''))
        )
    {
        &value[1..value.len() - 1]
    } else {
        value
    }
}

fn has_noncanonical_permissions_declaration(workflow: &str) -> bool {
    let mut permissions_indent = None;
    for line in workflow.lines() {
        let code = line.split('#').next().unwrap_or_default().trim();
        if code.is_empty() {
            continue;
        }
        let indentation = line.len() - line.trim_start_matches(' ').len();
        if let Some(block_indent) = permissions_indent {
            if indentation > block_indent {
                let Some((scope, value)) = code.split_once(':') else {
                    return true;
                };
                if indentation != block_indent + 2
                    || scope.trim() != scope
                    || !scope
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte == b'-')
                    || !matches!(value.trim(), "read" | "write" | "none")
                {
                    return true;
                }
                continue;
            }
            permissions_indent = None;
        }
        let Some((key, value)) = code.split_once(':') else {
            continue;
        };
        let key = key.trim();
        if key.contains('\\') && (key.starts_with('"') || key.starts_with('\'')) {
            return true;
        }
        let normalized_key = key.trim_matches(|character| matches!(character, '"' | '\''));
        if normalized_key == "permissions" {
            if key != "permissions" || !matches!(value.trim(), "" | "{}") {
                return true;
            }
            if value.trim().is_empty() {
                permissions_indent = Some(indentation);
            }
        }
    }
    false
}

fn contains_expression_context(workflow: &str, context: &str) -> bool {
    workflow.split("${{").skip(1).any(|suffix| {
        suffix
            .split_once("}}")
            .is_some_and(|(expression, _)| contains_identifier(expression, context))
    })
}

fn contains_identifier(expression: &str, identifier: &str) -> bool {
    let expression = expression.as_bytes();
    let identifier = identifier.as_bytes();
    if identifier.is_empty() || identifier.len() > expression.len() {
        return false;
    }
    (0..=expression.len() - identifier.len()).any(|index| {
        let end = index + identifier.len();
        if !expression[index..end].eq_ignore_ascii_case(identifier) {
            return false;
        }
        let before = index
            .checked_sub(1)
            .and_then(|prior| expression.get(prior))
            .copied();
        let after = expression.get(end).copied();
        before.is_none_or(|byte| !byte.is_ascii_alphanumeric() && byte != b'_')
            && after.is_none_or(|byte| !byte.is_ascii_alphanumeric() && byte != b'_')
    })
}

fn has_workflow_uses_key(line: &str) -> bool {
    let code = line.split('#').next().unwrap_or_default();
    ["uses", "\"uses\"", "'uses'"].iter().any(|marker| {
        code.match_indices(marker).any(|(index, matched)| {
            let boundary = index == 0
                || !code.as_bytes()[index - 1].is_ascii_alphanumeric()
                    && code.as_bytes()[index - 1] != b'_';
            boundary && code[index + matched.len()..].trim_start().starts_with(':')
        })
    })
}

fn has_write_permission(line: &str) -> bool {
    let code = line.split('#').next().unwrap_or_default().trim();
    code.contains("permissions:") && code.contains("write")
        || code
            .split_once(':')
            .is_some_and(|(_, value)| yaml_scalar(value) == "write")
}

fn top_level_permissions(workflow: &str) -> Result<Vec<&str>> {
    let lines = workflow.lines().collect::<Vec<_>>();
    let Some((index, declaration)) = lines
        .iter()
        .enumerate()
        .find(|(_, line)| line.starts_with("permissions:"))
    else {
        bail!("workflow is missing an explicit top-level permissions policy");
    };
    if declaration.trim() == "permissions: {}" {
        return Ok(Vec::new());
    }
    if declaration.trim() != "permissions:" {
        bail!("workflow top-level permissions declaration is malformed");
    }
    let mut permissions = Vec::new();
    for line in &lines[index + 1..] {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        if !line.starts_with("  ") {
            break;
        }
        if line.starts_with("    ") {
            bail!("workflow top-level permissions nesting is malformed");
        }
        permissions.push(line.trim());
    }
    permissions.sort_unstable();
    Ok(permissions)
}

pub(crate) fn verify_security_disclosure_dry_run(bytes: &[u8]) -> Result<()> {
    let dry_run: SecurityDisclosureDryRun =
        serde_json::from_slice(bytes).context("security disclosure dry run is malformed")?;
    let expected_phases = [
        ("private-report", "security-maintainer"),
        ("triage", "security-maintainer"),
        ("private-advisory", "security-maintainer"),
        ("private-fix", "release-maintainer"),
        ("verified-release", "release-maintainer"),
        ("coordinated-disclosure", "security-maintainer"),
    ];
    if dry_run.schema_version != "security-disclosure-dry-run-v1"
        || !valid_policy_token(&dry_run.scenario_id)
        || !is_lower_hex_len(&dry_run.candidate_digest, 64)
        || dry_run.private_route != "github-security-advisory"
        || dry_run.raw_report_retained
        || dry_run.fork_secret_access
        || dry_run.release_secret_access_before_verified_release
        || !dry_run.completed
        || dry_run.phases.len() != expected_phases.len()
        || dry_run
            .phases
            .iter()
            .zip(expected_phases)
            .any(|(phase, expected)| {
                phase.id != expected.0
                    || phase.owner_role != expected.1
                    || !is_lower_hex_len(&phase.evidence_digest, 64)
            })
    {
        bail!("security disclosure dry run is incomplete, unsafe, or noncanonical");
    }
    Ok(())
}

fn valid_action_identity(value: &str) -> bool {
    let mut components = value.split('/');
    components.next().is_some_and(valid_policy_token)
        && components.next().is_some_and(valid_policy_token)
        && components.next().is_none()
}

fn valid_reviewed_action_ref(value: &str) -> bool {
    value
        .strip_prefix('v')
        .is_some_and(|major| !major.is_empty() && major.bytes().all(|byte| byte.is_ascii_digit()))
}

fn valid_policy_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn is_lower_hex_len(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn readme_cli_examples(readme: &str) -> BTreeSet<&str> {
    readme
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("depgraph "))
        .collect()
}

/// User guides and reference pages that replaced the long README sections.
/// Every page must exist and contain only resolvable repository links.
pub(crate) const USER_DOCUMENTATION_PATHS: &[&str] = &[
    "docs/guide/usage.md",
    "docs/guide/usage.en.md",
    "docs/guide/install.md",
    "docs/guide/install.en.md",
    "docs/guide/compatibility.md",
    "docs/guide/compatibility.en.md",
    "docs/reference/analysis-completeness.md",
    "docs/reference/architecture-policy.md",
    "docs/reference/build-mode.md",
    "docs/reference/build-mode.ja.md",
    "docs/reference/cli-behavior.md",
    "docs/reference/compiler-pack-and-release-verification.md",
    "docs/reference/runtime-trace.md",
    "docs/reference/safe-scan-boundary.md",
    "docs/reference/safe-scan-boundary.ja.md",
];
pub(crate) const JAPANESE_README_PATH: &str = "README.md";
pub(crate) const ENGLISH_README_PATH: &str = "README.en.md";
pub(crate) const JAPANESE_USAGE_GUIDE_PATH: &str = "docs/guide/usage.md";
pub(crate) const ENGLISH_USAGE_GUIDE_PATH: &str = "docs/guide/usage.en.md";
pub(crate) const JAPANESE_INSTALL_GUIDE_PATH: &str = "docs/guide/install.md";
const ENGLISH_INSTALL_GUIDE_PATH: &str = "docs/guide/install.en.md";
pub(crate) const JAPANESE_COMPATIBILITY_GUIDE_PATH: &str = "docs/guide/compatibility.md";
// Installation examples and support statements track the verified public release.
const PUBLISHED_STABLE_RELEASE_VERSION: &str = "0.8.0";

/// The Japanese user-facing documents and the English documents they must stay
/// synchronized with. The README is the entry point; detailed shared contract
/// text lives in the `docs/guide/` pages.
#[derive(Clone)]
pub(crate) struct JapaneseDocumentation {
    pub(crate) readme: String,
    pub(crate) english_readme: String,
    pub(crate) usage: String,
    pub(crate) english_usage: String,
    pub(crate) install: String,
    pub(crate) english_install: String,
    pub(crate) compatibility: String,
}

impl JapaneseDocumentation {
    pub(crate) fn load(root: &Path) -> Result<Self> {
        Ok(Self {
            readme: read_lf_normalized_text(&root.join(JAPANESE_README_PATH))?,
            english_readme: read_lf_normalized_text(&root.join(ENGLISH_README_PATH))?,
            usage: read_lf_normalized_text(&root.join(JAPANESE_USAGE_GUIDE_PATH))?,
            english_usage: read_lf_normalized_text(&root.join(ENGLISH_USAGE_GUIDE_PATH))?,
            install: read_lf_normalized_text(&root.join(JAPANESE_INSTALL_GUIDE_PATH))?,
            english_install: read_lf_normalized_text(&root.join(ENGLISH_INSTALL_GUIDE_PATH))?,
            compatibility: read_lf_normalized_text(&root.join(JAPANESE_COMPATIBILITY_GUIDE_PATH))?,
        })
    }
}

fn require_document_markers(path: &str, content: &str, markers: &[&str]) -> Result<()> {
    for required in markers {
        if !content.contains(required) {
            bail!("{path} shared contract metadata is missing {required:?}");
        }
    }
    Ok(())
}

fn verify_cli_examples_synchronized(
    path: &str,
    content: &str,
    english_path: &str,
    english_content: &str,
) -> Result<()> {
    let japanese_examples = readme_cli_examples(content);
    let english_examples = readme_cli_examples(english_content);
    if japanese_examples.is_empty() {
        bail!("{path} must contain CLI examples");
    }
    if let Some(example) = japanese_examples.difference(&english_examples).next() {
        bail!("{path} CLI example is not synchronized with {english_path}: {example:?}");
    }
    Ok(())
}

pub(crate) fn verify_japanese_documentation_contract(docs: &JapaneseDocumentation) -> Result<()> {
    let release_note = format!("[`v{VERSION}`リリースノート](docs/releases/v{VERSION}.md)");
    let release_package = format!(
        "`v{VERSION}`は、Linux x86-64、Linux ARM64、macOS Apple Silicon、Windows x86-64向けの4ターゲットを提供します。"
    );
    let published_version_assignment = format!("VERSION={PUBLISHED_STABLE_RELEASE_VERSION}");
    let compatibility = format!(
        "現行開発版のワーカープロトコルは`{}`、操作ジャーナルスキーマは`{}`であり、`{}`と`{}`を使用する。",
        depgraph_protocol::PROTOCOL_VERSION,
        depgraph_operation::JOURNAL_SCHEMA_VERSION,
        MCP_TOOL_CONTRACT_VERSION,
        MCP_OPERATION_CONTRACT_VERSION,
    );
    let current_store_contract = format!(
        "current `main`はStore schema `{0}`を使用し、schema {0}へ移行したStoreを公開済み`v0.5.4` binaryで開くことはできない。",
        depgraph_store::STORE_SCHEMA_VERSION,
    );
    require_document_markers(
        JAPANESE_README_PATH,
        &docs.readme,
        &[
            "日本語 | [English](README.en.md)",
            "Rust 1.101.0、Go 1.27.5、Node.js 24.18.0、pnpm 10.33.0",
            release_note.as_str(),
            release_package.as_str(),
            "`npm i -g @tamat-llc/depgraph`",
            "`project_code_executed`は`false`",
            "[MIT](LICENSE-MIT)または[Apache-2.0](LICENSE-APACHE)",
        ],
    )?;
    require_document_markers(
        JAPANESE_INSTALL_GUIDE_PATH,
        &docs.install,
        &[
            "日本語 | [English](install.en.md)",
            "Rust 1.101.0、Go 1.27.5、Node.js 24.18.0、pnpm 10.33.0",
            published_version_assignment.as_str(),
            "`npm i -g @tamat-llc/depgraph`",
            "[コンパイラーパックとリリース検証](../reference/compiler-pack-and-release-verification.md)",
        ],
    )?;
    require_document_markers(
        ENGLISH_INSTALL_GUIDE_PATH,
        &docs.english_install,
        &[
            "[日本語](install.md) | English",
            published_version_assignment.as_str(),
        ],
    )?;
    require_document_markers(
        JAPANESE_COMPATIBILITY_GUIDE_PATH,
        &docs.compatibility,
        &[
            "日本語 | [English](compatibility.en.md)",
            "すべてのv0.5アーカイブには、ネイティブMCPサーバー、永続的な操作ランナー、バージョン管理されたエージェント用ツール／操作スキーマが含まれる。",
            compatibility.as_str(),
            "公開済み`v0.5.4` artifactのStore schemaは`17`である。",
            current_store_contract.as_str(),
            "`v0.4.0`は予約済みベースラインの履歴記録であり、正式版は公開されなかった。",
            "[`v0.4.0`の契約](../releases/v0.4.0.md)",
            "[`v0.4.0-rc.6`](../releases/v0.4.0-rc.6.md)",
            "[`v0.4.0-rc.2`](../releases/v0.4.0-rc.2.md)",
            "[`v0.4.0-rc.1`](../releases/v0.4.0-rc.1.md)",
            "[`v0.2.0-rc.1`](../releases/v0.2.0-rc.1.md)",
        ],
    )?;
    require_document_markers(
        JAPANESE_USAGE_GUIDE_PATH,
        &docs.usage,
        &[
            "日本語 | [English](usage.en.md)",
            "depgraph scan /path/to/repository --strict",
            "depgraph profiles plan /path/to/repository --profiles-file profiles.json --json",
            "depgraph resolve --build /path/to/repository --allow-project-code",
            "depgraph runtime validate --file runtime-trace.json --json",
            "depgraph export --format graphml --output graph.graphml",
        ],
    )?;
    for (path, content) in [
        (JAPANESE_README_PATH, &docs.readme),
        (JAPANESE_INSTALL_GUIDE_PATH, &docs.install),
    ] {
        for (target, _) in RELEASE_TARGETS {
            if !content.contains(target) {
                bail!("{path} release target matrix is missing {target:?}");
            }
        }
    }

    verify_cli_examples_synchronized(
        JAPANESE_README_PATH,
        &docs.readme,
        ENGLISH_README_PATH,
        &docs.english_readme,
    )?;
    verify_cli_examples_synchronized(
        JAPANESE_USAGE_GUIDE_PATH,
        &docs.usage,
        ENGLISH_USAGE_GUIDE_PATH,
        &docs.english_usage,
    )?;

    let exit_code_section = docs
        .usage
        .split_once("## 厳格ポリシーと終了コード\n")
        .map(|(_, section)| section)
        .context("Japanese usage guide is missing the strict policy and exit codes section")?;
    let exit_code_section = exit_code_section
        .split_once("\n## ")
        .map_or(exit_code_section, |(section, _)| section);
    let actual_exit_code_table = exit_code_section
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with('|'))
        .collect::<Vec<_>>();
    let expected_exit_code_table = [
        "| コード | 意味 |",
        "| ---: | --- |",
        "| 0 | ポリシー違反なしで処理が完了した |",
        "| 1 | グラフまたはカバレッジのポリシー違反 |",
        "| 2 | CLIの使用方法、セレクター、設定のエラー |",
        "| 3 | ワーカー、ツールチェーン、グラフ検証、プロトコルの失敗 |",
        "| 4 | プロジェクトコード実行権限またはセキュリティポリシーの失敗 |",
    ];
    if actual_exit_code_table != expected_exit_code_table {
        bail!("Japanese usage guide exit code table is not synchronized with the CLI contract");
    }
    Ok(())
}

pub(crate) fn verify_project_metadata(root: &Path) -> Result<()> {
    if crate::TARGET_NATIVE_SMOKE_EXPECTATION_VERSION != VERSION {
        bail!(
            "native smoke expectations must be refreshed from all native release gates for {VERSION}"
        );
    }
    verify_github_actions_security(root)?;
    verify_mcp_tasks_architecture_decision(root)?;
    mcp_package_smoke::verify_documentation(root, VERSION)?;
    let mcp_operations_path = "docs/50_test/mcp-agent-host-operations.md";
    let mcp_operations = read_lf_normalized_text(&root.join(mcp_operations_path))?;
    verify_local_markdown_links(root, mcp_operations_path, &mcp_operations)?;
    for path in USER_DOCUMENTATION_PATHS {
        let content = read_lf_normalized_text(&root.join(path))
            .with_context(|| format!("user documentation is missing {path}"))?;
        verify_local_markdown_links(root, path, &content)?;
    }
    let agent_dogfood_path = "docs/50_test/agent-dogfood-benchmark.md";
    let agent_dogfood = read_lf_normalized_text(&root.join(agent_dogfood_path))?;
    verify_local_markdown_links(root, agent_dogfood_path, &agent_dogfood)?;
    let npm_release_path = "docs/50_test/npm-release-procedure.md";
    let npm_release = read_lf_normalized_text(&root.join(npm_release_path))?;
    verify_local_markdown_links(root, npm_release_path, &npm_release)?;
    let cargo_manifest = fs::read_to_string(root.join("Cargo.toml"))?;
    if !cargo_manifest
        .lines()
        .any(|line| line.trim() == format!("version = \"{VERSION}\""))
    {
        bail!("Cargo workspace version does not match release version {VERSION}");
    }
    let web_package: Value =
        serde_json::from_slice(&fs::read(root.join("workers/web/package.json"))?)?;
    if web_package["name"] != "@depgraph/web-worker"
        || web_package["version"] != VERSION
        || web_package["packageManager"] != "pnpm@10.33.0"
        || web_package["engines"]["node"] != ">=24.0.0"
    {
        bail!("Web package version/runtime metadata is not synchronized with release {VERSION}");
    }
    let npm_package: Value =
        serde_json::from_slice(&fs::read(root.join("npm/depgraph/package.json"))?)?;
    if npm_package["name"] != "@tamat-llc/depgraph"
        || npm_package["version"] != VERSION
        || npm_package["private"] != true
        || npm_package["engines"]["node"] != ">=24.0.0"
        || npm_package["license"] != PROJECT_LICENSE_EXPRESSION
        || npm_package["repository"]["url"] != "git+https://github.com/TamaT-LLC/depgraph-cli.git"
        || npm_package["publishConfig"]["access"] != "public"
        || npm_package["publishConfig"]["provenance"] != true
        || npm_package["bin"]["depgraph"] != "bin/depgraph.js"
        || npm_package["bin"]["depgraph-cli"] != "bin/depgraph.js"
        || npm_package["bin"]["depgraph-mcp"] != "bin/depgraph-mcp.js"
        || !npm_package["scripts"].is_null()
    {
        bail!("npm CLI template metadata is not synchronized with release {VERSION}");
    }

    let go_model = fs::read_to_string(root.join("workers/go/internal/worker/model.go"))?;
    let web_types = fs::read_to_string(root.join("workers/web/src/types.ts"))?;
    if quoted_assignment(&go_model, "AdapterVersion").as_deref() != Some(VERSION)
        || quoted_assignment(&web_types, "ADAPTER_VERSION").as_deref() != Some(VERSION)
    {
        bail!("Go/Web adapter versions must match Cargo release version {VERSION}");
    }
    let framework_build_sources = [
        (
            "astro",
            "workers/web/src/astro-build-observer.ts",
            "ASTRO_BUILD_OBSERVER",
            "ASTRO_BUILD_OBSERVER_VERSION",
            "ASTRO_BUILD_OBSERVER_CAPABILITY",
            "ASTRO_BUILD_OBSERVATION_SCHEMA",
        ),
        (
            "next",
            "workers/web/src/next-build-observer.ts",
            "NEXT_BUILD_OBSERVER",
            "NEXT_BUILD_OBSERVER_VERSION",
            "NEXT_BUILD_OBSERVER_CAPABILITY",
            "NEXT_BUILD_OBSERVATION_SCHEMA",
        ),
        (
            "tanstack-router",
            "workers/web/src/tanstack-router-build-observer.ts",
            "TANSTACK_ROUTER_BUILD_OBSERVER",
            "TANSTACK_ROUTER_BUILD_OBSERVER_VERSION",
            "TANSTACK_ROUTER_BUILD_CAPABILITY",
            "TANSTACK_ROUTER_BUILD_SCHEMA",
        ),
        (
            "tanstack-start",
            "workers/web/src/tanstack-start-build-observer.ts",
            "TANSTACK_START_BUILD_OBSERVER",
            "TANSTACK_START_BUILD_OBSERVER_VERSION",
            "TANSTACK_START_BUILD_CAPABILITY",
            "TANSTACK_START_BUILD_SCHEMA",
        ),
    ];
    let web_build_script = fs::read_to_string(root.join("workers/web/scripts/build.mjs"))?;
    for (framework, source_path, observer, version, capability, schema) in framework_build_sources {
        let expected = depgraph_core::framework_build_capability_contract()
            .into_iter()
            .find(|entry| entry.framework == framework)
            .with_context(|| format!("core has no {framework} framework build capability"))?;
        let source = fs::read_to_string(root.join(source_path))?;
        if quoted_assignment(&source, observer).as_deref() != Some(expected.observer.as_str())
            || quoted_assignment(&source, version).as_deref()
                != Some(expected.observer_version.as_str())
            || quoted_assignment(&source, capability).as_deref()
                != Some(expected.capability.as_str())
            || quoted_assignment(&source, schema).as_deref()
                != Some(expected.observation_schema.as_str())
            || !web_build_script.contains(&format!("framework: \"{framework}\""))
            || !web_build_script.contains(&format!("version: \"{}\"", expected.observer_version))
            || !web_build_script.contains(&format!("capability: \"{}\"", expected.capability))
            || !web_build_script.contains(&format!(
                "observation_schema: \"{}\"",
                expected.observation_schema
            ))
        {
            bail!(
                "{framework} framework build capability is not synchronized across core, observer, and package inventory"
            );
        }
    }

    let go_mod = fs::read_to_string(root.join("workers/go/go.mod"))?;
    let rust_toolchain = fs::read_to_string(root.join("rust-toolchain.toml"))?;
    let rust_worker = fs::read_to_string(root.join("workers/rust/Cargo.toml"))?;
    let protocol_crate = fs::read_to_string(root.join("crates/depgraph-protocol/Cargo.toml"))?;
    if !go_mod.lines().any(|line| line.trim() == "go 1.27.5")
        || !rust_toolchain
            .lines()
            .any(|line| line.trim() == format!("channel = \"{RUST_SYSROOT_TOOLCHAIN_VERSION}\""))
        || !rust_worker
            .lines()
            .any(|line| line.trim() == "version.workspace = true")
        || !protocol_crate
            .lines()
            .any(|line| line.trim() == "version.workspace = true")
    {
        bail!("Rust/Go worker baseline or workspace version metadata is not synchronized");
    }
    if sha256_file(&root.join("third_party/rust-src/COPYRIGHT"))? != RUST_SOURCE_COPYRIGHT_SHA256
        || sha256_file(&root.join("third_party/rust-src/LICENSE-MIT"))?
            != RUST_SOURCE_LICENSE_MIT_SHA256
        || fs::read(root.join("third_party/rust-src/COPYRIGHT"))? != RUST_SOURCE_COPYRIGHT
        || fs::read(root.join("third_party/rust-src/LICENSE-MIT"))? != RUST_SOURCE_LICENSE_MIT
    {
        bail!(
            "pinned Rust {RUST_SYSROOT_TOOLCHAIN_VERSION} source license inputs are missing or modified"
        );
    }

    let japanese_documentation = JapaneseDocumentation::load(root)?;
    verify_japanese_documentation_contract(&japanese_documentation)?;
    let english_readme = &japanese_documentation.english_readme;
    let english_usage = &japanese_documentation.english_usage;
    let english_compatibility_path = "docs/guide/compatibility.en.md";
    let english_compatibility = read_lf_normalized_text(&root.join(english_compatibility_path))?;
    let build_mode_reference_path = "docs/reference/build-mode.md";
    let build_mode_reference = read_lf_normalized_text(&root.join(build_mode_reference_path))?;
    let compiler_pack_reference_path = "docs/reference/compiler-pack-and-release-verification.md";
    let compiler_pack_reference =
        read_lf_normalized_text(&root.join(compiler_pack_reference_path))?;
    let rc1_release = read_lf_normalized_text(&root.join("docs/releases/v0.4.0-rc.1.md"))?;
    let design = read_lf_normalized_text(
        &root.join("docs/40_arch_design/arch-dependency-graph-cli-system-design.md"),
    )?;
    let docs_index = read_lf_normalized_text(&root.join("docs/00_index/index.md"))?;
    let rust_compiler_adr = read_lf_normalized_text(
        &root.join("docs/40_arch_design/adr-rust-compiler-precise-backend.md"),
    )?;
    let rust_compiler_hostile =
        read_lf_normalized_text(&root.join("docs/50_test/compiler-precise-hostile-e2e.md"))?;
    let rust_compiler_release = read_lf_normalized_text(
        &root.join("docs/50_test/compiler-precise-five-target-release.md"),
    )?;
    let rust_compiler_hostile_gate =
        fs::read_to_string(root.join("scripts/compiler-precise-hostile-e2e.sh"))?;
    let ci_workflow = fs::read_to_string(root.join(".github/workflows/ci.yml"))?;
    let cross_language_adr = read_lf_normalized_text(
        &root.join("docs/40_arch_design/adr-cross-language-adapter-contract.md"),
    )?;
    let default_profile_adr = read_lf_normalized_text(
        &root.join("docs/40_arch_design/adr-default-profile-selection-budget.md"),
    )?;
    let graph_query_adr = read_lf_normalized_text(
        &root.join("docs/40_arch_design/adr-bounded-graph-query-language.md"),
    )?;
    let public_oss_adr = read_lf_normalized_text(
        &root.join("docs/40_arch_design/adr-public-oss-release-governance.md"),
    )?;
    let v0_5_release_adr =
        read_lf_normalized_text(&root.join("docs/40_arch_design/adr-v0.5-release-contract.md"))?;
    let v0_6_release_adr =
        read_lf_normalized_text(&root.join("docs/40_arch_design/adr-v0.6-release-contract.md"))?;
    let health_finding_adr = read_lf_normalized_text(
        &root.join("docs/40_arch_design/adr-code-health-finding-contract.md"),
    )?;
    verify_public_community_surface(root)?;
    let english_current_store_contract = format!(
        "Current post-tag\n`main` uses Store schema `{}`; a Store migrated to schema {} cannot be opened\nby the published `v0.5.4` binary.",
        depgraph_store::STORE_SCHEMA_VERSION,
        depgraph_store::STORE_SCHEMA_VERSION,
    );
    let english_current_compatibility = format!(
        "Store\nschema `{}`, operation journal schema `{}`, `{}`, and\n`{}`",
        depgraph_store::STORE_SCHEMA_VERSION,
        depgraph_operation::JOURNAL_SCHEMA_VERSION,
        MCP_TOOL_CONTRACT_VERSION,
        MCP_OPERATION_CONTRACT_VERSION,
    );
    let english_runner_contract = format!(
        "binds the MCP server and runner digests to `rmcp 3.1.0`, MCP revision `2026-07-28`, `{MCP_TOOL_CONTRACT_VERSION}`, and `{MCP_OPERATION_CONTRACT_VERSION}`",
    );
    require_document_markers(
        ENGLISH_README_PATH,
        english_readme,
        &[
            "Rust 1.101.0, Go 1.27.5, Node.js 24.18.0, and pnpm 10.33.0",
            "TypeScript/JavaScript symbol/type/import/re-export/type-use",
            "[the system design](docs/40_arch_design/arch-dependency-graph-cli-system-design.md)",
            "[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE)",
        ],
    )?;
    require_document_markers(
        ENGLISH_USAGE_GUIDE_PATH,
        english_usage,
        &["depgraph runtime validate --file runtime-trace.json --json"],
    )?;
    require_document_markers(
        english_compatibility_path,
        &english_compatibility,
        &[
            "[`v0.4.0` contract](../releases/v0.4.0.md)",
            "[`v0.4.0-rc.6`](../releases/v0.4.0-rc.6.md)",
            "[`v0.4.0-rc.2`](../releases/v0.4.0-rc.2.md)",
            "[`v0.4.0-rc.1`](../releases/v0.4.0-rc.1.md)",
            "[`v0.2.0-rc.1`](../releases/v0.2.0-rc.1.md)",
            "Every v0.5 archive includes the native MCP server, durable\noperation runner, and versioned Agent tool/operation schema.",
            "no `v0.4.0` stable GitHub",
            "The published `v0.5.4` artifact uses Store schema `17`.",
            english_current_store_contract.as_str(),
            english_current_compatibility.as_str(),
        ],
    )?;
    require_document_markers(
        build_mode_reference_path,
        &build_mode_reference,
        &["dynamic-framework-evidence-release-gate-v1"],
    )?;
    require_document_markers(
        compiler_pack_reference_path,
        &compiler_pack_reference,
        &[
            "# Compiler pack and release verification",
            "rust-stdlib-source@1.101.0+rustc.4fe83d837d4fb63f0c49e9bf5c74ea07cb8ced25",
            "gh release download \"$release_tag\" \\\n  --repo TamaT-LLC/depgraph-cli",
            english_runner_contract.as_str(),
        ],
    )?;
    if !rc1_release.contains("depgraph runtime validate --file runtime-trace.json --json") {
        bail!("v0.4.0-rc.1 runtime validate example is not synchronized with the CLI");
    }
    let release_note = format!("docs/releases/v{VERSION}.md");
    let release_link = format!("[`v{VERSION}` release notes]({release_note})");
    if !english_readme.contains(&release_link) || !root.join(&release_note).is_file() {
        bail!("English README release note link is not synchronized with {VERSION}");
    }
    for required in [
        "updated: 2026-10-16",
        "| Product / Rust / Go / Web adapter | `0.6.0` (planned stable) |",
        "| SQLite store / scan cache / impact query cache | `19` / `2` / `1` |",
        "| Operation journal / MCP tool / operation DTO | `6` / `depgraph-mcp-tools-v1` / `depgraph-operation-v2` |",
        "Milestone 4のrelease candidateは`v0.4.0-rc.1`",
        "stable GitHub Releaseは公開されなかった",
        "`stable-release-gate-v2`",
        "Issue #355として",
        "Issue #359のGA gate",
        "`maintenance-ref-pinned`",
        "Issue #55ではこのWeb semantic compatibility unitをrelease manifest",
        "Issue #145のrelease gate contractは`dynamic-framework-evidence-release-gate-v1`",
        "Issue #146の`rust-src-data-tree-v1`として、Rust `1.101.0`",
        "`PROJ-ARC-001-ADR-002`",
        "`compiler-precise-rust-v1`",
        "Issue #149として`compiler-precise-rust-v1`",
        "`PROJ-ARC-001-ADR-003`",
        "`cross-language-contract-v1`",
        "Issue #150として`cross-language-contract-v1`",
        "`PROJ-ARC-001-ADR-004`",
        "`default-profile-selection-v1`",
        "Issue #151として`default-profile-selection-v1`",
        "`PROJ-ARC-001-ADR-005`",
        "`bounded-graph-query-v1`",
        "Issue #152として`bounded-graph-query-v1`",
        "Issue #178で`bounded-query-types-v1`のclosed type checker",
        "Issue #179で`bounded-query-statistics-v1`、`bounded-query-plan-v1`、`bounded-query-limits-v1`",
        "Issue #180で`bounded-query-result-v1`のstaged executor",
        "Issue #181でpublic `depgraph query`",
        "Issue #182で`bounded-query-release-smoke-v1`",
        "`PROJ-ARC-001-ADR-006`",
        "`public-readiness-v1`",
        "Issue #153として`public-readiness-v1`",
        "Issue #176でgreen確認済みのmain commit `d5ca92bae4b4fdbbedb2f3cabd4aa3ef731e7c9f`を`release-baseline-v1`",
        "### ADR-015: Exact Stable Baseline with a Separate Maintenance Line",
        "2026-07-26: Issue #176としてgreenなmain commit",
        "次のstable minor `v0.6.0`",
        "`refs/heads/release/0.6`とsigned tag",
        "[ADR-011](adr-v0.6-release-contract.md)",
        "[v0.6.0 release note](../releases/v0.6.0.md)",
    ] {
        if !design.contains(required) {
            bail!("system design release metadata is missing {required:?}");
        }
    }
    for required in [
        "| PROJ-ARC-001-ADR-002 | PROJ-ARC-001 | [Opt-in Rust compiler-precise backend](../40_arch_design/adr-rust-compiler-precise-backend.md) | Accepted |",
        "2026-07-25: `PROJ-ARC-001-ADR-002` を追加",
        "| PROJ-ARC-001-ADR-003 | PROJ-ARC-001 | [Cross-language adapter common contract](../40_arch_design/adr-cross-language-adapter-contract.md) | Accepted |",
        "2026-07-25: `PROJ-ARC-001-ADR-003` を追加",
        "| PROJ-ARC-001-ADR-004 | PROJ-ARC-001 | [Default profile selection and exploration budget](../40_arch_design/adr-default-profile-selection-budget.md) | Accepted |",
        "2026-07-25: `PROJ-ARC-001-ADR-004` を追加",
        "| PROJ-ARC-001-ADR-005 | PROJ-ARC-001 | [Bounded read-only graph query language](../40_arch_design/adr-bounded-graph-query-language.md) | Accepted |",
        "2026-07-25: `PROJ-ARC-001-ADR-005` を追加",
        "| PROJ-ARC-001-ADR-006 | PROJ-ARC-001 | [Public OSS readiness and release governance](../40_arch_design/adr-public-oss-release-governance.md) | Accepted |",
        "2026-07-25: `PROJ-ARC-001-ADR-006` を追加",
        "| PROJ-ARC-001-ADR-007 | PROJ-ARC-001 | [v0.5 release, migration, and source contract](../40_arch_design/adr-v0.5-release-contract.md) | Accepted |",
        "2026-08-13: `PROJ-ARC-001-ADR-007` と v0.5 release contractを追加",
        "| PROJ-ARC-001-ADR-009 | PROJ-ARC-001 | [Explainable code-health finding contract](../40_arch_design/adr-code-health-finding-contract.md) | Accepted |",
        "2026-08-26: `PROJ-ARC-001-ADR-009` と説明可能なコードヘルス解析（CLI / MCP）を追加",
        "| PROJ-ARC-001-ADR-011 | PROJ-ARC-001 | [v0.6 release, migration, and source contract](../40_arch_design/adr-v0.6-release-contract.md) | Accepted |",
    ] {
        if !docs_index.contains(required) {
            bail!("documentation index is missing Rust compiler ADR metadata {required:?}");
        }
    }
    for required in [
        "- Status: Accepted",
        "- Decision ID: `PROJ-ARC-001-ADR-002`",
        "- Contract: `compiler-precise-rust-v1`",
        "| Toolchain channel | `nightly-2026-07-17` |",
        "| rustc commit | `3d50c25bc66853bf0ad205529d0f305a1d841b5e` |",
        "depgraph resolve --build PATH --allow-project-code --rust-compiler-precise",
        "| wrapper process after rustc starts |",
        "There is no automatic retry with another toolchain",
        "## Options considered",
        "## Security review gates",
        "## Staged implementation and acceptance matrix",
        "`linux-bubblewrap-v1`",
        "`compiler-precise-hostile-e2e-v1`",
        "Hostile execution and rollback E2E (implemented in #248)",
        "every admitted Cargo unit invocation, including dependency, build-script, and proc-macro units",
        "Five-target release gate (implemented in #249)",
        "`compiler-pack-five-target-release-v1`",
        "| Safe invariant |",
    ] {
        if !rust_compiler_adr.contains(required) {
            bail!("Rust compiler-precise ADR is missing required contract {required:?}");
        }
    }
    for required in [
        "Evidence contract: `compiler-precise-hostile-e2e-v1`",
        "filesystem isolation: enforced",
        "network isolation: enforced",
        "process isolation: enforced",
        "`rust-compiler-invocation-child-signalled`",
        "`repeated_promotion_is_byte_stable_and_failure_rolls_back`",
        "`mcp_security_matrix`",
        "| MCP security matrix |",
        "The hostile gate fails if",
        "The filter diffs base..head with `git diff --no-renames`",
    ] {
        if !rust_compiler_hostile.contains(required) {
            bail!("compiler-precise hostile evidence is missing {required:?}");
        }
    }
    for required in [
        "compiler-precise-hostile-e2e-v1",
        "enforced_hostile_boundary_denies_parent_secret_network_and_private_paths",
        "cargo test --offline -p depgraph-mcp --test process --locked issue_317_",
        "mcp-cli-capability-path-cancel-recovery-security-matrix",
        "mcp_security_matrix",
        "unsafe[[:space:]]*\\{",
        "previous_completed_build_layer_preserved",
    ] {
        if !rust_compiler_hostile_gate.contains(required) {
            bail!("compiler-precise hostile gate is missing {required:?}");
        }
    }
    for required in [
        "`compiler-pack-five-target-release-v1`",
        "`x86_64-unknown-linux-gnu`",
        "`aarch64-unknown-linux-gnu`",
        "`x86_64-apple-darwin`",
        "`aarch64-apple-darwin`",
        "`x86_64-pc-windows-msvc`",
        "`depgraph-compiler-component-handshake-v1`",
        "`compiler-pack-five-target-verification-v1`",
        "`unsupported-no-fallback`",
        "cargo xtask verify-compiler-pack-assets compiler-artifacts",
    ] {
        if !rust_compiler_release.contains(required) {
            bail!("compiler-pack release evidence is missing {required:?}");
        }
    }
    verify_compiler_precise_hostile_ci_gate(&ci_workflow)?;
    for required in [
        "- Status: Accepted",
        "- Decision ID: `PROJ-ARC-001-ADR-003`",
        "- Contract: `cross-language-contract-v1`",
        "1. OpenAPI;",
        "2. Protocol Buffers;",
        "3. GraphQL;",
        "4. HTTP runtime correlation;",
        "5. FFI.",
        "| `service` |",
        "| `schema` |",
        "| `operation` |",
        "| `message` |",
        "| `native_symbol` |",
        "`depgraph-cross-language-mapping-v1`",
        "A unique spelling is not format-aware proof.",
        "Items 1-2 may support a static `exact` edge",
        "Item 3 emits `phase=build`, `precision=observed`; item 4 emits",
        "never satisfies or promotes a static exact mapping by itself.",
        "## Format capability boundaries",
        "## Security boundary",
        "## Rollout order and issue-sized plan",
        "| 1 | Common node/site/edge DTO, validator, coverage ledger, and cross-format golden harness | Implemented in #191 |",
        "| 2 | OpenAPI 3.1 repository parser and contract graph | Implemented in #192 |",
        "| 3 | OpenAPI generated-client/provider repository mapping | Implemented in #193 |",
        "| 4 | Protobuf source/descriptor contract graph | Implemented in #194 |",
        "| 5 | Protobuf generated-code mapping | Implemented in #195 |",
        "| 6 | GraphQL SDL and executable-document graph | Implemented in #196 |",
        "| 7 | GraphQL client/resolver repository mapping | Implemented in #197 |",
        "| 8 | HTTP trace-to-operation correlation | Implemented in #198 |",
        "| 9 | Rust/Go/Web static FFI declaration inventory | Implemented in #199 |",
        "| 10 | FFI supervised link/export evidence | Implemented in #200 |",
        "| 11 | Five-target package/query/release gate | Implemented in #201 |",
        "## Acceptance matrix",
        "| Safe invariant |",
        "## Security and release gates",
    ] {
        if !cross_language_adr.contains(required) {
            bail!("cross-language adapter ADR is missing required contract {required:?}");
        }
    }
    for required in [
        "- Status: Accepted",
        "- Decision ID: `PROJ-ARC-001-ADR-004`",
        "- Contract: `default-profile-selection-v1`",
        "never enumerates a target × feature × mode × environment",
        "| `tiny` | `<= 1,000` | `<= 25` | `16` |",
        "| `small` | `<= 10,000` | `<= 100` | `10` |",
        "| `medium` | `<= 50,000` | `<= 500` | `6` |",
        "| `large` | otherwise within inventory limits | otherwise within inventory limits | `4` |",
        "The hard cap is `32` selected root profiles",
        "A set that exactly exhausts the admitted input at",
        "## Mandatory language baselines",
        "## Automatic candidate generation",
        "## Ranking and canonical selection",
        "depgraph profiles plan PATH [--profile-budget N] [--json]",
        "depgraph scan PATH --profiles-file FILE",
        "The core does not truncate it,",
        "`default_profile_budget_exhausted`",
        "`default_profile_candidate_limit_exceeded`",
        "profiles: 10 selected / 14 eligible; 4 omitted by small-repository budget 10",
        "`default_profile_matrix_complete=false`",
        "## Security and resource boundary",
        "## Staged implementation",
        "| 8 | Cache/incremental binding and five-target package/release gate | Implemented in #190 |",
        "## Acceptance matrix",
        "| Explicit set above 32 or with unsupported target |",
    ] {
        if !default_profile_adr.contains(required) {
            bail!("default profile ADR is missing required contract {required:?}");
        }
    }
    for required in [
        "- Status: Accepted",
        "- Decision ID: `PROJ-ARC-001-ADR-005`",
        "- Contract: `bounded-graph-query-v1`",
        "Existing dedicated commands remain stable and preferred.",
        "## Scope boundary",
        "## Query input and CLI",
        "depgraph query --query QUERY --explain [--json]",
        "## MVP grammar",
        "The parser accepts exactly one statement.",
        "Implemented in #178",
        "Implemented in #179",
        "Implemented in #180",
        "Implemented in #181",
        "## Type system",
        "`EVIDENCE(p)` contains canonical evidence owned by those edges",
        "## Traversal semantics",
        "emits at most one path for a `(source_id, target_id)` pair.",
        "satisfied_existential_predicate_bitset",
        "predicate bits or used-edge sets remain distinct",
        "## Planner and cost model",
        "1 * admitted source-node tests",
        "| Query bytes / tokens / AST nodes | `64 KiB` / `4,096` / `512` |",
        "| Minimum/maximum path depth | `1` / `8` |",
        "| Deterministic cost units | `1,000,000` |",
        "## Explain contract",
        "`query_plan_budget_exceeded`",
        "There is no partial-success mode in v1.",
        "## Security boundary",
        "## Staged implementation",
        "| 1 | Lexer/parser, bounded input reader, canonical AST, and malformed corpus | Implemented in #177 |",
        "| 3 | Snapshot cardinality statistics, fixed operator planner, cost admission, and explain schema | Implemented in #179 |",
        "| 4 | Canonical forward/reverse BFS executor, site/evidence filters, staging, and cancellation | Implemented in #180 |",
        "| 5 | CLI human/JSON output, read-only store integration, profile/phase/condition/evidence fixtures | Implemented in #181 |",
        "| 6 | Fuzz/property tests, hostile large-graph benchmark, and five-target package/release gate | Implemented in #182 |",
        "## Acceptance matrix",
        "| Plan above node/edge/evidence/cost cap despite `LIMIT 1` |",
    ] {
        if !graph_query_adr.contains(required) {
            bail!("bounded graph query ADR is missing required contract {required:?}");
        }
    }
    for required in [
        "- Status: Accepted",
        "- Decision ID: `PROJ-ARC-001-ADR-006`",
        "- Contract: `public-readiness-v1`",
        "| Current visibility | `private` |",
        "| Current public readiness | `reject` / no-go |",
        "| Accountable owner | TamaT-LLC organization owner |",
        "Passing the current `stable-release-gate-v2` is mandatory but insufficient.",
        "The readiness record is evidence, not an actuator.",
        "[`schemas/public-readiness-v1.schema.json`](../../schemas/public-readiness-v1.schema.json)",
        "`evidence-only-no-visibility-actuator`",
        "## Authority and separation of duties",
        "## Decision record",
        "1. `candidate-and-surface`;",
        "4. `incident-readiness`;",
        "9. `security-and-disclosure`.",
        "## Executable pre-publication checklist",
        "### Gate 2: history and secrets",
        "History rewriting alone never remediates a",
        "`public-history-audit-v1`",
        "Rotation or revocation, purge evidence, and a clean fresh-mirror rescan",
        "### Gate 3: legal, license, and provenance",
        "`public-provenance-review-v1`",
        "Missing assets or notices, unresolved provenance",
        "Developer Certificate of Origin",
        "### Gate 4: security and disclosure",
        "Pin every third-party GitHub Action to a reviewed full commit SHA.",
        "`github-actions-policy-v1`",
        "`security-disclosure-dry-run-v1`",
        "### Gate 5: governance and community",
        "### Gate 6: repository controls",
        "`github-settings-desired-v1`",
        "`read-only-no-settings-actuator`",
        "### Gate 7: release and support",
        "### Gate 8: migration dry run and change window",
        "`public-migration-rehearsal-input-v1`",
        "`temporary-repository-no-production-actuator`",
        "### Gate 9: incident readiness",
        "changing back to private cannot retract clones, forks,",
        "## Maintainer, review, release, support, and contribution policy",
        "## Staged implementation",
        "| 1 | Community/governance documents, issue forms, PR template, DCO/CLA decision | Implemented in #202 |",
        "| 2 | Closed readiness/evidence schemas and deterministic verifier | Implemented in #203 |",
        "| 3 | All-ref/history/collaboration secret audit tooling and redacted ledger | Implemented in #204 |",
        "| 4 | Dependency/license/provenance inventory and legal review package | Implemented in #205 |",
        "| 5 | Workflow SHA pinning, threat model, disclosure policy, and security dry run | Implemented in #206 |",
        "| 6 | Desired GitHub settings/rulesets manifest, access review, and verifier | Implemented in #207 |",
        "| 7 | Temporary-repository migration rehearsal and anonymous smoke suite | Implemented in #208 |",
        "| 8 | Candidate-bound final audit, owner decision, authorized change window, and observation | 2-3 days |",
        "## Acceptance matrix",
        "| Stable release gate passes but history audit is missing |",
        "| All gates pass but organization owner has not authorized visibility | remain private |",
        "### Preserved baselines and maintenance lines",
        "`refs/heads/release/0.4`",
        "`refs/heads/release/0.5`",
        "`release/0.6` ref",
        "[`PROJ-ARC-001-ADR-011`](adr-v0.6-release-contract.md)",
        "`maintenance-ref-pinned`",
    ] {
        if !public_oss_adr.contains(required) {
            bail!("public OSS governance ADR is missing required contract {required:?}");
        }
    }
    for required in [
        "- Status: Accepted",
        "- Decision ID: `PROJ-ARC-001-ADR-007`",
        "- Issue: `PROJ-ARC-003-TASK-001` / #355",
        "- Contract: `stable-release-gate-v2`",
        "No `v0.4.0` stable GitHub Release was published",
        "| Product and adapters | `0.5.0` |",
        "| Worker protocol / graph schema | `1.0` |",
        "| SQLite Store | schema `17` |",
        "| Durable operation journal | schema `5` |",
        "| MCP tool DTO | `depgraph-mcp-tools-v1` |",
        "| Operation DTO | `depgraph-operation-v1` |",
        "| Agent host configuration | `depgraph-agent-host-config-v1` |",
        "| Agent onboarding release evidence | `release-post-publish-evidence-v1` |",
        "| Packaged MCP smoke | `mcp-package-smoke-v2` |",
        "Post-tag `main` uses Store schema 19 and packaged MCP smoke v3.",
        STABLE_UPGRADE_SOURCE_FIXTURE_SHA256,
        V0_4_RC6_TAG_COMMIT,
        V0_4_RC6_AARCH64_APPLE_ARCHIVE_SHA256,
        V0_4_RC6_AARCH64_APPLE_BINARY_SHA256,
        "The stable baseline status is `maintenance-ref-pinned`.",
    ] {
        if !v0_5_release_adr.contains(required) {
            bail!("v0.5 release ADR is missing required contract {required:?}");
        }
    }
    for required in [
        "- Status: Accepted",
        "- Decision ID: `PROJ-ARC-001-ADR-011`",
        "- Contract: `stable-release-gate-v2`",
        "The next stable release is `v0.6.0`.",
        "| Product and Rust / Go / Web adapters | `0.6.0` |",
        "| Previous stable release | `v0.5.4`, Store schema `17` |",
        "| Worker protocol / graph schema | `1.0` |",
        "| SQLite Store | schema `19` |",
        "| Durable operation journal | schema `6` |",
        "| MCP tool DTO | `depgraph-mcp-tools-v1` |",
        "| Operation DTO | `depgraph-operation-v2` |",
        "| Agent host configuration | `depgraph-agent-host-config-v1` |",
        "| Code-health finding | `depgraph-health-finding-v1` |",
        "| Packaged MCP smoke | `mcp-package-smoke-v3` |",
        "| Stable source / release gate | `stable-release-gate-v2` |",
        "0affa3af15a4854f78a2c6d4b1308e4647c39f88",
        "ea16edec63e88923c7d169152caedbf4285b4713",
        "refs/heads/release/0.6",
        "baseline status is maintenance-ref-pinned",
    ] {
        if !v0_6_release_adr.contains(required) {
            bail!("v0.6 release ADR is missing required contract {required:?}");
        }
    }
    for required in [
        "- Status: Accepted",
        "- Decision ID: `PROJ-ARC-001-ADR-009`",
        "- Contract: `depgraph-health-finding-v1`",
        "`confirmed` / `probable` / `indeterminate`",
        "missing-base-snapshot",
        "All arithmetic uses integer basis points in `0..=10_000`.",
        "`indeterminate → confirmed` is therefore `regressed`",
    ] {
        if !health_finding_adr.contains(required) {
            bail!("code-health finding ADR is missing required contract {required:?}");
        }
    }
    let migration_rehearsal =
        read_lf_normalized_text(&root.join("docs/50_test/public-migration-rehearsal.md"))?;
    for required in [
        "`temporary-repository-no-production-actuator`",
        "The production repository must retain its original visibility",
        "`freeze_writes`",
        "`verify_desired_settings`",
        "`run_anonymous_smoke`",
        "`reopen_writes`",
        "`cleanup_temporary_repository`",
        "`activity_after_no_go`",
        "schemas/public-migration-rehearsal-input-v1.schema.json",
    ] {
        if !migration_rehearsal.contains(required) {
            bail!("public migration rehearsal is missing required contract {required:?}");
        }
    }
    let v0_4_release_note = read_lf_normalized_text(&root.join("docs/releases/v0.4.0.md"))?;
    if v0_4_stable_release_baseline_digest() != V0_4_STABLE_RELEASE_BASELINE_DIGEST {
        bail!("compiled v0.4 release baseline digest does not match its canonical record");
    }
    for required in [
        "## Release baseline and maintenance line",
        V0_4_STABLE_RELEASE_BASELINE_COMMIT,
        V0_4_STABLE_RELEASE_BASELINE_TREE,
        V0_4_STABLE_RELEASE_BASELINE_DIGEST,
        V0_4_STABLE_RELEASE_MAINTENANCE_BRANCH,
        "git cherry-pick -x",
        "default-disabled or explicitly opt-in",
        "Stable release source guard",
    ] {
        if !v0_4_release_note.contains(required) {
            bail!("v0.4 release note is missing preserved baseline contract {required:?}");
        }
    }
    let v0_5_0_release_note = read_lf_normalized_text(&root.join("docs/releases/v0.5.0.md"))?;
    for required in [
        "0.5.0",
        "stable-release-gate-v2",
        "maintenance-ref-pinned",
        "refs/heads/release/0.5",
        STABLE_UPGRADE_SOURCE_VERSION,
        STABLE_UPGRADE_SOURCE_FIXTURE_PATH,
        STABLE_UPGRADE_SOURCE_FIXTURE_SHA256,
        "depgraph-mcp-tools-v1",
        "depgraph-operation-v1",
        "depgraph-agent-host-config-v1",
        "release-post-publish-evidence-v1",
        "mcp-package-smoke-v2",
        AGENT_DOGFOOD_REPORT_PATH,
        AGENT_DOGFOOD_REPORT_SHA256,
        "`flate2`, `tar`, `zip`",
        "operation journal schema `5`",
    ] {
        if !v0_5_0_release_note.contains(required) {
            bail!("v0.5.0 release note is missing historical contract {required:?}");
        }
    }
    let stable_release_note =
        read_lf_normalized_text(&root.join(format!("docs/releases/v{VERSION}.md")))?;
    for required in [
        STABLE_RELEASE_VERSION,
        STABLE_RELEASE_GATE_SCHEMA_VERSION,
        STABLE_RELEASE_BASELINE_STATUS,
        STABLE_RELEASE_MAINTENANCE_BRANCH,
        STABLE_UPGRADE_SOURCE_VERSION,
        STABLE_UPGRADE_SOURCE_FIXTURE_PATH,
        STABLE_UPGRADE_SOURCE_FIXTURE_SHA256,
        "`v0.5.4`, Store schema `17`",
        "@tamat-llc/depgraph",
        "@tamat-llc/depgraph-win32-x64",
        "npm Trusted Publishing",
        "release-post-publish-evidence-v0.8.0.json",
        "stable-v0.5.0-packaged-smoke-v1",
        "| Packaged MCP smoke | `mcp-package-smoke-v3` |",
        "| Code-health finding | `depgraph-health-finding-v1` |",
        "`mcp-package-smoke-v3`を使う",
        AGENT_DOGFOOD_CODE_HEALTH_REPORT_PATH,
        AGENT_DOGFOOD_CODE_HEALTH_REPORT_SHA256,
        "Node.js 24",
        "musl",
    ] {
        if !stable_release_note.contains(required) {
            bail!("v{VERSION} release note is missing contract {required:?}");
        }
    }
    let rc_release_note = read_lf_normalized_text(&root.join("docs/releases/v0.5.0-rc.1.md"))?;
    for required in [
        "first v0.5 release candidate",
        "signed annotated `v0.5.0-rc.1` tag",
        "| Product and Rust/Go/Web adapters | `0.5.0` |",
        "| Worker protocol / graph schema | `1.0` |",
        "| SQLite Store | schema `17` |",
        "| Durable operation journal | schema `5` |",
        "| MCP tool DTO | `depgraph-mcp-tools-v1` |",
        "| Operation DTO | `depgraph-operation-v1` |",
        "| Post-publish evidence | `release-post-publish-evidence-v1` |",
        "release-post-publish-evidence-v0.5.0-rc.1.json",
        "all 51 pre-evidence asset sizes and SHA-256 digests",
        "does not substitute checkout-built product binaries",
        "Agent host operations runbook",
        "Downgrade-in-place is unsupported",
    ] {
        if !rc_release_note.contains(required) {
            bail!("v0.5.0-rc.1 release note is missing contract {required:?}");
        }
    }
    let rc2_release_note = read_lf_normalized_text(&root.join("docs/releases/v0.5.0-rc.2.md"))?;
    for required in [
        "second v0.5 release candidate",
        "signed annotated `v0.5.0-rc.2` tag",
        "`v0.5.0-rc.1` tag remains immutable and was not published",
        "canonicalizes the relative",
        "checkout-built CLI path before switching",
        "`x86_64-pc-windows-msvc` only receives the 15-minute semantic ceiling; all four supported Linux and macOS targets retain the 10-minute semantic ceiling.",
        "| Product and Rust/Go/Web adapters | `0.5.0` |",
        "| Worker protocol / graph schema | `1.0` |",
        "| SQLite Store | schema `17` |",
        "| Durable operation journal | schema `5` |",
        "| MCP tool DTO | `depgraph-mcp-tools-v1` |",
        "| Operation DTO | `depgraph-operation-v1` |",
        "| Post-publish evidence | `release-post-publish-evidence-v1` |",
        "release-post-publish-evidence-v0.5.0-rc.2.json",
        "all 51 pre-evidence asset sizes and SHA-256 digests",
        "does not substitute checkout-built product binaries",
        "Agent host operations runbook",
        "Downgrade-in-place is unsupported",
    ] {
        if !rc2_release_note.contains(required) {
            bail!("v0.5.0-rc.2 release note is missing contract {required:?}");
        }
    }
    let rc3_release_note = read_lf_normalized_text(&root.join("docs/releases/v0.5.0-rc.3.md"))?;
    for required in [
        "third v0.5 release candidate",
        "signed annotated `v0.5.0-rc.3` tag",
        "`v0.5.0-rc.1` and `v0.5.0-rc.2` tags remain immutable",
        "validates each rollback failure by its exact typed",
        "removing only execution",
        "`/etc/alternatives/cc`",
        "canonical root-owned compiler executable",
        "| Product and Rust/Go/Web adapters | `0.5.0` |",
        "| Worker protocol / graph schema | `1.0` |",
        "| SQLite Store | schema `17` |",
        "| Durable operation journal | schema `5` |",
        "| MCP tool DTO | `depgraph-mcp-tools-v1` |",
        "| Operation DTO | `depgraph-operation-v1` |",
        "| Post-publish evidence | `release-post-publish-evidence-v1` |",
        "release-post-publish-evidence-v0.5.0-rc.3.json",
        "all 51 pre-evidence asset sizes and SHA-256 digests",
        "does not substitute checkout-built product binaries",
        "Agent host operations runbook",
        "Downgrade-in-place is unsupported",
    ] {
        if !rc3_release_note.contains(required) {
            bail!("v0.5.0-rc.3 release note is missing contract {required:?}");
        }
    }
    let rc4_release_note = read_lf_normalized_text(&root.join("docs/releases/v0.5.0-rc.4.md"))?;
    for required in [
        "fourth v0.5 release candidate",
        "signed annotated `v0.5.0-rc.4` tag",
        "`v0.5.0-rc.1`, `v0.5.0-rc.2`, and `v0.5.0-rc.3` tags",
        "`/etc/alternatives/cc`",
        "root-owned, non-writable path",
        "actual C executable link and launch",
        "exact Linux compiler-pack semantic release smoke",
        "| Product and Rust/Go/Web adapters | `0.5.0` |",
        "| Worker protocol / graph schema | `1.0` |",
        "| SQLite Store | schema `17` |",
        "| Durable operation journal | schema `5` |",
        "| MCP tool DTO | `depgraph-mcp-tools-v1` |",
        "| Operation DTO | `depgraph-operation-v1` |",
        "| Post-publish evidence | `release-post-publish-evidence-v1` |",
        "release-post-publish-evidence-v0.5.0-rc.4.json",
        "all 51 pre-evidence asset sizes and SHA-256 digests",
        "does not substitute checkout-built product binaries",
        "Agent host operations runbook",
        "Downgrade-in-place is unsupported",
    ] {
        if !rc4_release_note.contains(required) {
            bail!("v0.5.0-rc.4 release note is missing contract {required:?}");
        }
    }
    let rc5_release_note = read_lf_normalized_text(&root.join("docs/releases/v0.5.0-rc.5.md"))?;
    for required in [
        "fifth v0.5 release candidate",
        "signed annotated `v0.5.0-rc.5` tag",
        "`v0.5.0-rc.1` through `v0.5.0-rc.4` tags remain immutable",
        "GitHub Git Data API",
        "remote tag object type is `tag`",
        "shallow checkout",
        "| Product and Rust/Go/Web adapters | `0.5.0` |",
        "| Worker protocol / graph schema | `1.0` |",
        "| SQLite Store | schema `17` |",
        "| Durable operation journal | schema `5` |",
        "| MCP tool DTO | `depgraph-mcp-tools-v1` |",
        "| Operation DTO | `depgraph-operation-v1` |",
        "| Post-publish evidence | `release-post-publish-evidence-v1` |",
        "release-post-publish-evidence-v0.5.0-rc.5.json",
        "all 51 pre-evidence asset sizes and SHA-256 digests",
        "does not substitute checkout-built product binaries",
        "Agent host operations runbook",
        "Downgrade-in-place is unsupported",
    ] {
        if !rc5_release_note.contains(required) {
            bail!("v0.5.0-rc.5 release note is missing contract {required:?}");
        }
    }
    let rc6_release_note = read_lf_normalized_text(&root.join("docs/releases/v0.5.0-rc.6.md"))?;
    for required in [
        "sixth v0.5 release candidate",
        "signed annotated `v0.5.0-rc.6` tag",
        "`v0.5.0-rc.1` through `v0.5.0-rc.5` tags remain immutable",
        "51 pre-evidence",
        "lacked `actions: read`",
        "`actions: write`",
        "| Product and Rust/Go/Web adapters | `0.5.0` |",
        "| Worker protocol / graph schema | `1.0` |",
        "| SQLite Store | schema `17` |",
        "| Durable operation journal | schema `5` |",
        "| MCP tool DTO | `depgraph-mcp-tools-v1` |",
        "| Operation DTO | `depgraph-operation-v1` |",
        "| Post-publish evidence | `release-post-publish-evidence-v1` |",
        "release-post-publish-evidence-v0.5.0-rc.6.json",
        "all 51 pre-evidence asset sizes and SHA-256 digests",
        "does not substitute checkout-built product binaries",
        "Agent host operations runbook",
        "Downgrade-in-place is unsupported",
    ] {
        if !rc6_release_note.contains(required) {
            bail!("v0.5.0-rc.6 release note is missing contract {required:?}");
        }
    }
    let rc7_release_note = read_lf_normalized_text(&root.join("docs/releases/v0.5.0-rc.7.md"))?;
    for required in [
        "seventh v0.5 release candidate",
        "signed annotated `v0.5.0-rc.7` tag",
        "`v0.5.0-rc.1` through `v0.5.0-rc.6` tags remain immutable",
        "Full CI run `31867648482`",
        "non-empty `rustflags` matrix value",
        V0_5_RC6_FULL_CI_RUN_FIXTURE_PATH,
        V0_5_RC6_FULL_CI_RUN_FIXTURE_SHA256,
        "| Product and Rust/Go/Web adapters | `0.5.0` |",
        "| Worker protocol / graph schema | `1.0` |",
        "| SQLite Store | schema `17` |",
        "| Durable operation journal | schema `5` |",
        "| MCP tool DTO | `depgraph-mcp-tools-v1` |",
        "| Operation DTO | `depgraph-operation-v1` |",
        "| Post-publish evidence | `release-post-publish-evidence-v1` |",
        "release-post-publish-evidence-v0.5.0-rc.7.json",
        "all 51 pre-evidence asset sizes and SHA-256 digests",
        "does not substitute checkout-built product binaries",
        "Agent host operations runbook",
        "Downgrade-in-place is unsupported",
    ] {
        if !rc7_release_note.contains(required) {
            bail!("v0.5.0-rc.7 release note is missing contract {required:?}");
        }
    }
    let release_procedure =
        read_lf_normalized_text(&root.join("docs/50_test/release-procedure.md"))?;
    for required in [
        "git tag -s \"$release_tag\" \"$candidate\"",
        "git verify-tag \"$release_tag\"",
        "## 公開後の再取得検証",
        "`release-post-publish-evidence-v1`",
        "GitHub Git Data APIからremote",
        "local `git rev-parse <tag>^{tag}`",
        "計42点",
        "checkout内のproduct binaryや未公開package artifact",
        "non-empty matrix値をすべて含む",
        "公開済み`v0.5.4`のMCP sidecarは`mcp-package-smoke-v2`",
        "`mcp-package-smoke-v3`",
        "`depgraph-agent-host-config-v1`",
        "`maintenance-ref-pinned`",
        "maintenance=\"$(git ls-remote origin refs/heads/release/0.8 | awk '{print $1}')\"",
        "git merge-base --is-ancestor \"$maintenance\" \"$candidate\"",
        "git push origin \"$candidate:refs/heads/release/0.8\"",
        "test \"$candidate\" = \"$(git ls-remote origin refs/heads/release/0.8 | awk '{print $1}')\"",
        AGENT_DOGFOOD_REPORT_SHA256,
        "release-post-publish-evidence-v0.5.0.json",
        "`tar`、`zip`とそのtransitive closure",
        V0_5_RC6_FULL_CI_RUN_FIXTURE_PATH,
        CURRENT_FULL_CI_RUN_FIXTURE_PATH,
        "gh workflow run CI --ref main -f extra_native_packages=true",
        "### v0.5.0のimmutable post-publish recovery",
        "Release post-publish recovery",
        "31928961757",
        "31923533506",
        "preflight input file paths must be absolute",
        "green recovery run",
    ] {
        if !release_procedure.contains(required) {
            bail!("release procedure is missing post-publish contract {required:?}");
        }
    }
    if sha256_file(&root.join(STABLE_UPGRADE_SOURCE_FIXTURE_PATH))?
        != STABLE_UPGRADE_SOURCE_FIXTURE_SHA256
    {
        bail!("official v0.4.0-rc.6 store fixture was modified");
    }
    if sha256_file(&root.join(V0_5_RC6_FULL_CI_RUN_FIXTURE_PATH))?
        != V0_5_RC6_FULL_CI_RUN_FIXTURE_SHA256
    {
        bail!("captured v0.5.0-rc.6 Full CI API fixture was modified");
    }
    if sha256_file(&root.join(CURRENT_FULL_CI_RUN_FIXTURE_PATH))?
        != CURRENT_FULL_CI_RUN_FIXTURE_SHA256
    {
        bail!("captured current Full CI API fixture was modified");
    }
    let compatibility = release_compatibility();
    if compatibility.worker_protocol_version != depgraph_protocol::PROTOCOL_VERSION
        || compatibility.store_schema_version != depgraph_store::STORE_SCHEMA_VERSION
        || compatibility.operation_journal_schema_version
            != depgraph_operation::JOURNAL_SCHEMA_VERSION
        || compatibility.mcp_tool_contract_version != MCP_TOOL_CONTRACT_VERSION
        || compatibility.mcp_operation_contract_version != MCP_OPERATION_CONTRACT_VERSION
        || compatibility.stable_release_version != VERSION
        || compatibility.stable_upgrade_source_fixture_path != STABLE_UPGRADE_SOURCE_FIXTURE_PATH
        || compatibility.stable_upgrade_source_fixture_sha256
            != format!("sha256:{STABLE_UPGRADE_SOURCE_FIXTURE_SHA256}")
    {
        bail!("stable release compatibility tuple is not synchronized");
    }
    verify_stable_release_source_guard(root)?;
    let git_attributes = fs::read_to_string(root.join(".gitattributes"))?;
    for readme_path in ["README.md", "README.en.md"] {
        let required_attribute = format!("{readme_path} text eol=lf");
        if !git_attributes
            .lines()
            .any(|line| line.trim() == required_attribute)
        {
            bail!("{readme_path} is not pinned to LF in .gitattributes");
        }
    }
    for (path, expected) in PROJECT_LICENSES {
        let required_attribute = format!("{path} text eol=lf");
        if !git_attributes
            .lines()
            .any(|line| line.trim() == required_attribute)
        {
            bail!("project license {path} is not pinned to LF in .gitattributes");
        }
        if expected.contains(&b'\r') {
            bail!("project license source {path} is not LF-normalized");
        }
        let actual = fs::read(root.join(path))?;
        if actual != *expected {
            bail!("project license source {path} differs from its compiled release input");
        }
    }
    for (path, expected) in [
        ("third_party/rust-src/COPYRIGHT", RUST_SOURCE_COPYRIGHT),
        ("third_party/rust-src/LICENSE-MIT", RUST_SOURCE_LICENSE_MIT),
    ] {
        let required_attribute = format!("{path} text eol=lf");
        if !git_attributes
            .lines()
            .any(|line| line.trim() == required_attribute)
            || expected.contains(&b'\r')
        {
            bail!("Rust source legal input {path} is not pinned to LF");
        }
    }
    for required_attribute in [
        "fixtures/** text eol=lf",
        "xtask/fixtures/** text eol=lf",
        "queries/** text eol=lf",
        "schemas/** text eol=lf",
    ] {
        if !git_attributes
            .lines()
            .any(|line| line.trim() == required_attribute)
        {
            bail!("release contract text is missing checkout normalization {required_attribute}");
        }
    }
    for link in [
        "docs/40_arch_design/arch-dependency-graph-cli-system-design.md",
        "docs/40_arch_design/adr-rust-compiler-precise-backend.md",
        "docs/40_arch_design/adr-cross-language-adapter-contract.md",
        "docs/40_arch_design/adr-default-profile-selection-budget.md",
        "docs/40_arch_design/adr-bounded-graph-query-language.md",
        "docs/40_arch_design/adr-v0.5-release-contract.md",
        "docs/40_arch_design/adr-v0.6-release-contract.md",
        "docs/40_arch_design/adr-code-health-finding-contract.md",
        "docs/50_test/mcp-agent-host-operations.md",
        "docs/50_test/agent-dogfood-benchmark.md",
        "docs/releases/v0.4.0.md",
        "docs/releases/v0.5.4.md",
        "docs/releases/v0.5.3.md",
        "docs/releases/v0.5.2.md",
        "docs/releases/v0.5.1.md",
        "docs/releases/v0.5.0.md",
        "docs/releases/v0.5.0-rc.7.md",
        "docs/releases/v0.5.0-rc.6.md",
        "docs/releases/v0.5.0-rc.5.md",
        "docs/releases/v0.5.0-rc.4.md",
        "docs/releases/v0.5.0-rc.3.md",
        "docs/releases/v0.5.0-rc.2.md",
        "docs/releases/v0.5.0-rc.1.md",
        "docs/releases/v0.4.0-rc.6.md",
        "docs/releases/v0.4.0-rc.3.md",
        "docs/releases/v0.4.0-rc.2.md",
        "docs/releases/v0.4.0-rc.1.md",
        "docs/releases/v0.2.0-rc.1.md",
        "LICENSE-MIT",
        "LICENSE-APACHE",
    ] {
        if !root.join(link).is_file() {
            bail!("README local documentation link does not resolve: {link}");
        }
    }
    let schema: Value = serde_json::from_slice(&fs::read(
        root.join("schemas/depgraph-protocol-v1.schema.json"),
    )?)?;
    if schema["title"] != "depgraph worker protocol v1.0"
        || schema["$defs"]["common"]["properties"]["protocol_version"]["const"] != "1.0"
    {
        bail!("protocol schema compatibility reference is not synchronized with 1.0");
    }
    let release_workflow = read_lf_normalized_text(&root.join(".github/workflows/release.yml"))?;
    for (target, _) in RELEASE_TARGETS {
        if !release_workflow.contains(target) {
            bail!("release workflow is missing target {target}");
        }
    }
    for required in [
        "cargo xtask verify-release-assets artifacts",
        "docs/releases/${GITHUB_REF_NAME}.md",
        "artifacts/release-verification.json",
        "benchmark-report-${{ github.sha }}",
        "dist/*.query-smoke.json",
        "compiler-precise-hostile:",
        "sudo apt-get install --yes --no-install-recommends bubblewrap",
        "run: scripts/compiler-precise-hostile-e2e.sh",
        "needs: [quality, compiler-precise-hostile]",
        "DEPGRAPH_INCREMENTAL_LIMIT_MS: \"10000\"",
        "DEPGRAPH_QUERY_LIMIT_MS: \"4000\"",
        "DEPGRAPH_BOUNDED_QUERY_PLAN_LIMIT_MS: \"7000\"",
        "DEPGRAPH_BOUNDED_QUERY_EXECUTE_LIMIT_MS: \"10000\"",
        "DEPGRAPH_RUST_SCAN_LIMIT_MS: \"12000\"",
        "DEPGRAPH_RUST_NO_CACHE_SCAN_LIMIT_MS: \"12000\"",
        "node scripts/benchmark-report.mjs verify benchmark/benchmark-report.json",
        "node scripts/cache-hit-benchmark.mjs verify benchmark/cache-hit-benchmark-report.json",
        "compiler-pack:",
        "verify-compiler-packs:",
        "rustup toolchain install nightly-2026-07-17 --profile minimal --component rust-src,rustc-dev,llvm-tools-preview",
        "cargo xtask compiler-pack-package --channel-manifest channel-rust-nightly-2026-07-17.toml",
        "cargo xtask verify-compiler-pack-assets compiler-artifacts",
        "needs: [quality, compiler-precise-hostile, benchmark, package, verify-assets, compiler-pack, verify-compiler-packs]",
        "name: Bind the stable candidate to main, release/0.8, and exact Full CI",
        "if [[ \"$GITHUB_REF_NAME\" == \"v0.8.0\" ]]",
        "api_source_tree=\"$(gh api",
        "test \"$source_tree\" = \"$api_source_tree\"",
        "DEPGRAPH_RELEASE_SOURCE_TREE=$source_tree",
        "DEPGRAPH_RELEASE_MAIN_HEAD_SHA=$main_head_sha",
        "DEPGRAPH_RELEASE_MAINTENANCE_HEAD_SHA=$maintenance_head_sha",
        "cargo xtask stable-release-gate",
        AGENT_DOGFOOD_REPORT_PATH,
        AGENT_DOGFOOD_CODE_HEALTH_REPORT_PATH,
        "artifacts/full-ci.json",
        "DEPGRAPH_RELEASE_QUALITY_RESULT: ${{ needs.quality.result }}",
        "DEPGRAPH_RELEASE_COMPILER_PRECISE_HOSTILE_RESULT: ${{ needs.compiler-precise-hostile.result }}",
        "DEPGRAPH_RELEASE_BENCHMARK_RESULT: ${{ needs.benchmark.result }}",
        "DEPGRAPH_RELEASE_PACKAGE_RESULT: ${{ needs.package.result }}",
        "DEPGRAPH_RELEASE_VERIFY_ASSETS_RESULT: ${{ needs.verify-assets.result }}",
        "DEPGRAPH_RELEASE_COMPILER_PACK_RESULT: ${{ needs.compiler-pack.result }}",
        "DEPGRAPH_RELEASE_VERIFY_COMPILER_PACKS_RESULT: ${{ needs.verify-compiler-packs.result }}",
        "name: stable-release-gate",
        "needs: stable-gate",
        "name: Verify the signed annotated release tag",
        "gh api \"repos/${GITHUB_REPOSITORY}/git/ref/tags/${GITHUB_REF_NAME}\"",
        "test \"$(jq -r '.ref' <<<\"$tag_ref_payload\")\" = \"refs/tags/${GITHUB_REF_NAME}\"",
        "test \"$(jq -r '.object.type' <<<\"$tag_ref_payload\")\" = \"tag\"",
        "tag_object_sha=\"$(jq -r '.object.sha' <<<\"$tag_ref_payload\")\"",
        "git ls-remote origin refs/heads/main",
        ".verification.signature != null",
        "gh release download \"$GITHUB_REF_NAME\" --dir post-publish/public",
        "cargo xtask verify-release-assets post-publish/normal",
        "cargo xtask verify-compiler-pack-assets post-publish/compiler",
        "gh run list --workflow CI --event workflow_dispatch --commit \"$GITHUB_SHA\" --status success",
        "cargo xtask select-full-ci-run artifacts/full-ci-candidates.json",
        "cargo xtask release-post-publish-evidence",
        "ci_run_id=\"$(jq -r '.workflow_results.full_ci_run_id // empty' artifacts/stable-release-gate.json)\"",
        "gh release upload \"$GITHUB_REF_NAME\" \"$evidence\"",
        "cmp --silent \"$evidence\"",
        "git ls-remote origin refs/heads/release/0.8",
        "trusted_evidence_sha256",
        "scripts/release-post-publish-canary.sh",
        "post-publish/canary",
        "for host in claude cursor grok antigravity",
        "for host in codex claude cursor grok antigravity",
        "--scope user --root",
        "server name: depgraph-",
        "repository state was retained",
    ] {
        if !release_workflow.contains(required) {
            bail!("release workflow is missing {required:?}");
        }
    }
    let repository_onboarding_extraction = r#"          if [[ "$RUNNER_OS" == "Windows" ]]; then
            DEPGRAPH_ARCHIVE_PATH="$release_root/$archive" \
              DEPGRAPH_RELEASE_ROOT="$release_root" \
              pwsh -NoLogo -NoProfile -NonInteractive -Command \
                'Expand-Archive -LiteralPath $env:DEPGRAPH_ARCHIVE_PATH -DestinationPath $env:DEPGRAPH_RELEASE_ROOT'
          else
            tar -xf "$release_root/$archive" -C "$release_root"
          fi"#;
    if !release_workflow.contains(repository_onboarding_extraction) {
        bail!(
            "release workflow does not bind ZIP extraction to Windows and tar extraction to non-Windows runners"
        );
    }
    let canary_script = fs::read_to_string(root.join("scripts/release-post-publish-canary.sh"))?;
    for required in [
        "canonical_file()",
        "canonical_directory()",
        "realpath \"$path\"",
        "sha256sum --check --strict --status",
        "canary_compiler_archive",
        "canary_compiler_checksum",
        "output_root/compiler",
        "compiler-pack-manifest.json",
        "agent-config",
        "--release-archive \"$canary_archive\"",
        "--release-checksum \"$canary_checksum\"",
        "--release-evidence \"$evidence\"",
        "--release-manifest \"$canary_manifest\"",
        "--compiler-pack-requirement \"$canary_requirement\"",
        "--host claude-desktop",
        "claude-desktop.json",
    ] {
        if !canary_script.contains(required) {
            bail!("release post-publish canary is missing {required:?}");
        }
    }
    let recovery_workflow =
        fs::read_to_string(root.join(".github/workflows/release-post-publish-recovery.yml"))?;
    for required in [
        "name: Release post-publish recovery",
        "workflow_dispatch:",
        "permissions: {}",
        "actions: read",
        "contents: read",
        "actions/setup-node@820762786026740c76f36085b0efc47a31fe5020",
        "node-version: 24.18.0",
        "run: scripts/release-post-publish-recovery.sh",
    ] {
        if !recovery_workflow.contains(required) {
            bail!("release post-publish recovery workflow is missing {required:?}");
        }
    }
    let recovery_script =
        fs::read_to_string(root.join("scripts/release-post-publish-recovery.sh"))?;
    for required in [
        "v0.5.0 post-publish recovery accepts no mutable inputs",
        "f1071178d3888503b6e02d4aec5e058f0b87d035",
        "2e1825dda4493acf581dbad9ef66f8f3a44bb734",
        "dd81d5f108fb8fc3db1afcad62d422c9d9c34415",
        "31928961757",
        "31923533506",
        "13e253b3759a9729f43ff8dbe6f6a48191770681b02a57cb5197bc908ab77524",
        "original_job_set_sha256",
        "compare/${source_sha}...${GITHUB_SHA}",
        ".path == \".github/workflows/release.yml\"",
        ".run_attempt == 1",
        "--log-failed",
        "preflight input file paths must be absolute",
        "(.assets | length) == 52",
        "(.assets | length) == 51",
        "compiler_archive_name",
        "compiler_checksum_name",
        "= \"6\"",
        "release-post-publish-canary.sh",
    ] {
        if !recovery_script.contains(required) {
            bail!("release post-publish recovery script is missing {required:?}");
        }
    }
    let ci_workflow = fs::read_to_string(root.join(".github/workflows/ci.yml"))?;
    for required in [
        "needs: [rust, go, web, go-loader-scope]",
        "node --test npm/test/*.test.mjs scripts/tests/agent-dogfood.test.mjs scripts/tests/release-post-publish-canary.test.mjs",
        "node --test scripts/tests/benchmark.test.mjs scripts/tests/cache-hit-benchmark.test.mjs scripts/tests/agent-dogfood.test.mjs",
        "scripts/benchmark-mvp.sh",
        "benchmark-report-${{ github.sha }}",
        "dist/cache-hit-benchmark-report.json",
        "DEPGRAPH_CACHE_HIT_MIN_IMPROVEMENT_PERCENT: \"5\"",
        "DEPGRAPH_INCREMENTAL_LIMIT_MS: \"10000\"",
        "DEPGRAPH_QUERY_LIMIT_MS: \"4000\"",
        "DEPGRAPH_BOUNDED_QUERY_PLAN_LIMIT_MS: \"7000\"",
        "DEPGRAPH_BOUNDED_QUERY_EXECUTE_LIMIT_MS: \"10000\"",
        "DEPGRAPH_RUST_SCAN_LIMIT_MS: \"12000\"",
        "DEPGRAPH_RUST_NO_CACHE_SCAN_LIMIT_MS: \"12000\"",
        "crates/depgraph-operation/|xtask/src/compiler_pack_release\\.rs|scripts/compiler-precise-hostile",
        "name: Exact Linux compiler-pack semantic release smoke",
        "target/debug/xtask compiler-pack-package --channel-manifest channel-rust-nightly-2026-07-17.toml",
    ] {
        if !ci_workflow.contains(required) {
            bail!("CI workflow is missing {required:?}");
        }
    }
    Ok(())
}

fn markdown_table_rows_between(
    document: &str,
    start: Option<&str>,
    end: &str,
) -> Result<Vec<Vec<String>>> {
    let section = match start {
        Some(heading) => {
            document
                .split_once(heading)
                .with_context(|| format!("missing markdown section {heading:?}"))?
                .1
        }
        None => document,
    };
    let section = section
        .split_once(end)
        .with_context(|| format!("missing markdown section boundary {end:?}"))?
        .0;
    Ok(section
        .lines()
        .filter(|line| line.starts_with('|') && !line.contains("---"))
        .map(|line| {
            line.trim_matches('|')
                .split('|')
                .map(|cell| cell.trim().to_owned())
                .collect()
        })
        .skip(1)
        .collect())
}

fn markdown_count_table(document: &str, start: &str, end: &str) -> Result<BTreeMap<String, usize>> {
    markdown_table_rows_between(document, Some(start), end)?
        .into_iter()
        .map(|row| {
            if row.len() != 2 {
                bail!("count table {start:?} contains a malformed row: {row:?}");
            }
            let count = row[1]
                .parse::<usize>()
                .with_context(|| format!("count table {start:?} has a nonnumeric count"))?;
            Ok((row[0].clone(), count))
        })
        .collect()
}

pub(crate) fn verify_mcp_tasks_architecture_decision(root: &Path) -> Result<()> {
    const DOCUMENT_PATH: &str = "docs/40_arch_design/arch-mcp-agent-tools.md";
    const EXPECTED_FRONTMATTER: &str = "---\n\
id: PROJ-ARC-002\n\
layer: L4\n\
feature: mcp-agent-tools\n\
scope: feature\n\
status: Active\n\
upstream: [PROJ-ARC-001]\n\
downstream: []\n\
owner: TakehiroT\n\
updated: 2026-08-26\n\
open_questions: 0\n\
---\n";

    let attributes = fs::read_to_string(root.join(".gitattributes"))?;
    if !attributes
        .lines()
        .any(|line| line == "docs/**/*.md text eol=lf")
    {
        bail!("repository documentation is not pinned to LF checkout bytes");
    }
    let decision = fs::read_to_string(root.join(DOCUMENT_PATH))?;
    if !decision.starts_with(EXPECTED_FRONTMATTER) || !decision.ends_with('\n') {
        bail!("MCP Agent Tools architecture frontmatter is missing, open, or noncanonical");
    }
    for required in [
        "# アーキテクチャ設計: MCP Agent Tools",
        "| `Q-002` | baseline handleへMCP Tasksを追加するか | **Resolved: Option Aを採用する** |",
        "**Option A（baseline operation handle + MCP Tasks）を採用する。**",
        "`rmcp 3.1.0`",
        "1f9358eddca42d3a510c70ae6446dd6548c7c856",
        "`io.modelcontextprotocol/tasks`",
        "`taskId == operation_id`",
        "## Portable baseline operation contract",
        "`operation_get`",
        "`operation_result`",
        "`operation_cancel`",
        "## MCP Tasks additive contract",
        "### Capability negotiation and legacy fallback",
        "`2025-11-25` experimental",
        "baseline `OperationAccepted`",
        "`-32021` Missing Required Client Capability",
        "CallToolResponse = Complete(CallToolResult<OperationAccepted>)",
        "| `queued` / `running` / `cancelling` | `working` |",
        "### `tasks/cancel` authorization",
        "不足時は`CAPABILITY_DENIED`",
        "journal digest、lease、runnerを\n   変更しない",
        "### Disconnect, restart, and reconnection",
        "再接続先がTasks非対応、extension未宣言、またはlegacy protocolでも",
        "## Compatibility and conformance tests",
        "| Legacy fallback |",
        "| Cancel authorization |",
        "| `Q-002` | **Resolved** | Option Aを採用する。",
        "`open_questions`は`0`である。",
        "| `#316` | resolve buildを共有project-exec serviceとdurable MCP operationへ接続する |",
        "## Issue #316 resolve-build project-exec evidence",
        "`source_non_mutation_guaranteed=true`",
        "### Issue #316 acceptance mapping",
        "| `#317` | 全CLI mapping、capability、path confinement、operation recovery、hostile project executionを横断検証する |",
        "## Issue #317 cross-cutting security E2E evidence",
        "baseline-only assertionには置き換えず",
        "### Issue #317 acceptance mapping",
        "| `#318` | MCP server、operation runner、schema、SDK/legal metadataを5 target release closureへ含める |",
        "## Issue #318 five-target MCP release closure",
        "`rmcp 3.1.0`とprotocol revision `2026-07-28`",
        "stable gate schema 9の`mcp-five-target` check",
        "### Issue #318 acceptance mapping",
        "| `#319` | 抽出済みarchiveのMCP stdio smokeと5 target digest gateを追加する |",
        "## Issue #319 packaged MCP smoke and digest gate",
        "`mcp-package-smoke-v1`",
        "handle受領を2,000 ms未満",
        "stdin close後5,000 ms以内",
        "### Issue #319 acceptance mapping",
        "| `#358` | verified release archiveからAgent host onboardingを自動化する |",
        "## Issue #358 verified Agent host onboarding",
        "`depgraph-agent-host-config-v1`",
        "`mcp-package-smoke-v3`",
        "`flate2`/`tar`/`zip`",
        "### Issue #358 acceptance mapping",
        "## Issue #292 acceptance mapping",
    ] {
        if !decision.contains(required) {
            bail!("MCP Tasks architecture decision is missing {required:?}");
        }
    }
    for forbidden in [
        "open_questions: 1",
        "| `Q-002` | Open |",
        "| `Q-002` | Pending |",
        "TODO",
        "TBD",
    ] {
        if decision.contains(forbidden) {
            bail!("MCP Tasks architecture decision contains unresolved marker {forbidden:?}");
        }
    }
    if decision.matches("```").count() % 2 != 0 {
        bail!("MCP Tasks architecture decision contains an unclosed code fence");
    }
    verify_local_markdown_links(root, DOCUMENT_PATH, &decision)?;

    let index = fs::read_to_string(root.join("docs/00_index/index.md"))?;
    let architecture_rows =
        markdown_table_rows_between(&index, None, "## Architecture Decision Records")?;
    let mut ids = BTreeSet::new();
    let mut layers = BTreeMap::from([
        ("L0".to_owned(), 0),
        ("L1".to_owned(), 0),
        ("L2".to_owned(), 0),
        ("L3".to_owned(), 0),
        ("L4".to_owned(), 0),
        ("L5".to_owned(), 0),
    ]);
    let mut statuses = BTreeMap::from([
        ("Draft".to_owned(), 0),
        ("Active".to_owned(), 0),
        ("Deprecated".to_owned(), 0),
    ]);
    let mut features = BTreeMap::new();
    let mut found_mcp_entry = false;
    for row in &architecture_rows {
        if row.len() != 6 {
            bail!("documentation index contains a malformed architecture row: {row:?}");
        }
        if !ids.insert(row[0].clone()) {
            bail!(
                "documentation index contains duplicate architecture ID {:?}",
                row[0]
            );
        }
        *layers
            .get_mut(&row[1])
            .with_context(|| format!("documentation index uses unknown layer {:?}", row[1]))? += 1;
        *statuses
            .get_mut(&row[5])
            .with_context(|| format!("documentation index uses unknown status {:?}", row[5]))? += 1;
        *features.entry(row[2].clone()).or_insert(0) += 1;
        found_mcp_entry |= row
            == &[
                "PROJ-ARC-002",
                "L4",
                "mcp-agent-tools",
                "feature",
                "[アーキテクチャ設計: MCP Agent Tools](../40_arch_design/arch-mcp-agent-tools.md)",
                "Active",
            ];
    }
    if !found_mcp_entry {
        bail!("documentation index is missing the canonical MCP Agent Tools entry");
    }

    let mut expected_layers = layers;
    expected_layers.insert("Total".to_owned(), architecture_rows.len());
    let indexed_layers = markdown_count_table(&index, "### レイヤー別", "### ステータス別")?;
    let indexed_statuses = markdown_count_table(&index, "### ステータス別", "### 機能別")?;
    let indexed_features = markdown_count_table(&index, "### 機能別", "## 更新履歴")?;
    if indexed_layers != expected_layers
        || indexed_statuses != statuses
        || indexed_features != features
    {
        bail!("documentation index statistics do not match its architecture entries");
    }
    verify_local_markdown_links(root, "docs/00_index/index.md", &index)?;
    Ok(())
}

pub(crate) fn verify_public_community_surface(root: &Path) -> Result<()> {
    let published_japanese = format!(
        "現在のサポート対象は、公開済み`v{PUBLISHED_STABLE_RELEASE_VERSION}`リリースです。"
    );
    let published_english = format!(
        "The supported line is currently anchored by the published `v{PUBLISHED_STABLE_RELEASE_VERSION}` Release."
    );
    let documents: &[(&str, &[&str])] = &[
        (
            "README.md",
            &[
                "日本語 | [English](README.en.md)",
                "## プロジェクトの状況と公開コラボレーション",
                published_japanese.as_str(),
                "[SUPPORT.md](SUPPORT.md)",
                "[CONTRIBUTING.md](CONTRIBUTING.md)",
                "[GOVERNANCE.md](GOVERNANCE.md)",
                "[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)",
                "[SECURITY.md](SECURITY.md)",
            ],
        ),
        (
            "README.en.md",
            &[
                "[Japanese](README.md) | English",
                "## Project status and public collaboration",
                published_english.as_str(),
                "[SUPPORT.md](SUPPORT.md)",
                "[CONTRIBUTING.md](CONTRIBUTING.md)",
                "[GOVERNANCE.md](GOVERNANCE.md)",
                "[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)",
                "[SECURITY.md](SECURITY.md)",
            ],
        ),
        (
            "CONTRIBUTING.md",
            &[
                "## Developer Certificate of Origin",
                "git commit -s",
                "Signed-off-by",
                "cargo xtask test",
                "[SECURITY.md](SECURITY.md)",
                "[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)",
            ],
        ),
        (
            "CODE_OF_CONDUCT.md",
            &[
                "## Scope and enforcement",
                "private route in [SECURITY.md](SECURITY.md)",
                "may appeal once",
                "The appeal reviewer must not be the sole person",
            ],
        ),
        (
            "SECURITY.md",
            &[
                "## Supported versions",
                "## Report a vulnerability privately",
                "https://github.com/TamaT-LLC/depgraph-cli/security/advisories/new",
                "Do not open a public issue",
                "best effort and does not create a response-time SLA",
            ],
        ),
        (
            "SUPPORT.md",
            &[
                "best-effort basis",
                "does not provide an SLA",
                "The supported stable line is the newest stable version whose official GitHub",
                "[SECURITY.md](SECURITY.md)",
                "There is no automatic stale deadline",
            ],
        ),
        (
            "GOVERNANCE.md",
            &[
                "## Maintainer lifecycle and owner boundary",
                "The `CODEOWNERS` principals are added only after",
                "The current owner pair is `@TakehiroT` and",
                "Authors do not normally approve their own work.",
                "Developer Certificate of Origin",
            ],
        ),
        (
            ".github/ISSUE_TEMPLATE/config.yml",
            &[
                "blank_issues_enabled: false",
                "Private vulnerability report",
                "https://github.com/TamaT-LLC/depgraph-cli/security/advisories/new",
                "SUPPORT.md",
            ],
        ),
        (
            ".github/ISSUE_TEMPLATE/bug_report.yml",
            &[
                "name: Bug report",
                "id: reproduction",
                "id: expected",
                "id: actual",
                "This is not a suspected security vulnerability.",
            ],
        ),
        (
            ".github/ISSUE_TEMPLATE/feature_request.yml",
            &[
                "name: Feature request",
                "id: problem",
                "id: proposal",
                "id: alternatives",
                "Security reports belong in the private",
            ],
        ),
        (
            ".github/PULL_REQUEST_TEMPLATE.md",
            &[
                "## Scope and compatibility",
                "cargo xtask test",
                "## Security and provenance",
                "DCO `Signed-off-by`",
                "the author is not the independent approver",
            ],
        ),
    ];
    let root = root
        .canonicalize()
        .with_context(|| format!("canonicalize community surface root {}", root.display()))?;
    for (path, markers) in documents {
        let document_path = root.join(path);
        let content = fs::read_to_string(&document_path)
            .with_context(|| format!("public community profile is missing {path}"))?;
        for marker in *markers {
            if !content.contains(marker) {
                bail!("public community document {path} is missing marker {marker:?}");
            }
        }
        for forbidden in ["TODO", "TBD", "CHANGEME", "<contact>", "@team-name"] {
            if content.contains(forbidden) {
                bail!("public community document {path} contains placeholder {forbidden:?}");
            }
        }
        verify_local_markdown_links(&root, path, &content)?;
    }
    verify_codeowners(&root.join(".github/CODEOWNERS"))
}

pub(crate) fn verify_codeowners(path: &Path) -> Result<()> {
    let codeowners = read_lf_normalized_text(path)
        .context("public community profile is missing .github/CODEOWNERS")?;
    if codeowners
        != "# Require an owner review for every change in this repository.\n* @TakehiroT @Fuelda\n"
    {
        bail!("CODEOWNERS must match the organization-approved owner pair");
    }
    Ok(())
}

pub(crate) fn verify_local_markdown_links(root: &Path, source: &str, content: &str) -> Result<()> {
    let mut remainder = content;
    while let Some(label_end) = remainder.find("](") {
        remainder = &remainder[label_end + 2..];
        let Some(target_end) = markdown_link_target_end(remainder) else {
            bail!("public community document {source} contains an unterminated Markdown link");
        };
        let target = remainder[..target_end].trim();
        remainder = &remainder[target_end + 1..];
        if target.is_empty()
            || target.starts_with('#')
            || target.starts_with("https://")
            || target.starts_with("http://")
            || target.starts_with("mailto:")
        {
            continue;
        }
        let target = target.split('#').next().unwrap_or_default();
        let source_parent = Path::new(source).parent().unwrap_or_else(|| Path::new(""));
        let resolved = root.join(source_parent).join(target);
        let resolved = resolved.canonicalize().with_context(|| {
            format!("public community document {source} has broken local link {target:?}")
        })?;
        if !resolved.is_file() || !path_is_within_directory_by_identity(root, &resolved)? {
            bail!("public community document {source} has unsafe local link {target:?}");
        }
    }
    Ok(())
}

fn path_is_within_directory_by_identity(root: &Path, path: &Path) -> Result<bool> {
    for ancestor in path.ancestors() {
        if same_file::is_same_file(root, ancestor).with_context(|| {
            format!(
                "compare community link ancestor {} with root {}",
                ancestor.display(),
                root.display()
            )
        })? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn markdown_link_target_end(input: &str) -> Option<usize> {
    let mut depth = 1_usize;
    let mut escaped = false;
    for (offset, character) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match character {
            '\\' => escaped = true,
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(offset);
                }
            }
            _ => {}
        }
    }
    None
}

fn quoted_assignment(source: &str, name: &str) -> Option<String> {
    source.lines().find_map(|line| {
        let (left, right) = line.split_once('=')?;
        left.split_whitespace().any(|token| token == name).then(|| {
            right
                .trim()
                .trim_end_matches(';')
                .trim_end_matches("as const")
                .trim()
                .trim_matches('"')
                .to_owned()
        })
    })
}

#[cfg(test)]
mod tests {
    use std::{fs, path::Path};

    use std::collections::{BTreeMap, BTreeSet};

    use super::{
        BENCHMARK_ONLY_INPUT, CARGO_PROFILE_HASH_RUN, E2E_CACHE_JOBS, EXTRA_NATIVE_PACKAGES_INPUT,
        GithubActionsPolicy, affected_scope_decide_step,
        extra_native_package_is_manual_and_bounded, integration_job_pins_resource_policy,
        job_pins_intermediate_state_bound, verify_ci_affected_scope_gates,
        verify_ci_affected_scope_script_text, verify_compiler_precise_hostile_ci_gate,
        verify_e2e_build_alignment, verify_workflow_policy_text, workflow_job_block,
        workflow_step_block,
    };

    /// The three jobs that build twice on one runner without reclaiming
    /// `target/` in between.
    const DOUBLE_BUILD_JOBS: [&str; 3] =
        ["compiler-precise-hostile", "integration", "windows-smoke"];

    /// The windows-smoke bound, anchored on the comment line that is unique to
    /// that job: the three settings themselves appear verbatim in all three
    /// jobs, so a bare `replacen` would land on compiler-precise-hostile.
    const WINDOWS_SMOKE_BOUND: &str = concat!(
        "      # target was observed at 12.6 GB with debuginfo included.\n",
        "      CARGO_INCREMENTAL: \"0\"\n",
        "      CARGO_PROFILE_DEV_DEBUG: \"0\"\n",
        "      CARGO_PROFILE_TEST_DEBUG: \"0\"\n",
    );

    /// The integration bound, anchored on the last line of that job's comment.
    const INTEGRATION_BOUND: &str =
        concat!("      # steps below.\n", "      CARGO_INCREMENTAL: \"0\"\n",);

    fn checked_in_ci_workflow() -> String {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("xtask lives directly under the workspace root");
        fs::read_to_string(root.join(".github/workflows/ci.yml")).expect("ci.yml is readable")
    }

    fn checked_in_affected_scope_script() -> String {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("xtask lives directly under the workspace root");
        fs::read_to_string(root.join("scripts/ci-affected-scope.sh"))
            .expect("ci-affected-scope.sh is readable")
    }

    #[test]
    fn checked_in_workflows_satisfy_the_action_security_policy() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("xtask lives directly under the workspace root");
        super::verify_github_actions_security(root).unwrap();
    }

    #[test]
    fn extra_native_packages_require_explicit_manual_input_and_resource_bounds() {
        let ci = checked_in_ci_workflow();
        assert!(extra_native_package_is_manual_and_bounded(&ci).unwrap());
        for drift in [
            ci.replace(" && inputs.extra_native_packages", ""),
            ci.replace(" && !inputs.benchmark_only", ""),
            ci.replace(
                EXTRA_NATIVE_PACKAGES_INPUT,
                &EXTRA_NATIVE_PACKAGES_INPUT.replace("default: false", "default: true"),
            ),
            ci.replace(
                BENCHMARK_ONLY_INPUT,
                &BENCHMARK_ONLY_INPUT.replace("default: false", "default: true"),
            ),
            ci.replace(
                "      CARGO_INCREMENTAL: \"0\"",
                "      CARGO_INCREMENTAL: \"1\"",
            ),
        ] {
            assert!(!extra_native_package_is_manual_and_bounded(&drift).unwrap());
        }
        let integration = workflow_job_block(&ci, "integration").unwrap();
        let changed = integration.replacen("fail-fast: false", "fail-fast: true", 1);
        let drift = ci.replace(integration, &changed);
        assert!(
            !workflow_job_block(&drift, "integration")
                .unwrap()
                .contains("\n      fail-fast: false\n")
        );
    }

    #[test]
    fn integration_resource_policy_accepts_the_checked_in_workflow() {
        let ci = checked_in_ci_workflow();
        assert!(integration_job_pins_resource_policy(&ci).expect("integration job is extractable"));
    }

    #[test]
    fn integration_resource_policy_rejects_cache_and_disk_report_drift() {
        let ci = checked_in_ci_workflow();
        let cache_key = "          key: integration-${{ matrix.target }}-${{ steps.cargo-profile.outputs.hash }}\n";
        assert_eq!(ci.matches(cache_key).count(), 1);
        let cache_on_failure = "          cache-on-failure: true\n";
        assert_eq!(
            workflow_job_block(&ci, "integration")
                .unwrap()
                .matches(cache_on_failure)
                .count(),
            1
        );
        // Other jobs (benchmark precedes integration) also keep
        // `cache-on-failure: true`, so anchor the mutation on the comment that
        // only the integration cache step carries.
        let integration_cache_comment =
            "          # when a gate fails so the rerun does not start from a cold cache.\n";
        let integration_cache_on_failure = format!("{integration_cache_comment}{cache_on_failure}");
        assert_eq!(ci.matches(&integration_cache_on_failure).count(), 1);
        let target_size_report =
            "          du -sh target 2>/dev/null || echo \"target directory is absent\"\n";
        for drift in [
            ci.replacen(cache_key, "          key: rust\n", 1),
            // The integration key line is unique to that job, so swapping it
            // for another `with:` entry drops the key without touching the
            // `rust` or `compiler-precise-hostile` cache steps.
            ci.replacen(cache_key, "          cache-all-crates: false\n", 1),
            ci.replacen(&integration_cache_on_failure, integration_cache_comment, 1),
            ci.replacen(
                &integration_cache_on_failure,
                &format!("{integration_cache_comment}          cache-on-failure: false\n"),
                1,
            ),
            ci.replacen(
                "      - name: Report runner disk before the integration build\n        shell: bash\n        run: |\n          df -h\n",
                "",
                1,
            ),
            ci.replacen(
                "      - name: Report runner disk after the Rust semantic gate\n",
                "      - name: Report disk after the Rust semantic gate\n",
                1,
            ),
            ci.replacen(
                "      - name: Report runner disk after the package gate\n        if: always()\n        shell: bash\n        run: |\n          df -h\n",
                "      - name: Report runner disk after the package gate\n        if: always()\n        shell: bash\n        run: |\n          echo skipped\n",
                1,
            ),
            ci.replacen(
                "      - name: Report runner disk after the Rust semantic gate\n        if: always()\n",
                "      - name: Report runner disk after the Rust semantic gate\n",
                1,
            ),
            // The integration package gate precedes the windows-smoke one, so a
            // single replacement lands inside the integration job.
            ci.replacen(
                "      - name: Report runner disk after the package gate\n        if: always()\n",
                "      - name: Report runner disk after the package gate\n",
                1,
            ),
            ci.replacen(
                &format!(
                    "      - name: Report runner disk before the integration build\n        shell: bash\n        run: |\n          df -h\n{target_size_report}"
                ),
                "      - name: Report runner disk before the integration build\n        shell: bash\n        run: |\n          df -h\n",
                1,
            ),
            ci.replacen(
                &format!(
                    "      - name: Report runner disk after the Rust semantic gate\n        if: always()\n        shell: bash\n        run: |\n          df -h\n{target_size_report}"
                ),
                "      - name: Report runner disk after the Rust semantic gate\n        if: always()\n        shell: bash\n        run: |\n          df -h\n",
                1,
            ),
            ci.replacen(
                &format!(
                    "      - name: Report runner disk after the package gate\n        if: always()\n        shell: bash\n        run: |\n          df -h\n{target_size_report}"
                ),
                "      - name: Report runner disk after the package gate\n        if: always()\n        shell: bash\n        run: |\n          df -h\n",
                1,
            ),
        ] {
            assert_ne!(drift, ci, "drift mutation must change the workflow");
            assert!(
                !integration_job_pins_resource_policy(&drift).expect("drifted integration job is extractable"),
                "drifted integration resource policy must be rejected"
            );
        }
    }

    /// Mutations of one job's `cargo-profile` step: the step removed, its
    /// `id` removed, its `run:` line changed, and the step moved after
    /// rust-cache. Each mutation is applied to that job's block only.
    fn cargo_profile_step_drifts(ci: &str, job_name: &str) -> Vec<(&'static str, String)> {
        let job = workflow_job_block(ci, job_name).unwrap();
        let steps = job.split("\n      - ").collect::<Vec<_>>();
        let profile_steps = steps
            .iter()
            .filter(|step| {
                step.starts_with("id: cargo-profile\n")
                    || step.contains("\n        id: cargo-profile\n")
            })
            .collect::<Vec<_>>();
        let [profile_step] = profile_steps.as_slice() else {
            panic!("{job_name} must have exactly one cargo-profile step");
        };
        let profile_step = format!("\n      - {profile_step}");
        let id_line = if profile_step.starts_with("\n      - id: cargo-profile\n") {
            "\n      - id: cargo-profile\n"
        } else {
            "\n        id: cargo-profile\n"
        };
        let id_replacement = if id_line.starts_with("\n      - ") {
            "\n      - name: Hash the Cargo.toml profiles\n"
        } else {
            "\n"
        };
        let cache_start = job
            .find("\n      - uses: Swatinem/rust-cache@")
            .expect("job has a rust-cache step");
        let cache_end = job[cache_start + 1..]
            .find("\n      - ")
            .map_or(job.len(), |end| cache_start + 1 + end);
        let cache_step = &job[cache_start..cache_end];
        let mutate = |changed: String| ci.replace(job, &changed);
        vec![
            ("step removed", mutate(job.replacen(&profile_step, "", 1))),
            ("id removed", mutate(job.replacen(id_line, id_replacement, 1))),
            (
                "run line changed",
                mutate(job.replacen(
                    CARGO_PROFILE_HASH_RUN,
                    "        run: echo \"hash=$(git hash-object Cargo.toml)\" >> \"$GITHUB_OUTPUT\"",
                    1,
                )),
            ),
            (
                "step moved after rust-cache",
                mutate(
                    job.replacen(&profile_step, "", 1)
                        .replacen(cache_step, &format!("{cache_step}{profile_step}"), 1),
                ),
            ),
        ]
    }

    #[test]
    fn integration_resource_policy_rejects_cargo_profile_step_drift() {
        let ci = checked_in_ci_workflow();
        assert!(integration_job_pins_resource_policy(&ci).unwrap());
        for (label, drift) in cargo_profile_step_drifts(&ci, "integration") {
            assert_ne!(
                drift, ci,
                "{label}: drift mutation must change the workflow"
            );
            assert!(
                !integration_job_pins_resource_policy(&drift)
                    .expect("drifted integration job is extractable"),
                "{label}: integration job without the cargo-profile step must be rejected"
            );
        }
    }

    #[test]
    fn intermediate_state_bound_accepts_the_checked_in_workflow() {
        let ci = checked_in_ci_workflow();
        for job in DOUBLE_BUILD_JOBS {
            assert!(
                job_pins_intermediate_state_bound(&ci, job).expect("job is extractable"),
                "{job} must pin the intermediate-state bound"
            );
        }
    }

    #[test]
    fn intermediate_state_bound_rejects_a_job_losing_one_setting() {
        let ci = checked_in_ci_workflow();
        assert_eq!(ci.matches(WINDOWS_SMOKE_BOUND).count(), 1);
        assert_eq!(ci.matches(INTEGRATION_BOUND).count(), 1);
        for (job, drift) in [
            (
                "windows-smoke",
                ci.replacen(
                    WINDOWS_SMOKE_BOUND,
                    &WINDOWS_SMOKE_BOUND.replacen("      CARGO_PROFILE_DEV_DEBUG: \"0\"\n", "", 1),
                    1,
                ),
            ),
            (
                "integration",
                ci.replacen(
                    INTEGRATION_BOUND,
                    &INTEGRATION_BOUND.replacen("      CARGO_INCREMENTAL: \"0\"\n", "", 1),
                    1,
                ),
            ),
        ] {
            assert_ne!(drift, ci, "drift mutation must change the workflow");
            assert!(
                !job_pins_intermediate_state_bound(&drift, job)
                    .expect("drifted job is extractable"),
                "{job} must be rejected once it loses part of the bound"
            );
        }
    }

    /// The occurrence-count check this replaced passed as long as the workflow
    /// mentioned each setting three times, so moving the bound off a job that
    /// needs it and onto one that does not went undetected.
    #[test]
    fn intermediate_state_bound_rejects_a_bound_moved_to_another_job() {
        let ci = checked_in_ci_workflow();
        let go_job = "  go:\n    runs-on: ubuntu-24.04\n    env:\n";
        assert_eq!(ci.matches(go_job).count(), 1);
        let drift = ci
            .replacen(
                WINDOWS_SMOKE_BOUND,
                "      # target was observed at 12.6 GB with debuginfo included.\n",
                1,
            )
            .replacen(
                go_job,
                concat!(
                    "  go:\n",
                    "    runs-on: ubuntu-24.04\n",
                    "    env:\n",
                    "      CARGO_INCREMENTAL: \"0\"\n",
                    "      CARGO_PROFILE_DEV_DEBUG: \"0\"\n",
                    "      CARGO_PROFILE_TEST_DEBUG: \"0\"\n",
                ),
                1,
            );
        assert_ne!(drift, ci, "drift mutation must change the workflow");
        for setting in super::INTERMEDIATE_STATE_BOUND {
            assert_eq!(
                drift.matches(setting).count(),
                ci.matches(setting).count(),
                "the mutation must preserve the workflow-wide occurrence count"
            );
        }
        assert!(
            !job_pins_intermediate_state_bound(&drift, "windows-smoke")
                .expect("drifted windows-smoke job is extractable"),
            "windows-smoke must be rejected once its bound moves to another job"
        );
    }

    #[test]
    fn compiler_precise_hostile_gate_accepts_the_checked_in_workflow() {
        let ci = checked_in_ci_workflow();
        verify_compiler_precise_hostile_ci_gate(&ci).unwrap();
    }

    /// A Windows autocrlf checkout reads ci.yml with CRLF endings.
    #[test]
    fn compiler_precise_hostile_gate_accepts_the_checked_in_workflow_with_crlf() {
        let ci = checked_in_ci_workflow();
        verify_compiler_precise_hostile_ci_gate(&ci.replace('\n', "\r\n")).unwrap();
    }

    /// With rename detection a file moved out of a related path shows up only
    /// under its destination, so the path filter could skip the hostile E2E.
    #[test]
    fn compiler_precise_hostile_gate_rejects_rename_detecting_path_diffs() {
        let ci = checked_in_ci_workflow();
        let no_renames = "git diff --no-renames --name-only ";
        let renames = "git diff --name-only ";
        let hostile = workflow_job_block(&ci, "compiler-precise-hostile").unwrap();
        assert_eq!(hostile.matches(no_renames).count(), 2);
        let (decide, compiler_pack_smoke) = hostile
            .split_once("id: compiler-pack-smoke")
            .expect("compiler-pack smoke decision follows the hostile decision");
        for changed in [
            format!(
                "{}id: compiler-pack-smoke{compiler_pack_smoke}",
                decide.replacen(no_renames, renames, 1)
            ),
            format!(
                "{decide}id: compiler-pack-smoke{}",
                compiler_pack_smoke.replacen(no_renames, renames, 1)
            ),
        ] {
            let drift = ci.replace(hostile, &changed);
            assert_ne!(drift, ci, "drift mutation must change the workflow");
            assert!(
                verify_compiler_precise_hostile_ci_gate(&drift).is_err(),
                "a rename-detecting path diff must be rejected"
            );
        }
    }

    /// Under `set -o pipefail`, `grep -q` exiting on the first match can kill
    /// the upstream `printf` with SIGPIPE and turn a related change into
    /// `run=false`, so both path filters must feed grep with a here-string.
    #[test]
    fn compiler_precise_hostile_gate_rejects_printf_piped_path_filters() {
        fn pipe_path_filter(block: &str) -> String {
            let prefix = "          if grep -qE ";
            let suffix = " <<<\"$changed\"; then";
            let line = block
                .lines()
                .find(|line| line.starts_with(prefix) && line.ends_with(suffix))
                .expect("path filter uses a here-string");
            let pattern = &line[prefix.len()..line.len() - suffix.len()];
            let piped =
                format!("          if printf '%s\\n' \"$changed\" | grep -qE {pattern}; then");
            block.replacen(line, &piped, 1)
        }

        let ci = checked_in_ci_workflow();
        let hostile = workflow_job_block(&ci, "compiler-precise-hostile").unwrap();
        let (decide, compiler_pack_smoke) = hostile
            .split_once("id: compiler-pack-smoke")
            .expect("compiler-pack smoke decision follows the hostile decision");
        for changed in [
            format!(
                "{}id: compiler-pack-smoke{compiler_pack_smoke}",
                pipe_path_filter(decide)
            ),
            format!(
                "{decide}id: compiler-pack-smoke{}",
                pipe_path_filter(compiler_pack_smoke)
            ),
        ] {
            let drift = ci.replace(hostile, &changed);
            assert_ne!(drift, ci, "drift mutation must change the workflow");
            assert!(
                verify_compiler_precise_hostile_ci_gate(&drift).is_err(),
                "a printf-piped path filter must be rejected"
            );
        }
    }

    const HOSTILE_DECIDE_STEP_HEADER: &str =
        "      - name: Decide whether compiler-precise-hostile must run";
    const HOSTILE_SMOKE_STEP_HEADER: &str =
        "      - name: Decide whether the exact Linux compiler-pack smoke must run";

    /// Replaces one step of the compiler-precise-hostile job and returns the
    /// drifted workflow.
    fn drift_hostile_step(ci: &str, step_header: &str, edit: impl Fn(&str) -> String) -> String {
        let hostile = workflow_job_block(ci, "compiler-precise-hostile").unwrap();
        let (_, step) = workflow_step_block(hostile, step_header).unwrap();
        let changed = hostile.replacen(step, &edit(step), 1);
        let drift = ci.replacen(hostile, &changed, 1);
        assert_ne!(drift, ci, "drift mutation must change the workflow");
        drift
    }

    /// Swaps the here-string path filter regex of one step for `pattern`.
    fn replace_path_filter(step: &str, pattern: &str) -> String {
        let prefix = "          if grep -qE '";
        let line = step
            .lines()
            .find(|line| line.starts_with(prefix))
            .expect("step has a here-string path filter");
        let replaced = format!("{prefix}{pattern}' <<<\"$changed\"; then");
        step.replacen(line, &replaced, 1)
    }

    /// Without its own decide step, the remaining diff in the other step still
    /// balances the filter count, so the job could silently skip that gate.
    #[test]
    fn compiler_precise_hostile_gate_rejects_a_removed_decide_step() {
        let ci = checked_in_ci_workflow();
        for header in [HOSTILE_DECIDE_STEP_HEADER, HOSTILE_SMOKE_STEP_HEADER] {
            let drift = drift_hostile_step(&ci, header, |_| String::new());
            assert!(
                verify_compiler_precise_hostile_ci_gate(&drift).is_err(),
                "removing {header:?} must be rejected"
            );
        }
    }

    /// A path filter that always matches, or matches another set of paths,
    /// keeps the here-string shape but changes which pull requests run.
    #[test]
    fn compiler_precise_hostile_gate_rejects_a_replaced_path_filter() {
        let ci = checked_in_ci_workflow();
        for header in [HOSTILE_DECIDE_STEP_HEADER, HOSTILE_SMOKE_STEP_HEADER] {
            for pattern in [".*", "^xtask/"] {
                let drift =
                    drift_hostile_step(&ci, header, |step| replace_path_filter(step, pattern));
                assert!(
                    verify_compiler_precise_hostile_ci_gate(&drift).is_err(),
                    "path filter {pattern:?} in {header:?} must be rejected"
                );
            }
        }
    }

    /// Each decide step must keep writing both outcomes; a constant output
    /// either always skips or always runs the gated steps.
    #[test]
    fn compiler_precise_hostile_gate_rejects_a_constant_decide_output() {
        let ci = checked_in_ci_workflow();
        let run_true = r#"echo "run=true" >> "$GITHUB_OUTPUT""#;
        let run_false = r#"echo "run=false" >> "$GITHUB_OUTPUT""#;
        for header in [HOSTILE_DECIDE_STEP_HEADER, HOSTILE_SMOKE_STEP_HEADER] {
            for (from, to) in [(run_true, run_false), (run_false, run_true)] {
                let drift = drift_hostile_step(&ci, header, |step| step.replace(from, to));
                assert!(
                    verify_compiler_precise_hostile_ci_gate(&drift).is_err(),
                    "replacing {from:?} with {to:?} in {header:?} must be rejected"
                );
            }
        }
    }

    /// Swapping the two outputs after the path filter keeps both lines in the
    /// step but inverts the decision: matching pull requests skip the gate.
    #[test]
    fn compiler_precise_hostile_gate_rejects_swapped_decide_outputs() {
        let ci = checked_in_ci_workflow();
        let branches = concat!(
            "            echo \"run=true\" >> \"$GITHUB_OUTPUT\"\n",
            "          else\n",
            "            echo \"run=false\" >> \"$GITHUB_OUTPUT\"\n",
        );
        let swapped = concat!(
            "            echo \"run=false\" >> \"$GITHUB_OUTPUT\"\n",
            "          else\n",
            "            echo \"run=true\" >> \"$GITHUB_OUTPUT\"\n",
        );
        for header in [HOSTILE_DECIDE_STEP_HEADER, HOSTILE_SMOKE_STEP_HEADER] {
            let drift = drift_hostile_step(&ci, header, |step| {
                assert_eq!(
                    step.matches(branches).count(),
                    1,
                    "{header:?} has one filter branch"
                );
                step.replacen(branches, swapped, 1)
            });
            assert!(
                verify_compiler_precise_hostile_ci_gate(&drift).is_err(),
                "swapping the filter outputs in {header:?} must be rejected"
            );
        }
    }

    /// Replaces everything after the smoke step's path filter with `tail`.
    fn replace_smoke_after_filter(step: &str, pattern: Option<&str>, tail: &str) -> String {
        let prefix = "          if grep -qE '";
        let (head, rest) = step
            .split_once(prefix)
            .expect("smoke step has a here-string path filter");
        let (filter, _) = rest
            .split_once('\n')
            .expect("smoke step continues after its path filter");
        let filter = match pattern {
            Some(pattern) => format!("{pattern}' <<<\"$changed\"; then"),
            None => filter.to_owned(),
        };
        format!("{head}{prefix}{filter}\n{tail}")
    }

    /// Dropping the job block comparison turns every ci.yml edit into a skip
    /// when ci.yml stays out of the path filter. Putting ci.yml back into the
    /// filter instead is the old behavior that ran the smoke for any job.
    #[test]
    fn compiler_precise_hostile_gate_rejects_a_smoke_step_without_the_job_comparison() {
        let ci = checked_in_ci_workflow();
        let branches = concat!(
            "            echo \"run=true\" >> \"$GITHUB_OUTPUT\"\n",
            "          else\n",
            "            echo \"run=false\" >> \"$GITHUB_OUTPUT\"\n",
            "          fi\n",
        );
        let with_ci_yml = concat!(
            r"^(Cargo\.(toml|lock)|crates/depgraph-core/src/build\.rs|",
            r"crates/depgraph-rustc-wrapper/|crates/depgraph-rustc-query/|",
            r"xtask/src/compiler_pack_release\.rs|scripts/compiler-precise-hostile|",
            r"\.github/workflows/ci\.yml)",
        );
        for pattern in [None, Some(with_ci_yml)] {
            let drift = drift_hostile_step(&ci, HOSTILE_SMOKE_STEP_HEADER, |step| {
                replace_smoke_after_filter(step, pattern, branches)
            });
            let hostile = workflow_job_block(&drift, "compiler-precise-hostile").unwrap();
            assert!(
                !hostile.contains("hostile_job"),
                "the mutation must remove the job block comparison"
            );
            assert!(
                verify_compiler_precise_hostile_ci_gate(&drift).is_err(),
                "a smoke step without the job comparison (pattern {pattern:?}) must be rejected"
            );
        }
    }

    /// A ci.yml or job that cannot be read on either side must run the smoke.
    /// Each mutation turns one such failure into run=false.
    #[test]
    fn compiler_precise_hostile_gate_rejects_a_smoke_comparison_that_skips_on_unreadable_blocks() {
        let ci = checked_in_ci_workflow();
        let fail_open = concat!(
            "          if ! base_job=\"$(hostile_job \"${{ github.event.pull_request.base.sha }}\")\" ||\n",
            "            ! head_job=\"$(hostile_job \"${{ github.event.pull_request.head.sha }}\")\" ||\n",
            "            [ \"$base_job\" != \"$head_job\" ]; then\n",
        );
        let fail_closed = concat!(
            "          if base_job=\"$(hostile_job \"${{ github.event.pull_request.base.sha }}\")\" &&\n",
            "            head_job=\"$(hostile_job \"${{ github.event.pull_request.head.sha }}\")\" &&\n",
            "            [ \"$base_job\" != \"$head_job\" ]; then\n",
        );
        // A missing ci.yml or job leaves the block empty, and an empty block
        // on both sides would compare equal.
        let mutations: [(&str, &str); 2] = [
            (fail_open, fail_closed),
            (
                "            [ -n \"$block\" ] || return 1\n",
                "            [ -n \"$block\" ] || return 0\n",
            ),
        ];
        for (from, to) in mutations {
            let drift = drift_hostile_step(&ci, HOSTILE_SMOKE_STEP_HEADER, |step| {
                assert_eq!(step.matches(from).count(), 1, "{from:?} occurs once");
                step.replacen(from, to, 1)
            });
            assert!(
                verify_compiler_precise_hostile_ci_gate(&drift).is_err(),
                "replacing {from:?} with {to:?} must be rejected"
            );
        }
    }

    /// A column-0 comment inside the job must not end the extracted block.
    /// Otherwise base and head both cut there, and a change to a later step
    /// compares equal and skips the smoke.
    #[test]
    fn compiler_precise_hostile_gate_rejects_a_job_block_end_that_stops_at_comments() {
        let ci = checked_in_ci_workflow();
        let from = "|| /^[^ #]/) { exit }";
        let to = "|| /^[^ ]/) { exit }";
        let drift = drift_hostile_step(&ci, HOSTILE_SMOKE_STEP_HEADER, |step| {
            assert_eq!(step.matches(from).count(), 1, "{from:?} occurs once");
            step.replacen(from, to, 1)
        });
        assert!(
            verify_compiler_precise_hostile_ci_gate(&drift).is_err(),
            "a job block end that stops at column-0 comments must be rejected"
        );
    }

    /// The smoke decision compares only the compiler-precise-hostile job, so a
    /// top-level env or defaults would change the smoke without running it.
    #[test]
    fn compiler_precise_hostile_gate_rejects_top_level_env_and_defaults() {
        let ci = checked_in_ci_workflow();
        assert_eq!(
            ci.matches("\njobs:\n").count(),
            1,
            "ci.yml has one jobs key"
        );
        for top_level in [
            "env:\n  RUSTFLAGS: -C debuginfo=0\n",
            "defaults:\n  run:\n    shell: bash\n",
            // Quoted keys and a space before the colon are the same YAML key.
            "\"env\":\n  RUSTFLAGS: -C debuginfo=0\n",
            "'env': { RUSTFLAGS: -C debuginfo=0 }\n",
            "\"defaults\":\n  run:\n    shell: bash\n",
            "'defaults':\n  run:\n    shell: bash\n",
            "env :\n  RUSTFLAGS: -C debuginfo=0\n",
        ] {
            let drift = ci.replacen("\njobs:\n", &format!("\n{top_level}\njobs:\n"), 1);
            assert_ne!(drift, ci, "drift mutation must change the workflow");
            let error = verify_compiler_precise_hostile_ci_gate(&drift)
                .expect_err("a top-level env or defaults must be rejected");
            assert!(
                error.to_string().contains("must not set a top-level"),
                "a top-level {top_level:?} must be rejected by the top-level key check, got {error}"
            );
        }
    }

    const HOSTILE_XTASK_BUILD_STEP_HEADER: &str =
        "      - name: Build xtask for the exact Linux compiler-pack smoke";
    const HOSTILE_COMPILER_PACK_SMOKE_STEP_HEADER: &str =
        "      - name: Exact Linux compiler-pack semantic release smoke";
    const HOSTILE_SMOKE_RUSTFLAGS_LINE: &str = "          RUSTFLAGS: -C linker-features=-lld\n";
    const HOSTILE_PREBUILT_SMOKE_RUN: &str =
        "        run: target/debug/xtask compiler-pack-package";
    const HOSTILE_XTASK_BUILD_RUN: &str = "        run: cargo build --locked -p xtask\n";

    /// The smoke must run the prebuilt xtask under the -lld flag, and the
    /// build before it must not carry the flag, or the dev build of xtask
    /// misses every cached unit again.
    #[test]
    fn compiler_precise_hostile_gate_rejects_a_drifted_xtask_prebuild() {
        let ci = checked_in_ci_workflow();
        let hostile = workflow_job_block(&ci, "compiler-precise-hostile").unwrap();
        let (_, build) = workflow_step_block(hostile, HOSTILE_XTASK_BUILD_STEP_HEADER).unwrap();
        let (_, smoke) =
            workflow_step_block(hostile, HOSTILE_COMPILER_PACK_SMOKE_STEP_HEADER).unwrap();
        assert_eq!(build.matches(HOSTILE_XTASK_BUILD_RUN).count(), 1);
        assert_eq!(smoke.matches(HOSTILE_SMOKE_RUSTFLAGS_LINE).count(), 1);
        assert_eq!(smoke.matches(HOSTILE_PREBUILT_SMOKE_RUN).count(), 1);

        let job_level_rustflags = {
            let bound = "      CARGO_PROFILE_TEST_DEBUG: \"0\"\n";
            assert_eq!(hostile.matches(bound).count(), 1);
            let changed = hostile.replacen(
                bound,
                &format!("{bound}      RUSTFLAGS: -C linker-features=-lld\n"),
                1,
            );
            ci.replacen(hostile, &changed, 1)
        };
        let build_after_smoke =
            drift_hostile_step(&ci, HOSTILE_COMPILER_PACK_SMOKE_STEP_HEADER, |step| {
                format!("{step}{build}")
            })
            .replacen(build, "", 1);
        let drifts = [
            (
                "a removed build step",
                drift_hostile_step(&ci, HOSTILE_XTASK_BUILD_STEP_HEADER, |_| String::new()),
            ),
            (
                "a build step under RUSTFLAGS",
                drift_hostile_step(&ci, HOSTILE_XTASK_BUILD_STEP_HEADER, |step| {
                    step.replacen(
                        HOSTILE_XTASK_BUILD_RUN,
                        &format!(
                            "        env:\n{HOSTILE_SMOKE_RUSTFLAGS_LINE}{HOSTILE_XTASK_BUILD_RUN}"
                        ),
                        1,
                    )
                }),
            ),
            (
                "a build step under another profile",
                drift_hostile_step(&ci, HOSTILE_XTASK_BUILD_STEP_HEADER, |step| {
                    step.replacen(
                        HOSTILE_XTASK_BUILD_RUN,
                        "        run: cargo build --locked --release -p xtask\n",
                        1,
                    )
                }),
            ),
            (
                "a smoke that rebuilds xtask through cargo xtask",
                drift_hostile_step(&ci, HOSTILE_COMPILER_PACK_SMOKE_STEP_HEADER, |step| {
                    step.replacen(
                        HOSTILE_PREBUILT_SMOKE_RUN,
                        "        run: cargo xtask compiler-pack-package",
                        1,
                    )
                }),
            ),
            (
                "a smoke without the -lld flag",
                drift_hostile_step(&ci, HOSTILE_COMPILER_PACK_SMOKE_STEP_HEADER, |step| {
                    step.replacen(HOSTILE_SMOKE_RUSTFLAGS_LINE, "", 1)
                }),
            ),
            ("a build step after the smoke", build_after_smoke),
            ("a job-level RUSTFLAGS", job_level_rustflags),
        ];
        for (label, drift) in drifts {
            assert_ne!(drift, ci, "{label} must change the workflow");
            assert!(
                verify_compiler_precise_hostile_ci_gate(&drift).is_err(),
                "{label} must be rejected"
            );
        }
    }

    const CHECKOUT_STEP: &str =
        "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n";
    const DECIDE_GATE_LINE: &str = "        if: steps.decide.outputs.run == 'true'\n";

    #[test]
    fn affected_scope_gates_accept_the_checked_in_workflow() {
        let ci = checked_in_ci_workflow();
        verify_ci_affected_scope_gates(&ci).unwrap();
        // The same check through the full workflow policy, with CRLF endings.
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("xtask lives directly under the workspace root");
        let policy: GithubActionsPolicy =
            serde_json::from_slice(&fs::read(root.join(".github/actions-policy.json")).unwrap())
                .unwrap();
        let pins = policy
            .actions
            .iter()
            .map(|action| (action.identity.as_str(), action.sha.as_str()))
            .collect::<BTreeMap<_, _>>();
        verify_workflow_policy_text(
            "ci.yml",
            &ci.replace('\n', "\r\n"),
            &pins,
            &mut BTreeSet::new(),
        )
        .unwrap();
    }

    #[test]
    fn affected_scope_gates_reject_workflow_drift() {
        let ci = checked_in_ci_workflow();
        let go_decide = affected_scope_decide_step("go", "go");
        assert_eq!(ci.matches(&go_decide).count(), 1);
        let rust_checkout_then_node = format!(
            "{CHECKOUT_STEP}      - uses: actions/setup-node@820762786026740c76f36085b0efc47a31fe5020 # v7.0.0\n"
        );
        assert_eq!(ci.matches(&rust_checkout_then_node).count(), 1);
        let gated_race =
            "      - if: steps.decide.outputs.run == 'true'\n        run: go test -race ./...\n";
        let resumable_upload = format!(
            "      - uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1\n{DECIDE_GATE_LINE}        with:\n          name: resumable-analysis-report\n"
        );
        for (label, drift) in [
            ("go decide removed", ci.replacen(&go_decide, "", 1)),
            (
                "web decides with the go scope",
                ci.replace(
                    "scripts/ci-affected-scope.sh decide web",
                    "scripts/ci-affected-scope.sh decide go",
                ),
            ),
            (
                "go job skipped as a whole",
                ci.replacen(
                    "  go:\n    runs-on: ubuntu-24.04\n",
                    "  go:\n    if: false\n    runs-on: ubuntu-24.04\n",
                    1,
                ),
            ),
            (
                "go-loader-scope job skipped as a whole",
                ci.replacen(
                    "  go-loader-scope:\n    runs-on: ubuntu-24.04\n",
                    "  go-loader-scope:\n    if: false\n    runs-on: ubuntu-24.04\n",
                    1,
                ),
            ),
            (
                "go-loader-scope decides with the go scope",
                ci.replacen(
                    &affected_scope_decide_step("go-loader-scope", "web"),
                    &affected_scope_decide_step("go-loader-scope", "go"),
                    1,
                ),
            ),
            (
                "go-loader-scope e2e ungated",
                ci.replacen(
                    "        if: steps.decide.outputs.run == 'true'\n        id: go_loader_scope_e2e\n",
                    "        id: go_loader_scope_e2e\n",
                    1,
                ),
            ),
            (
                "health-range e2e ungated",
                ci.replacen(
                    "        if: steps.decide.outputs.run == 'true' && matrix.scenarios == 'fanout'\n        id: health_range_e2e\n",
                    "        id: health_range_e2e\n",
                    1,
                ),
            ),
            (
                "health-range e2e drops the decision",
                ci.replacen(
                    "        if: steps.decide.outputs.run == 'true' && matrix.scenarios == 'fanout'\n        id: health_range_e2e\n",
                    "        if: matrix.scenarios == 'fanout'\n        id: health_range_e2e\n",
                    1,
                ),
            ),
            (
                "web runs the fanout-only health-range gate",
                ci.replacen(
                    "      - if: steps.decide.outputs.run == 'true'\n        run: pnpm test\n",
                    "      - if: steps.decide.outputs.run == 'true' && matrix.scenarios == 'fanout'\n        run: pnpm test\n",
                    1,
                ),
            ),
            (
                "rust job gains a decide step",
                ci.replacen(
                    &rust_checkout_then_node,
                    &format!(
                        "{CHECKOUT_STEP}{go_decide}      - uses: actions/setup-node@820762786026740c76f36085b0efc47a31fe5020 # v7.0.0\n"
                    ),
                    1,
                ),
            ),
            (
                "rust job step gated on a decision",
                ci.replacen(
                    &rust_checkout_then_node,
                    &format!(
                        "{CHECKOUT_STEP}      - uses: actions/setup-node@820762786026740c76f36085b0efc47a31fe5020 # v7.0.0\n{DECIDE_GATE_LINE}"
                    ),
                    1,
                ),
            ),
            (
                "rust job stops testing the script",
                ci.replacen(" scripts/tests/ci-affected-scope.test.mjs", "", 1),
            ),
            (
                "go race suite ungated",
                ci.replacen(gated_race, "      - run: go test -race ./...\n", 1),
            ),
            (
                "web resumable upload ungated",
                ci.replacen(
                    &resumable_upload,
                    &resumable_upload.replacen(DECIDE_GATE_LINE, "", 1),
                    1,
                ),
            ),
            (
                "web resumable upload always runs",
                ci.replacen(
                    &resumable_upload,
                    &resumable_upload.replacen(DECIDE_GATE_LINE, "        if: always()\n", 1),
                    1,
                ),
            ),
            (
                "go checkout is shallow",
                ci.replacen("          fetch-depth: 0\n", "", 1),
            ),
            (
                "decide event is pinned",
                ci.replacen(
                    "CI_EVENT_NAME: ${{ github.event_name }}",
                    "CI_EVENT_NAME: push",
                    1,
                ),
            ),
            (
                "go skip notice removed",
                ci.replacen(
                    "      - name: Skip the go checks when unrelated\n        if: steps.decide.outputs.run != 'true'\n        run: echo \"Skipping the go checks (no relevant path changes)\"\n",
                    "",
                    1,
                ),
            ),
        ] {
            assert_ne!(drift, ci, "{label}: drift mutation must change the workflow");
            assert!(
                verify_ci_affected_scope_gates(&drift).is_err(),
                "{label}: drifted workflow must be rejected"
            );
        }
    }

    #[test]
    fn e2e_build_alignment_rejects_workflow_drift() {
        let ci = checked_in_ci_workflow();
        verify_e2e_build_alignment(&ci).unwrap();
        let loader_job = "  go-loader-scope:\n    runs-on: ubuntu-24.04\n";
        let loader_restore = "          shared-key: web-e2e-${{ steps.cargo-profile.outputs.hash }}\n          save-if: false\n";
        let loader_gate =
            "        run: cargo run --locked --profile e2e -p xtask -- go-loader-scope-e2e\n";
        for (label, drift) in [
            (
                "go-loader-scope gains a job-level env",
                ci.replacen(
                    loader_job,
                    &format!("{loader_job}    env:\n      CARGO_PROFILE_DEV_DEBUG: \"0\"\n"),
                    1,
                ),
            ),
            (
                "go-loader-scope restores a different key",
                ci.replacen(
                    loader_restore,
                    &loader_restore.replacen("web-e2e-", "go-loader-", 1),
                    1,
                ),
            ),
            (
                "go-loader-scope key drops the profile hash",
                ci.replacen(
                    loader_restore,
                    &loader_restore.replacen("-${{ steps.cargo-profile.outputs.hash }}", "", 1),
                    1,
                ),
            ),
            (
                "go-loader-scope runs a gate through the dev-profile alias",
                ci.replacen(
                    "        run: cargo run --locked --profile e2e -p xtask -- health-range-e2e\n",
                    "        run: cargo xtask health-range-e2e\n",
                    1,
                ),
            ),
            (
                "go-loader-scope overrides the CLI profile",
                ci.replacen(
                    loader_gate,
                    &format!("          DEPGRAPH_E2E_PROFILE: dev\n{loader_gate}"),
                    1,
                ),
            ),
        ] {
            assert_ne!(
                drift, ci,
                "{label}: drift mutation must change the workflow"
            );
            assert!(
                verify_e2e_build_alignment(&drift).is_err(),
                "{label}: drifted workflow must be rejected"
            );
        }
    }

    #[test]
    fn e2e_build_alignment_rejects_cargo_profile_step_drift() {
        let ci = checked_in_ci_workflow();
        verify_e2e_build_alignment(&ci).unwrap();
        for job_name in E2E_CACHE_JOBS {
            for (label, drift) in cargo_profile_step_drifts(&ci, job_name) {
                assert_ne!(
                    drift, ci,
                    "{job_name} {label}: drift mutation must change the workflow"
                );
                assert!(
                    verify_e2e_build_alignment(&drift).is_err(),
                    "{job_name} {label}: drifted workflow must be rejected"
                );
            }
        }
    }

    #[test]
    fn affected_scope_script_accepts_the_checked_in_lists() {
        let script = checked_in_affected_scope_script();
        verify_ci_affected_scope_script_text(&script).unwrap();
        verify_ci_affected_scope_script_text(&script.replace('\n', "\r\n")).unwrap();
    }

    #[test]
    fn affected_scope_script_rejects_list_and_fallback_drift() {
        let script = checked_in_affected_scope_script();
        for (label, drift) in [
            (
                "web ignores every crate",
                script.replacen("web_ignore=(\n", "web_ignore=(\n  '^crates/'\n", 1),
            ),
            (
                "scripts no longer force a run",
                script.replacen("  '^scripts/'\n", "", 1),
            ),
            (
                "rename detection enabled",
                script.replacen(
                    "git diff --no-renames --name-only",
                    "git diff --name-only",
                    1,
                ),
            ),
            (
                "go ignore list extended later",
                script.replacen("\nusage() {", "\ngo_ignore+=('^xtask/')\n\nusage() {", 1),
            ),
            (
                "go ignore list reassigned later",
                script.replacen("\nusage() {", "\ngo_ignore=('^.*')\n\nusage() {", 1),
            ),
            (
                "double-quoted element",
                script.replacen(
                    "  '^crates/depgraph-mcp/'\n",
                    "  \"^crates/depgraph-mcp/\"\n",
                    1,
                ),
            ),
            (
                "non-pull-request events skip",
                script.replacen("*) run=true ;;", "*) run=false ;;", 1),
            ),
            (
                "pattern match reads from a pipe",
                script.replacen(
                    "if grep -Eq -- \"$pattern\" <<<\"$path\"; then",
                    "if printf '%s\\n' \"$path\" | grep -Eq -- \"$pattern\"; then",
                    1,
                ),
            ),
            (
                "commit check reads from a pipe",
                script.replacen(
                    "grep -Eq '^[0-9a-f]{40}$' <<<\"$1\"",
                    "printf '%s\\n' \"$1\" | grep -Eq '^[0-9a-f]{40}$'",
                    1,
                ),
            ),
            (
                "an extra grep pipe elsewhere",
                script.replacen(
                    "\nusage() {",
                    "\nprobe() {\n  echo x | grep -q x\n}\n\nusage() {",
                    1,
                ),
            ),
            (
                "classify reads from a pipe",
                script.replacen(
                    "classify \"$job\" <<<\"$changed\"",
                    "printf '%s\\n' \"$changed\" | classify \"$job\"",
                    1,
                ),
            ),
        ] {
            assert_ne!(
                drift, script,
                "{label}: drift mutation must change the script"
            );
            assert!(
                verify_ci_affected_scope_script_text(&drift).is_err(),
                "{label}: drifted script must be rejected"
            );
        }
    }
}
