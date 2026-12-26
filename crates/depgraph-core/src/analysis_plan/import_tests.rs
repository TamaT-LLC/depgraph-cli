use super::*;

fn write(root: &Path, path: &str, text: &str) -> Result<()> {
    let target = root.join(path);
    fs::create_dir_all(target.parent().unwrap())?;
    fs::write(target, text)?;
    Ok(())
}

fn plan(root: &Path) -> Result<AnalysisPlan> {
    discover_analysis_plan(
        root,
        &Config::default(),
        &AnalysisPlanInput::new(["profile:test"], "static-import-regression"),
    )
}

fn executable<'a>(plan: &'a AnalysisPlan, root: &str) -> &'a AnalysisUnit {
    plan.units
        .iter()
        .find(|unit| unit.is_executable() && unit.unit_root == root)
        .unwrap()
}

fn references<'a>(unit: &'a AnalysisUnit, specifier: &str) -> Vec<&'a AnalysisDependencyReference> {
    unit.dependency_references
        .iter()
        .filter(|reference| reference.specifier == specifier)
        .collect()
}

#[test]
fn go_source_imports_use_the_longest_module_namespace_and_own_checkout() -> Result<()> {
    let temp = tempfile::tempdir()?;
    for (directory, module) in [
        (".", "example.test/app"),
        ("tools", "example.test/app/tools"),
        ("copy", "example.test/app"),
    ] {
        write(
            temp.path(),
            &format!("{directory}/go.mod"),
            &format!("module {module}\n\ngo 1.26\n"),
        )?;
        write(
            temp.path(),
            &format!("{directory}/main.go"),
            &format!(
                "package main\nimport \"{module}/internal/lib\"\nfunc main() {{ lib.Run() }}\n"
            ),
        )?;
        write(
            temp.path(),
            &format!("{directory}/internal/lib/lib.go"),
            "package lib\nfunc Run() {}\n",
        )?;
    }
    let plan = plan(temp.path())?;
    for directory in [".", "tools", "copy"] {
        let unit = executable(&plan, directory);
        assert!(
            !unit.unknown_dependencies,
            "{directory}: {:?}",
            unit.dependency_references
        );
        let reference = unit
            .dependency_references
            .iter()
            .find(|reference| reference.kind == AnalysisDependencyKind::SourceImport)
            .unwrap();
        let target = plan
            .unit(reference.target_unit_id.as_deref().unwrap())
            .unwrap();
        assert_eq!(
            target.unit_root,
            join_relative(directory, "internal/lib").unwrap()
        );
    }
    Ok(())
}

#[test]
fn web_import_planning_keeps_real_alias_and_type_dependencies_without_documentation_examples()
-> Result<()> {
    let temp = tempfile::tempdir()?;
    write(
        temp.path(),
        "package.json",
        r#"{"name":"workspace","workspaces":["apps/*","packages/*"]}"#,
    )?;
    write(
        temp.path(),
        "apps/web/package.json",
        r#"{"name":"web","devDependencies":{"@types/geojson":"1.0.0"}}"#,
    )?;
    write(
        temp.path(),
        "packages/shared/package.json",
        r#"{"name":"@example/shared"}"#,
    )?;
    write(
        temp.path(),
        "packages/shared/src/value.ts",
        "export const value = 1;",
    )?;
    write(
        temp.path(),
        "settings/base.json",
        "{ // JSONC is configuration data, not code.\n\"compilerOptions\": {\"target\": \"ESNext\",},\n}",
    )?;
    write(
        temp.path(),
        "apps/web/tsconfig.json",
        r#"{
        "extends":"../../settings/base.json",
        "compilerOptions":{"paths":{"@/*":["./src/*"],"@shared/*":["../../packages/shared/src/*"]}}
    }"#,
    )?;
    write(
        temp.path(),
        "pnpm-lock.yaml",
        "lockfileVersion: '9.0'\npackages:\n  '@svgr/core@8.1.0':\n    resolution: {integrity: test}\n  '@types/estree@1.0.0': {}\nsnapshots:\n  '@svgr/core@8.1.0': {}\n",
    )?;
    write(
        temp.path(),
        "apps/web/src/local.ts",
        "export const local = 1;",
    )?;
    write(
        temp.path(),
        "apps/web/src/main.ts",
        r#"
        import { value }
            from '@shared/value';
        import { local } from '@/local';
        import { Feature } from 'geojson';
        import { readFile } from 'fs/promises';
        /** @type {import('@svgr/core').Config} */
        const config = {};
        const example = "import { missing } from 'quoted-example'";
        // import { missing } from 'comment-example';
        dayjs.from(value).format('YYYY/MM/DD');
    "#,
    )?;
    write(
        temp.path(),
        "apps/web/README.md",
        "```ts\nimport example from 'documentation-example';\n```\n",
    )?;
    let before = plan(temp.path())?;
    let app = executable(&before, "apps/web");
    assert!(!app.unknown_dependencies, "{:?}", app.dependency_references);
    let sources = app
        .dependency_references
        .iter()
        .filter(|reference| reference.kind == AnalysisDependencyKind::SourceImport)
        .collect::<Vec<_>>();
    assert_eq!(sources.len(), 5);
    assert!(
        sources
            .iter()
            .any(|reference| reference.specifier == "@shared/value"
                && reference.target_unit_id.as_deref()
                    == Some(executable(&before, "packages/shared").id.as_str()))
    );
    assert!(
        sources
            .iter()
            .any(|reference| reference.specifier == "@/local"
                && reference.target_unit_id.as_deref() == Some(app.id.as_str()))
    );
    assert!(
        sources
            .iter()
            .filter(|reference| ["geojson", "fs/promises", "@svgr/core"]
                .contains(&reference.specifier.as_str()))
            .all(|reference| reference.resolution == AnalysisDependencyResolution::External)
    );
    assert!(
        app.source_paths.contains(&"apps/web/README.md".to_owned()),
        "documentation remains in the owned input"
    );
    assert!(
        app.config_paths.contains(&"settings/base.json".to_owned()),
        "inherited config must be fingerprinted"
    );
    write(
        temp.path(),
        "settings/base.json",
        r#"{"compilerOptions":{"target":"ES2023"}}"#,
    )?;
    let after = plan(temp.path())?;
    assert_ne!(
        app.input_fingerprint,
        executable(&after, "apps/web").input_fingerprint
    );
    Ok(())
}

#[test]
fn astro_script_sources_tie_the_page_to_the_package_they_load() -> Result<()> {
    let temp = tempfile::tempdir()?;
    write(
        temp.path(),
        "package.json",
        r#"{"name":"workspace","workspaces":["apps/*","packages/*"]}"#,
    )?;
    write(temp.path(), "apps/site/package.json", r#"{"name":"site"}"#)?;
    write(temp.path(), "packages/ui/package.json", r#"{"name":"ui"}"#)?;
    let script = "../../../../packages/ui/src/client.ts";
    write(
        temp.path(),
        "apps/site/src/pages/index.astro",
        &format!("<script src=\"{script}\"></script>\n"),
    )?;
    write(temp.path(), "packages/ui/src/client.ts", "export {};\n")?;
    let before = plan(temp.path())?;
    let site = executable(&before, "apps/site").id.clone();
    let ui = executable(&before, "packages/ui").id.clone();
    let imports = references(executable(&before, "apps/site"), script);
    assert_eq!(imports.len(), 1);
    assert_eq!(imports[0].target_unit_id.as_ref(), Some(&ui));

    write(
        temp.path(),
        "packages/ui/src/client.ts",
        "export const changed = 1;\n",
    )?;
    let invalidation = plan(temp.path())?.invalidation_from(&before)?;
    assert!(
        invalidation.invalidated_unit_ids.contains(&site),
        "{invalidation:?}"
    );
    Ok(())
}

#[test]
fn astro_scripts_keep_project_root_paths_and_ambiguous_packages_in_the_plan() -> Result<()> {
    let temp = tempfile::tempdir()?;
    write(
        temp.path(),
        "package.json",
        r#"{"name":"workspace","workspaces":["packages/*"]}"#,
    )?;
    write(
        temp.path(),
        "packages/docs/package.json",
        r#"{"name":"docs"}"#,
    )?;
    // This manifest makes a unit of its own, but the project root stays above it.
    write(
        temp.path(),
        "packages/docs/src/pages/package.json",
        r#"{"type":"module"}"#,
    )?;
    write(
        temp.path(),
        "packages/docs/src/scripts/entry.ts",
        "export {};\n",
    )?;
    // The worker takes the file of the package, so the root is not certain.
    write(
        temp.path(),
        "packages/docs/src/scripts/shared.tsx",
        "export {};\n",
    )?;
    write(temp.path(), "src/scripts/shared.js", "export {};\n")?;
    write(
        temp.path(),
        "packages/docs/src/panel/package.json",
        r#"{"name":"@site/panel","main":"lib/panel.ts"}"#,
    )?;
    write(temp.path(), "src/panel.ts", "export {};\n")?;
    write(
        temp.path(),
        "packages/docs/src/pages/index.astro",
        "<p>Don't</p>\n<script src=\"/src/scripts/entry.js?v=1\"></script>\n<script src=\"/src/scripts/shared.js\"></script>\n<script>import \"/src/panel\";</script>\n",
    )?;
    write(
        temp.path(),
        "packages/docs/src/components/Card.astro",
        "<p>Don't</p>\n<script>import \"@site/duplicate\";</script>\n",
    )?;
    for name in ["duplicate-a", "duplicate-b"] {
        write(
            temp.path(),
            &format!("packages/{name}/package.json"),
            r#"{"name":"@site/duplicate"}"#,
        )?;
    }
    write(
        temp.path(),
        "examples/basic/astro.config.mjs",
        "export default {};\n",
    )?;
    write(
        temp.path(),
        "examples/basic/src/entry/package.json",
        r#"{"name":"@site/entry"}"#,
    )?;
    write(
        temp.path(),
        "examples/basic/src/entry/index.ts",
        "export {};\n",
    )?;
    write(
        temp.path(),
        "examples/basic/src/pages/index.astro",
        "<script src=\"/src/entry/index.ts\"></script>\n",
    )?;
    let plan = plan(temp.path())?;
    let example = plan
        .units
        .iter()
        .flat_map(|unit| references(unit, "/src/entry/index.ts"))
        .collect::<Vec<_>>();
    assert_eq!(example.len(), 1);
    assert_eq!(
        example[0].target_unit_id.as_ref(),
        Some(&executable(&plan, "examples/basic/src/entry").id)
    );
    let docs = executable(&plan, "packages/docs").id.clone();
    let pages = executable(&plan, "packages/docs/src/pages");
    let entry = references(pages, "/src/scripts/entry.js?v=1");
    assert_eq!(entry.len(), 1);
    assert_eq!(entry[0].target_unit_id.as_ref(), Some(&docs));
    for specifier in ["/src/scripts/shared.js", "/src/panel"] {
        let uncertain = references(pages, specifier);
        assert_eq!(uncertain.len(), 1, "{specifier}");
        assert_eq!(
            uncertain[0].resolution,
            AnalysisDependencyResolution::Unknown,
            "{specifier}"
        );
    }
    let duplicate = references(executable(&plan, "packages/docs"), "@site/duplicate");
    assert_eq!(duplicate.len(), 1);
    assert_eq!(
        duplicate[0].resolution,
        AnalysisDependencyResolution::Unknown
    );
    Ok(())
}

#[test]
fn astro_imports_that_the_plan_cannot_follow_stay_unknown() -> Result<()> {
    let temp = tempfile::tempdir()?;
    write(temp.path(), "package.json", r#"{"name":"site"}"#)?;
    write(
        temp.path(),
        "tsconfig.json",
        r#"{"extends":"astro/tsconfigs/strict"}"#,
    )?;
    for template in [
        "<script src=\"@ui/client.ts\"></script>",
        "<script>import \"@ui/client\";</script>",
        "<script>import \"/packages/ui\";</script>",
        "{(await import(\"@ui/client\")).value}",
    ] {
        write(
            temp.path(),
            "src/pages/index.astro",
            &format!("<p>Don't</p>\n{template}\n"),
        )?;
        let plan = plan(temp.path())?;
        assert!(executable(&plan, ".").unknown_dependencies, "{template}");
    }
    Ok(())
}

#[test]
fn project_root_paths_ignore_directories_that_are_not_a_package() -> Result<()> {
    let temp = tempfile::tempdir()?;
    write(
        temp.path(),
        "package.json",
        r#"{"name":"workspace","workspaces":["apps/*"]}"#,
    )?;
    write(temp.path(), "apps/site/package.json", r#"{"name":"site"}"#)?;
    write(
        temp.path(),
        "apps/site/src/pages/index.astro",
        "<script>import \"/shared/setup\";</script>\n",
    )?;
    write(temp.path(), "apps/site/src/shared/setup.ts", "export {};\n")?;
    write(temp.path(), "shared/setup.ts", "export {};\n")?;
    let plan = plan(temp.path())?;
    let root = executable(&plan, ".").id.clone();
    let setup = references(executable(&plan, "apps/site"), "/shared/setup");
    assert_eq!(setup.len(), 1);
    assert_eq!(setup[0].target_unit_id.as_ref(), Some(&root));

    // Two packages above the page have the file, and the plan cannot tell which one the worker takes.
    write(temp.path(), "apps/site/shared/setup.ts", "export {};\n")?;
    let plan = self::plan(temp.path())?;
    let setup = references(executable(&plan, "apps/site"), "/shared/setup");
    assert_eq!(setup.len(), 1);
    assert_eq!(setup[0].resolution, AnalysisDependencyResolution::Unknown);
    Ok(())
}

#[test]
fn astro_text_that_only_looks_like_an_import_is_not_an_unknown_dependency() -> Result<()> {
    let temp = tempfile::tempdir()?;
    write(temp.path(), "package.json", r#"{"name":"site"}"#)?;
    write(
        temp.path(),
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"*":["./types/*"]}}}"#,
    )?;
    write(
        temp.path(),
        "src/pages/index.astro",
        "<p>Don't load it with import('your-library')</p>\n\
         <script src=\"analytics.js\" defer></script>\n\
         <script src=\"https://example.com/remote.js\"></script>\n",
    )?;
    let plan = plan(temp.path())?;
    let site = executable(&plan, ".");
    assert!(
        !site.unknown_dependencies,
        "{:?}",
        site.dependency_references
    );
    Ok(())
}

#[test]
fn alias_inheritance_preserves_definition_origin_and_does_not_hide_missing_targets() -> Result<()> {
    let temp = tempfile::tempdir()?;
    write(
        temp.path(),
        "package.json",
        r#"{"name":"workspace","workspaces":["apps/*","packages/*"]}"#,
    )?;
    write(
        temp.path(),
        "apps/web/package.json",
        r#"{"name":"web","devDependencies":{"@example/config":"workspace:*"}}"#,
    )?;
    write(
        temp.path(),
        "packages/config/package.json",
        r#"{"name":"@example/config"}"#,
    )?;
    write(
        temp.path(),
        "packages/shared/package.json",
        r#"{"name":"@example/shared"}"#,
    )?;
    write(
        temp.path(),
        "packages/shared/value.ts",
        "export const value = 1;",
    )?;
    write(
        temp.path(),
        "packages/config/base.json",
        r#"{"compilerOptions":{"paths":{"@shared/*":["../shared/*"]}}}"#,
    )?;
    write(
        temp.path(),
        "apps/web/tsconfig.json",
        r#"{"extends":"@example/config/base.json"}"#,
    )?;
    write(
        temp.path(),
        "apps/web/main.ts",
        "import { value } from '@shared/value';",
    )?;
    let inherited = plan(temp.path())?;
    assert!(!executable(&inherited, "apps/web").unknown_dependencies);
    assert!(
        executable(&inherited, "apps/web")
            .config_paths
            .contains(&"packages/config/base.json".to_owned())
    );
    write(
        temp.path(),
        "apps/web/main.ts",
        "import { value } from '@shared/missing';\nimport missing from 'fs/not-a-builtin';",
    )?;
    let missing = plan(temp.path())?;
    assert!(executable(&missing, "apps/web").unknown_dependencies);
    assert_eq!(
        executable(&missing, "apps/web")
            .dependency_references
            .iter()
            .filter(|reference| reference.resolution == AnalysisDependencyResolution::Unknown)
            .count(),
        2
    );
    write(
        temp.path(),
        "apps/web/main.ts",
        "import { value } from '@shared/value';",
    )?;
    write(
        temp.path(),
        "apps/web/tsconfig.json",
        r#"{"extends":"@example/config/base.json","compilerOptions":{"paths":{}}}"#,
    )?;
    assert!(
        executable(&plan(temp.path())?, "apps/web").unknown_dependencies,
        "an explicit empty paths map must override inherited aliases"
    );
    Ok(())
}

#[test]
fn cyclic_configs_and_local_lock_entries_do_not_certify_external_imports() -> Result<()> {
    let temp = tempfile::tempdir()?;
    write(temp.path(), "package.json", r#"{"name":"app"}"#)?;
    write(
        temp.path(),
        "tsconfig.json",
        r#"{"extends":"./base.json","compilerOptions":{"paths":{"@/*":["src/*"]}}}"#,
    )?;
    write(temp.path(), "base.json", r#"{"extends":"./tsconfig.json"}"#)?;
    write(
        temp.path(),
        "pnpm-lock.yaml",
        "packages:\n  'local-only@file:../outside':\n    resolution: {}\n",
    )?;
    write(temp.path(), "src/local.ts", "export const local = 1;")?;
    write(
        temp.path(),
        "main.ts",
        "import { local } from '@/local';\nimport value from 'local-only';",
    )?;
    let plan = plan(temp.path())?;
    let app = executable(&plan, ".");
    assert!(app.unknown_dependencies);
    assert_eq!(
        app.dependency_references
            .iter()
            .filter(|reference| reference.resolution == AnalysisDependencyResolution::Unknown)
            .count(),
        2
    );
    Ok(())
}

#[test]
fn pnpm_environment_document_does_not_certify_external_imports() -> Result<()> {
    use AnalysisDependencyResolution::{External, Unknown};

    const ENVIRONMENT: &str = concat!(
        "---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    configDependencies: {}\n",
        "    packageManagerDependencies:\n      tool:\n        specifier: 1.0.0\n",
        "        version: 1.0.0\n\npackages:\n\n  tool@1.0.0:\n    resolution: {integrity: env}\n\n",
        "snapshots:\n\n  tool@1.0.0: {}\n\n",
    );
    const DEPENDENCIES: &str = "  .:\n    dependencies:\n      direct:\n        version: 1.0.0\n";
    const APPLICATION: &str = concat!(
        "---\nlockfileVersion: '9.0'\n\nimporters:\n\n",
        "  .:\n    dependencies:\n      direct:\n        version: 1.0.0\n\npackages:\n\n",
        "  direct@1.0.0:\n    resolution: {integrity: app}\n\n",
        "  transitive@1.0.0:\n    resolution: {integrity: app}\n",
    );
    let temp = tempfile::tempdir()?;
    write(temp.path(), "package.json", r#"{"name":"app"}"#)?;
    write(
        temp.path(),
        "main.ts",
        "import tool from 'tool';\nimport transitive from 'transitive';",
    )?;
    let combined = format!("{ENVIRONMENT}{APPLICATION}");
    for (lockfile, expected) in [
        // Only the application's own document locks its imports.
        (combined.clone(), [Unknown, External]),
        (combined.replace('\n', "\r\n"), [Unknown, External]),
        (format!("\u{feff}{combined}"), [Unknown, External]),
        (
            combined.replace("configDependencies", "futureDependencies"),
            [Unknown, External],
        ),
        // A package manager dependency can have the name of an application section.
        (
            combined.replacen("      tool:", "      dependencies:", 1),
            [Unknown, External],
        ),
        (
            combined.replacen("  .:\n", "  packages/a: {}\n\n  .:\n", 1),
            [Unknown, External],
        ),
        (ENVIRONMENT.to_owned(), [Unknown, Unknown]),
        // A leading application document is kept, also in front of another one.
        (APPLICATION.to_owned(), [Unknown, External]),
        (
            APPLICATION.replace("dependencies:", "\"dependencies\":"),
            [Unknown, External],
        ),
        (
            APPLICATION.replace(
                DEPENDENCIES,
                "  .: {dependencies: {direct: {version: 1.0.0}}}\n",
            ),
            [Unknown, External],
        ),
        (
            APPLICATION.replace(
                DEPENDENCIES,
                "  .: {dependencies:\n      {direct: {version: 1.0.0}}}\n",
            ),
            [Unknown, External],
        ),
        (
            APPLICATION.replace(
                DEPENDENCIES,
                "  .:\n    {\n      dependencies:\n        {direct: {version: 1.0.0}},\n    }\n",
            ),
            [Unknown, External],
        ),
        (
            APPLICATION.replace("importers:\n\n  .:\n    dependencies:", "dependencies:"),
            [Unknown, External],
        ),
        // Every importer has an indentation of its own for its sections.
        (
            APPLICATION.replace(
                "  .:\n    dependencies:",
                "  .:\n    dependenciesMeta: {}\n  packages/a:\n      dependencies:",
            ),
            [Unknown, External],
        ),
        (format!("{APPLICATION}{ENVIRONMENT}"), [External, External]),
    ] {
        write(temp.path(), "pnpm-lock.yaml", &lockfile)?;
        let plan = plan(temp.path())?;
        let resolutions = ["tool", "transitive"].map(|specifier| {
            let references = references(executable(&plan, "."), specifier);
            assert_eq!(references.len(), 1, "{specifier}: {references:?}");
            references[0].resolution
        });
        assert_eq!(resolutions, expected, "{lockfile}");
    }
    Ok(())
}

#[test]
fn cloudflare_workers_runtime_module_is_external_only_for_the_exact_specifier() -> Result<()> {
    let temp = tempfile::tempdir()?;
    write(
        temp.path(),
        "package.json",
        r#"{"name":"worker","version":"1.0.0","private":true}"#,
    )?;
    write(
        temp.path(),
        "src/index.ts",
        concat!(
            "import { WorkerEntrypoint } from \"cloudflare:workers\";\n",
            "import type { ExecutionContext } from \"cloudflare:workers\";\n",
            "import { helper } from \"cloudflare:worker\";\n",
            "import type { Env } from \"workerd:workers\";\n",
            "import { deep } from \"cloudflare:workers/internal\";\n",
            "import { upper } from \"Cloudflare:workers\";\n",
        ),
    )?;
    write(
        temp.path(),
        "src/util.ts",
        "import { DurableObject } from \"cloudflare:workers\";\nexport class Counter extends DurableObject {}\n",
    )?;
    let plan = plan(temp.path())?;
    let unit = executable(&plan, ".");
    let runtime = references(unit, "cloudflare:workers");
    // One reference per importing file: the value and type-only imports of
    // src/index.ts share a specifier, and src/util.ts adds the second.
    assert_eq!(runtime.len(), 2, "{:?}", unit.dependency_references);
    assert!(runtime.iter().all(|reference| {
        reference.resolution == AnalysisDependencyResolution::External
            && reference.target_unit_id.is_none()
    }));
    assert_eq!(
        runtime
            .iter()
            .map(|reference| reference.evidence_path.as_deref())
            .collect::<Vec<_>>(),
        [Some("src/index.ts"), Some("src/util.ts")]
    );
    for specifier in [
        "cloudflare:worker",
        "workerd:workers",
        "cloudflare:workers/internal",
        "Cloudflare:workers",
    ] {
        let references = references(unit, specifier);
        assert_eq!(references.len(), 1, "{specifier}");
        assert_eq!(
            references[0].resolution,
            AnalysisDependencyResolution::Unknown,
            "{specifier}"
        );
    }
    assert!(unit.unknown_dependencies);
    Ok(())
}

#[test]
fn cloudflare_workers_path_alias_keeps_its_declaration_resolution() -> Result<()> {
    let temp = tempfile::tempdir()?;
    write(
        temp.path(),
        "package.json",
        r#"{"name":"worker","version":"1.0.0","private":true}"#,
    )?;
    write(
        temp.path(),
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"cloudflare:workers":["./types/cloudflare-workers.d.ts"]}}}"#,
    )?;
    write(
        temp.path(),
        "types/cloudflare-workers.d.ts",
        "export declare abstract class WorkerEntrypoint {}\n",
    )?;
    write(
        temp.path(),
        "src/index.ts",
        "import { WorkerEntrypoint } from \"cloudflare:workers\";\nexport default class Main extends WorkerEntrypoint {}\n",
    )?;
    let plan = plan(temp.path())?;
    let unit = executable(&plan, ".");
    let references = references(unit, "cloudflare:workers");
    assert_eq!(references.len(), 1, "{:?}", unit.dependency_references);
    assert_eq!(
        references[0].resolution,
        AnalysisDependencyResolution::Resolved
    );
    assert_eq!(
        references[0].target_unit_id.as_deref(),
        Some(unit.id.as_str())
    );
    assert_eq!(references[0].evidence_path.as_deref(), Some("src/index.ts"));
    assert!(!unit.unknown_dependencies);
    Ok(())
}

#[test]
fn cloudflare_workers_falls_back_to_the_runtime_only_when_an_alias_names_no_file() -> Result<()> {
    let temp = tempfile::tempdir()?;
    write(
        temp.path(),
        "package.json",
        r#"{"name":"worker","version":"1.0.0","private":true}"#,
    )?;
    write(
        temp.path(),
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"*":["./src/*"]}}}"#,
    )?;
    write(
        temp.path(),
        "src/index.ts",
        "import { WorkerEntrypoint } from \"cloudflare:workers\";\nimport { helper } from \"cloudflare:worker\";\n",
    )?;
    let plan = plan(temp.path())?;
    let unit = executable(&plan, ".");
    let resolution = |specifier: &str| {
        let references = references(unit, specifier);
        assert_eq!(references.len(), 1, "{specifier}: {references:?}");
        references[0].resolution
    };
    assert_eq!(
        resolution("cloudflare:workers"),
        AnalysisDependencyResolution::External
    );
    assert_eq!(
        resolution("cloudflare:worker"),
        AnalysisDependencyResolution::Unknown
    );
    // Two equally specific patterns are ambiguous, not a miss.
    write(
        temp.path(),
        "tsconfig.json",
        r#"{"compilerOptions":{"paths":{"cl*":["./a/*"],"cl*s":["./b/*"]}}}"#,
    )?;
    let plan = self::plan(temp.path())?;
    let unit = executable(&plan, ".");
    assert_eq!(
        references(unit, "cloudflare:workers")[0].resolution,
        AnalysisDependencyResolution::Unknown
    );
    Ok(())
}
