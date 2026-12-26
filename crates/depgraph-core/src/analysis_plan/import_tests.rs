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

#[test]
fn web_references_that_load_nothing_are_dependencies_of_the_unit() -> Result<()> {
    let temp = tempfile::tempdir()?;
    write(
        temp.path(),
        "web/package.json",
        r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
    )?;
    for name in ["app", "lib", "my lib"] {
        write(
            temp.path(),
            &format!("web/packages/{name}/package.json"),
            &format!(
                r#"{{"name":"{}","version":"1.0.0"}}"#,
                name.replace(' ', "-")
            ),
        )?;
    }
    for source in [
        "lib/src/worker.ts",
        "my lib/src/worker.ts",
        "app/src/beside.ts",
    ] {
        write(
            temp.path(),
            &format!("web/packages/{source}"),
            "export const v = 1;\n",
        )?;
    }
    write(
        temp.path(),
        "web/packages/app/src/main.ts",
        r#"
        new Worker(new URL("../../lib/src/worker.ts?worker", import.meta.url), { type: "module" });
        new URL("beside.js", import.meta.url,);
        new URL("../../my%20lib/package.json", import.meta.url);
        import.meta.resolve("lib/resolved");
        import.meta.resolve("lib/assets/");
        import.meta.resolve("../../my%20lib/src/worker.js");
        require.resolve("lib/required",);
        new URL("../../lib/package.json", location.href);
        new URL("../package.json", import.meta.url.replace("dist", "src"));
        new URL("../../lib/", import.meta.url);
        new URL("https://example.test/a.ts", import.meta.url);
        new URL("/public.png", import.meta.url);
        new URL("?raw", import.meta.url);
        import.meta.resolve("data:text/javascript,1");
        import.meta.resolve("../../../../");
        require.resolve("lib/elsewhere", { paths: [name] });
        "#,
    )?;
    write(
        temp.path(),
        "web/packages/app/src/view.tsx",
        r#"
        export const View = () => <p>Don't wait {require.resolve("lib/after-text")}</p>;
        export const Wide = () => <a class="
            wide" href={require.resolve("lib/after-attribute")} />;
        "#,
    )?;
    let plan = plan(temp.path())?;
    let app = executable(&plan, "web/packages/app");
    let lib = executable(&plan, "web/packages/lib");
    let my_lib = executable(&plan, "web/packages/my lib");
    assert!(!app.unknown_dependencies, "{:?}", app.dependency_references);
    let imports: BTreeMap<_, _> = app
        .dependency_references
        .iter()
        .filter(|reference| reference.kind == AnalysisDependencyKind::SourceImport)
        .map(|reference| {
            (
                reference.specifier.as_str(),
                reference.target_unit_id.as_ref(),
            )
        })
        .collect();
    assert_eq!(
        imports,
        BTreeMap::from([
            ("../../lib/src/worker.ts", Some(&lib.id)),
            ("../../my lib/package.json", Some(&my_lib.id)),
            ("../../my lib/src/worker.ts", Some(&my_lib.id)),
            ("./beside.ts", Some(&app.id)),
            ("lib/after-attribute", Some(&lib.id)),
            ("lib/after-text", Some(&lib.id)),
            ("lib/assets/", Some(&lib.id)),
            ("lib/required", Some(&lib.id)),
            ("lib/resolved", Some(&lib.id)),
        ])
    );
    Ok(())
}

#[test]
fn the_plan_changes_when_a_file_that_a_url_names_appears_or_goes_away() -> Result<()> {
    let temp = tempfile::tempdir()?;
    write(
        temp.path(),
        "web/package.json",
        r#"{"name":"web","version":"1.0.0"}"#,
    )?;
    write(
        temp.path(),
        "web/main.ts",
        r#"
        new URL("../fixtures/a%23b.png?raw", import.meta.url);
        new URL("../fixtures/built.js", import.meta.url);
        new URL("../fixtures/image.worker", import.meta.url);
        new URL("./native.rs", import.meta.url);
        new URL("../fixtures/missing.png", import.meta.url);
        new URL("../dist", import.meta.url);
        new URL("../../outside.png", import.meta.url);
        "#,
    )?;
    let references = || -> Result<_> {
        let plan = plan(temp.path())?;
        let web = executable(&plan, "web");
        assert!(!web.unknown_dependencies, "{:?}", web.dependency_references);
        let references = web.dependency_references.iter();
        Ok(references
            .map(|reference| (reference.specifier.clone(), reference.resolution))
            .collect::<Vec<_>>())
    };
    // A directory is no target, and neither is anything that is not there.
    fs::create_dir(temp.path().join("dist"))?;
    assert_eq!(references()?, []);
    for (file, specifier, resolution) in [
        (
            "fixtures/a#b.png",
            "../fixtures/a#b.png",
            AnalysisDependencyResolution::External,
        ),
        (
            "fixtures/built.ts",
            "../fixtures/built.ts",
            AnalysisDependencyResolution::External,
        ),
        (
            "fixtures/image.worker.ts",
            "../fixtures/image.worker.ts",
            AnalysisDependencyResolution::External,
        ),
        (
            "web/native.rs",
            "./native.rs",
            AnalysisDependencyResolution::Resolved,
        ),
    ] {
        write(temp.path(), file, "")?;
        assert_eq!(references()?, [(specifier.to_owned(), resolution)]);
        fs::remove_file(temp.path().join(file))?;
    }
    // The worker takes `built.ts` when Git ignores `built.js`.
    write(temp.path(), "fixtures/built.js", "")?;
    let only_output = references()?;
    write(temp.path(), "fixtures/built.ts", "")?;
    assert_ne!(references()?, only_output);
    Ok(())
}

#[test]
fn only_a_resolve_call_that_cannot_be_located_leaves_the_plan_unsure() -> Result<()> {
    for (call, is_unknown) in [
        (r##"require("not-declared");"##, true),
        (r##"require.resolve("not-declared");"##, false),
        (r##"import.meta.resolve("not-declared/sub");"##, false),
        // The file `web/#not-declared` is not what this names.
        (r##"import.meta.resolve("#not-declared");"##, true),
        (r##"require("../fixtures/plugin.js");"##, true),
        (r##"require.resolve("../fixtures/plugin.js");"##, false),
        (r##"require.resolve("../fixtures/plugin");"##, false),
        (
            r##"import.meta.resolve("../fixtures/plugin.js?x");"##,
            false,
        ),
        (r##"require.resolve("../fixtures/missing");"##, true),
        (r##"require.resolve("../fixtures");"##, true),
    ] {
        let temp = tempfile::tempdir()?;
        write(
            temp.path(),
            "web/package.json",
            r#"{"name":"web","version":"1.0.0"}"#,
        )?;
        write(temp.path(), "fixtures/plugin.js", "")?;
        write(temp.path(), "web/#not-declared", "")?;
        write(temp.path(), "web/main.ts", call)?;
        write(
            temp.path(),
            "web/page.html",
            r##"<script>import.meta.resolve("#not-read")</script>"##,
        )?;
        let plan = plan(temp.path())?;
        let web = executable(&plan, "web");
        assert_eq!(web.unknown_dependencies, is_unknown, "{call}");
    }
    Ok(())
}

#[test]
fn the_plan_changes_when_a_file_takes_the_place_of_a_resolved_one() -> Result<()> {
    let temp = tempfile::tempdir()?;
    write(
        temp.path(),
        "web/package.json",
        r#"{"name":"web","version":"1.0.0"}"#,
    )?;
    write(
        temp.path(),
        "web/main.ts",
        r#"require.resolve("../fixtures/plugin.js");"#,
    )?;
    write(temp.path(), "fixtures/plugin.js", "")?;
    let references = || -> Result<_> {
        let plan = plan(temp.path())?;
        Ok(executable(&plan, "web").dependency_references.clone())
    };
    let before = references()?;
    write(temp.path(), "fixtures/plugin.ts", "")?;
    assert_ne!(references()?, before);
    Ok(())
}

#[test]
fn a_resolve_call_does_not_make_an_import_of_the_same_package_known() -> Result<()> {
    let temp = tempfile::tempdir()?;
    write(
        temp.path(),
        "web/package.json",
        r#"{"name":"web","version":"1.0.0"}"#,
    )?;
    write(
        temp.path(),
        "web/a.ts",
        r#"require.resolve("not-declared");"#,
    )?;
    write(temp.path(), "web/b.ts", r#"import "not-declared";"#)?;
    assert!(executable(&plan(temp.path())?, "web").unknown_dependencies);
    Ok(())
}

#[test]
fn a_long_list_of_module_urls_does_not_stop_the_plan() -> Result<()> {
    let temp = tempfile::tempdir()?;
    write(
        temp.path(),
        "web/package.json",
        r#"{"name":"web","version":"1.0.0"}"#,
    )?;
    write(temp.path(), "web/icon.svg.ts", "")?;
    let urls: String = (0..=MAX_IMPORTS_PER_FILE)
        .map(|index| format!("new URL('./{index}.svg', import.meta.url);\n"))
        .chain(["new URL('./icon.svg', import.meta.url);".to_owned()])
        .collect();
    write(temp.path(), "web/main.ts", &urls)?;
    let plan = plan(temp.path())?;
    let references = &executable(&plan, "web").dependency_references;
    assert_eq!(references.len(), 1);
    assert_eq!(references[0].specifier, "./icon.svg.ts");
    Ok(())
}
