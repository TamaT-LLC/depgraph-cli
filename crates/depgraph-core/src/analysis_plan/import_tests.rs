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
fn packages_that_only_the_root_declares_are_external_with_every_lockfile() -> Result<()> {
    use AnalysisDependencyResolution::{External, Unknown};
    let lockfiles = [
        (
            "package-lock.json",
            r#"{"lockfileVersion":1,"dependencies":{"ms":{"version":"2.1.3"}}}"#,
        ),
        (
            "yarn.lock",
            "# yarn lockfile v1\n\n\nms@^2.1.0:\n  version \"2.1.3\"\n",
        ),
        (
            "bun.lock",
            r#"{"lockfileVersion":1,"packages":{"ms":["ms@2.1.3","",{},"sha512-x"],}}"#,
        ),
    ];
    for (name, lockfile) in lockfiles {
        let temp = tempfile::tempdir()?;
        write(
            temp.path(),
            "package.json",
            r#"{"name":"root","workspaces":["packages/*"],"devDependencies":{"ms":"^2.1.0"}}"#,
        )?;
        write(
            temp.path(),
            "packages/a/package.json",
            r#"{"name":"a","version":"1.0.0"}"#,
        )?;
        write(
            temp.path(),
            "packages/a/i.js",
            "import ms from 'ms';\nimport other from 'not-locked';",
        )?;
        write(temp.path(), name, lockfile)?;
        let plan = plan(temp.path())?;
        let app = executable(&plan, "packages/a");
        for (specifier, expected) in [("ms", External), ("not-locked", Unknown)] {
            let [reference] = references(app, specifier)[..] else {
                panic!("{name}: one reference to {specifier}");
            };
            assert_eq!(reference.resolution, expected, "{name}: {specifier}");
        }
    }
    Ok(())
}

#[test]
fn a_leftover_yarn_lockfile_changes_nothing_beside_a_pnpm_one() -> Result<()> {
    use AnalysisDependencyResolution::{External, Unknown};
    let leftover = "# yarn lockfile v1\n\n\nold@^1.0.0:\n  version \"1.0.0\"\n";
    let too_large = "#".repeat(MAX_MANIFEST_BYTES + 1);
    for (path, text) in [
        ("yarn.lock", leftover),
        ("packages/a/yarn.lock", leftover),
        ("yarn.lock", &too_large),
    ] {
        let temp = tempfile::tempdir()?;
        write(
            temp.path(),
            "package.json",
            r#"{"name":"root","workspaces":["packages/*"],"devDependencies":{"ms":"^2.1.0"}}"#,
        )?;
        write(temp.path(), "packages/a/package.json", r#"{"name":"a"}"#)?;
        write(
            temp.path(),
            "packages/a/i.js",
            "import ms from 'ms';\nimport old from 'old';",
        )?;
        write(
            temp.path(),
            "pnpm-lock.yaml",
            "packages:\n  ms@2.1.3:\n    resolution: {}\n",
        )?;
        write(temp.path(), path, text)?;
        let plan = plan(temp.path())?;
        let app = executable(&plan, "packages/a");
        for (specifier, expected) in [("ms", External), ("old", Unknown)] {
            let [reference] = references(app, specifier)[..] else {
                panic!("{path}: one reference to {specifier}");
            };
            assert_eq!(reference.resolution, expected, "{path}: {specifier}");
        }
    }
    Ok(())
}

#[test]
fn a_broken_lockfile_does_not_hide_the_one_above_it() -> Result<()> {
    for (name, lockfile) in [
        ("yarn.lock", "ms@^2.1.0:\n  version \"2.1.3\"\n"),
        (
            "bun.lock",
            r#"{"lockfileVersion":1,"packages":{"ms":["ms@2.1.3","",{},"sha512-x"]}}"#,
        ),
    ] {
        let temp = tempfile::tempdir()?;
        for (path, text) in [
            (
                "package.json",
                r#"{"name":"root","workspaces":["packages/*"]}"#,
            ),
            (name, lockfile),
            ("packages/a/package.json", r#"{"name":"a"}"#),
            ("packages/a/i.js", "import ms from 'ms';"),
            (&format!("packages/a/{name}"), "not a lockfile"),
        ] {
            write(temp.path(), path, text)?;
        }
        let plan = plan(temp.path())?;
        let [reference] = references(executable(&plan, "packages/a"), "ms")[..] else {
            panic!("{name}: one reference to ms");
        };
        assert_eq!(
            reference.resolution,
            AnalysisDependencyResolution::External,
            "{name}"
        );
    }
    Ok(())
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
fn astro_scripts_that_are_not_bundled_are_not_unknown_dependencies() -> Result<()> {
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
        "<p>it's</p>\n\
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
fn local_directory_protocols_depend_on_the_package_they_name() -> Result<()> {
    for protocol in ["file:", "link:", "portal:", "workspace:", ""] {
        let temp = tempfile::tempdir()?;
        let app = json!({"name": "app", "dependencies": {"ext": format!("{protocol}../../ext")}});
        write(
            temp.path(),
            "package.json",
            r#"{"name":"root","workspaces":["packages/*"]}"#,
        )?;
        write(temp.path(), "packages/app/package.json", &app.to_string())?;
        write(temp.path(), "packages/app/index.ts", "import \"ext\";\n")?;
        write(temp.path(), "ext/package.json", r#"{"name":"ext"}"#)?;
        write(temp.path(), "ext/index.ts", "export {};\n")?;
        let plan = plan(temp.path())?;
        let app = executable(&plan, "packages/app");
        let ext = executable(&plan, "ext");
        let found: Vec<_> = references(app, "ext")
            .into_iter()
            .map(|reference| (reference.kind, reference.target_unit_id.as_ref()))
            .collect();
        // The name index covers one workspace, so the import stays unknown.
        let expected = [
            (AnalysisDependencyKind::LocalPath, Some(&ext.id)),
            (AnalysisDependencyKind::SourceImport, None),
        ];
        assert_eq!(found.len(), expected.len(), "{protocol}: {found:?}");
        assert!(
            expected.iter().all(|item| found.contains(item)),
            "{protocol}: {found:?}"
        );
        assert!(app.unknown_dependencies, "{protocol}");
        // A change in the package has to reach the units that depend on it.
        assert!(app.dependency_ids.contains(&ext.id), "{protocol}");
    }
    Ok(())
}

#[test]
fn a_workspace_alias_depends_on_the_package_it_names() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let declared = [
        ("alias", "workspace:lib@*", Some("packages/lib")),
        ("scoped", "workspace:@x/util@^1.0.0", Some("packages/util")),
        ("lib", "workspace:packages/lib", Some("packages/lib")),
        ("tool", "workspace:./packages/tool", Some("packages/tool")),
        (
            "versioned",
            "workspace:lib@v2/versioned",
            Some("lib@v2/versioned"),
        ),
        ("root", "workspace:./", Some(".")),
        ("missing", "workspace:absent@*", None),
        ("unnamed", "workspace:nameless@*", None),
        (
            "unnamedpath",
            "workspace:../nameless",
            Some("packages/nameless"),
        ),
        (
            "escaped",
            "workspace:../lib%20v2",
            Some("packages/lib%20v2"),
        ),
        ("slashes", "workspace:.//own", Some("packages/app/own")),
        ("@x/util", "workspace:absent@*", None),
    ];
    let dependencies = BTreeMap::from(declared.map(|(name, specifier, _)| (name, specifier)));
    let app = json!({"name": "app", "dependencies": dependencies});
    let root = r#"{"name":"root","workspaces":["packages/**","lib@v2/*"]}"#;
    let versioned = r#"{"name":"versioned"}"#;
    write(temp.path(), "package.json", root)?;
    write(temp.path(), "index.ts", "export {};\n")?;
    write(temp.path(), "lib@v2/versioned/package.json", versioned)?;
    write(temp.path(), "lib@v2/versioned/index.ts", "export {};\n")?;
    for (directory, manifest) in [
        ("app", app.to_string()),
        ("lib", r#"{"name":"lib"}"#.to_owned()),
        ("util", r#"{"name":"@x/util"}"#.to_owned()),
        ("tool", r#"{"name":"tool"}"#.to_owned()),
        ("nameless", r#"{"private":true}"#.to_owned()),
        ("lib%20v2", r#"{"name":"escaped-v2"}"#.to_owned()),
        ("lib v2", r#"{"name":"spaced-v2"}"#.to_owned()),
        ("app/own", r#"{"name":"own"}"#.to_owned()),
    ] {
        write(
            temp.path(),
            &format!("packages/{directory}/package.json"),
            &manifest,
        )?;
        write(
            temp.path(),
            &format!("packages/{directory}/index.ts"),
            "export {};\n",
        )?;
    }
    let plan = plan(temp.path())?;
    let app = executable(&plan, "packages/app");
    for (name, specifier, expected) in declared {
        // Every member also refers to the root of its workspace as its context.
        let mut declarations = references(app, name);
        declarations.retain(|reference| reference.kind != AnalysisDependencyKind::Context);
        let [reference] = declarations[..] else {
            panic!("{specifier} has not exactly one reference");
        };
        let target = reference
            .target_unit_id
            .as_deref()
            .and_then(|id| plan.unit(id))
            .map(|unit| unit.unit_root.as_str());
        assert_eq!(target, expected, "{name}: {specifier}");
        let unknown = reference.resolution == AnalysisDependencyResolution::Unknown;
        assert_eq!(unknown, expected.is_none(), "{name}: {specifier}");
    }
    Ok(())
}

#[test]
fn other_paths_and_archives_are_external_dependencies() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let declared = [
        ("absolute", "/ext"),
        ("archive", "./ext.tgz"),
        ("home", "~/ext"),
        ("shorthand", "user/repo"),
    ];
    let manifest = json!({"name": "app", "dependencies": BTreeMap::from(declared)});
    write(temp.path(), "package.json", &manifest.to_string())?;
    write(temp.path(), "index.ts", "export {};\n")?;
    let plan = plan(temp.path())?;
    let app = executable(&plan, ".");
    for (name, specifier) in declared {
        let [reference] = references(app, name)[..] else {
            panic!("{specifier} has not exactly one reference");
        };
        assert_eq!(
            reference.resolution,
            AnalysisDependencyResolution::External,
            "{specifier}"
        );
    }
    Ok(())
}

#[test]
fn a_path_to_a_workspace_root_does_not_lead_to_its_members() -> Result<()> {
    for (specifier, source, expected) in [
        ("../", "ext/index.ts", Some("ext")),
        ("..", "ext/index.ts", Some("ext")),
        ("file:..", "ext/other/index.ts", None),
        ("workspace:..", "ext/other/index.ts", None),
    ] {
        let temp = tempfile::tempdir()?;
        let app = json!({"name": "app", "dependencies": {"shared": specifier}});
        let root = r#"{"name":"ext","workspaces":["*"]}"#;
        write(temp.path(), "ext/package.json", root)?;
        write(temp.path(), "ext/app/package.json", &app.to_string())?;
        write(temp.path(), "ext/app/index.ts", "export {};\n")?;
        write(
            temp.path(),
            "ext/other/package.json",
            r#"{"name":"shared"}"#,
        )?;
        write(temp.path(), source, "export {};\n")?;
        let plan = plan(temp.path())?;
        let [shared] = references(executable(&plan, "ext/app"), "shared")[..] else {
            panic!("{specifier} has not exactly one reference");
        };
        let target = shared
            .target_unit_id
            .as_deref()
            .and_then(|id| plan.unit(id))
            .map(|unit| unit.unit_root.as_str());
        assert_eq!(target, expected, "{specifier}");
    }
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
    // A key without a value reads the same with a comment or in quotes.
    let rewritten_keys = [
        ("importers:", "importers: # all"),
        ("  .:", "  .: # root"),
        ("  .:", "  packages/a: {} # none\n\n  .:"),
        ("  .:", "  'a # b':"),
        ("  .:", "  'it''s':"),
        ("  .:", r#"  "a\"b" : # quoted"#),
    ]
    .map(|(key, rewritten)| (combined.replacen(key, rewritten, 1), [Unknown, External]));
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
        (
            ENVIRONMENT.replace("  .:\n", "  .: # root\n"),
            [Unknown, Unknown],
        ),
        // A leading application document is kept, also in front of another one.
        (APPLICATION.to_owned(), [Unknown, External]),
        (
            APPLICATION.replace("dependencies:", "\"dependencies\":"),
            [Unknown, External],
        ),
        (
            APPLICATION.replace("dependencies:", "dependencies :"),
            [Unknown, External],
        ),
        (
            APPLICATION.replace("dependencies:", "\"dependencies\" :"),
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
                "  .: {dependencies: # locked\n      {direct: {version: 1.0.0}}}\n",
            ),
            [Unknown, External],
        ),
        (
            APPLICATION.replace(
                DEPENDENCIES,
                "  'a: # b': {dependencies: {direct: {version: 1.0.0}}}\n",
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
    ]
    .into_iter()
    .chain(rewritten_keys)
    {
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
fn wrangler_toml_at_the_root_is_a_configuration_of_every_web_unit() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    for (path, text) in [
        ("package.json", r#"{"name":"root","workspaces":["app"]}"#),
        ("app/package.json", r#"{"name":"app"}"#),
        ("app/worker.ts", "export default {};"),
        ("wrangler.toml", "main = 'app/worker.ts'"),
    ] {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("parent"))?;
        std::fs::write(path, text)?;
    }
    let plan = plan_analysis_units(root, &Config::default(), None)?;
    let app = plan
        .executable_units()
        .into_iter()
        .find(|unit| unit.unit_root == "app")
        .expect("app package");
    assert!(app.config_paths.contains(&"wrangler.toml".to_owned()));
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
fn every_cloudflare_runtime_module_is_external() -> Result<()> {
    let specifiers = [
        "cloudflare:durable-objects",
        "cloudflare:email",
        "cloudflare:node",
        "cloudflare:pipelines",
        "cloudflare:sockets",
        "cloudflare:test",
        "cloudflare:workers",
        "cloudflare:workflows",
    ];
    let temp = tempfile::tempdir()?;
    write(
        temp.path(),
        "package.json",
        r#"{"name":"worker","version":"1.0.0","private":true}"#,
    )?;
    let source: String = specifiers
        .iter()
        .map(|specifier| format!("import \"{specifier}\";\n"))
        .collect();
    write(temp.path(), "src/index.ts", &source)?;
    let plan = plan(temp.path())?;
    let unit = executable(&plan, ".");
    let resolutions = specifiers.map(|specifier| {
        let references = references(unit, specifier);
        assert_eq!(references.len(), 1, "{specifier}: {references:?}");
        references[0].resolution
    });
    assert_eq!(
        resolutions,
        [AnalysisDependencyResolution::External; 8],
        "{:?}",
        unit.dependency_references
    );
    assert!(!unit.unknown_dependencies);
    Ok(())
}

#[test]
fn modules_of_astro_and_bun_are_external_and_those_of_a_plugin_are_unknown() -> Result<()> {
    let temp = tempfile::tempdir()?;
    write(
        temp.path(),
        "package.json",
        r#"{"name":"site","version":"1.0.0"}"#,
    )?;
    write(
        temp.path(),
        "index.ts",
        "import \"astro:content\";\nimport \"bun:sqlite\";\nimport \"virtual:pages\";\nimport \"astro:missing\";\nimport \"virtual:config?base=https://example.com/\";\nimport \"https://example.com/x.js\";\nimport \"git+ssh://example.com/x\";\nimport \"blob:https://example.com/id\";\nimport \"Data:text/javascript,1\";\nimport \"npm:chalk\";\n",
    )?;
    let plan = plan(temp.path())?;
    let unit = executable(&plan, ".");
    let specifiers = [
        "astro:content",
        "bun:sqlite",
        "virtual:pages",
        "astro:missing",
        "virtual:config?base=https://example.com/",
        "https://example.com/x.js",
        "git+ssh://example.com/x",
        "blob:https://example.com/id",
        "Data:text/javascript,1",
        "npm:chalk",
    ];
    let resolutions = specifiers.map(|specifier| {
        let references = references(unit, specifier);
        assert_eq!(references.len(), 1, "{specifier}: {references:?}");
        references[0].resolution
    });
    use AnalysisDependencyResolution::{External, Unknown};
    assert_eq!(
        resolutions,
        [
            External, External, Unknown, Unknown, Unknown, External, External, External, External,
            External
        ]
    );
    Ok(())
}

#[test]
fn a_query_does_not_hide_the_declared_package() -> Result<()> {
    let temp = tempfile::tempdir()?;
    write(
        temp.path(),
        "package.json",
        r#"{"name":"site","version":"1.0.0","dependencies":{"lodash":"^4.0.0","@scope/ui":"^1.0.0"}}"#,
    )?;
    write(
        temp.path(),
        "index.ts",
        "import \"lodash?base=https://example.com/\";\nimport \"@scope/ui/a.css#b\";\nimport \"missing?base=https://example.com/\";\nimport \"#lodash\";\nimport \"lodash?a!./x\";\n",
    )?;
    let plan = plan(temp.path())?;
    let unit = executable(&plan, ".");
    let resolutions = [
        "lodash?base=https://example.com/",
        "@scope/ui/a.css#b",
        "missing?base=https://example.com/",
        "#lodash",
        "lodash?a!./x",
    ]
    .map(|specifier| {
        let references = references(unit, specifier);
        assert_eq!(references.len(), 1, "{specifier}: {references:?}");
        references[0].resolution
    });
    use AnalysisDependencyResolution::{External, Unknown};
    assert_eq!(resolutions, [External, External, Unknown, Unknown, Unknown]);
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
fn aliases_come_from_the_referenced_project_that_contains_the_source() -> Result<()> {
    let temp = tempfile::tempdir()?;
    write_web_workspace(
        temp.path(),
        &[
            (
                "apps/web/tsconfig.json",
                r#"{"files":[],"references":[{"path":"./configs/app.json"},{"path":"./tests"},{"path":"./missing.json"}]}"#,
            ),
            (
                "apps/web/configs/app.json",
                r#"{"extends":"./shared.json","include":["../src"]}"#,
            ),
            (
                "apps/web/configs/shared.json",
                r#"{"compilerOptions":{"paths":{"@/*":["../../../packages/one/*"]}}}"#,
            ),
            (
                "apps/web/tests/tsconfig.json",
                r#"{"compilerOptions":{"paths":{"@/*":["../../../packages/two/*"]}},"include":["../src/both.ts"]}"#,
            ),
            ("apps/web/src/main.ts", "import { value } from '@/value';"),
            ("apps/web/other.ts", ""),
        ],
    )?;
    let target_of = |plan: &AnalysisPlan, path: &str| {
        let references = &executable(plan, "apps/web").dependency_references;
        let reference = references
            .iter()
            .find(|reference| reference.evidence_path.as_deref() == Some(path))
            .expect("the import of the source");
        (reference.target_unit_id.clone(), reference.resolution)
    };
    let referenced = plan(temp.path())?;
    let one = executable(&referenced, "packages/one").id.clone();
    assert_eq!(
        target_of(&referenced, "apps/web/src/main.ts"),
        (Some(one), AnalysisDependencyResolution::Resolved)
    );
    let config_paths = &executable(&referenced, "apps/web").config_paths;
    for path in [
        "configs/app.json",
        "configs/shared.json",
        "tests/tsconfig.json",
    ] {
        assert!(config_paths.contains(&format!("apps/web/{path}")), "{path}");
    }

    // The projects disagree about this file, and none contains the other one.
    write_web_workspace(
        temp.path(),
        &[
            ("apps/web/src/both.ts", "import { value } from '@/value';"),
            ("apps/web/other.ts", "import { value } from '@/value';"),
        ],
    )?;
    let ambiguous = plan(temp.path())?;
    for path in ["apps/web/src/both.ts", "apps/web/other.ts"] {
        assert_eq!(
            target_of(&ambiguous, path),
            (None, AnalysisDependencyResolution::Unknown),
            "{path}"
        );
    }
    Ok(())
}

/// A workspace whose `apps/web` holds the given files, and where `@/value`
/// can name a file of `packages/one` or `packages/two`.
fn write_web_workspace(root: &Path, files: &[(&str, &str)]) -> Result<()> {
    for (path, content) in [
        (
            "package.json",
            r#"{"name":"workspace","workspaces":["apps/*","packages/*"]}"#,
        ),
        ("apps/web/package.json", r#"{"name":"web"}"#),
        ("packages/one/package.json", r#"{"name":"one"}"#),
        ("packages/one/value.ts", "export const value = 1;"),
        ("packages/two/package.json", r#"{"name":"two"}"#),
        ("packages/two/value.ts", "export const value = 2;"),
    ]
    .iter()
    .chain(files)
    {
        write(root, path, content)?;
    }
    Ok(())
}

fn plan_with_web_configs(files: &[(&str, &str)]) -> Result<AnalysisPlan> {
    let temp = tempfile::tempdir()?;
    write_web_workspace(temp.path(), files)?;
    plan(temp.path())
}

fn only_web_import(plan: &AnalysisPlan) -> (Option<String>, AnalysisDependencyResolution) {
    let references = &executable(plan, "apps/web").dependency_references;
    let imports = references
        .iter()
        .filter(|reference| reference.kind == AnalysisDependencyKind::SourceImport)
        .collect::<Vec<_>>();
    let [import] = imports.as_slice() else {
        panic!("expected one import: {imports:?}");
    };
    (import.target_unit_id.clone(), import.resolution)
}

#[test]
fn a_referenced_project_keeps_its_own_aliases_when_a_parent_is_a_package() -> Result<()> {
    let plan = plan_with_web_configs(&[
        (
            "apps/web/tsconfig.json",
            r#"{"files":[],"references":[{"path":"./tsconfig.app.json"}]}"#,
        ),
        (
            "apps/web/tsconfig.app.json",
            r#"{"extends":"@vue/tsconfig/tsconfig.dom.json","include":["src"],"compilerOptions":{"paths":{"@/*":["../../packages/one/*"]}}}"#,
        ),
        ("apps/web/src/main.ts", "import { value } from '@/value';"),
    ])?;
    let one = executable(&plan, "packages/one").id.clone();
    assert_eq!(
        only_web_import(&plan),
        (Some(one), AnalysisDependencyResolution::Resolved)
    );
    Ok(())
}

#[test]
fn a_containing_project_with_unknown_aliases_leaves_the_target_open() -> Result<()> {
    let plan = plan_with_web_configs(&[
        (
            "apps/web/tsconfig.json",
            r#"{"files":[],"references":[{"path":"./tsconfig.client.json"},{"path":"./tsconfig.server.json"}]}"#,
        ),
        (
            "apps/web/tsconfig.client.json",
            r#"{"include":["src"],"compilerOptions":{"paths":{"@/*":["../../packages/one/*"]}}}"#,
        ),
        (
            "apps/web/tsconfig.server.json",
            r#"{"extends":"@example/tsconfig/server.json","include":["src"]}"#,
        ),
        ("apps/web/src/main.ts", "import { value } from '@/value';"),
    ])?;
    assert_eq!(
        only_web_import(&plan),
        (None, AnalysisDependencyResolution::Unknown)
    );
    Ok(())
}

#[test]
fn a_project_without_the_alias_uses_the_package_name() -> Result<()> {
    for (target, expected) in [
        ("one", AnalysisDependencyResolution::Resolved),
        ("two", AnalysisDependencyResolution::Unknown),
    ] {
        let client = format!(
            r#"{{"include":["src"],"compilerOptions":{{"paths":{{"one":["../../packages/{target}/value.ts"]}}}}}}"#
        );
        let plan = plan_with_web_configs(&[
            (
                "apps/web/tsconfig.json",
                r#"{"files":[],"references":[{"path":"./tsconfig.client.json"},{"path":"./tsconfig.server.json"}]}"#,
            ),
            ("apps/web/tsconfig.client.json", &client),
            ("apps/web/tsconfig.server.json", r#"{"include":["src"]}"#),
            ("apps/web/src/main.ts", "import { value } from 'one';"),
        ])?;
        let one = executable(&plan, "packages/one").id.clone();
        let owner = (expected == AnalysisDependencyResolution::Resolved).then_some(one);
        assert_eq!(only_web_import(&plan), (owner, expected), "{target}");
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_symlinked_config_is_skipped_when_another_names_it() -> Result<()> {
    let temp = tempfile::tempdir()?;
    write_web_workspace(
        temp.path(),
        &[
            ("apps/web/src/main.ts", "import { value } from '@/value';"),
            (
                "apps/web/tsconfig.json",
                r#"{"extends":"./tsconfig.base.json","references":[{"path":"./tsconfig.app.json"}],"include":["src"],"compilerOptions":{"paths":{"@/*":["../../packages/one/*"]}}}"#,
            ),
            (
                "shared/app.json",
                r#"{"include":["src"],"compilerOptions":{"paths":{"@/*":["../../packages/two/*"]}}}"#,
            ),
        ],
    )?;
    for name in ["tsconfig.app.json", "tsconfig.base.json"] {
        std::os::unix::fs::symlink(
            "../../shared/app.json",
            temp.path().join("apps/web").join(name),
        )?;
    }
    let plan = plan(temp.path())?;
    let one = executable(&plan, "packages/one").id.clone();
    assert_eq!(
        only_web_import(&plan),
        (Some(one), AnalysisDependencyResolution::Resolved)
    );
    Ok(())
}

#[test]
fn a_malformed_referenced_config_contains_no_source() -> Result<()> {
    let plan = plan_with_web_configs(&[
        (
            "apps/web/tsconfig.json",
            r#"{"include":["src"],"references":[{"path":"./tsconfig.node.json"}],"compilerOptions":{"paths":{"@/*":["../../packages/one/*"]}}}"#,
        ),
        ("apps/web/tsconfig.node.json", "{"),
        ("apps/web/test/main.ts", "import { value } from '@/value';"),
    ])?;
    let one = executable(&plan, "packages/one").id.clone();
    assert_eq!(
        only_web_import(&plan),
        (Some(one), AnalysisDependencyResolution::Resolved)
    );
    let config_paths = &executable(&plan, "apps/web").config_paths;
    assert!(config_paths.contains(&"apps/web/tsconfig.node.json".to_owned()));
    Ok(())
}

#[test]
fn a_referenced_config_that_is_not_an_object_contains_no_source() -> Result<()> {
    for broken in ["[]", "null", "1"] {
        let plan = plan_with_web_configs(&[
            (
                "apps/web/tsconfig.json",
                r#"{"files":[],"references":[{"path":"./tsconfig.app.json"},{"path":"./tsconfig.broken.json"}]}"#,
            ),
            (
                "apps/web/tsconfig.app.json",
                r#"{"compilerOptions":{"paths":{"@/*":["../../packages/one/*"]}}}"#,
            ),
            ("apps/web/tsconfig.broken.json", broken),
            ("apps/web/src/main.ts", "import { value } from '@/value';"),
        ])?;
        let one = executable(&plan, "packages/one").id.clone();
        assert_eq!(
            only_web_import(&plan),
            (Some(one), AnalysisDependencyResolution::Resolved),
            "{broken}"
        );
    }
    Ok(())
}

#[test]
fn path_aliases_start_from_the_config_and_not_from_its_base_url() -> Result<()> {
    let plan = plan_with_web_configs(&[
        (
            "apps/web/tsconfig.json",
            r#"{"files":[],"references":[{"path":"./tsconfig.app.json"}]}"#,
        ),
        // From `baseUrl` the alias would name `packages/two`, which the worker does not read.
        (
            "apps/web/tsconfig.app.json",
            r#"{"compilerOptions":{"baseUrl":"../../packages/two/a/b","paths":{"@/*":["../../packages/one/*","../../*"]}}}"#,
        ),
        ("apps/web/src/main.ts", "import { value } from '@/value';"),
    ])?;
    let one = executable(&plan, "packages/one").id.clone();
    assert_eq!(
        only_web_import(&plan),
        (Some(one), AnalysisDependencyResolution::Resolved)
    );
    Ok(())
}

#[test]
fn a_relative_import_reaches_the_other_root_dirs_only_without_a_file_of_its_own() -> Result<()> {
    let config = r#"{"compilerOptions":{"rootDirs":["${configDir}/src","${configDir}/../../packages/one"]}}"#;
    let with_config = |options: &str, specifier: &str| {
        let source = format!("import {{ value }} from '{specifier}';");
        plan_with_web_configs(&[
            ("apps/web/tsconfig.json", options),
            ("base.json", config),
            ("apps/web/src/own.ts", "export const value = 1;"),
            ("apps/web/src/main.ts", &source),
        ])
    };
    let with_source = |specifier: &str| with_config(r#"{"extends":"../../base.json"}"#, specifier);
    let plan = with_source("./value")?;
    let one = executable(&plan, "packages/one").id.clone();
    assert_eq!(
        only_web_import(&plan),
        (Some(one.clone()), AnalysisDependencyResolution::Resolved)
    );
    let plan = with_source("./own")?;
    let web = executable(&plan, "apps/web").id.clone();
    assert_eq!(
        only_web_import(&plan),
        (Some(web.clone()), AnalysisDependencyResolution::Resolved)
    );
    // The plan does not see an image, and the path says where it would be.
    let plan = with_source("./logo.svg")?;
    assert_eq!(
        only_web_import(&plan),
        (Some(web.clone()), AnalysisDependencyResolution::Resolved)
    );
    for options in [
        r#"{"extends":"../../base.json","compilerOptions":{"rootDirs":null}}"#,
        r#"{"extends":["../../base.json","@example/unread"]}"#,
    ] {
        assert_eq!(
            only_web_import(&with_config(options, "./value")?),
            (Some(web.clone()), AnalysisDependencyResolution::Resolved),
            "{options}"
        );
    }
    let suffixes =
        r#"{"extends":"../../base.json","compilerOptions":{"moduleSuffixes":[".ios",""]}}"#;
    assert_eq!(
        only_web_import(&with_config(suffixes, "./value")?),
        (None, AnalysisDependencyResolution::Unknown)
    );
    assert_eq!(
        only_web_import(&with_config(suffixes, "./logo.svg")?),
        (Some(web), AnalysisDependencyResolution::Resolved)
    );
    let default = r#"{"extends":"../../base.json","compilerOptions":{"moduleSuffixes":[""]}}"#;
    for (options, specifier) in [
        (default, "./value"),
        (r#"{"extends":"../../base.json"}"#, "./value.ts?raw"),
    ] {
        assert_eq!(
            only_web_import(&with_config(options, specifier)?),
            (Some(one.clone()), AnalysisDependencyResolution::Resolved),
            "{options} {specifier}"
        );
    }
    Ok(())
}

#[test]
fn a_file_that_the_import_does_not_name_leaves_it_to_the_other_root_dirs() -> Result<()> {
    let target_of = |own_file: &str, specifier: &str| {
        let source = format!("import {{ value }} from '{specifier}';");
        let plan = plan_with_web_configs(&[
            (
                "apps/web/tsconfig.json",
                r#"{"compilerOptions":{"rootDirs":["./src","../../packages/one"]}}"#,
            ),
            (own_file, "export const value = 1;"),
            ("packages/one/value.mts", "export const value = 1;"),
            ("apps/web/src/main.ts", &source),
        ])?;
        let ids = ["apps/web", "packages/one"].map(|root| executable(&plan, root).id.clone());
        let (target, _) = only_web_import(&plan);
        anyhow::Ok(ids.iter().position(|id| Some(id) == target.as_ref()))
    };
    const OWN: Option<usize> = Some(0);
    const OTHER: Option<usize> = Some(1);
    const OPEN: Option<usize> = None;
    for (own_file, specifier, expected) in [
        ("apps/web/src/value.mts", "./value", OTHER),
        ("apps/web/src/value.mts", "./value.mjs", OWN),
        ("apps/web/src/value.tsx", "./value", OWN),
        ("apps/web/src/value.tsx", "./value.js", OWN),
        ("apps/web/src/value.tsx", "./value.ts", OTHER),
        ("apps/web/src/value.ts", "./value.mjs", OTHER),
        ("apps/web/src/value/index.ts", "./value", OWN),
        ("apps/web/src/value/index.mts", "./value", OTHER),
        // An import for types passes over JSON, and one for values does not.
        ("apps/web/src/value/index.json", "./value", OPEN),
        ("apps/web/src/value", "./value", OTHER),
        // The inventory of the plan leaves out `value.JS`, which the worker finds first.
        ("apps/web/src/value.JS", "./value.JS", OPEN),
        ("apps/web/src/unrelated.ts", "./value.JS", OPEN),
        ("apps/web/src/value.js", "./value.JS", OPEN),
        ("apps/web/src/value.ts", "./value.JS", OWN),
    ] {
        assert_eq!(
            target_of(own_file, specifier)?,
            expected,
            "{own_file} {specifier}"
        );
    }
    Ok(())
}

#[test]
fn a_declaration_in_another_root_dir_leaves_a_style_import_open() -> Result<()> {
    let resolution_with = |other: &str| {
        let plan = plan_with_web_configs(&[
            (
                "apps/web/tsconfig.json",
                r#"{"compilerOptions":{"rootDirs":["./src","../../packages/one"]}}"#,
            ),
            ("apps/web/src/style.css", ""),
            (other, ""),
            ("apps/web/src/main.ts", "import styles from './style.css';"),
        ])?;
        let web = executable(&plan, "apps/web").id.clone();
        let (target, resolution) = only_web_import(&plan);
        anyhow::Ok((target.map(|id| id == web), resolution))
    };
    assert_eq!(
        resolution_with("packages/one/style.css.d.ts")?,
        (None, AnalysisDependencyResolution::Unknown)
    );
    assert_eq!(
        resolution_with("packages/one/style.css")?,
        (Some(true), AnalysisDependencyResolution::Resolved)
    );
    Ok(())
}

#[test]
fn data_in_one_root_dir_does_not_settle_an_import_that_may_be_for_types() -> Result<()> {
    let target_with = |second: &str| {
        let plan = plan_with_web_configs(&[
            (
                "apps/web/tsconfig.json",
                r#"{"compilerOptions":{"rootDirs":["./src","../../packages/one","../../packages/two"]}}"#,
            ),
            ("packages/one/data/index.json", "{}"),
            (second, "export const value = 1;"),
            ("apps/web/src/main.ts", "import { value } from './data';"),
        ])?;
        let one = executable(&plan, "packages/one").id.clone();
        let (target, resolution) = only_web_import(&plan);
        anyhow::Ok((target.map(|id| id == one), resolution))
    };
    assert_eq!(
        target_with("packages/two/data.ts")?,
        (None, AnalysisDependencyResolution::Unknown)
    );
    assert_eq!(
        target_with("packages/two/other.ts")?,
        (Some(true), AnalysisDependencyResolution::Resolved)
    );
    Ok(())
}

#[test]
fn module_suffixes_leave_an_alias_open_only_between_units() -> Result<()> {
    let plan_for = |first: &str, second: &str| {
        let config = format!(
            r#"{{"compilerOptions":{{"moduleSuffixes":[".ios",""],"paths":{{"@/*":["{first}/*","{second}/*"]}}}}}}"#
        );
        plan_with_web_configs(&[
            ("apps/web/tsconfig.json", &config),
            ("apps/web/generated/value.ts", "export const value = 1;"),
            ("apps/web/src/main.ts", "import { value } from '@/value';"),
        ])
    };
    let plan = plan_for("./src", "./generated")?;
    let web = executable(&plan, "apps/web").id.clone();
    assert_eq!(
        only_web_import(&plan),
        (Some(web), AnalysisDependencyResolution::Resolved)
    );
    assert_eq!(
        only_web_import(&plan_for("./src", "../../packages/one")?),
        (None, AnalysisDependencyResolution::Unknown)
    );
    Ok(())
}

#[test]
fn a_resolve_call_follows_root_dirs_and_module_suffixes_to_another_unit() -> Result<()> {
    for (options, call) in [
        (
            r#"{"rootDirs":["./src","../../packages/one"]}"#,
            "require.resolve('./value')",
        ),
        (
            r#"{"moduleSuffixes":[".ios"]}"#,
            "import.meta.resolve('../../../packages/one/native')",
        ),
        // The file is there, so the options do not matter.
        (
            r#"{"rootDirs":["./src","../../packages/one"],"moduleSuffixes":[".ios",""]}"#,
            "new URL('../../../packages/one/engine.wasm', import.meta.url)",
        ),
    ] {
        let config = format!(r#"{{"compilerOptions":{options}}}"#);
        let plan = plan_with_web_configs(&[
            ("apps/web/tsconfig.json", &config),
            ("packages/one/native.ios.ts", "export const value = 1;"),
            ("packages/one/engine.wasm", ""),
            ("apps/web/src/main.ts", call),
        ])?;
        let one = executable(&plan, "packages/one").id.clone();
        assert_eq!(
            only_web_import(&plan),
            (Some(one), AnalysisDependencyResolution::Resolved),
            "{call}"
        );
    }
    Ok(())
}

#[test]
fn a_nearest_config_with_unknown_aliases_hides_the_outer_config() -> Result<()> {
    let plan = plan_with_web_configs(&[
        (
            "apps/web/tsconfig.json",
            r#"{"compilerOptions":{"paths":{"@/*":["../../packages/one/*"]}}}"#,
        ),
        (
            "apps/web/e2e/tsconfig.json",
            r#"{"extends":"@example/tsconfig/tsconfig.json"}"#,
        ),
        ("apps/web/e2e/main.ts", "import { value } from '@/value';"),
    ])?;
    assert_eq!(
        only_web_import(&plan),
        (None, AnalysisDependencyResolution::Unknown)
    );
    Ok(())
}

#[test]
fn a_parent_in_a_workspace_package_sets_aliases_and_file_lists_of_the_inheriting_config()
-> Result<()> {
    let shared = r#"{"include":["${configDir}/src"],"compilerOptions":{"paths":{"@/*":["${configDir}/../../packages/one/*"]}}}"#;
    for (manifest, file, parent) in [
        (r#"{"name":"config"}"#, "app.json", "config/app.json"),
        (
            r#"{"name":"config"}"#,
            "tsconfig.app.json",
            "config/tsconfig.app",
        ),
        (r#"{"name":"config"}"#, "tsconfig.json", "config"),
        (
            r#"{"name":"config","tsconfig":"./app.json"}"#,
            "app.json",
            "config",
        ),
        (
            r#"{"name":"config","exports":{"./app":"./configs/app.json"}}"#,
            "configs/app.json",
            "config/app",
        ),
        (
            r#"{"name":"config","exports":{"./decoy.json":"./configs/app.json"}}"#,
            "configs/app.json",
            "config/decoy.json",
        ),
        (
            r#"{"name":"config","exports":"./app.json"}"#,
            "app.json",
            "config",
        ),
        (r#"{"name":"config"}"#, "app.json", r"config\\app.json"),
    ] {
        let plan = plan_with_web_configs(&[
            (
                "apps/web/tsconfig.json",
                r#"{"files":[],"references":[{"path":"./tsconfig.app.json"}],"compilerOptions":{"paths":{"@/*":["../../packages/two/*"]}}}"#,
            ),
            (
                "apps/web/tsconfig.app.json",
                &format!(r#"{{"extends":"{parent}"}}"#),
            ),
            ("packages/config/package.json", manifest),
            ("packages/config/decoy.json", "{}"),
            (&format!("packages/config/{file}"), shared),
            ("apps/web/src/main.ts", "import { value } from '@/value';"),
        ])?;
        let one = executable(&plan, "packages/one").id.clone();
        assert_eq!(
            only_web_import(&plan),
            (Some(one), AnalysisDependencyResolution::Resolved),
            "{parent}"
        );
        for path in ["package.json", file] {
            let read = format!("packages/config/{path}");
            assert!(
                executable(&plan, "apps/web").config_paths.contains(&read),
                "{parent}: {read}"
            );
        }
    }
    Ok(())
}

#[test]
fn an_export_outside_the_package_names_no_parent() -> Result<()> {
    for target in [
        "../one/app.json",
        "./configs/../app.json",
        "./%2E%2e/one/app.json",
        "./node_modules/app.json",
        "app.json",
        r".\\app.json",
    ] {
        let manifest = format!(r#"{{"name":"config","exports":{{"./app":"{target}"}}}}"#);
        let shared =
            r#"{"compilerOptions":{"paths":{"@/*":["${configDir}/../../packages/one/*"]}}}"#;
        let plan = plan_with_web_configs(&[
            ("apps/web/tsconfig.json", r#"{"extends":"config/app"}"#),
            ("packages/config/package.json", &manifest),
            ("packages/config/app.json", shared),
            ("packages/config/node_modules/app.json", shared),
            ("packages/one/app.json", shared),
            ("apps/web/src/main.ts", "import { value } from '@/value';"),
        ])?;
        assert_eq!(
            only_web_import(&plan),
            (None, AnalysisDependencyResolution::Unknown),
            "{target}"
        );
    }
    Ok(())
}

#[test]
fn a_workspace_member_does_not_extend_the_root_by_its_name() -> Result<()> {
    let base = r#"{"compilerOptions":{"paths":{"@/*":["${configDir}/../../packages/one/*"]}}}"#;
    let files = [
        ("main.ts", "export {};"),
        ("base.json", base),
        ("apps/web/src/main.ts", "import { value } from '@/value';"),
    ];
    let by_name = (
        "apps/web/tsconfig.json",
        r#"{"extends":"workspace/base.json"}"#,
    );
    let plan = plan_with_web_configs(&[files.as_slice(), &[by_name]].concat())?;
    assert_eq!(
        only_web_import(&plan),
        (None, AnalysisDependencyResolution::Unknown)
    );

    // The root does not hide a member that has the same name.
    let member = [
        by_name,
        ("packages/base/package.json", r#"{"name":"workspace"}"#),
        ("packages/base/base.json", base),
        ("packages/base/index.ts", "export {};"),
    ];
    let plan = plan_with_web_configs(&[files.as_slice(), &member].concat())?;
    let one = executable(&plan, "packages/one").id.clone();
    assert_eq!(
        only_web_import(&plan),
        (Some(one), AnalysisDependencyResolution::Resolved)
    );
    Ok(())
}

#[test]
fn alias_targets_can_use_backslashes() -> Result<()> {
    for target in [
        r"${configDir}\\..\\..\\packages\\one\\*",
        r"..\\..\\packages\\one\\*",
    ] {
        let config = format!(r#"{{"compilerOptions":{{"paths":{{"@/*":["{target}"]}}}}}}"#);
        let plan = plan_with_web_configs(&[
            ("apps/web/tsconfig.json", &config),
            ("apps/web/src/main.ts", "import { value } from '@/value';"),
        ])?;
        let one = executable(&plan, "packages/one").id.clone();
        assert_eq!(
            only_web_import(&plan),
            (Some(one), AnalysisDependencyResolution::Resolved),
            "{target}"
        );
    }
    Ok(())
}

#[test]
fn a_workspace_root_without_sources_can_extend_a_workspace_package() -> Result<()> {
    let plan = plan_with_web_configs(&[
        ("tsconfig.json", r#"{"extends":"config/base.json"}"#),
        (
            "apps/web/tsconfig.json",
            r#"{"extends":"../../tsconfig.json"}"#,
        ),
        ("packages/config/package.json", r#"{"name":"config"}"#),
        (
            "packages/config/base.json",
            r#"{"compilerOptions":{"paths":{"@/*":["../one/*"]}}}"#,
        ),
        ("apps/web/src/main.ts", "import { value } from '@/value';"),
    ])?;
    let one = executable(&plan, "packages/one").id.clone();
    assert_eq!(
        only_web_import(&plan),
        (Some(one), AnalysisDependencyResolution::Resolved)
    );
    Ok(())
}

#[test]
fn file_lists_are_inherited_only_from_parents_that_the_worker_reads() -> Result<()> {
    for (parent, target) in [
        ("./base/tsconfig.json", "two"),
        (r"./base\\tsconfig.json", "two"),
        ("./base", "one"),
    ] {
        let app = format!(
            r#"{{"extends":"{parent}","compilerOptions":{{"paths":{{"@/*":["../../packages/one/*"]}}}}}}"#
        );
        let plan = plan_with_web_configs(&[
            (
                "apps/web/tsconfig.json",
                r#"{"files":[],"references":[{"path":"./tsconfig.app.json"}],"compilerOptions":{"paths":{"@/*":["../../packages/two/*"]}}}"#,
            ),
            ("apps/web/tsconfig.app.json", &app),
            ("apps/web/base/tsconfig.json", r#"{"include":["../src"]}"#),
            ("apps/web/tools.ts", "import { value } from '@/value';"),
        ])?;
        let expected = executable(&plan, &format!("packages/{target}")).id.clone();
        assert_eq!(
            only_web_import(&plan),
            (Some(expected), AnalysisDependencyResolution::Resolved),
            "{parent}"
        );
    }
    Ok(())
}

#[test]
fn referenced_configs_can_be_empty_or_start_with_a_byte_order_mark() -> Result<()> {
    const ROOT: &str = r#"{"files":[],"references":[{"path":"./tsconfig.app.json"}],"compilerOptions":{"paths":{"@/*":["../../packages/one/*"]}}}"#;
    let with_mark = "\u{feff}{\"include\":[\"src\"],\"compilerOptions\":{\"paths\":{\"@/*\":[\"../../packages/two/*\"]}}}";
    for (app, target) in [(with_mark, Some("packages/two")), ("// empty\n", None)] {
        let plan = plan_with_web_configs(&[
            ("apps/web/tsconfig.json", ROOT),
            ("apps/web/tsconfig.app.json", app),
            ("apps/web/src/main.ts", "import { value } from '@/value';"),
        ])?;
        let expected = match target {
            Some(unit) => (
                Some(executable(&plan, unit).id.clone()),
                AnalysisDependencyResolution::Resolved,
            ),
            None => (None, AnalysisDependencyResolution::Unknown),
        };
        assert_eq!(only_web_import(&plan), expected, "{app}");
    }
    Ok(())
}

#[test]
fn an_alias_that_only_one_containing_project_has_leaves_the_target_open() -> Result<()> {
    let plan = plan_with_web_configs(&[
        (
            "apps/web/tsconfig.json",
            r#"{"files":[],"references":[{"path":"./tsconfig.client.json"},{"path":"./tsconfig.server.json"}]}"#,
        ),
        (
            "apps/web/tsconfig.client.json",
            r#"{"include":["src"],"compilerOptions":{"paths":{"@/*":["../../packages/one/*"]}}}"#,
        ),
        ("apps/web/tsconfig.server.json", r#"{"include":["src"]}"#),
        ("apps/web/src/main.ts", "import { value } from '@/value';"),
    ])?;
    assert_eq!(
        only_web_import(&plan),
        (None, AnalysisDependencyResolution::Unknown)
    );
    Ok(())
}

#[test]
fn only_a_parent_after_the_one_with_the_aliases_can_replace_them() -> Result<()> {
    for (parents, is_known) in [
        (r#"["@example/base.json","./paths.json"]"#, true),
        (r#"["./paths.json","@example/base.json"]"#, false),
    ] {
        let config = format!(r#"{{"extends":{parents}}}"#);
        let plan = plan_with_web_configs(&[
            ("apps/web/tsconfig.json", config.as_str()),
            (
                "apps/web/paths.json",
                r#"{"compilerOptions":{"paths":{"@/*":["../../packages/one/*"]}}}"#,
            ),
            ("apps/web/src/main.ts", "import { value } from '@/value';"),
        ])?;
        let expected = if is_known {
            (
                Some(executable(&plan, "packages/one").id.clone()),
                AnalysisDependencyResolution::Resolved,
            )
        } else {
            (None, AnalysisDependencyResolution::Unknown)
        };
        assert_eq!(only_web_import(&plan), expected, "{parents}");
    }
    Ok(())
}

#[test]
fn a_glob_depends_on_every_package_that_can_hold_its_files() -> Result<()> {
    let temp = tempfile::tempdir()?;
    write(
        temp.path(),
        "package.json",
        r#"{"name":"root","private":true,"workspaces":["packages/*"]}"#,
    )?;
    for package in ["app", "a", "b"] {
        write(
            temp.path(),
            &format!("packages/{package}/package.json"),
            &format!(r#"{{"name":"{package}","version":"1.0.0"}}"#),
        )?;
        write(
            temp.path(),
            &format!("packages/{package}/index.ts"),
            "export {};\n",
        )?;
    }
    write(
        temp.path(),
        "packages/app/main.ts",
        r#"
        import.meta.glob("../*/index.ts");
        const pages = { ...import.meta.glob("../a/pages/*.ts") };
        import.meta.glob("./pages/*/../../../b/*.ts");
        import.meta.glob("/pages/*.ts");
        "#,
    )?;
    // This manifest makes a unit of its own, but the project root stays above it.
    write(
        temp.path(),
        "packages/app/esm/package.json",
        r#"{"type":"module"}"#,
    )?;
    write(
        temp.path(),
        "packages/app/esm/main.ts",
        r#"import.meta.glob("/pages/*.ts");"#,
    )?;
    let plan = plan(temp.path())?;
    let app = executable(&plan, "packages/app");
    let targets = |unit, specifier: &str| -> Vec<&str> {
        let mut roots: Vec<_> = references(unit, specifier)
            .into_iter()
            .map(|reference| {
                let target = reference.target_unit_id.as_deref().unwrap();
                plan.unit(target).unwrap().unit_root.as_str()
            })
            .collect();
        roots.sort_unstable();
        roots
    };
    let every = targets(app, "../*");
    assert!(
        ["packages/a", "packages/app", "packages/b"]
            .iter()
            .all(|root| every.contains(root)),
        "{every:?}"
    );
    assert_eq!(targets(app, "../a/pages/*"), ["packages/a"]);
    assert_eq!(targets(app, "../b/*"), ["packages/b"]);
    assert_eq!(targets(app, "/pages/*"), ["packages/app"]);
    let esm = executable(&plan, "packages/app/esm");
    assert_eq!(
        targets(esm, "/pages/*"),
        ["packages/app", "packages/app/esm"]
    );
    assert!(!app.unknown_dependencies);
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
        import.meta.resolve("lib?query");
        import.meta.resolve("../../my%20lib/src/worker.js");
        require.resolve("lib/required",);
        [...require.resolve("lib/spread").split("/")];
        loader.require.resolve("lib/member");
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
        export const View = () => <p>Don't `wait` ` {require.resolve('lib/after-text')}</p>;
        export const Wide = () => <a class="
            wide" href={require.resolve("lib/after-attribute")} />;
        "#,
    )?;
    write(
        temp.path(),
        "web/packages/app/src/lazy.tsx",
        r#"
        export const Text = () => <p>Don't wait</p>;
        export const lazy = <a class="
            wide" onClick={() => import("lib/after-line")} />;
        export const End = () => <p>That's it</p>;
        "#,
    )?;
    write(
        temp.path(),
        "web/packages/app/src/view.js",
        r#"export const View = () => <p>Don't `wait` ` {require.resolve("lib/after-js-text")}</p>;
        export const own = <a title="it's">` {my_require.resolve("lib/other-function")}</a>;"#,
    )?;
    write(
        temp.path(),
        "web/packages/app/src/page.astro",
        r#"<p>Don't `wait` ` {require.resolve("lib/astro-template")}</p>"#,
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
            ("lib", Some(&lib.id)),
            ("lib/after-attribute", Some(&lib.id)),
            ("lib/after-js-text", Some(&lib.id)),
            ("lib/after-line", Some(&lib.id)),
            ("lib/after-text", Some(&lib.id)),
            ("lib/assets/", Some(&lib.id)),
            ("lib/astro-template", Some(&lib.id)),
            ("lib/required", Some(&lib.id)),
            ("lib/resolved", Some(&lib.id)),
            ("lib/spread", Some(&lib.id)),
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
        // The plan changes when the file appears.
        (r##"require.resolve("../fixtures/missing");"##, false),
        (r##"require.resolve("../fixtures");"##, true),
        (r##"require.resolve("/opt/tool/index.js");"##, false),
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
fn the_plan_changes_when_a_file_that_a_resolve_call_names_appears() -> Result<()> {
    for (specifier, before, added) in [
        (
            "../fixtures/plugin.js",
            "fixtures/plugin.js",
            "fixtures/plugin.ts",
        ),
        ("./a#b.js", "web/a.js", "web/a#b.js"),
        ("./logo.png", "web/other.png", "web/logo.png"),
        (
            "../fixtures/logo.png",
            "fixtures/other.png",
            "fixtures/logo.png",
        ),
        ("./tools?x", "web/other.txt", "web/tools/index.txt"),
        // Only a URL takes `tools.mjs` before the directory.
        ("./tools", "web/tools.mjs", "web/tools/index.ts"),
    ] {
        let temp = tempfile::tempdir()?;
        write(
            temp.path(),
            "web/package.json",
            r#"{"name":"web","version":"1.0.0"}"#,
        )?;
        let call = format!(r#"require.resolve("{specifier}");"#);
        write(temp.path(), "web/main.ts", &call)?;
        write(temp.path(), before, "")?;
        let references = || -> Result<_> {
            let plan = plan(temp.path())?;
            Ok(executable(&plan, "web").dependency_references.clone())
        };
        let first = references()?;
        write(temp.path(), added, "")?;
        assert_ne!(references()?, first, "{specifier}");
    }
    Ok(())
}

#[test]
fn module_suffixes_leave_a_resolve_call_open_until_its_exact_file_exists() -> Result<()> {
    let temp = tempfile::tempdir()?;
    for (path, text) in [
        ("web/package.json", r#"{"name":"web","version":"1.0.0"}"#),
        (
            "web/tsconfig.json",
            r#"{"compilerOptions":{"moduleSuffixes":[".ios",""]}}"#,
        ),
        (
            "web/main.ts",
            r#"require.resolve("../fixtures/button"); require.resolve("../fixtures/exact.js");"#,
        ),
        ("fixtures/button.ts", ""),
        ("fixtures/exact.js", ""),
    ] {
        write(temp.path(), path, text)?;
    }
    let plan = plan(temp.path())?;
    let unknown: Vec<_> = executable(&plan, "web")
        .dependency_references
        .iter()
        .filter(|reference| reference.resolution == AnalysisDependencyResolution::Unknown)
        .map(|reference| reference.specifier.as_str())
        .collect();
    assert_eq!(unknown, ["../fixtures/button"]);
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
