package worker

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/tools/go/packages"
)

// goLoaderReport is the loader evidence carried by a typed inventory that the
// package-scope hybrid loader produced. Core consumes it as profile properties
// to prove that the loaded input actually shrank.
type goLoaderReport struct {
	Mode                 goLoaderMode
	ProgramScope         goSSAProgramScope
	Metrics              goLoaderMetrics
	ReferenceFingerprint goReferenceFingerprint
	References           []goLoaderReference
}

func loadGoPackagesInventoryPackageScope(root string, modules []Module, targets []goLoaderTargetSpec, bodyPaths map[string]bool, work WorkFile, tags []string, buildCacheDir string, progress AnalysisProgressFunc) goPackagesInventory {
	return loadGoPackagesInventoryPackageScopeWith(root, modules, targets, bodyPaths, work, tags, buildCacheDir, nil, progress)
}

func configuredGoLoaderTimeout() time.Duration {
	// Core still enforces the total worker deadline. A serial export build
	// must be allowed to use that budget instead of silently falling back
	// to syntax at the historical 30-second go/packages deadline.
	value := os.Getenv("DEPGRAPH_GO_LOAD_TIMEOUT_SECONDS")
	seconds, err := strconv.ParseUint(value, 10, 64)
	if err != nil || seconds == 0 || seconds > uint64((1<<63-1)/time.Second) {
		return goPackagesLoadTimeout
	}
	return time.Duration(seconds) * time.Second
}

// loadGoPackagesInventoryPackageScopeWith runs the hybrid loader for the
// target packages of exactly one discovered module and adapts the outcome to
// the goPackagesInventory contract consumed by the scanner. The dependency
// snapshot is computed from the module-wide metadata listing so every chunk of
// the module derives the same base profile identity. A non-nil bodyPaths set
// stages the bodies: only the listed target files keep function bodies.
func loadGoPackagesInventoryPackageScopeWith(root string, modules []Module, targets []goLoaderTargetSpec, bodyPaths map[string]bool, work WorkFile, tags []string, buildCacheDir string, files *repositoryInventory, progress AnalysisProgressFunc) (inventory goPackagesInventory) {
	inventory = goPackagesInventory{Status: "fallback", Fallback: true}
	dependencySnapshot := newGoDependencySnapshotBuilder(root, modules, work)
	defer func() {
		inventory.DependencySnapshot = dependencySnapshot.finalize(inventory.Status)
	}()

	var module *Module
	for _, target := range targets {
		candidate := moduleForPath(modules, filepath.Join(root, filepath.FromSlash(target.Dir)))
		if candidate == nil || candidate.ManifestPath == "" {
			inventory.Diagnostics = append(inventory.Diagnostics, goPackagesDiagnostic(root, "go_loader_scope_invalid", "warning",
				fmt.Sprintf("target directory %q does not belong to a discovered Go module; the static parser inventory was retained", target.Dir)))
			return inventory
		}
		if module == nil {
			module = candidate
		} else if module.Dir != candidate.Dir {
			inventory.Diagnostics = append(inventory.Diagnostics, goPackagesDiagnostic(root, "go_loader_scope_invalid", "warning",
				fmt.Sprintf("target directory %q belongs to a different module than %q; the static parser inventory was retained", target.Dir, module.RelativeDir)))
			return inventory
		}
	}
	if module == nil {
		inventory.Diagnostics = append(inventory.Diagnostics, goPackagesDiagnostic(root, "go_loader_scope_invalid", "warning",
			"the loader scope selects no target packages; the static parser inventory was retained"))
		return inventory
	}

	knownModuleDirs := make(map[string]bool, len(modules))
	moduleByCanonDir := make(map[string]Module, len(modules))
	for _, candidate := range modules {
		dir := canonicalPathForConfinement(candidate.Dir)
		knownModuleDirs[dir] = true
		moduleByCanonDir[dir] = candidate
	}
	targetCanonDir := canonicalPathForConfinement(module.Dir)

	workPath := ""
	workSafe := false
	workReason := ""
	sourceWorkPath := ""
	inWorkspace := false
	if work.Path != "" {
		workPath, workSafe, workReason = confinedWorkFile(root, work)
		sourceWorkPath = workPath
		if !workSafe {
			sourceWorkPath = lexicalWorkspacePath(root, work.Path)
		}
		inWorkspace = sourceWorkPath != "" && moduleIsWorkspaceMember(root, *module, work, sourceWorkPath)
	}

	// Scope preflight to the target module plus its reachable local-replacement
	// closure (and workspace members/replacements when the target is in go.work).
	preflights := map[string]goModulePreflight{}
	localTargetsByDir := map[string][]string{}
	checkedDirs := map[string]bool{}
	var preflightModules []Module
	var queue []string
	enqueue := func(dir string) {
		if dir == "" || checkedDirs[dir] {
			return
		}
		if _, ok := moduleByCanonDir[dir]; !ok {
			return
		}
		checkedDirs[dir] = true
		queue = append(queue, dir)
	}
	enqueue(targetCanonDir)
	if inWorkspace && workSafe {
		for _, candidate := range modules {
			if moduleIsWorkspaceMember(root, candidate, work, sourceWorkPath) {
				enqueue(canonicalPathForConfinement(candidate.Dir))
			}
		}
		workDir := filepath.Dir(sourceWorkPath)
		for _, replacement := range work.Replacements {
			target, local, _ := resolveLocalReplacement(root, Module{Dir: workDir}, replacement)
			if local {
				enqueue(target)
			}
		}
	}
	for len(queue) > 0 {
		dir := queue[0]
		queue = queue[1:]
		candidate := moduleByCanonDir[dir]
		if candidate.ManifestPath == "" {
			continue
		}
		preflightModules = append(preflightModules, candidate)
		reason, localTargets := inspectModuleForGoPackages(root, candidate, knownModuleDirs)
		if reason != "" {
			preflights[dir] = goModulePreflight{Code: "go_packages_module_confined_fallback", Reason: reason}
			continue
		}
		localTargetsByDir[dir] = localTargets
		for _, targetDir := range localTargets {
			enqueue(targetDir)
		}
		if reason := moduleSourceConfinementIssue(candidate, knownModuleDirs); reason != "" {
			preflights[dir] = goModulePreflight{Code: "go_packages_source_confinement", Reason: reason}
		}
	}
	propagateUnsafeLocalReplacementsWithTargets(root, preflightModules, preflights, localTargetsByDir)
	if preflight := preflights[targetCanonDir]; preflight.Reason != "" {
		inventory.Diagnostics = append(inventory.Diagnostics, Diagnostic{
			Code: preflight.Code, Severity: "warning", Recoverable: true, Path: relativePath(root, module.ManifestPath),
			Message: normalizeGoPackagesMessage(root, preflight.Reason+"; go/packages was not invoked and the static parser inventory was retained for this module"),
		})
		return inventory
	}

	goWork := ""
	var removeIsolatedWork func()
	if inWorkspace {
		if !workSafe {
			inventory.Diagnostics = append(inventory.Diagnostics, goPackagesDiagnostic(root, "go_packages_workspace_disabled", "warning",
				workReason+"; go/packages was not invoked for parsed workspace members and the parser retained workspace syntax"))
			return inventory
		}
		if reason := workspaceModulesUnsafeForGoPackages(root, modules, work, sourceWorkPath, knownModuleDirs); reason != "" {
			inventory.Diagnostics = append(inventory.Diagnostics, goPackagesDiagnostic(root, "go_packages_workspace_disabled", "warning",
				"go.work could not be isolated safely: "+reason+"; go/packages was not invoked for workspace members and the parser retained workspace syntax"))
			return inventory
		}
		if reason := unsafeWorkspaceReplacementReason(root, work, sourceWorkPath, preflights); reason != "" {
			inventory.Diagnostics = append(inventory.Diagnostics, goPackagesDiagnostic(root, "go_packages_workspace_disabled", "warning",
				"go.work replacement is unsafe for typed loading: "+reason+"; go/packages was not invoked for workspace members and the parser retained workspace syntax"))
			return inventory
		}
		isolated, cleanup, err := isolatedGoWorkFile(root, work, sourceWorkPath)
		if err != nil {
			inventory.Diagnostics = append(inventory.Diagnostics, goPackagesDiagnostic(root, "go_packages_workspace_disabled", "warning",
				"go.work could not be isolated outside the scan root: "+err.Error()+"; go/packages was not invoked for workspace members and the parser retained workspace syntax"))
			return inventory
		}
		goWork = isolated
		removeIsolatedWork = cleanup
	}
	if removeIsolatedWork != nil {
		defer removeIsolatedWork()
	}

	session, err := openGoLoaderSession(root, buildCacheDir, packages.Load, configuredGoLoaderTimeout())
	if err != nil {
		code := "go_packages_environment"
		if strings.Contains(err.Error(), "build cache") {
			code = "go_loader_build_cache_rejected"
		}
		inventory.Diagnostics = append(inventory.Diagnostics, goPackagesDiagnostic(root, code, "warning",
			fmt.Sprintf("go/packages was not invoked: %v; the static parser inventory was retained", err)))
		return inventory
	}
	defer session.close()
	session.loader, err = files.bindGoOverlay(root, session.environment.NeutralRoot, session.loader)
	if err != nil {
		inventory.Diagnostics = append(inventory.Diagnostics, goPackagesDiagnostic(root, "go_packages_environment", "warning", err.Error()))
		return inventory
	}
	dependencySnapshot.setModuleCache(session.environment.ModuleCache)

	result := session.loadPackageScope(goLoaderScope{
		Module: *module, Modules: modules, Targets: targets, Tags: tags, Work: goWork, BodyPaths: bodyPaths,
	}, progress)
	for _, diagnostic := range result.Diagnostics {
		inventory.Diagnostics = append(inventory.Diagnostics, diagnostic)
	}
	inventory.Loader = &goLoaderReport{
		Mode: goLoaderModePackage, ProgramScope: goSSAProgramScopePackage, Metrics: result.Metrics,
		ReferenceFingerprint: result.ReferenceFingerprint, References: result.References,
	}
	if result.Listing != nil {
		if reasons := dependencySnapshot.observeModuleLoad(*module, result.Listing); len(reasons) > 0 {
			inventory.Diagnostics = append(inventory.Diagnostics, Diagnostic{
				Code: "go_dependency_snapshot_incomplete", Severity: "warning", Recoverable: true,
				Path:    relativePath(root, module.ManifestPath),
				Message: "offline dependency source snapshot was incomplete (" + strings.Join(reasons, ",") + "); typed packages for this module were discarded",
			})
			result.Status = "fallback"
		}
	}
	activeFiles := map[string]bool{}
	compiledFiles := map[string]bool{}
	embedFiles := map[string]bool{}
	confinedCache := newConfinedMetadataCache(root)
	testVariants := 0
	for _, target := range result.Targets {
		if target.ForTest != "" {
			testVariants++
		}
		for _, file := range target.GoFiles {
			if confined, ok := confinedCache.resolve(file); ok {
				activeFiles[confined] = true
			}
		}
		for _, file := range target.CompiledGoFiles {
			if confined, ok := confinedCache.resolve(file); ok {
				compiledFiles[confined] = true
			}
		}
		for _, file := range target.EmbedFiles {
			if confined, ok := confinedCache.resolve(file); ok {
				embedFiles[confined] = true
			}
		}
	}
	inventory.PackageCount = len(result.Targets)
	inventory.ActiveFileCount = len(activeFiles)
	inventory.CompiledFileCount = len(compiledFiles)
	inventory.EmbedFileCount = len(embedFiles)
	inventory.TestVariantCount = testVariants
	if result.Status != "loaded" {
		inventory.Diagnostics = append(inventory.Diagnostics, Diagnostic{
			Code: "go_packages_module_fallback", Severity: "warning", Recoverable: true,
			Path:    relativePath(root, module.ManifestPath),
			Message: "go/packages typed data was incomplete for this package scope; its typed packages were discarded and the static parser inventory was retained",
		})
		return inventory
	}
	inventory.Status = "loaded"
	inventory.Fallback = false
	inventory.ModuleCount = 1
	inventory.TypedPackages = result.TypedPackages
	inventory.ReferencePackages = result.ReferencePackages
	return inventory
}

func goLoaderProperties(report *goLoaderReport) map[string]string {
	if report == nil {
		return nil
	}
	metrics := report.Metrics
	properties := map[string]string{
		"analysis_loader_mode":                       string(report.Mode),
		"go_loader_program_scope":                    string(report.ProgramScope),
		"go_loader_target_packages":                  strconv.Itoa(metrics.TargetPackages),
		"go_loader_target_files":                     strconv.Itoa(metrics.TargetFiles),
		"go_loader_target_bytes":                     strconv.FormatInt(metrics.TargetBytes, 10),
		"go_loader_body_files":                       strconv.Itoa(metrics.BodyFiles),
		"go_loader_declaration_only_files":           strconv.Itoa(metrics.StrippedFiles),
		"go_loader_loaded_packages":                  strconv.Itoa(metrics.LoadedPackages),
		"go_loader_syntax_packages":                  strconv.Itoa(metrics.SyntaxPackages),
		"go_loader_parsed_files":                     strconv.Itoa(metrics.ParsedFiles),
		"go_loader_syntax_equals_targets":            strconv.FormatBool(metrics.SyntaxPackages == metrics.TargetPackages),
		"go_loader_reference_packages_export":        strconv.Itoa(metrics.ReferencesExport),
		"go_loader_reference_packages_source":        strconv.Itoa(metrics.ReferencesSource),
		"go_loader_reference_packages_in_repo":       strconv.Itoa(metrics.ReferencesInRepo),
		"go_loader_reference_packages_external":      strconv.Itoa(metrics.ReferencesExternal),
		"go_loader_reference_packages_standard":      strconv.Itoa(metrics.ReferencesStandard),
		"go_loader_child_processes":                  strconv.Itoa(metrics.ChildProcesses),
		"go_loader_listing_ms":                       strconv.FormatInt(metrics.ListingMilliseconds, 10),
		"go_loader_export_compile_ms":                strconv.FormatInt(metrics.ExportMilliseconds, 10),
		"go_loader_type_check_ms":                    strconv.FormatInt(metrics.CheckMilliseconds, 10),
		"go_loader_build_cache_reused":               strconv.FormatBool(metrics.BuildCacheReused),
		"go_loader_witness":                          metrics.Witness,
		"go_reference_fingerprint_schema":            goReferenceFingerprintSchema,
		"go_reference_fingerprint_packages":          strconv.Itoa(report.ReferenceFingerprint.PackageCount),
		"go_reference_fingerprint_files":             strconv.Itoa(report.ReferenceFingerprint.FileCount),
		"go_packages_query":                          "targets-syntax-types-info,dependencies-export-data",
		"go_loader_child_process_kind":               "go-list-metadata,go-list-export",
		"go_loader_child_process_target_compiled":    "false",
		"go_loader_reference_source_policy":          "test-recompiled-variants-only",
		"go_loader_identity_key":                     "module-relative-dir,pkg-path,for-test",
		"go_implements_scope":                        "owned-concrete-visible-interfaces",
		"go_loader_dependency_snapshot_source":       "module-wide-metadata-listing",
		"go_loader_reference_fingerprint_definition": "transitive-in-repo-import-closure",
	}
	if metrics.BuildCacheShared {
		properties["go_loader_build_cache"] = "scan-shared"
	} else {
		properties["go_loader_build_cache"] = "invocation-private"
	}
	if metrics.ChildMaxRSSBytes > 0 {
		properties["go_loader_child_max_rss_bytes"] = strconv.FormatInt(metrics.ChildMaxRSSBytes, 10)
	}
	if metrics.SelfPeakRSSBytes > 0 {
		properties["go_loader_peak_rss_bytes"] = strconv.FormatInt(metrics.SelfPeakRSSBytes, 10)
	}
	if report.ReferenceFingerprint.Fingerprint != "" {
		properties["go_reference_fingerprint"] = report.ReferenceFingerprint.Fingerprint
	}
	if len(report.ReferenceFingerprint.Reasons) > 0 {
		properties["go_reference_fingerprint_reasons"] = strings.Join(report.ReferenceFingerprint.Reasons, ",")
	}
	return properties
}
