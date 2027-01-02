package worker

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/scanner"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

type sourceFile struct {
	AbsPath       string
	RelPath       string
	Dir           string
	Module        *Module
	ImportPath    string
	PackageName   string
	IsTest        bool
	Generated     bool
	Condition     Condition
	ConditionText string
	AST           *ast.File
	FileSet       *token.FileSet
	Source        []byte
	ParseErr      error
	FileNodeID    string
}

type packageGroup struct {
	Dir         string
	ImportPath  string
	Module      *Module
	Files       []*sourceFile
	PackageNode Node
	BaseName    string
	Variants    map[string]Node
}

// localModuleResolution captures only the module relationships that the Go
// command would make local for a source module. Merely sharing a repository
// root is not sufficient: sibling modules require an active go.work use entry
// or an effective local replace directive.
type localModuleResolution struct {
	workspaceMembers  map[string]bool
	workIncomplete    bool // go.work or the go.mod of a member was not fully read
	modulesByDir      map[string]Module
	modulesByPath     map[string][]Module
	replacementTarget map[string]map[string]string
}

func buildLocalModuleResolution(root string, modules []Module, work WorkFile) localModuleResolution {
	workspaceMembers, hasOutsideMember := goWorkMemberDirectories(root, work)
	resolution := localModuleResolution{
		workspaceMembers:  workspaceMembers,
		workIncomplete:    hasOutsideMember || work.ParseIssues > 0,
		modulesByDir:      make(map[string]Module, len(modules)),
		modulesByPath:     map[string][]Module{},
		replacementTarget: map[string]map[string]string{},
	}
	for _, module := range modules {
		resolution.modulesByDir[module.Dir] = module
		resolution.modulesByPath[module.Path] = append(resolution.modulesByPath[module.Path], module)
	}
	for member := range resolution.workspaceMembers {
		if module, discovered := resolution.modulesByDir[member]; !discovered || module.ParseIssues > 0 {
			resolution.workIncomplete = true
		}
	}
	for modulePath := range resolution.modulesByPath {
		sort.Slice(resolution.modulesByPath[modulePath], func(i, j int) bool {
			return resolution.modulesByPath[modulePath][i].Dir < resolution.modulesByPath[modulePath][j].Dir
		})
	}

	workReplacements := map[string]Replacement{}
	for _, replacement := range work.Replacements {
		workReplacements[replacement.OldPath+"@"+replacement.OldVersion] = replacement
		if replacement.OldVersion == "" {
			workReplacements[replacement.OldPath+"@"] = replacement
		}
	}
	for _, module := range modules {
		moduleReplacements := map[string]Replacement{}
		for _, replacement := range module.Replacements {
			moduleReplacements[replacement.OldPath+"@"+replacement.OldVersion] = replacement
			if replacement.OldVersion == "" {
				moduleReplacements[replacement.OldPath+"@"] = replacement
			}
		}
		for _, requirement := range module.Requirements {
			replacement := Replacement{}
			hasReplacement := false
			fromWork := false
			if resolution.workspaceMembers[module.Dir] {
				replacement, hasReplacement = findReplacement(workReplacements, requirement)
				fromWork = hasReplacement
			}
			if !hasReplacement {
				replacement, hasReplacement = findReplacement(moduleReplacements, requirement)
			}
			if !hasReplacement {
				continue
			}
			baseModule := module
			if fromWork {
				baseModule.Dir = filepath.Dir(work.Path)
			}
			localDir, local, _ := resolveLocalReplacement(root, baseModule, replacement)
			if !local {
				continue
			}
			if _, discovered := resolution.modulesByDir[localDir]; !discovered {
				continue
			}
			byPath := resolution.replacementTarget[module.Dir]
			if byPath == nil {
				byPath = map[string]string{}
				resolution.replacementTarget[module.Dir] = byPath
			}
			byPath[requirement.Path] = localDir
		}
	}
	return resolution
}

// goWorkMemberDirectories also reports whether go.work uses a module outside root.
func goWorkMemberDirectories(root string, work WorkFile) (members map[string]bool, hasOutsideMember bool) {
	members = map[string]bool{}
	if work.Path == "" {
		return members, false
	}
	workDir := filepath.Dir(work.Path)
	for _, use := range work.Uses {
		member := use
		if !filepath.IsAbs(member) {
			member = filepath.Join(workDir, filepath.FromSlash(member))
		}
		member = filepath.Clean(member)
		if evaluated, err := filepath.EvalSymlinks(member); err == nil {
			member = filepath.Clean(evaluated)
		}
		if isWithinRoot(root, member) {
			members[member] = true
		} else {
			hasOutsideMember = true
		}
	}
	return members, hasOutsideMember
}

func (resolution localModuleResolution) directlyVisible(sourceDir, targetDir string) bool {
	if sourceDir == targetDir {
		return true
	}
	return resolution.workspaceMembers[sourceDir] && resolution.workspaceMembers[targetDir]
}

func (resolution localModuleResolution) replacementImport(sourceDir, importPath string) (string, string, bool) {
	byPath := resolution.replacementTarget[sourceDir]
	oldPath := ""
	targetDir := ""
	for candidate, candidateTarget := range byPath {
		if importPath != candidate && !strings.HasPrefix(importPath, candidate+"/") {
			continue
		}
		if len(candidate) > len(oldPath) {
			oldPath = candidate
			targetDir = candidateTarget
		}
	}
	if oldPath == "" {
		return "", "", false
	}
	targetModule, ok := resolution.modulesByDir[targetDir]
	if !ok {
		return "", "", false
	}
	rewritten := strings.TrimSuffix(targetModule.Path, "/") + strings.TrimPrefix(importPath, oldPath)
	return targetDir, rewritten, true
}

// moduleOwners maps the module paths that an import in source can belong to to
// the directories of the modules. A module has none when it is not local to
// source, or when the workspace also requires a version that is not local.
func (resolution localModuleResolution) moduleOwners(source Module) map[string][]string {
	owners := map[string][]string{}
	remote := map[string]bool{}
	for dir, module := range resolution.modulesByDir {
		if !resolution.directlyVisible(source.Dir, dir) {
			if _, known := owners[module.Path]; !known {
				owners[module.Path] = nil
			}
			continue
		}
		owners[module.Path] = append(owners[module.Path], dir)
		for _, requirement := range module.Requirements {
			targets := resolution.requirementTargets(module, requirement)
			for _, target := range targets {
				owners[requirement.Path] = append(owners[requirement.Path], target.Dir)
			}
			if len(targets) == 0 {
				remote[requirement.Path] = true
			}
		}
	}
	for modulePath := range remote {
		owners[modulePath] = nil
	}
	return owners
}

func (resolution localModuleResolution) requirementTargets(source Module, requirement Requirement) []Module {
	if targetDir := resolution.replacementTarget[source.Dir][requirement.Path]; targetDir != "" {
		if target, ok := resolution.modulesByDir[targetDir]; ok {
			return []Module{target}
		}
	}
	var targets []Module
	for _, target := range resolution.modulesByPath[requirement.Path] {
		if resolution.directlyVisible(source.Dir, target.Dir) {
			targets = append(targets, target)
		}
	}
	return targets
}

type scannerState struct {
	root                  string
	workspaceIdentity     string
	profile               Profile
	logicalProfileID      string
	progress              AnalysisProgressFunc
	analysisUnit          *AnalysisUnitRequest
	ownedModules          map[string]bool
	contextModules        map[string]bool
	ownedSourcePaths      map[string]bool
	contextSourcePaths    map[string]bool
	auxiliaryPaths        map[string]struct{}
	analysisStage         AnalysisUnitStage
	goPackages            goPackagesInventory
	moduleResolution      localModuleResolution
	moduleOwners          map[string]map[string][]string // by source module directory; "" for go.work members
	submoduleDirs         []string                       // nil until submodules reads them
	inventory             *repositoryInventory
	confinedFiles         *confinedMetadataCache
	nodes                 map[string]Node
	edges                 map[string]Edge
	sites                 map[string]Site
	diagnostics           []Diagnostic
	callGraphLimitDiagIDs map[string]struct{}
	files                 []FileCompletion
	unsupported           int
	typedStageComplete    bool
	semanticIncomplete    bool
	unknownNodeID         string
	workspaceNodeID       string
}

func (s *scannerState) scopedID(kind string, parts ...string) string {
	return profileScopedID(kind, s.workspaceIdentity, s.identityProfileID(), parts...)
}

// identityProfileID is the profile namespace used when deriving stable graph
// identities. Analysis-unit chunks have distinct wire profiles so the core can
// validate each complete stream, but chunks in one logical stage must still
// describe the same sites, edges, and diagnostics. Legacy whole-repository
// scans retain their historical profile-scoped identities.
func (s *scannerState) identityProfileID() string {
	if s.analysisUnit != nil && s.logicalProfileID != "" {
		return s.logicalProfileID
	}
	return s.profile.ID
}

// targetID identifies repository definitions and structural targets. Unit
// scans use one repository-relative identity for these nodes so syntax and
// semantic stages, and a dependent unit's closure, can upsert the same
// payload. Whole-repository scans retain the historical profile-scoped IDs.
func (s *scannerState) targetID(kind string, parts ...string) string {
	if s.analysisUnit != nil {
		return stableID(kind, s.workspaceIdentity, parts...)
	}
	return s.scopedID(kind, parts...)
}

func (s *scannerState) packageNodeID(modulePath, moduleRelativeDir, importPath string) string {
	return s.targetID("module", modulePath, moduleRelativeDir, importPath)
}

// structuralProfileID is deliberately independent of a source chunk. A
// package/build-unit and its contains edges describe one canonical repository
// target; emitting a different identity for every syntax batch would create
// duplicate structural nodes when the core joins the batches. Site and
// dependency edge IDs use the logical stage profile while their wire payloads
// continue to reference the declared chunk profile.
func (s *scannerState) structuralProfileID() string {
	return s.identityProfileID()
}

// edgeID derives a stable identity without changing the profile carried on
// the wire. In analysis-unit mode, the logical stage profile keeps the same
// edge ID across source batches; callers still emit Edge.ProfileID as the
// currently declared chunk profile.
func (s *scannerState) edgeID(edge Edge) string {
	identity := edge
	identity.ProfileID = s.identityProfileID()
	return edgeID(s.workspaceIdentity, identity)
}

func Scan(root string) (Result, error) {
	return scanWithProgress(root, nil, nil, nil)
}

func ScanWithInventory(root, inventoryFile string) (Result, error) {
	inventory, err := readRepositoryInventory(inventoryFile)
	if err != nil {
		return Result{}, err
	}
	return scanWithProgress(root, inventory, nil, nil)
}

// ScanWithAnalysisUnit scans one repository-relative Go module unit.  The
// module and workspace inventory still comes from the complete repository so
// duplicate module paths and local replacements retain their global identity.
func ScanWithAnalysisUnit(root string, inventoryFile string, request AnalysisUnitRequest) (Result, error) {
	return ScanWithAnalysisUnitProgress(root, inventoryFile, request, nil)
}

// ScanWithAnalysisUnitProgress is ScanWithAnalysisUnit with an optional
// progress callback for the core scheduler's bounded idle deadline. Progress
// is emitted only at parser, typed-load, and SSA work boundaries.
func ScanWithAnalysisUnitProgress(root string, inventoryFile string, request AnalysisUnitRequest, progress AnalysisProgressFunc) (Result, error) {
	return ScanWithAnalysisUnitOptions(root, inventoryFile, request, AnalysisUnitScanOptions{}, progress)
}

// AnalysisUnitScanOptions carries process-level inputs the core supplies
// outside the request contract.
type AnalysisUnitScanOptions struct {
	// BuildCacheDir is the scan-scoped Go build cache shared by every
	// package-scoped unit of one scan (DEPGRAPH_GO_BUILD_CACHE). It must be an
	// absolute directory outside the scan root; empty keeps the historical
	// invocation-private cache.
	BuildCacheDir string
}

// ScanWithAnalysisUnitOptions is ScanWithAnalysisUnitProgress with the
// process-level options. The request's split binding selects the loader: a
// `package` binding on a typed or semantic request runs the hybrid loader for
// the bound package roots, everything else keeps the module-whole-program path.
func ScanWithAnalysisUnitOptions(root string, inventoryFile string, request AnalysisUnitRequest, scanOptions AnalysisUnitScanOptions, progress AnalysisProgressFunc) (Result, error) {
	if err := request.Validate(); err != nil {
		return Result{}, err
	}
	request = request.normalized()
	var inventory *repositoryInventory
	var err error
	if inventoryFile != "" {
		inventory, err = readRepositoryInventory(inventoryFile)
		if err != nil {
			return Result{}, err
		}
	}
	return scanWithOptions(root, inventory, &request, progress, request.scanOptions(scanOptions.BuildCacheDir))
}

func scan(root string, inventory *repositoryInventory, analysisUnit *AnalysisUnitRequest) (Result, error) {
	return scanWithProgress(root, inventory, analysisUnit, nil)
}

// scanOptions selects the worker-internal loader behaviour derived from the
// request's split binding and the process environment. The zero value keeps
// the historical module-whole-program path; package mode runs the hybrid
// loader of go_loader.go for the listed target package directories.
type scanOptions struct {
	loaderMode    goLoaderMode
	loaderTargets []goLoaderTargetSpec
	buildCacheDir string
	// bodyPaths, when non-nil, lists the repository-relative target files
	// whose function bodies are type-checked and built into SSA; every other
	// target file contributes declarations only (staged bodies).
	bodyPaths map[string]bool
}

func scanWithProgress(root string, inventory *repositoryInventory, analysisUnit *AnalysisUnitRequest, progress AnalysisProgressFunc) (Result, error) {
	return scanWithOptions(root, inventory, analysisUnit, progress, scanOptions{})
}

func scanWithOptions(root string, inventory *repositoryInventory, analysisUnit *AnalysisUnitRequest, progress AnalysisProgressFunc, options scanOptions) (Result, error) {
	if analysisUnit != nil {
		normalized := analysisUnit.normalized()
		analysisUnit = &normalized
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return Result{}, fmt.Errorf("normalize root: %w", err)
	}
	absRoot = filepath.Clean(absRoot)
	evaluated, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return Result{}, fmt.Errorf("resolve root: %w", err)
	}
	absRoot = filepath.Clean(evaluated)
	info, err := os.Lstat(absRoot)
	if err != nil {
		return Result{}, fmt.Errorf("read root: %w", err)
	}
	if !info.IsDir() {
		return Result{}, fmt.Errorf("scan root is not a directory: %s", absRoot)
	}

	manifestPaths, skippedMetadata, initialDiagnostics, err := findManifests(absRoot, inventory)
	if err != nil {
		return Result{}, fmt.Errorf("discover go.mod files: %w", err)
	}
	var modules []Module
	for _, manifest := range manifestPaths {
		module, diagnostics := parseGoMod(manifest, absRoot)
		modules = append(modules, module)
		initialDiagnostics = append(initialDiagnostics, diagnostics...)
	}
	if runtime.Version() != "go"+verifiedGoVersion {
		initialDiagnostics = append(initialDiagnostics, Diagnostic{
			Code: "go_toolchain_best_effort", Severity: "warning", Recoverable: true,
			Message: fmt.Sprintf("worker toolchain %s is outside the verified go%s baseline; analysis continues on a best-effort basis", runtime.Version(), verifiedGoVersion),
		})
	}
	for _, module := range modules {
		if module.GoVersion != "" && module.GoVersion != verifiedGoVersion {
			initialDiagnostics = append(initialDiagnostics, Diagnostic{
				Code: "go_module_version_best_effort", Severity: "info", Recoverable: true,
				Path:    relativePath(absRoot, module.ManifestPath),
				Message: fmt.Sprintf("module declares Go %s rather than the verified %s baseline; analysis continues on a best-effort basis", module.GoVersion, verifiedGoVersion),
			})
		}
	}
	if len(modules) == 0 {
		modules = append(modules, Module{
			Dir: absRoot, RelativeDir: ".", Path: "local.invalid/root", ManifestPath: "",
		})
	}
	sort.Slice(modules, func(i, j int) bool { return modules[i].RelativeDir < modules[j].RelativeDir })

	work := WorkFile{}
	workPath := filepath.Join(absRoot, "go.work")
	untrustedWorkPath := ""
	if _, lstatErr := os.Lstat(workPath); lstatErr == nil {
		if _, resolveErr := resolveRegularFileWithinRoot(absRoot, workPath); resolveErr != nil {
			untrustedWorkPath = workPath
			ledgerPath := skippedMetadataPath("go.work")
			reason := fmt.Sprintf("go.work could not be inventoried: %v", resolveErr)
			skippedMetadata = append(skippedMetadata, FileCompletion{
				Path: ledgerPath, DiscoveredSites: 1, SkippedSites: 1, Skipped: true, Reason: reason,
			})
			initialDiagnostics = append(initialDiagnostics, Diagnostic{
				Code: "path_confinement", Severity: "warning", Recoverable: true, Path: ledgerPath,
				Message: reason,
			})
		} else {
			var diagnostics []Diagnostic
			work, diagnostics = parseGoWork(workPath, absRoot)
			initialDiagnostics = append(initialDiagnostics, diagnostics...)
			for _, use := range work.Uses {
				usePath := use
				if !filepath.IsAbs(usePath) {
					usePath = filepath.Join(absRoot, filepath.FromSlash(usePath))
				}
				usePath = filepath.Clean(usePath)
				if evaluated, evalErr := filepath.EvalSymlinks(usePath); evalErr == nil {
					usePath = filepath.Clean(evaluated)
				}
				if !isWithinRoot(absRoot, usePath) {
					initialDiagnostics = append(initialDiagnostics, Diagnostic{
						Code: "path_confinement", Severity: "warning", Recoverable: true,
						Message: fmt.Sprintf("go.work use path %q is outside the scan root and was not traversed", use), Path: "go.work",
					})
				}
			}
		}
	} else if !os.IsNotExist(lstatErr) {
		untrustedWorkPath = workPath
		reason := fmt.Sprintf("go.work could not be inventoried: %v", lstatErr)
		skippedMetadata = append(skippedMetadata, FileCompletion{
			Path: "go.work", DiscoveredSites: 1, SkippedSites: 1, Skipped: true, Reason: reason,
		})
		initialDiagnostics = append(initialDiagnostics, Diagnostic{
			Code: "go_work_read", Severity: "warning", Recoverable: true, Path: "go.work", Message: reason,
		})
	}

	identityParts := make([]string, 0, len(modules))
	for _, module := range modules {
		identityParts = append(identityParts, module.Path+"@"+module.RelativeDir)
	}
	workspaceIdentity := strings.Join(identityParts, "|")
	configuredProfile := configuredGoProfile()
	configuredTags := configuredProfile.Tags
	goPackagesWork := work
	if untrustedWorkPath != "" {
		goPackagesWork.Path = untrustedWorkPath
		goPackagesWork.ParseIssues++
	}
	ownedModules := map[string]bool{}
	contextModules := map[string]bool{}
	ownedSourcePaths := map[string]bool{}
	contextSourcePaths := map[string]bool{}
	selectedModules := modules
	// A go.work member that the unit imports without requiring it is not loaded
	// itself: its packages come from the import graph of the modules that are.
	loadModules := modules
	moduleResolution := buildLocalModuleResolution(absRoot, modules, work)
	moduleResolution.workIncomplete = moduleResolution.workIncomplete || untrustedWorkPath != ""
	if analysisUnit != nil {
		if err := analysisUnit.ValidateForRoot(absRoot); err != nil {
			return Result{}, err
		}
		for _, module := range modules {
			if module.RelativeDir == analysisUnit.UnitRoot {
				ownedModules[module.Dir] = true
			}
		}
		if len(ownedModules) == 0 {
			return Result{}, fmt.Errorf("analysis unit root %q does not identify a discovered Go module", analysisUnit.UnitRoot)
		}
		for _, sourcePath := range analysisUnit.SourcePaths {
			ownedSourcePaths[sourcePath] = true
			module := moduleForPath(modules, filepath.Join(absRoot, filepath.FromSlash(sourcePath)))
			if module == nil || !ownedModules[module.Dir] {
				return Result{}, fmt.Errorf("analysis unit source path %q belongs to a different module", sourcePath)
			}
		}
		moduleForSource := memoizedModuleForSource(absRoot, modules)
		requiredModules := localModuleClosure(modules, ownedModules, moduleResolution)
		importableModules := withWorkspaceMembers(ownedModules, analysisUnit.ContextPaths, moduleForSource, moduleResolution)
		contextModules = localModuleClosure(modules, importableModules, moduleResolution)
		loadModules = modulesInDirs(modules, requiredModules)
		selectedModules = modulesInDirs(modules, contextModules)
		ignoredContextPaths := []string{}
		for _, contextPath := range analysisUnit.ContextPaths {
			module := moduleForSource(contextPath)
			if module == nil || !contextModules[module.Dir] {
				// The planner and the Go command can disagree about the local
				// module closure. Ignoring the path keeps the closure semantics
				// owned by this worker while the rest of the unit is analyzed.
				ignoredContextPaths = append(ignoredContextPaths, contextPath)
				continue
			}
			contextSourcePaths[contextPath] = true
		}
		if diagnostic, ok := ignoredContextPathsDiagnostic(absRoot, modules, ownedModules, ignoredContextPaths); ok {
			initialDiagnostics = append(initialDiagnostics, diagnostic)
		}
		for _, auxiliaryPath := range analysisUnit.AuxiliaryPaths {
			if auxiliaryPath == "go.work" {
				if analysisUnit.UnitRoot != "." {
					return Result{}, fmt.Errorf("analysis unit go.work auxiliary path requires the repository unit root")
				}
				continue
			}
			if filepath.Base(filepath.FromSlash(auxiliaryPath)) == "go.mod" {
				module := moduleForPath(modules, filepath.Join(absRoot, filepath.FromSlash(auxiliaryPath)))
				if module == nil || !ownedModules[module.Dir] || cleanSlash(relativePath(absRoot, module.ManifestPath)) != auxiliaryPath {
					return Result{}, fmt.Errorf("analysis unit go.mod auxiliary path %q is not the owned module manifest", auxiliaryPath)
				}
				continue
			}
			if isGoAssemblyPath(auxiliaryPath) {
				module := moduleForPath(modules, filepath.Join(absRoot, filepath.FromSlash(auxiliaryPath)))
				if module == nil || !ownedModules[module.Dir] {
					return Result{}, fmt.Errorf("analysis unit assembly auxiliary path %q belongs to a different module", auxiliaryPath)
				}
				continue
			}
		}
	}
	var goPackages goPackagesInventory
	if analysisUnit != nil && analysisUnit.Stage == AnalysisUnitStageSyntax {
		goPackages = goPackagesInventory{
			Status:   "syntax-only",
			Fallback: true,
			Diagnostics: []Diagnostic{{
				Code: "go_packages_stage_skipped", Severity: "info", Recoverable: true,
				Message: "typed Go loading was deferred to the semantic analysis stage",
			}},
		}
	} else {
		if analysisUnit != nil && analysisUnit.Stage != AnalysisUnitStageSyntax && progress != nil {
			progress("go_typed_load", "progress", 0)
		}
		if options.loaderMode == goLoaderModePackage {
			goPackages = loadGoPackagesInventoryPackageScopeWith(absRoot, modules, options.loaderTargets, options.bodyPaths, goPackagesWork, configuredTags, options.buildCacheDir, inventory, progress)
		} else {
			goPackages = loadGoPackagesInventoryForModules(absRoot, loadModules, modules, goPackagesWork, configuredTags, inventory, progress)
		}
		if goPackages.typedLoadIncomplete() {
			if diagnostic := newerGoCommandDiagnostic(goCommandVersion(absRoot), runtime.Version()); diagnostic != nil {
				goPackages.Diagnostics = append(goPackages.Diagnostics, *diagnostic)
			}
		}
		if analysisUnit != nil && analysisUnit.Stage != AnalysisUnitStageSyntax && progress != nil {
			progress("go_typed_load", "completed", goPackages.PackageCount)
		}
	}
	initialDiagnostics = append(initialDiagnostics, goPackages.Diagnostics...)
	// The constrained typed-package pass always disables cgo. GOOS/GOARCH and this
	// effective cgo state are profile axes even when no custom build tags were
	// requested; otherwise host scans on different platforms would share IDs.
	const cgoEnabled = "0"
	baseProfileID := goProfileID(
		runtime.GOOS,
		runtime.GOARCH,
		cgoEnabled,
		configuredTags,
		configuredProfile.CallGraph,
		goPackages.DependencySnapshot.Status,
		goPackages.DependencySnapshot.Fingerprint,
	)
	profileID := baseProfileID
	if analysisUnit != nil {
		profileID = analysisUnitProfileID(profileID, *analysisUnit)
	}
	logicalProfileID := profileID
	if analysisUnit != nil {
		logicalProfileID = analysisUnitLogicalProfileID(baseProfileID, *analysisUnit)
	}
	profileProperties := map[string]string{
		"variants": "normal,internal_test,external_test", "safe_scan": "true", "configured_tags": strings.Join(configuredTags, ","),
		"go_call_graph_requested": configuredProfile.CallGraph,
	}
	if analysisUnit != nil {
		profileProperties["analysis_unit_contract"] = analysisUnit.ContractVersion
		profileProperties["analysis_unit_id"] = analysisUnit.UnitID
		profileProperties["analysis_unit_root"] = analysisUnit.UnitRoot
		profileProperties["analysis_stage"] = string(analysisUnit.Stage)
		profileProperties["analysis_base_profile_id"] = baseProfileID
		profileProperties["analysis_logical_profile_id"] = logicalProfileID
		profileProperties["analysis_source_path_count"] = strconv.Itoa(len(analysisUnit.SourcePaths))
		profileProperties["analysis_context_path_count"] = strconv.Itoa(len(analysisUnit.ContextPaths))
		profileProperties["analysis_chunk_id"] = analysisUnit.ChunkID
		profileProperties["analysis_chunk_index"] = strconv.Itoa(analysisUnit.ChunkIndex)
		profileProperties["analysis_chunk_count"] = strconv.Itoa(analysisUnit.ChunkCount)
		profileProperties["analysis_context_fingerprint"] = analysisUnit.ContextFingerprint
		switch {
		case analysisUnit.Stage == AnalysisUnitStageSyntax:
			profileProperties["analysis_scope"] = "source_batch"
		case options.loaderMode == goLoaderModePackage:
			profileProperties["analysis_scope"] = "target_packages"
		default:
			profileProperties["analysis_scope"] = "full_module"
		}
		// The typed boundary is advertised on typed streams (and echoed on a
		// semantic stream once its type-only prefix has completed). The value is
		// filled in by result after extraction; keeping it a string preserves the
		// existing profile property contract.
		if analysisUnit.ContractVersion == AnalysisUnitContractVersion &&
			(analysisUnit.Stage == AnalysisUnitStageTyped || analysisUnit.Stage == AnalysisUnitStageSemantic) {
			profileProperties["go_typed_stage_complete"] = "false"
		}
		for key, value := range analysisUnit.splitProfileProperties(analysisUnit.loaderScopeOutcome(options.loaderMode, goPackages)) {
			profileProperties[key] = value
		}
	}
	for key, value := range inventoryProperties(goPackages) {
		profileProperties[key] = value
	}
	profile := Profile{
		ID: profileID, Language: "go", Toolchain: runtime.Version(), Command: "scan", Target: runtime.GOOS + "-" + runtime.GOARCH,
		Features:    configuredTags,
		Environment: map[string]string{"GOOS": runtime.GOOS, "GOARCH": runtime.GOARCH, "CGO_ENABLED": cgoEnabled, "GO_TAGS": strings.Join(configuredTags, ",")},
		Properties:  profileProperties,
	}
	var auxiliaryPaths map[string]struct{}
	if analysisUnit != nil {
		auxiliaryPaths = analysisUnit.auxiliaryPathSet()
	}
	state := &scannerState{
		root: absRoot, workspaceIdentity: workspaceIdentity, profile: profile, logicalProfileID: logicalProfileID, goPackages: goPackages,
		progress:     progress,
		analysisUnit: analysisUnit, ownedModules: ownedModules, contextModules: contextModules,
		ownedSourcePaths: ownedSourcePaths, contextSourcePaths: contextSourcePaths, auxiliaryPaths: auxiliaryPaths, analysisStage: analysisUnitStage(analysisUnit),
		moduleResolution: moduleResolution, moduleOwners: map[string]map[string][]string{},
		inventory:     inventory,
		confinedFiles: newConfinedMetadataCache(absRoot),
		nodes:         map[string]Node{}, edges: map[string]Edge{}, sites: map[string]Site{}, diagnostics: initialDiagnostics,
		callGraphLimitDiagIDs: map[string]struct{}{},
		files:                 skippedMetadata,
	}
	state.retainAnalysisScopeDiagnostics()
	state.workspaceNodeID = stableID("workspace", workspaceIdentity, "root")
	if err := addNode(state.nodes, Node{
		ID: state.workspaceNodeID, Kind: "workspace", Locator: "go-workspace:" + workspaceIdentity,
		DisplayName: "Go workspace", Properties: map[string]any{"root": ".", "go_work": work.Path != ""},
	}); err != nil {
		return Result{}, err
	}

	emittedModules := modules
	if analysisUnit != nil {
		emittedModules = selectedModules
	}
	moduleNodes, err := state.addModules(emittedModules, work)
	if err != nil {
		return Result{}, err
	}
	parsePaths := map[string]bool(nil)
	if analysisUnit != nil {
		parsePaths = map[string]bool{}
		for path := range analysisUnit.sourcePathSet() {
			parsePaths[path] = true
		}
	}
	allSources, err := state.discoverAndParseFiles(modules, parsePaths)
	if err != nil {
		return Result{}, err
	}
	sources := allSources
	if analysisUnit != nil {
		sources = state.ownedSources(allSources)
		state.retainOwnedFileCompletions()
	}
	discoveredFiles := len(sources) + len(state.files) + len(ownedManifestPaths(manifestPaths, selectedModules))
	if work.Path != "" && (analysisUnit == nil || analysisUnit.UnitRoot == ".") {
		discoveredFiles++
	}
	contextSources := allSources
	if analysisUnit != nil {
		contextSources, err = state.discoverSourceMetadata(modules, allSources)
		if err != nil {
			return Result{}, err
		}
		contextSources = mergeParsedSourceMetadata(contextSources, allSources)
	}
	groups, err := state.addPackagesAndFiles(sources, moduleNodes, contextSources)
	if err != nil {
		return Result{}, err
	}
	assemblyFiles, err := state.addAssemblyBoundaries(emittedModules, moduleNodes, groups)
	if err != nil {
		return Result{}, err
	}
	discoveredFiles += assemblyFiles
	state.addModuleRequirements(ownedModuleList(modules, ownedModules), work, moduleNodes)
	state.addModuleTools(ownedModuleList(modules, ownedModules), moduleNodes, groups)
	state.addManifestCompletions(ownedModuleList(modules, ownedModules), work)
	for _, source := range sources {
		state.extractFileDependencies(source, groups)
	}
	state.semanticIncomplete = true
	if analysisUnit == nil || analysisUnit.Stage == AnalysisUnitStageTyped || analysisUnit.Stage == AnalysisUnitStageSemantic {
		state.extractGoSemanticGraph(sources)
	}
	if analysisUnit != nil && (analysisUnit.Stage == AnalysisUnitStageTyped || analysisUnit.Stage == AnalysisUnitStageSemantic) {
		state.retainSemanticStageGraph()
	}
	if analysisUnit != nil {
		// The unit stream emits one file_completed record for each owned source,
		// manifest, assembly file, or explicitly skipped metadata item. Context
		// modules are loaded for resolution but do not contribute to this unit's
		// coverage, so derive the discovery count from the final owned ledger.
		discoveredFiles = len(state.files)
	}

	result := state.result(discoveredFiles)
	return result, nil
}

func analysisUnitStage(request *AnalysisUnitRequest) AnalysisUnitStage {
	if request == nil {
		return ""
	}
	return request.Stage
}

func analysisUnitProfileID(base string, request AnalysisUnitRequest) string {
	if request.ContractVersion == LegacyAnalysisUnitContractVersion {
		return stableID("profile", "go-analysis-unit-v1", base, request.UnitID, string(request.Stage))
	}
	return stableID("profile", "go-analysis-unit-v2", base, request.UnitID, string(request.Stage), request.ChunkID, strconv.Itoa(request.ChunkIndex), strconv.Itoa(request.ChunkCount))
}

// analysisUnitLogicalProfileID identifies the stage-level structural graph.
// Chunk identity belongs on the event/profile stream, while canonical target
// and contains identities must survive the union of all source batches.
func analysisUnitLogicalProfileID(base string, request AnalysisUnitRequest) string {
	if request.ContractVersion == LegacyAnalysisUnitContractVersion {
		return stableID("profile", "go-analysis-unit-v1", base, request.UnitID, string(request.Stage))
	}
	return stableID("profile", "go-analysis-unit-v2-logical", base, request.UnitID, string(request.Stage))
}

func ownedManifestPaths(paths []string, modules []Module) []string {
	if len(modules) == 0 {
		return nil
	}
	allowed := make(map[string]bool, len(modules))
	for _, module := range modules {
		if module.ManifestPath != "" {
			allowed[cleanSlash(module.ManifestPath)] = true
		}
	}
	owned := make([]string, 0, len(paths))
	for _, manifest := range paths {
		if allowed[cleanSlash(manifest)] {
			owned = append(owned, manifest)
		}
	}
	return owned
}

func ownedModuleList(modules []Module, owned map[string]bool) []Module {
	if len(owned) == 0 {
		return modules
	}
	return modulesInDirs(modules, owned)
}

func modulesInDirs(modules []Module, dirs map[string]bool) []Module {
	result := make([]Module, 0, len(dirs))
	for _, module := range modules {
		if dirs[module.Dir] {
			result = append(result, module)
		}
	}
	return result
}

// withWorkspaceMembers adds the go.work members among the context sources to the
// modules an analysis unit owns. The Go command treats every workspace member as
// a main module, so a member needs no requirement to be importable. A unit
// outside the workspace is built with GOWORK=off and gains no members.
func withWorkspaceMembers(owned map[string]bool, contextPaths []string, moduleForSource func(string) *Module, resolution localModuleResolution) map[string]bool {
	importable := maps.Clone(owned)
	for dir := range owned {
		if !resolution.workspaceMembers[dir] {
			return importable
		}
	}
	for _, contextPath := range contextPaths {
		if module := moduleForSource(contextPath); module != nil && resolution.workspaceMembers[module.Dir] {
			importable[module.Dir] = true
		}
	}
	return importable
}

// localModuleClosure selects the given modules and the local modules that their
// requirements reach.
func localModuleClosure(modules []Module, from map[string]bool, resolution localModuleResolution) map[string]bool {
	selected := maps.Clone(from)
	queue := modulesInDirs(modules, from)
	for len(queue) > 0 {
		module := queue[0]
		queue = queue[1:]
		for _, requirement := range module.Requirements {
			for _, candidate := range resolution.requirementTargets(module, requirement) {
				if !selected[candidate.Dir] {
					selected[candidate.Dir] = true
					queue = append(queue, candidate)
				}
			}
		}
	}
	return selected
}

func (s *scannerState) addManifestCompletions(modules []Module, work WorkFile) {
	for _, module := range modules {
		if module.ManifestPath == "" {
			continue
		}
		rel := relativePath(s.root, module.ManifestPath)
		if s.analysisUnit != nil && !s.ownsAuxiliaryPath(rel) {
			continue
		}
		siteCount := len(module.Requirements) + len(module.Tools)
		completion := FileCompletion{Path: rel, DiscoveredSites: siteCount, EmittedSites: siteCount}
		if s.hasReadDiagnostic("go_mod_read", rel) {
			// A read failure is one incomplete inventory item regardless of any
			// parser diagnostics recovered before the failure. Keep already emitted
			// requirements in the ledger and do not count them twice.
			completion.DiscoveredSites++
			completion.SkippedSites = 1
			completion.Skipped = true
			completion.Reason = "go.mod could not be read"
		} else if module.ParseIssues > 0 {
			completion.DiscoveredSites += module.ParseIssues
			completion.SkippedSites = module.ParseIssues
			completion.Skipped = true
			completion.Reason = "go.mod syntax was only partially parsed"
			s.unsupported += module.ParseIssues
		}
		s.files = append(s.files, completion)
	}
	if work.Path != "" && (s.analysisUnit == nil || s.ownsAuxiliaryPath(relativePath(s.root, work.Path))) {
		rel := relativePath(s.root, work.Path)
		completion := FileCompletion{Path: rel}
		if s.hasReadDiagnostic("go_work_read", rel) {
			completion.DiscoveredSites = 1
			completion.SkippedSites = 1
			completion.Skipped = true
			completion.Reason = "go.work could not be read"
		} else if work.ParseIssues > 0 {
			completion.DiscoveredSites = work.ParseIssues
			completion.SkippedSites = work.ParseIssues
			completion.Skipped = true
			completion.Reason = "go.work syntax was only partially parsed"
			s.unsupported += work.ParseIssues
		}
		s.files = append(s.files, completion)
	}
}

func (s *scannerState) hasReadDiagnostic(code, path string) bool {
	for _, diagnostic := range s.diagnostics {
		if diagnostic.Code == code && diagnostic.Path == path {
			return true
		}
	}
	return false
}

func (s *scannerState) ownsSourcePath(relative string) bool {
	if s.analysisUnit == nil {
		return true
	}
	return s.ownedSourcePaths[cleanSlash(relative)]
}

func (s *scannerState) ownsAuxiliaryPath(relative string) bool {
	if s.analysisUnit == nil {
		return true
	}
	if s.auxiliaryPaths == nil {
		s.auxiliaryPaths = s.analysisUnit.auxiliaryPathSet()
	}
	_, ok := s.auxiliaryPaths[cleanSlash(relative)]
	return ok
}

func (s *scannerState) reportProgress(phase, status string, items int) {
	if s.progress != nil && s.analysisUnit != nil {
		s.progress(phase, status, items)
	}
}

func (s *scannerState) moduleIsVisible(module *Module) bool {
	if module == nil || s.analysisUnit == nil {
		return module != nil
	}
	return s.ownedModules[module.Dir] || s.contextModules[module.Dir]
}

func (s *scannerState) ownedSources(sources []*sourceFile) []*sourceFile {
	if s.analysisUnit == nil {
		return sources
	}
	owned := make([]*sourceFile, 0, len(sources))
	for _, source := range sources {
		if s.ownsSourcePath(source.RelPath) {
			owned = append(owned, source)
		}
	}
	return owned
}

func (s *scannerState) retainOwnedFileCompletions() {
	if s.analysisUnit == nil {
		return
	}
	owned := s.files[:0]
	for _, completion := range s.files {
		if s.ownsAnalysisFilePath(completion.Path) || s.ownsManifestPath(completion.Path) ||
			(cleanSlash(completion.Path) == "go.work" && s.analysisUnit.UnitRoot == ".") {
			owned = append(owned, completion)
		}
	}
	s.files = owned
}

// maxReportedIgnoredContextPaths bounds the diagnostic message when a planner
// sends many context paths that this worker does not treat as local.
const maxReportedIgnoredContextPaths = 5

// ignoredContextPathsDiagnostic reports context paths outside the local module
// closure as one recoverable diagnostic. It is attached to the owned module
// manifest so that analysis-unit diagnostic scoping retains it.
func ignoredContextPathsDiagnostic(absRoot string, modules []Module, ownedModules map[string]bool, ignored []string) (Diagnostic, bool) {
	if len(ignored) == 0 {
		return Diagnostic{}, false
	}
	manifestPath := ""
	for _, module := range modules {
		if ownedModules[module.Dir] && module.ManifestPath != "" {
			manifestPath = cleanSlash(relativePath(absRoot, module.ManifestPath))
			break
		}
	}
	reported := ignored
	suffix := ""
	if len(reported) > maxReportedIgnoredContextPaths {
		suffix = fmt.Sprintf(" (and %d more)", len(reported)-maxReportedIgnoredContextPaths)
		reported = reported[:maxReportedIgnoredContextPaths]
	}
	quoted := make([]string, 0, len(reported))
	for _, path := range reported {
		quoted = append(quoted, fmt.Sprintf("%q", path))
	}
	return Diagnostic{
		Code: "path_confinement", Severity: "warning", Recoverable: true, Path: manifestPath,
		Message: fmt.Sprintf("%d analysis unit context path(s) outside the local module closure were not analyzed: %s%s", len(ignored), strings.Join(quoted, ", "), suffix),
	}, true
}

func (s *scannerState) retainAnalysisScopeDiagnostics() {
	if s.analysisUnit == nil {
		return
	}
	owned := s.diagnostics[:0]
	for _, diagnostic := range s.diagnostics {
		if diagnostic.Path == "" || s.ownsAnalysisFilePath(diagnostic.Path) || s.ownsManifestPath(diagnostic.Path) {
			owned = append(owned, diagnostic)
		}
	}
	s.diagnostics = owned
}

func (s *scannerState) ownsManifestPath(relative string) bool {
	for moduleDir := range s.ownedModules {
		if relativePath(s.root, filepath.Join(moduleDir, "go.mod")) == cleanSlash(relative) {
			return true
		}
	}
	return false
}

func (s *scannerState) retainSemanticStageGraph() {
	if s.analysisUnit == nil || (s.analysisStage != AnalysisUnitStageTyped && s.analysisStage != AnalysisUnitStageSemantic) {
		return
	}
	removedSiteIDs := map[string]bool{}
	for id, site := range s.sites {
		semantic := len(site.Evidence) > 0 && site.Evidence[0].Kind == "semantic"
		if !semantic {
			delete(s.sites, id)
			removedSiteIDs[id] = true
		}
	}
	for id, edge := range s.edges {
		// Structural ownership edges are emitted by every unit so a semantic
		// profile's build units remain connected to their files. Dependency
		// edges are deliberately retained only from the semantic stage; the
		// syntax stage owns source imports and other source-level sites.
		if edge.Phase != "semantic" && edge.Kind != "contains" {
			delete(s.edges, id)
		}
	}
	s.dropCallGraphLimitDiagnosticsForSites(removedSiteIDs)
	s.retainSemanticFileCompletions()
}

func (s *scannerState) retainAnalysisUnitSemanticScope() {
	if s.analysisUnit == nil {
		return
	}
	removedSiteIDs := map[string]bool{}
	for id, site := range s.sites {
		if len(site.Evidence) == 0 || !s.ownsAllSemanticEvidence(site.Evidence) {
			delete(s.sites, id)
			removedSiteIDs[id] = true
		}
	}
	for id, edge := range s.edges {
		if edge.Phase == "semantic" && (len(edge.Evidence) == 0 || !s.ownsAllSemanticEvidence(edge.Evidence)) {
			delete(s.edges, id)
		}
	}
	s.dropCallGraphLimitDiagnosticsForSites(removedSiteIDs)
	s.retainAnalysisScopeDiagnostics()
}

// dropCallGraphLimitDiagnosticsForSites keeps the diagnostic ledger correlated
// with the final site graph. Source boundary sites are intentionally removed
// from semantic unit output, so their diagnostics must not survive without a
// site_id that the consumer can resolve.
func (s *scannerState) dropCallGraphLimitDiagnosticsForSites(siteIDs map[string]bool) {
	if len(siteIDs) == 0 {
		return
	}
	owned := s.diagnostics[:0]
	for _, diagnostic := range s.diagnostics {
		siteID, _ := diagnostic.Properties["site_id"].(string)
		if diagnostic.Code == "go_callgraph_limit" && siteIDs[siteID] {
			delete(s.callGraphLimitDiagIDs, diagnostic.ID)
			continue
		}
		owned = append(owned, diagnostic)
	}
	s.diagnostics = owned
}

func (s *scannerState) ownsAllSemanticEvidence(evidence []Evidence) bool {
	for _, item := range evidence {
		if item.Kind != "semantic" || !s.ownsSourcePath(item.Path) {
			return false
		}
	}
	return true
}

// retainSemanticFileCompletions rebuilds the file ledger after the source
// projection has been removed. A worker invocation has one unkeyed
// file_completed record per path, so retaining syntax counts here would make
// the semantic stream claim sites that it no longer emits. Keep the same
// source paths (plus owned assembly files and manifests) with counts derived
// from the retained semantic sites instead.
func (s *scannerState) retainSemanticFileCompletions() {
	semanticSitesByPath := map[string]int{}
	for _, site := range s.sites {
		if len(site.Evidence) == 0 || site.Evidence[0].Kind != "semantic" {
			continue
		}
		path := cleanSlash(site.Evidence[0].Path)
		if path != "" {
			semanticSitesByPath[path]++
		}
	}
	completions := make([]FileCompletion, 0, len(s.files)+len(s.ownedSourcePaths))
	seen := map[string]bool{}
	for _, completion := range s.files {
		path := cleanSlash(completion.Path)
		if !s.ownsAnalysisFilePath(path) && !s.ownsManifestPath(path) &&
			!(path == "go.work" && s.analysisUnit.UnitRoot == ".") {
			continue
		}
		if !completion.Skipped {
			count := semanticSitesByPath[path]
			completion.DiscoveredSites = count
			completion.EmittedSites = count
			completion.SkippedSites = 0
			completion.Reason = ""
		}
		completions = append(completions, completion)
		seen[path] = true
	}
	for path := range s.ownedSourcePaths {
		if seen[path] {
			continue
		}
		count := semanticSitesByPath[path]
		completions = append(completions, FileCompletion{
			Path: path, DiscoveredSites: count, EmittedSites: count,
		})
	}
	s.files = completions
}

func (s *scannerState) ownsAnalysisFilePath(relative string) bool {
	if s.analysisUnit == nil {
		return true
	}
	relative = cleanSlash(relative)
	if s.ownsSourcePath(relative) {
		return true
	}
	if !s.ownsAuxiliaryPath(relative) {
		return false
	}
	if !isGoAssemblyPath(relative) {
		return true
	}
	absolute := filepath.Clean(filepath.Join(s.root, filepath.FromSlash(relative)))
	if !isWithinRoot(s.root, absolute) {
		return false
	}
	nearestModuleDir := ""
	for moduleDir := range s.moduleResolution.modulesByDir {
		moduleDir = filepath.Clean(moduleDir)
		if !isWithinRoot(moduleDir, absolute) {
			continue
		}
		if nearestModuleDir == "" || len(moduleDir) > len(nearestModuleDir) {
			nearestModuleDir = moduleDir
		}
	}
	return nearestModuleDir != "" && s.ownedModules[nearestModuleDir]
}

func isGoAssemblyPath(path string) bool {
	return strings.EqualFold(filepath.Ext(path), ".s")
}

func (s *scannerState) addModules(modules []Module, work WorkFile) (map[string]Node, error) {
	moduleNodes := make(map[string]Node, len(modules))
	for i := range modules {
		module := &modules[i]
		if !s.moduleIsVisible(module) {
			continue
		}
		workspaceMember := work.Path == "" || s.moduleResolution.workspaceMembers[module.Dir]
		locator := "gomod:" + module.Path
		if module.RelativeDir != "." {
			locator += "#" + module.RelativeDir
		}
		node := Node{
			ID: s.targetID("package_instance", module.Path, module.RelativeDir), Kind: "package_instance",
			Locator: locator, DisplayName: module.Path,
			Properties: map[string]any{
				"ecosystem": "go", "module_path": module.Path, "relative_dir": module.RelativeDir,
				"go_version": module.GoVersion, "toolchain": module.Toolchain, "workspace_member": workspaceMember,
			},
		}
		if module.ManifestPath != "" {
			node.Properties["manifest_path"] = relativePath(s.root, module.ManifestPath)
		}
		if len(module.IgnoredDirectories) > 0 {
			node.Properties["ignored_directories"] = module.IgnoredDirectories
		}
		if err := addNode(s.nodes, node); err != nil {
			return nil, err
		}
		moduleNodes[module.Dir] = node
		manifest := module.ManifestPath
		if manifest == "" {
			manifest = s.root
		}
		s.addStructuralEdge(s.workspaceNodeID, node.ID, "contains", AlwaysCondition(), sourceEvidence(relativePath(s.root, manifest), 1, 1, 1, 1, "workspace module"))
	}
	return moduleNodes, nil
}

func slashBase(relative string) string {
	if index := strings.LastIndexByte(relative, '/'); index >= 0 {
		return relative[index+1:]
	}
	return relative
}

func slashDir(relative string) string {
	if index := strings.LastIndexByte(relative, '/'); index >= 0 {
		return relative[:index]
	}
	return "."
}

func isGoSourceFileName(name string) bool {
	return strings.HasSuffix(name, ".go") && !strings.HasPrefix(name, ".") && !strings.HasPrefix(name, "_")
}

func (s *scannerState) readRegularSourceFile(path string) ([]byte, error) {
	if s.confinedFiles != nil {
		if resolved, ok := s.confinedFiles.resolve(path); ok {
			return os.ReadFile(resolved)
		}
	}
	return readRegularFileWithinRoot(s.root, path)
}

func (s *scannerState) discoverAndParseFiles(modules []Module, requestedPaths map[string]bool) ([]*sourceFile, error) {
	var paths []string
	parsedItems := 0
	if s.analysisUnit != nil {
		s.reportProgress("go_syntax", "progress", 0)
	}
	var entries []repositoryFileEntry
	var err error
	if requestedPaths != nil {
		requested := make([]string, 0, len(requestedPaths))
		for relative := range requestedPaths {
			if isGoSourceFileName(slashBase(relative)) {
				requested = append(requested, relative)
			}
		}
		sort.Strings(requested)
		entries, err = repositoryFileEntriesForPaths(s.root, s.inventory, requested)
	} else {
		entries, err = repositoryFileEntriesFiltered(s.root, s.inventory, func(_, base string) bool {
			return isGoSourceFileName(base)
		})
	}
	if err != nil {
		return nil, fmt.Errorf("discover Go files: %w", err)
	}
	for _, candidate := range entries {
		path := candidate.path
		entry := candidate.entry
		if entry.Type()&os.ModeSymlink != 0 {
			if isGoSourceFileName(entry.Name()) {
				originalPath := relativePath(s.root, path)
				if requestedPaths != nil && !requestedPaths[originalPath] {
					continue
				}
				if !s.ownsSourcePath(originalPath) {
					continue
				}
				ledgerPath := originalPath
				code := "go_source_symlink_skipped"
				reason := fmt.Sprintf("Go source symlink %s was not followed in safe mode", originalPath)
				if resolved, resolveErr := filepath.EvalSymlinks(path); resolveErr != nil || !isWithinRoot(s.root, resolved) {
					ledgerPath = skippedMetadataPath(originalPath)
					code = "path_confinement"
					reason = fmt.Sprintf("Go source symlink %s could not be confined to the scan root", originalPath)
					if resolveErr != nil {
						reason += fmt.Sprintf(": %v", resolveErr)
					}
				}
				s.diagnostics = append(s.diagnostics, Diagnostic{
					Code: code, Severity: "warning", Message: reason, Path: ledgerPath, Recoverable: true,
				})
				s.files = append(s.files, FileCompletion{
					Path: ledgerPath, DiscoveredSites: 1, SkippedSites: 1, Skipped: true, Reason: reason,
				})
				parsedItems++
				s.reportProgress("go_syntax", "progress", parsedItems)
			}
			continue
		}
		if isGoSourceFileName(entry.Name()) {
			relative := relativePath(s.root, path)
			if requestedPaths == nil || requestedPaths[relative] {
				paths = append(paths, path)
			}
		}
	}
	sort.Strings(paths)
	sources := make([]*sourceFile, 0, len(paths))
	for _, path := range paths {
		sourceBytes, readErr := s.readRegularSourceFile(path)
		rel := relativePath(s.root, path)
		owned := s.ownsSourcePath(rel)
		if readErr != nil {
			if !owned {
				continue
			}
			ledgerPath := rel
			code := "go_file_read"
			if errors.Is(readErr, errPathConfinement) {
				ledgerPath = skippedMetadataPath(rel)
				code = "path_confinement"
			}
			reason := fmt.Sprintf("Go source %s could not be read: %v", rel, readErr)
			s.diagnostics = append(s.diagnostics, Diagnostic{Code: code, Severity: "error", Message: reason, Path: ledgerPath, Recoverable: true})
			s.files = append(s.files, FileCompletion{
				Path: ledgerPath, DiscoveredSites: 1, SkippedSites: 1, Skipped: true,
				Reason: reason,
			})
			parsedItems++
			s.reportProgress("go_syntax", "progress", parsedItems)
			continue
		}
		module := moduleForPath(modules, path)
		if module == nil {
			module = &modules[0]
		}
		fset := token.NewFileSet()
		parsed, parseErr := parser.ParseFile(fset, path, sourceBytes, parser.ParseComments|parser.AllErrors|parser.SkipObjectResolution)
		condition, conditionText, conditionErr := parseBuildCondition(sourceBytes)
		if conditionErr != nil {
			if owned {
				s.unsupported++
				s.diagnostics = append(s.diagnostics, Diagnostic{Code: "go_build_constraint", Severity: "warning", Message: conditionErr.Error(), Path: rel, Recoverable: true})
			}
		}
		packageName := "unknown"
		if parsed != nil && parsed.Name != nil {
			packageName = parsed.Name.Name
		}
		if filenameCondition, filenameText, ok := buildConditionFromFilename(filepath.Base(path)); ok {
			condition = combineConditions(condition, filenameCondition)
			conditionText = joinConditionText(conditionText, filenameText)
		}
		if parsed != nil && hasCgoImport(parsed) {
			condition = combineConditions(condition, buildTagCondition("cgo"))
			conditionText = joinConditionText(conditionText, "cgo")
		}
		source := &sourceFile{
			AbsPath: path, RelPath: rel, Dir: filepath.Dir(path), Module: module,
			PackageName: packageName, IsTest: strings.HasSuffix(path, "_test.go"), Generated: isGenerated(sourceBytes),
			Condition: condition, ConditionText: conditionText, AST: parsed, FileSet: fset, Source: sourceBytes, ParseErr: parseErr,
		}
		source.ImportPath = packageImportPath(s.root, *module, source.Dir)
		source.FileNodeID = s.targetID("file", module.Path, source.RelPath)
		if parseErr != nil {
			if owned {
				s.unsupported++
				evidence := sourceEvidence(rel, 1, 1, 1, 1, "parse error")
				s.diagnostics = append(s.diagnostics, Diagnostic{Code: "go_parse_error", Severity: "warning", Message: parseErr.Error(), Path: rel, Evidence: evidence, Recoverable: true})
			}
		}
		sources = append(sources, source)
		if owned {
			parsedItems++
			s.reportProgress("go_syntax", "progress", parsedItems)
		}
	}
	if s.analysisUnit != nil {
		s.reportProgress("go_syntax", "completed", parsedItems)
	}
	return sources, nil
}

// discoverSourceMetadata builds the package grouping context without parsing
// every file in the repository. Syntax source batches parse only their owned
// paths; context modules still need package names and stable file identities so
// imports can resolve to declarations emitted by another unit.
func (s *scannerState) discoverSourceMetadata(modules []Module, parsedSources []*sourceFile) ([]*sourceFile, error) {
	parsedByPath := make(map[string]*sourceFile, len(parsedSources))
	parsedByDir := make(map[string][]*sourceFile)
	ownedDirs := make(map[string]bool)
	for _, source := range parsedSources {
		parsedByPath[source.RelPath] = source
		parsedByDir[source.Dir] = append(parsedByDir[source.Dir], source)
		if s.ownsSourcePath(source.RelPath) {
			ownedDirs[source.Dir] = true
		}
	}

	type metadataCandidate struct {
		rel    string
		abs    string
		dir    string
		isTest bool
		module *Module
	}

	byDir := map[string][]metadataCandidate{}
	alreadySorted := false
	if s.analysisUnit != nil {
		alreadySorted = true
		type dirEntryInfo struct {
			absDir  string
			module  *Module
			visible bool
		}
		dirInfoCache := map[string]dirEntryInfo{}
		contextPaths := s.analysisUnit.ContextPaths
		if s.analysisUnit.ContractVersion == LegacyAnalysisUnitContractVersion && len(contextPaths) == 0 {
			contextPaths = s.analysisUnit.SourcePaths
		}
		for _, relative := range contextPaths {
			if !s.contextSourcePaths[relative] {
				continue
			}
			base := slashBase(relative)
			if !isGoSourceFileName(base) {
				continue
			}
			if s.inventory != nil {
				if !s.inventory.contains(relative) {
					continue
				}
			} else if pathInSkippedDirectory(relative) {
				continue
			}
			relDir := slashDir(relative)
			info, cached := dirInfoCache[relDir]
			if !cached {
				absDir := s.root
				if relDir != "." {
					absDir = filepath.Join(s.root, filepath.FromSlash(relDir))
				}
				module := moduleForPath(modules, absDir)
				info = dirEntryInfo{
					absDir:  absDir,
					module:  module,
					visible: module != nil && s.moduleIsVisible(module),
				}
				dirInfoCache[relDir] = info
			}
			if !info.visible {
				continue
			}
			byDir[info.absDir] = append(byDir[info.absDir], metadataCandidate{
				rel:    relative,
				abs:    filepath.Join(info.absDir, base),
				dir:    info.absDir,
				isTest: strings.HasSuffix(base, "_test.go"),
				module: info.module,
			})
		}
	} else {
		entries, err := repositoryFileEntriesFiltered(s.root, s.inventory, func(_, base string) bool {
			return isGoSourceFileName(base)
		})
		if err != nil {
			return nil, fmt.Errorf("discover Go source metadata: %w", err)
		}
		for _, candidate := range entries {
			if candidate.entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			absPath := candidate.path
			relative := relativePath(s.root, absPath)
			module := moduleForPath(modules, absPath)
			if module == nil || !s.moduleIsVisible(module) {
				continue
			}
			dir := filepath.Dir(absPath)
			byDir[dir] = append(byDir[dir], metadataCandidate{
				rel:    relative,
				abs:    absPath,
				dir:    dir,
				isTest: strings.HasSuffix(absPath, "_test.go"),
				module: module,
			})
		}
	}

	checkRegular := func(cand metadataCandidate) (bool, error) {
		if _, parsed := parsedByPath[cand.rel]; parsed {
			return true, nil
		}
		if s.analysisUnit == nil {
			// Non-unit branch already filtered symlinks via DirEntry.
			return true, nil
		}
		info, err := os.Lstat(cand.abs)
		if os.IsNotExist(err) {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("discover Go source metadata: inspect %s: %w", cand.rel, err)
		}
		return info.Mode().IsRegular(), nil
	}

	metadata := make([]*sourceFile, 0, len(byDir)*2)
	addMeta := func(cand metadataCandidate, packageName string) {
		if _, parsed := parsedByPath[cand.rel]; parsed {
			return
		}
		source := &sourceFile{
			AbsPath: cand.abs, RelPath: cand.rel, Dir: cand.dir, Module: cand.module,
			PackageName: packageName, IsTest: cand.isTest,
			Condition: AlwaysCondition(),
		}
		source.ImportPath = packageImportPath(s.root, *cand.module, cand.dir)
		metadata = append(metadata, source)
	}

	dirs := make([]string, 0, len(byDir))
	for dir := range byDir {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)

	for _, dir := range dirs {
		candidates := byDir[dir]
		if !alreadySorted {
			sort.Slice(candidates, func(left, right int) bool {
				return candidates[left].rel < candidates[right].rel
			})
		}

		firstIdx := -1
		firstNonTestIdx := -1
		for idx, cand := range candidates {
			if firstIdx >= 0 && firstNonTestIdx >= 0 {
				break
			}
			if firstIdx >= 0 && cand.isTest {
				continue
			}
			ok, err := checkRegular(cand)
			if err != nil {
				return nil, err
			}
			if !ok {
				continue
			}
			if firstIdx < 0 {
				firstIdx = idx
			}
			if !cand.isTest && firstNonTestIdx < 0 {
				firstNonTestIdx = idx
			}
		}
		if firstIdx < 0 {
			continue
		}

		if !ownedDirs[dir] {
			// Unowned package directories only contribute group.Files[0].RelPath
			// (for packageEvidence) and group.BaseName (from the first non-test
			// file, or the first file if only tests exist). Read at most 1 file.
			if firstNonTestIdx >= 0 {
				nonTest := candidates[firstNonTestIdx]
				if _, parsed := parsedByPath[nonTest.rel]; !parsed {
					addMeta(nonTest, readPackageNameMetadata(nonTest.abs))
				}
				if firstIdx != firstNonTestIdx {
					addMeta(candidates[firstIdx], "unknown")
				}
			} else {
				first := candidates[firstIdx]
				if _, parsed := parsedByPath[first.rel]; !parsed {
					addMeta(first, readPackageNameMetadata(first.abs))
				}
			}
			continue
		}

		// Owned package directory: preserve BaseName, group.Files[0].RelPath,
		// and all build variants (normal, internal_test, external_test).
		baseName := ""
		addedFirst := false
		if firstNonTestIdx >= 0 {
			nonTest := candidates[firstNonTestIdx]
			if parsed := parsedByPath[nonTest.rel]; parsed != nil {
				baseName = parsed.PackageName
			} else {
				baseName = readPackageNameMetadata(nonTest.abs)
				addMeta(nonTest, baseName)
			}
			if firstIdx == firstNonTestIdx {
				addedFirst = true
			}
		} else {
			first := candidates[firstIdx]
			if parsed := parsedByPath[first.rel]; parsed != nil {
				baseName = strings.TrimSuffix(parsed.PackageName, "_test")
			} else {
				pkgName := readPackageNameMetadata(first.abs)
				baseName = strings.TrimSuffix(pkgName, "_test")
				addMeta(first, pkgName)
			}
			addedFirst = true
		}

		hasInternal := false
		hasExternal := false
		for _, parsed := range parsedByDir[dir] {
			if !parsed.IsTest {
				continue
			}
			if parsed.PackageName == baseName {
				hasInternal = true
			} else {
				hasExternal = true
			}
		}
		if !addedFirst {
			first := candidates[firstIdx]
			if parsed := parsedByPath[first.rel]; parsed != nil {
				if parsed.IsTest {
					if parsed.PackageName == baseName {
						hasInternal = true
					} else {
						hasExternal = true
					}
				}
			} else {
				pkgName := readPackageNameMetadata(first.abs)
				addMeta(first, pkgName)
				if first.isTest {
					if pkgName == baseName {
						hasInternal = true
					} else {
						hasExternal = true
					}
				}
			}
		}
		if hasInternal && hasExternal {
			continue
		}
		for idx, cand := range candidates {
			if !cand.isTest || idx == firstIdx {
				continue
			}
			if _, parsed := parsedByPath[cand.rel]; parsed {
				continue
			}
			ok, err := checkRegular(cand)
			if err != nil {
				return nil, err
			}
			if !ok {
				continue
			}
			pkgName := readPackageNameMetadata(cand.abs)
			if pkgName == baseName {
				if !hasInternal {
					hasInternal = true
					addMeta(cand, pkgName)
				}
			} else {
				if !hasExternal {
					hasExternal = true
					addMeta(cand, pkgName)
				}
			}
			if hasInternal && hasExternal {
				break
			}
		}
	}

	sort.Slice(metadata, func(left, right int) bool { return metadata[left].RelPath < metadata[right].RelPath })
	return metadata, nil
}

func readPackageNameMetadata(file string) string {
	handle, err := os.Open(file)
	if err != nil {
		return "unknown"
	}
	defer handle.Close()
	scanner := bufio.NewScanner(handle)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "//") || strings.HasPrefix(line, "/*") || strings.HasPrefix(line, "*") {
			continue
		}
		if strings.HasPrefix(line, "package ") {
			name := strings.TrimSpace(strings.TrimPrefix(line, "package "))
			if index := strings.IndexAny(name, " \t{"); index >= 0 {
				name = name[:index]
			}
			if name != "" {
				return name
			}
		}
		// Build constraints and package comments precede the declaration. Any
		// other first token means the file is malformed; grouping it as unknown
		// keeps the context target while the owned parse reports the error.
	}
	return "unknown"
}

func mergeParsedSourceMetadata(metadata, parsed []*sourceFile) []*sourceFile {
	if len(metadata) == 0 {
		return parsed
	}
	byPath := make(map[string]*sourceFile, len(metadata)+len(parsed))
	for _, source := range metadata {
		byPath[source.RelPath] = source
	}
	for _, source := range parsed {
		byPath[source.RelPath] = source
	}
	merged := make([]*sourceFile, 0, len(byPath))
	for _, source := range byPath {
		merged = append(merged, source)
	}
	sort.Slice(merged, func(left, right int) bool { return merged[left].RelPath < merged[right].RelPath })
	return merged
}

func (s *scannerState) addPackagesAndFiles(sources []*sourceFile, moduleNodes map[string]Node, contextSources []*sourceFile) (map[string][]*packageGroup, error) {
	groupsByDir := map[string]*packageGroup{}
	allSources := contextSources
	if allSources == nil {
		allSources = sources
	}
	for _, source := range allSources {
		group := groupsByDir[source.Dir]
		if group == nil {
			group = &packageGroup{Dir: source.Dir, ImportPath: source.ImportPath, Module: source.Module, Variants: map[string]Node{}}
			groupsByDir[source.Dir] = group
		}
		group.Files = append(group.Files, source)
		if !source.IsTest && group.BaseName == "" {
			group.BaseName = source.PackageName
		}
	}

	groupsByImport := map[string][]*packageGroup{}
	dirs := make([]string, 0, len(groupsByDir))
	for dir := range groupsByDir {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)
	for _, dir := range dirs {
		group := groupsByDir[dir]
		if !s.moduleIsVisible(group.Module) {
			continue
		}
		ownedFiles := make([]*sourceFile, 0, len(group.Files))
		for _, source := range group.Files {
			if s.ownsSourcePath(source.RelPath) {
				ownedFiles = append(ownedFiles, source)
			}
		}
		ownedGroup := len(ownedFiles) > 0
		if group.BaseName == "" && len(group.Files) > 0 {
			group.BaseName = strings.TrimSuffix(group.Files[0].PackageName, "_test")
		}
		// The repository-relative module directory distinguishes independent module
		// instances that intentionally declare the same module and package paths.
		// This identity migration is cache-safe because scan cache keys include the
		// exact worker artifact digest and therefore reject graphs from older workers.
		moduleInstanceScope := group.Module.RelativeDir
		packageNode := Node{
			ID: s.packageNodeID(group.Module.Path, moduleInstanceScope, group.ImportPath), Kind: "module",
			Locator: "go-package:" + group.ImportPath, DisplayName: group.ImportPath,
			Properties: map[string]any{
				"language": "go", "module_path": group.Module.Path, "package_path": group.ImportPath, "package_name": group.BaseName,
				"relative_dir": relativePath(s.root, dir), "vendor": isVendorDirectory(s.root, dir),
			},
		}
		if group.Module.ManifestPath != "" {
			packageNode.Properties["manifest_path"] = relativePath(s.root, group.Module.ManifestPath)
		}
		if err := addNode(s.nodes, packageNode); err != nil {
			return nil, err
		}
		group.PackageNode = packageNode
		moduleNode := moduleNodes[group.Module.Dir]
		packageEvidence := sourceEvidence(group.Files[0].RelPath, 1, 1, 1, 1, "package declaration")
		s.addStructuralEdge(moduleNode.ID, packageNode.ID, "contains", AlwaysCondition(), packageEvidence)

		if !ownedGroup {
			// Context package declarations are retained so a source unit can
			// resolve a local replacement/workspace import.  Their source graph
			// belongs to another unit and is emitted by that unit.
			groupsByImport[group.ImportPath] = append(groupsByImport[group.ImportPath], group)
			continue
		}
		groupsByImport[group.ImportPath] = append(groupsByImport[group.ImportPath], group)

		variants := variantsForGroup(group)
		for _, variant := range variants {
			unit := Node{
				ID: profileScopedID("build_unit", s.workspaceIdentity, s.structuralProfileID(), group.Module.Path, moduleInstanceScope, group.ImportPath, variant), Kind: "build_unit",
				Locator: "go-unit:" + group.ImportPath + "#" + variant, DisplayName: group.ImportPath + " (" + variant + ")",
				Properties: map[string]any{"language": "go", "package_path": group.ImportPath, "variant": variant, "profile_id": s.structuralProfileID()},
			}
			if err := addNode(s.nodes, unit); err != nil {
				return nil, err
			}
			group.Variants[variant] = unit
			s.addStructuralEdge(packageNode.ID, unit.ID, "contains", AlwaysCondition(), packageEvidence)
		}

		for _, source := range ownedFiles {
			fileNode := Node{
				ID: source.FileNodeID, Kind: "file", Locator: "file:" + source.RelPath, DisplayName: source.RelPath,
				Properties: map[string]any{
					"language": "go", "path": source.RelPath, "package_path": group.ImportPath, "package_name": source.PackageName,
					"generated": source.Generated, "test": source.IsTest, "build_constraint": source.ConditionText,
					"content_hash": contentHash(source.Source),
				},
			}
			if group.Module.ManifestPath != "" {
				fileNode.Properties["manifest_path"] = relativePath(s.root, group.Module.ManifestPath)
			}
			if err := addNode(s.nodes, fileNode); err != nil {
				return nil, err
			}
			for _, variant := range variantsForFile(group, source) {
				if unit, ok := group.Variants[variant]; ok {
					s.addStructuralEdge(unit.ID, fileNode.ID, "contains", source.Condition, sourceEvidence(source.RelPath, 1, 1, 1, 1, ""))
				}
			}
		}
	}
	return groupsByImport, nil
}

func (s *scannerState) addAssemblyBoundaries(
	modules []Module,
	moduleNodes map[string]Node,
	groups map[string][]*packageGroup,
) (int, error) {
	var requestedAssembly []string
	if s.analysisUnit != nil {
		if len(s.analysisUnit.AuxiliaryPaths) == 0 {
			return 0, nil
		}
		for _, aux := range s.analysisUnit.AuxiliaryPaths {
			base := slashBase(aux)
			if isGoAssemblyPath(base) && !strings.HasPrefix(base, ".") && !strings.HasPrefix(base, "_") && s.ownsAnalysisFilePath(aux) {
				requestedAssembly = append(requestedAssembly, aux)
			}
		}
		if len(requestedAssembly) == 0 {
			return 0, nil
		}
	}
	var paths []string
	discovered := 0
	groupsByDir := map[string]*packageGroup{}
	for _, candidates := range groups {
		for _, group := range candidates {
			groupsByDir[filepath.Clean(group.Dir)] = group
		}
	}
	var entries []repositoryFileEntry
	var err error
	if s.analysisUnit != nil {
		entries, err = repositoryFileEntriesForPaths(s.root, s.inventory, requestedAssembly)
	} else {
		entries, err = repositoryFileEntriesFiltered(s.root, s.inventory, func(_, base string) bool {
			return isGoAssemblyPath(base) && !strings.HasPrefix(base, ".") && !strings.HasPrefix(base, "_")
		})
	}
	if err != nil {
		return discovered, fmt.Errorf("discover Go assembly files: %w", err)
	}
	for _, candidate := range entries {
		path := candidate.path
		entry := candidate.entry
		if !strings.HasSuffix(strings.ToLower(entry.Name()), ".s") ||
			strings.HasPrefix(entry.Name(), ".") || strings.HasPrefix(entry.Name(), "_") {
			continue
		}
		relative := relativePath(s.root, path)
		if s.analysisUnit != nil && !s.ownsAnalysisFilePath(relative) {
			continue
		}
		discovered++
		if entry.Type()&os.ModeSymlink != 0 {
			reason := "Go assembly symlink was not followed in safe mode"
			s.diagnostics = append(s.diagnostics, Diagnostic{
				Code: "go_assembly_symlink_skipped", Severity: "warning", Message: reason,
				Path: relative, Recoverable: true,
			})
			s.files = append(s.files, FileCompletion{
				Path: relative, DiscoveredSites: 1, SkippedSites: 1, Skipped: true, Reason: reason,
			})
			continue
		}
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		sourceBytes, readErr := readRegularFileWithinRoot(s.root, path)
		relative := relativePath(s.root, path)
		if readErr != nil {
			reason := fmt.Sprintf("Go assembly %s could not be read: %v", relative, readErr)
			s.diagnostics = append(s.diagnostics, Diagnostic{
				Code: "go_assembly_read", Severity: "warning", Message: reason, Path: relative, Recoverable: true,
			})
			s.files = append(s.files, FileCompletion{
				Path: relative, DiscoveredSites: 1, SkippedSites: 1, Skipped: true, Reason: reason,
			})
			continue
		}
		module := moduleForPath(modules, path)
		if module == nil {
			module = &modules[0]
		}
		condition, conditionText, conditionErr := parseBuildCondition(sourceBytes)
		if conditionErr != nil {
			s.unsupported++
			s.diagnostics = append(s.diagnostics, Diagnostic{
				Code: "go_build_constraint", Severity: "warning", Message: conditionErr.Error(), Path: relative, Recoverable: true,
			})
		}
		if filenameCondition, filenameText, ok := buildConditionFromFilename(filepath.Base(path)); ok {
			condition = combineConditions(condition, filenameCondition)
			conditionText = joinConditionText(conditionText, filenameText)
		}
		fileNodeID := s.targetID("file", module.Path, relative)
		fileNode := Node{
			ID: fileNodeID, Kind: "file", Locator: "file:" + relative, DisplayName: relative,
			Properties: map[string]any{
				"language": "go", "path": relative, "package_path": packageImportPath(s.root, *module, filepath.Dir(path)),
				"assembly": true, "generated": false, "build_constraint": conditionText,
				"content_hash": contentHash(sourceBytes),
			},
		}
		if module.ManifestPath != "" {
			fileNode.Properties["manifest_path"] = relativePath(s.root, module.ManifestPath)
		}
		if err := addNode(s.nodes, fileNode); err != nil {
			return discovered, err
		}
		assemblyEvidence := sourceEvidence(relative, 1, 1, 1, 1, "Go assembly source")
		if group := groupsByDir[filepath.Clean(filepath.Dir(path))]; group != nil {
			variants := make([]string, 0, len(group.Variants))
			for variant := range group.Variants {
				variants = append(variants, variant)
			}
			sort.Strings(variants)
			for _, variant := range variants {
				s.addStructuralEdge(group.Variants[variant].ID, fileNodeID, "contains", condition, assemblyEvidence)
			}
		} else if moduleNode, ok := moduleNodes[module.Dir]; ok {
			s.addStructuralEdge(
				moduleNode.ID, fileNodeID, "contains", condition, assemblyEvidence,
			)
		}
		source := &sourceFile{
			AbsPath: path, RelPath: relative, Dir: filepath.Dir(path), Module: module,
			ImportPath: packageImportPath(s.root, *module, filepath.Dir(path)), Condition: condition,
			ConditionText: conditionText, Source: sourceBytes, FileNodeID: fileNodeID,
		}
		emitted := 0
		scanner := bufio.NewScanner(bytes.NewReader(sourceBytes))
		for lineNumber := 1; scanner.Scan(); lineNumber++ {
			line := scanner.Text()
			fields := strings.Fields(strings.TrimSpace(line))
			if len(fields) < 2 || fields[0] != "TEXT" {
				continue
			}
			symbol := strings.TrimSuffix(fields[1], ",")
			symbol = strings.TrimSuffix(symbol, "(SB)")
			symbol = strings.TrimPrefix(symbol, "·")
			if symbol == "" {
				continue
			}
			column := strings.Index(line, fields[0]) + 1
			endColumn := len(line) + 1
			evidence := sourceEvidence(relative, lineNumber, column, lineNumber, endColumn, strings.TrimSpace(line))
			s.addUnresolvedCallGraphBoundary(
				source, symbol, "assembly_implementation", "assembly_implementation_boundary",
				"Go assembly implementation is outside the SSA call graph", evidence,
			)
			emitted++
		}
		completion := FileCompletion{Path: relative, DiscoveredSites: emitted, EmittedSites: emitted}
		if scanErr := scanner.Err(); scanErr != nil {
			completion.DiscoveredSites++
			completion.SkippedSites = 1
			completion.Skipped = true
			completion.Reason = "Go assembly could not be fully read"
		}
		s.files = append(s.files, completion)
	}
	return discovered, nil
}

func (s *scannerState) addModuleRequirements(modules []Module, work WorkFile, moduleNodes map[string]Node) {
	workReplacements := map[string]Replacement{}
	for _, replacement := range work.Replacements {
		workReplacements[replacement.OldPath+"@"+replacement.OldVersion] = replacement
		if replacement.OldVersion == "" {
			workReplacements[replacement.OldPath+"@"] = replacement
		}
	}
	for _, module := range modules {
		if s.analysisUnit != nil && !s.ownsAuxiliaryPath(relativePath(s.root, module.ManifestPath)) {
			continue
		}
		sourceNode := moduleNodes[module.Dir]
		moduleReplacements := map[string]Replacement{}
		for _, replacement := range module.Replacements {
			moduleReplacements[replacement.OldPath+"@"+replacement.OldVersion] = replacement
			if replacement.OldVersion == "" {
				moduleReplacements[replacement.OldPath+"@"] = replacement
			}
		}
		for _, requirement := range module.Requirements {
			replacement := Replacement{}
			hasReplacement := false
			workReplacement := false
			if s.moduleResolution.workspaceMembers[module.Dir] {
				replacement, hasReplacement = findReplacement(workReplacements, requirement)
				workReplacement = hasReplacement
			}
			if !hasReplacement {
				replacement, hasReplacement = findReplacement(moduleReplacements, requirement)
			}
			status := "external"
			var targetIDs []string
			targetModulePath := requirement.Path
			targetVersion := requirement.Version
			targetDisplay := targetModulePath
			targetProperties := map[string]any{"ecosystem": "go", "module_path": targetModulePath, "version": targetVersion, "external": true}
			if !hasReplacement {
				for _, local := range s.moduleResolution.requirementTargets(module, requirement) {
					if target, ok := moduleNodes[local.Dir]; ok {
						targetIDs = append(targetIDs, target.ID)
					}
				}
			}
			if hasReplacement {
				targetProperties["replace_path"] = replacement.NewPath
				targetProperties["replace_version"] = replacement.NewVersion
				targetProperties["requested_module_path"] = requirement.Path
				targetProperties["requested_version"] = requirement.Version
				if replacement.NewVersion != "" {
					targetModulePath = replacement.NewPath
					targetVersion = replacement.NewVersion
					targetDisplay = targetModulePath
					targetProperties["module_path"] = targetModulePath
					targetProperties["version"] = targetVersion
				}
				baseModule := module
				if workReplacement {
					baseModule.Dir = filepath.Dir(work.Path)
				}
				if localDir, local, reason := resolveLocalReplacement(s.root, baseModule, replacement); local {
					if targetModule, ok := s.moduleResolution.modulesByDir[localDir]; ok {
						targetIDs = append(targetIDs, moduleNodes[targetModule.Dir].ID)
					} else {
						s.diagnostics = append(s.diagnostics, Diagnostic{
							Code: "go_replace_target", Severity: "warning", Recoverable: true, Path: relativePath(s.root, module.ManifestPath),
							Message: fmt.Sprintf("local replacement %q has no discovered go.mod", replacement.NewPath),
						})
					}
				} else if reason != "" {
					s.diagnostics = append(s.diagnostics, Diagnostic{
						Code: "path_confinement", Severity: "warning", Recoverable: true, Path: relativePath(s.root, module.ManifestPath), Message: reason,
					})
				}
			}
			sort.Strings(targetIDs)
			targetIDs = deduplicateSortedStrings(targetIDs)
			if len(targetIDs) == 0 {
				locator := "gomod:" + targetModulePath + "@" + targetVersion
				targetProperties["target_kind"] = "package_instance"
				targetID := s.targetID("external_system", requirement.Path, requirement.Version, replacement.NewPath, replacement.NewVersion)
				targetNode := Node{ID: targetID, Kind: "external_system", Locator: locator, DisplayName: targetDisplay, Properties: targetProperties}
				if err := addNode(s.nodes, targetNode); err != nil {
					s.diagnostics = append(s.diagnostics, Diagnostic{Code: "identity_conflict", Severity: "error", Message: err.Error(), Recoverable: false})
				}
				targetIDs = []string{targetID}
			} else if len(targetIDs) == 1 {
				status = "resolved"
			} else {
				status = "candidates"
			}
			relManifest := relativePath(s.root, module.ManifestPath)
			evidence := sourceEvidence(relManifest, requirement.Line, 1, requirement.Line, 1, requirement.Path+" "+requirement.Version)
			siteID := s.scopedID("site", relManifest, strconv.Itoa(requirement.Line), "module_requirement", requirement.Path)
			site := Site{
				ID: siteID, Source: sourceNode.ID, Kind: "module_requirement", Specifier: requirement.Path,
				ResolutionStatus: status, TargetIDs: targetIDs, ProfileID: s.profile.ID,
				Condition: AlwaysCondition(), Precision: "exact", Evidence: evidence,
			}
			if requirement.Indirect {
				site.Reason = indirectRequirementReason
			}
			s.addSiteWithEdges(site, "depends_on")
		}
	}
}

// addModuleTools records the packages that go.mod names in tool directives. They
// replace blank imports in a tools.go file and are recorded like them.
func (s *scannerState) addModuleTools(modules []Module, moduleNodes map[string]Node, groups map[string][]*packageGroup) {
	for _, module := range modules {
		manifest := relativePath(s.root, module.ManifestPath)
		if s.analysisUnit != nil && !s.ownsAuxiliaryPath(manifest) {
			continue
		}
		for _, tool := range module.Tools {
			site := Site{
				ID:     s.scopedID("site", manifest, strconv.Itoa(tool.Line), "tool", tool.PackagePath),
				Source: moduleNodes[module.Dir].ID, Kind: "side_effect_import", Specifier: tool.PackagePath,
				ProfileID: s.profile.ID, Condition: AlwaysCondition(), Precision: "exact",
				Evidence: sourceEvidence(manifest, tool.Line, 1, tool.Line, 1, "tool "+tool.PackagePath),
			}
			site.ResolutionStatus, site.TargetIDs = s.classifyImport(&module, tool.PackagePath, groups)
			switch site.ResolutionStatus {
			case "unresolved":
				site.Precision, site.Reason = "heuristic", missingLocalPackageReason
				site.TargetIDs = []string{s.addMissingPackageNode(tool.PackagePath)}
			case "external":
				site.TargetIDs = []string{s.addExternalNode("external_system", "go-import:"+tool.PackagePath, tool.PackagePath, externalPackageProperties(tool.PackagePath))}
			}
			s.addSiteWithEdges(site, "side_effect_imports")
		}
	}
}

// classifyImport decides what an import path names for importer. It returns the
// package nodes when the status is resolved or candidates.
func (s *scannerState) classifyImport(importer *Module, importPath string, groups map[string][]*packageGroup) (status string, packageIDs []string) {
	for _, target := range resolveLocalGroups(importer, importPath, groups, s.moduleResolution) {
		packageIDs = append(packageIDs, target.PackageNode.ID)
	}
	switch {
	case len(packageIDs) > 1:
		return "candidates", packageIDs
	case len(packageIDs) == 1:
		return "resolved", packageIDs
	case !importableStandardPackages[importPath] && s.isMissingLocalPackage(importer, importPath):
		return "unresolved", nil
	default:
		return "external", nil
	}
}

func (s *scannerState) extractFileDependencies(source *sourceFile, groups map[string][]*packageGroup) {
	discoveredBefore := len(s.sites)
	if source.AST == nil {
		s.files = append(s.files, FileCompletion{
			Path: source.RelPath, DiscoveredSites: 1, SkippedSites: 1, Skipped: true,
			Reason: "Go syntax could not be parsed",
		})
		return
	}
	for _, spec := range source.AST.Imports {
		value, err := strconv.Unquote(spec.Path.Value)
		position := source.FileSet.Position(spec.Pos())
		end := source.FileSet.Position(spec.End())
		evidence := sourceEvidence(source.RelPath, position.Line, position.Column, end.Line, end.Column, spec.Path.Value)
		bindingEvidence := importBindingEvidence(spec, evidence)
		if err != nil || value == "" {
			s.addUnresolvedSite(source, "import", spec.Path.Value, "invalid import path literal", bindingEvidence)
			continue
		}
		switch value {
		case "unsafe":
			s.addUnresolvedCallGraphBoundary(
				source, value, "unsafe", "unsafe_callgraph_boundary",
				"unsafe operations can cross the statically modeled Go call graph boundary", evidence,
			)
		case "plugin":
			s.addUnresolvedCallGraphBoundary(
				source, value, "plugin", "plugin_dynamic_symbol_boundary",
				"plugin loading and symbol lookup can introduce runtime-only call targets", evidence,
			)
		}
		if value == "C" {
			boundaryEvidence := goCallGraphBoundaryEvidence(evidence, "cgo_import", "cgo_native_boundary")
			siteID := s.addExternalSite(
				source, "cgo_import", value, "links", "native_library", "native-toolchain:c", "C toolchain",
				boundaryEvidence, map[string]any{"language": "c", "cgo": true, "native_kind": "toolchain"},
			)
			s.addCallGraphLimitDiagnostic(
				siteID, "cgo_import", "cgo_native_boundary",
				"cgo calls and native callbacks are outside the closed-world Go call graph",
			)
			continue
		}
		if strings.HasPrefix(value, ".") || strings.Contains(value, "\\") {
			s.addUnresolvedSite(source, importSiteKind(spec), value, "relative or non-canonical imports are not resolved in module mode", bindingEvidence)
			continue
		}
		switch status, targetIDs := s.classifyImport(source.Module, value, groups); status {
		case "unresolved":
			s.addMissingPackageSite(source, importSiteKind(spec), value, bindingEvidence)
		case "external":
			s.addExternalSite(source, importSiteKind(spec), value, importEdgeKind(spec), "external_system", "go-import:"+value, value, bindingEvidence, externalPackageProperties(value))
		default:
			siteID := s.scopedID("site", source.RelPath, strconv.Itoa(position.Offset), "import", value)
			site := Site{
				ID: siteID, Source: source.FileNodeID, Kind: importSiteKind(spec), Specifier: value,
				ResolutionStatus: status, TargetIDs: targetIDs, ProfileID: s.profile.ID,
				Condition: source.Condition, Precision: "exact", Evidence: bindingEvidence,
			}
			s.addSiteWithEdges(site, importEdgeKind(spec))
		}
	}

	s.extractEmbedDirectives(source)
	s.extractGenerateDirectives(source)
	s.extractCallGraphBoundaryDirectives(source)
	if hasCgoImport(source.AST) {
		s.extractCgoDirectives(source)
	}
	emitted := len(s.sites) - discoveredBefore
	completion := FileCompletion{Path: source.RelPath, DiscoveredSites: emitted, EmittedSites: emitted}
	if source.ParseErr != nil {
		// The Go parser may return a useful partial AST. Preserve every site that
		// was recovered, but reserve one skipped ledger entry for syntax that could
		// not be inventoried. This keeps discovered=emitted+skipped explicit.
		completion.DiscoveredSites++
		completion.SkippedSites = 1
		completion.Skipped = true
		completion.Reason = "Go syntax was only partially parsed"
	}
	s.files = append(s.files, completion)
}

// isMissingLocalPackage reports whether importPath belongs to a module that is
// local to source and none of its directories has Go files. The longest module
// path owns an import. Packages that exist but were not scanned, such as those
// below testdata, are not missing.
func (s *scannerState) isMissingLocalPackage(source *Module, importPath string) bool {
	if s.moduleResolution.workIncomplete || source.ParseIssues > 0 {
		return false
	}
	scope := source.Dir
	if s.moduleResolution.workspaceMembers[source.Dir] {
		// All members see the same modules.
		scope = ""
	}
	owners, known := s.moduleOwners[scope]
	if !known {
		owners = s.moduleResolution.moduleOwners(*source)
		s.moduleOwners[scope] = owners
	}
	if path.Clean(importPath) != importPath || path.IsAbs(importPath) {
		return false
	}
	for modulePath := importPath; modulePath != "."; modulePath = path.Dir(modulePath) {
		if moduleDirs, owned := owners[modulePath]; owned {
			inModule := filepath.FromSlash(strings.TrimPrefix(importPath, modulePath))
			return len(moduleDirs) > 0 && !slices.ContainsFunc(moduleDirs, func(dir string) bool {
				return s.mayContainGoPackage(filepath.Join(dir, inModule))
			})
		}
	}
	return false
}

// mayContainGoPackage reports whether directory has Go files, or whether the
// files that the core watches cannot tell. Excluded files count: they exist.
func (s *scannerState) mayContainGoPackage(directory string) bool {
	directory = canonicalPathForConfinement(directory)
	if !isWithinRoot(s.root, directory) || slices.ContainsFunc(s.submodules(), func(submodule string) bool {
		return isWithinRoot(submodule, directory)
	}) {
		return true
	}
	if slices.ContainsFunc(strings.Split(relativePath(s.root, directory), "/"), shouldSkipInventoryDirectory) {
		return true
	}
	info, err := os.Stat(directory)
	if os.IsNotExist(err) || errors.Is(err, syscall.ENOTDIR) || err == nil && !info.IsDir() {
		return false
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return true
	}
	return slices.ContainsFunc(entries, func(entry fs.DirEntry) bool { return isGoSourceFileName(entry.Name()) })
}

// submodules returns the directories that .gitmodules names. They are empty
// until Git checks them out, and the core does not watch their files.
func (s *scannerState) submodules() []string {
	if s.submoduleDirs == nil {
		s.submoduleDirs = []string{}
		content, _ := readRegularFileWithinRoot(s.root, filepath.Join(s.root, ".gitmodules"))
		for _, line := range strings.Split(string(content), "\n") {
			key, value, _ := strings.Cut(line, "=")
			if directory := unquote(strings.TrimSpace(value)); strings.TrimSpace(key) == "path" && directory != "" {
				s.submoduleDirs = append(s.submoduleDirs, filepath.Join(s.root, filepath.FromSlash(directory)))
			}
		}
	}
	return s.submoduleDirs
}

const missingLocalPackageReason = "no Go package was found in the local module that the import path belongs to"

// addMissingPackageSite records an import of a package that a local module
// should contain. The target keeps the import path, by which health finds the
// module requirement that the import uses.
func (s *scannerState) addMissingPackageSite(source *sourceFile, kind, importPath string, evidence []Evidence) {
	s.addUnresolvedSiteTo(source, s.addMissingPackageNode(importPath), kind, importPath, missingLocalPackageReason, evidence)
}

func (s *scannerState) addMissingPackageNode(importPath string) string {
	targetID := s.targetID("unknown_target", "go-import", importPath)
	if err := addNode(s.nodes, Node{
		ID: targetID, Kind: "unknown_target", Locator: "unknown:go-import:" + importPath, DisplayName: importPath,
		Properties: map[string]any{"language": "go", "import_path": importPath},
	}); err != nil {
		s.diagnostics = append(s.diagnostics, Diagnostic{Code: "identity_conflict", Severity: "error", Message: err.Error(), Recoverable: false})
	}
	return targetID
}

func (s *scannerState) addUnresolvedSite(source *sourceFile, kind, specifier, reason string, evidence []Evidence) string {
	return s.addUnresolvedSiteTo(source, s.ensureUnknownNode(), kind, specifier, reason, evidence)
}

func (s *scannerState) addUnresolvedSiteTo(source *sourceFile, targetID, kind, specifier, reason string, evidence []Evidence) string {
	line := 0
	column := 0
	if len(evidence) > 0 {
		line = evidence[0].StartLine
		column = evidence[0].StartColumn
	}
	site := Site{
		ID:     s.scopedID("site", source.RelPath, strconv.Itoa(line), strconv.Itoa(column), kind, specifier),
		Source: source.FileNodeID, Kind: kind, Specifier: specifier, ResolutionStatus: "unresolved", TargetIDs: []string{targetID},
		ProfileID: s.profile.ID, Condition: source.Condition, Precision: "heuristic", Evidence: evidence, Reason: reason,
	}
	s.addSiteWithEdges(site, edgeKindForSite(kind))
	return site.ID
}

func (s *scannerState) addExternalSite(source *sourceFile, kind, specifier, edgeKind, nodeKind, locator, display string, evidence []Evidence, properties map[string]any) string {
	return s.addExternalSiteWithCondition(source, kind, specifier, edgeKind, nodeKind, locator, display, source.Condition, evidence, properties)
}

func (s *scannerState) addExternalSiteWithCondition(source *sourceFile, kind, specifier, edgeKind, nodeKind, locator, display string, condition Condition, evidence []Evidence, properties map[string]any) string {
	targetID := s.addExternalNode(nodeKind, locator, display, properties)
	line := 0
	column := 0
	if len(evidence) > 0 {
		line = evidence[0].StartLine
		column = evidence[0].StartColumn
	}
	site := Site{
		ID:     s.scopedID("site", source.RelPath, strconv.Itoa(line), strconv.Itoa(column), kind, specifier),
		Source: source.FileNodeID, Kind: kind, Specifier: specifier, ResolutionStatus: "external", TargetIDs: []string{targetID},
		ProfileID: s.profile.ID, Condition: canonicalCondition(condition), Precision: "exact", Evidence: evidence,
	}
	s.addSiteWithEdges(site, edgeKind)
	return site.ID
}

func (s *scannerState) addExternalNode(nodeKind, locator, display string, properties map[string]any) string {
	targetID := s.targetID("external_system", locator)
	properties["external"] = true
	properties["target_kind"] = nodeKind
	if err := addNode(s.nodes, Node{ID: targetID, Kind: "external_system", Locator: locator, DisplayName: display, Properties: properties}); err != nil {
		s.diagnostics = append(s.diagnostics, Diagnostic{Code: "identity_conflict", Severity: "error", Message: err.Error(), Recoverable: false})
	}
	return targetID
}

func externalPackageProperties(importPath string) map[string]any {
	return map[string]any{"ecosystem": "go", "import_path": importPath, "standard_library": importableStandardPackages[importPath]}
}

func goCallGraphBoundaryEvidence(evidence []Evidence, boundary, reason string) []Evidence {
	result := append([]Evidence(nil), evidence...)
	if len(result) == 0 {
		return result
	}
	primary := result[0]
	properties := make(map[string]any, len(primary.Properties)+2)
	for key, value := range primary.Properties {
		properties[key] = value
	}
	properties["callgraph_boundary"] = boundary
	properties["boundary_reason"] = reason
	primary.Properties = properties
	result[0] = primary
	return result
}

func (s *scannerState) addUnresolvedCallGraphBoundary(
	source *sourceFile,
	specifier, boundary, reason, message string,
	evidence []Evidence,
) string {
	evidence = goCallGraphBoundaryEvidence(evidence, boundary, reason)
	siteID := s.addUnresolvedSite(source, "callgraph_boundary", specifier, reason, evidence)
	s.addCallGraphLimitDiagnostic(siteID, boundary, reason, message)
	return siteID
}

func (s *scannerState) addCallGraphLimitDiagnostic(siteID, boundary, reason, message string) {
	site, ok := s.sites[siteID]
	if !ok || len(site.Evidence) == 0 {
		return
	}
	primary := site.Evidence[0]
	identity := map[string]any{
		"code": "go_callgraph_limit", "profile_id": s.identityProfileID(), "site_id": siteID,
		"boundary": boundary, "reason": reason,
	}
	diagnostic := Diagnostic{
		ID: stableIDFromValue("diagnostic", identity), Code: "go_callgraph_limit", Severity: "warning",
		Message: message, ProfileID: s.profile.ID, Path: primary.Path,
		StartLine: primary.StartLine, StartColumn: primary.StartColumn,
		EndLine: primary.EndLine, EndColumn: primary.EndColumn,
		Evidence: append([]Evidence(nil), site.Evidence...), Recoverable: true,
		Properties: map[string]any{
			"boundary": boundary, "reason": reason, "site_id": siteID,
		},
	}
	if s.callGraphLimitDiagIDs == nil {
		s.callGraphLimitDiagIDs = make(map[string]struct{}, len(s.diagnostics))
		for _, existing := range s.diagnostics {
			if existing.ID != "" {
				s.callGraphLimitDiagIDs[existing.ID] = struct{}{}
			}
		}
	}
	if _, exists := s.callGraphLimitDiagIDs[diagnostic.ID]; exists {
		return
	}
	s.callGraphLimitDiagIDs[diagnostic.ID] = struct{}{}
	s.diagnostics = append(s.diagnostics, diagnostic)
}

func (s *scannerState) addSiteWithEdges(site Site, edgeKind string) {
	if old, ok := s.sites[site.ID]; ok {
		// Multiple identical directives may produce the same canonical site. Preserve
		// each source location through the ID, so reaching this branch means a true
		// duplicate and is safe to coalesce only if the payload is identical.
		oldJSON := fmt.Sprintf("%#v", old)
		newJSON := fmt.Sprintf("%#v", site)
		if oldJSON != newJSON {
			s.diagnostics = append(s.diagnostics, Diagnostic{Code: "identity_conflict", Severity: "error", Message: "conflicting dependency site " + site.ID, Recoverable: false})
		}
		return
	}
	s.sites[site.ID] = site
	for _, target := range site.TargetIDs {
		generated := false
		if sourceNode, ok := s.nodes[site.Source]; ok {
			generated, _ = sourceNode.Properties["generated"].(bool)
		}
		edge := Edge{
			Source: site.Source, Target: target, Kind: edgeKind, SiteID: site.ID,
			Phase: "source", Environment: "any", ResolutionStatus: site.ResolutionStatus, ProfileID: site.ProfileID,
			Condition: site.Condition, Precision: site.Precision, Generated: generated,
			Evidence: append([]Evidence(nil), site.Evidence...),
		}
		edge.ID = s.edgeID(edge)
		s.edges[edge.ID] = edge
	}
}

func (s *scannerState) addStructuralEdge(source, target, kind string, condition Condition, evidence []Evidence) {
	if evidence == nil {
		evidence = []Evidence{}
	}
	generated := false
	if sourceNode, ok := s.nodes[source]; ok {
		generated, _ = sourceNode.Properties["generated"].(bool)
	}
	if targetNode, ok := s.nodes[target]; ok {
		if targetGenerated, ok := targetNode.Properties["generated"].(bool); ok {
			generated = generated || targetGenerated
		}
	}
	edge := Edge{
		Source: source, Target: target, Kind: kind, Phase: "source", Environment: "any",
		ResolutionStatus: "resolved", ProfileID: s.structuralProfileID(), Condition: condition,
		Precision: "exact", Generated: generated, Evidence: evidence,
	}
	edge.ID = s.edgeID(edge)
	// The wire must reference the declared chunk profile; identity remains logical.
	edge.ProfileID = s.profile.ID
	s.edges[edge.ID] = edge
}

func (s *scannerState) ensureUnknownNode() string {
	if s.unknownNodeID != "" {
		return s.unknownNodeID
	}
	s.unknownNodeID = s.targetID("unknown_target", "go")
	_ = addNode(s.nodes, Node{
		ID: s.unknownNodeID, Kind: "unknown_target", Locator: "unknown:go", DisplayName: "Unknown Go target",
		Properties: map[string]any{"language": "go"},
	})
	return s.unknownNodeID
}

func (s *scannerState) result(discoveredFiles int) Result {
	if s.analysisUnit != nil && s.analysisUnit.ContractVersion == AnalysisUnitContractVersion &&
		(s.analysisStage == AnalysisUnitStageTyped || s.analysisStage == AnalysisUnitStageSemantic) {
		if s.profile.Properties == nil {
			s.profile.Properties = map[string]string{}
		}
		s.profile.Properties["go_typed_stage_complete"] = strconv.FormatBool(s.typedStageComplete)
	}
	s.recordCallGraphBoundaryProfile()
	result := Result{Root: s.root, Profile: s.profile, Diagnostics: s.diagnostics, Files: s.files}
	for _, node := range s.nodes {
		result.Nodes = append(result.Nodes, node)
	}
	for _, site := range s.sites {
		result.Sites = append(result.Sites, site)
		switch site.ResolutionStatus {
		case "resolved":
			result.Coverage.Resolved++
		case "candidates":
			result.Coverage.Candidates++
		case "external":
			result.Coverage.External++
		case "unresolved":
			result.Coverage.Unresolved++
		}
	}
	for _, edge := range s.edges {
		result.Edges = append(result.Edges, edge)
	}
	result.Coverage.Profiles = 1
	result.Coverage.FilesDiscovered = discoveredFiles
	for _, file := range s.files {
		if file.Skipped {
			result.Coverage.FilesSkipped++
		} else {
			result.Coverage.FilesAnalyzed++
		}
	}
	result.Coverage.DependencySites = len(result.Sites)
	result.Coverage.UnsupportedSyntax = s.unsupported
	result.Coverage.ProjectCodeExecuted = false
	result.Coverage.Completeness = []string{}
	result.Coverage.Reasons = []string{}
	if result.Coverage.FilesSkipped == 0 && result.Coverage.UnsupportedSyntax == 0 {
		result.Coverage.Completeness = append(result.Coverage.Completeness, "syntax-complete")
	}
	if s.analysisStage != AnalysisUnitStageTyped && s.goPackages.Status == "loaded" && !s.semanticIncomplete {
		result.Coverage.Completeness = append(result.Coverage.Completeness, "semantic-complete")
	}
	if s.goPackages.Fallback {
		result.Coverage.Reasons = append(result.Coverage.Reasons, "go-packages-parser-fallback")
	}
	if s.analysisStage == AnalysisUnitStageTyped {
		if !s.typedStageComplete {
			result.Coverage.Reasons = append(result.Coverage.Reasons, "go-typed-incomplete")
		}
	} else if s.goPackages.Status == "loaded" && s.semanticIncomplete {
		result.Coverage.Reasons = append(result.Coverage.Reasons, "go-semantic-incomplete")
	}
	if result.Coverage.FilesSkipped > 0 {
		result.Coverage.Reasons = append(result.Coverage.Reasons, "files-skipped")
	}
	if result.Coverage.UnsupportedSyntax > 0 {
		result.Coverage.Reasons = append(result.Coverage.Reasons, "unsupported-syntax")
	}
	if result.Coverage.Unresolved > 0 {
		result.Coverage.Reasons = append(result.Coverage.Reasons, "unresolved-sites")
	}
	for index := range result.Diagnostics {
		if result.Diagnostics[index].ID == "" {
			diagnostic := &result.Diagnostics[index]
			diagnostic.ID = s.diagnosticID(*diagnostic)
		}
	}
	sortResult(&result)
	return result
}

// diagnosticID includes the evidence positions because one message can apply to
// many lines of a file, and the protocol rejects a whole stream that reuses an
// ID for different content.
func (s *scannerState) diagnosticID(diagnostic Diagnostic) string {
	parts := []string{diagnostic.Code, diagnostic.Path, diagnostic.Message}
	for _, evidence := range diagnostic.Evidence {
		parts = append(parts, strconv.Itoa(evidence.StartLine), strconv.Itoa(evidence.StartColumn))
	}
	return s.scopedID("diagnostic", parts...)
}

func (s *scannerState) recordCallGraphBoundaryProfile() {
	if s.profile.Properties == nil {
		s.profile.Properties = map[string]string{}
	}
	counts := map[string]int{}
	for _, site := range s.sites {
		if len(site.Evidence) == 0 {
			continue
		}
		boundary, _ := site.Evidence[0].Properties["callgraph_boundary"].(string)
		if boundary != "" {
			counts[boundary]++
		}
	}
	boundaries := make([]string, 0, len(counts))
	encodedCounts := make([]string, 0, len(counts))
	total := 0
	for boundary, count := range counts {
		boundaries = append(boundaries, boundary)
		encodedCounts = append(encodedCounts, boundary+"="+strconv.Itoa(count))
		total += count
	}
	sort.Strings(boundaries)
	sort.Strings(encodedCounts)
	s.profile.Properties["go_callgraph_boundary_status"] = "none"
	if total > 0 {
		s.profile.Properties["go_callgraph_boundary_status"] = "observed"
	}
	s.profile.Properties["go_callgraph_boundary_site_count"] = strconv.Itoa(total)
	s.profile.Properties["go_callgraph_boundary_kinds"] = strings.Join(boundaries, ",")
	s.profile.Properties["go_callgraph_boundary_counts"] = strings.Join(encodedCounts, ",")
	s.profile.Properties["go_callgraph_boundary_completeness_policy"] = "semantic-complete-allowed-with-explicit-boundaries"
}

var (
	goEmbedDirectiveBytes    = []byte("//go:embed")
	goGenerateDirectiveBytes = []byte("//go:generate")
)

type goEmbedDirective struct {
	text string
	line int
}

// goEmbedDirectives は行頭の //go:embed コメントだけを返す。文字列とブロックコメントの
// 中は指示ではない。構文エラーのあるファイルでも読めるよう、構文木ではなく字句を使う。
func goEmbedDirectives(source []byte) []goEmbedDirective {
	files := token.NewFileSet()
	file := files.AddFile("", files.Base(), len(source))
	var tokens scanner.Scanner
	tokens.Init(file, source, nil, scanner.ScanComments)
	var directives []goEmbedDirective
	for {
		position, kind, text := tokens.Scan()
		if kind == token.EOF {
			return directives
		}
		if kind != token.COMMENT || !strings.HasPrefix(text, "//go:embed") {
			continue
		}
		if rest := strings.TrimPrefix(text, "//go:embed"); rest != "" && !strings.ContainsRune(" \t\r", rune(rest[0])) {
			continue
		}
		offset := file.Offset(position)
		start := bytes.LastIndexByte(source[:offset], '\n') + 1
		if len(bytes.Trim(source[start:offset], " \t\r")) != 0 {
			continue
		}
		directives = append(directives, goEmbedDirective{
			text: strings.TrimSpace(text),
			line: files.PositionFor(position, false).Line,
		})
	}
}

func (s *scannerState) extractEmbedDirectives(source *sourceFile) {
	if !bytes.Contains(source.Source, goEmbedDirectiveBytes) {
		return
	}
	for _, directive := range goEmbedDirectives(source.Source) {
		line, lineNo := directive.text, directive.line
		args := strings.TrimSpace(strings.TrimPrefix(line, "//go:embed"))
		patterns, err := splitDirectiveArguments(args)
		evidence := sourceEvidence(source.RelPath, lineNo, 1, lineNo, len(line)+1, line)
		if err != nil || len(patterns) == 0 {
			reason := "go:embed directive has no valid patterns"
			if err != nil {
				reason = err.Error()
			}
			s.addUnresolvedSite(source, "embed", args, reason, evidence)
			continue
		}
		for patternIndex, pattern := range patterns {
			matches, reason := s.resolveEmbedPattern(source, pattern)
			siteID := s.scopedID("site", source.RelPath, strconv.Itoa(lineNo), "embed", strconv.Itoa(patternIndex), pattern)
			if len(matches) == 0 {
				unknownID := s.ensureUnknownNode()
				s.addSiteWithEdges(Site{
					ID: siteID, Source: source.FileNodeID, Kind: "embed", Specifier: pattern, ResolutionStatus: "unresolved",
					TargetIDs: []string{unknownID}, ProfileID: s.profile.ID, Condition: source.Condition, Precision: "exact", Evidence: evidence, Reason: reason,
				}, "loads")
				continue
			}
			targets := make([]string, 0, len(matches))
			for _, match := range matches {
				rel := relativePath(s.root, match)
				targetID := s.targetID("file", source.Module.Path, rel)
				info, _ := os.Stat(match)
				properties := map[string]any{"language": "asset", "path": rel, "embedded": true, "module_path": source.Module.Path}
				if info != nil {
					properties["size"] = info.Size()
				}
				if err := addNode(s.nodes, Node{ID: targetID, Kind: "file", Locator: "file:" + rel, DisplayName: rel, Properties: properties}); err != nil {
					s.diagnostics = append(s.diagnostics, Diagnostic{Code: "identity_conflict", Severity: "error", Message: err.Error(), Recoverable: false})
				}
				targets = append(targets, targetID)
			}
			status := "resolved"
			if len(targets) > 1 {
				status = "candidates"
			}
			s.addSiteWithEdges(Site{
				ID: siteID, Source: source.FileNodeID, Kind: "embed", Specifier: pattern, ResolutionStatus: status,
				TargetIDs: targets, ProfileID: s.profile.ID, Condition: source.Condition, Precision: "exact", Evidence: evidence,
			}, "loads")
		}
	}
}

func (s *scannerState) resolveEmbedPattern(source *sourceFile, pattern string) ([]string, string) {
	original := pattern
	includeHidden := false
	if strings.HasPrefix(pattern, "all:") {
		includeHidden = true
		pattern = strings.TrimPrefix(pattern, "all:")
	}
	if pattern == "" || filepath.IsAbs(pattern) || strings.Contains(pattern, "\\") {
		return nil, "invalid go:embed pattern"
	}
	clean := filepath.Clean(filepath.FromSlash(pattern))
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return nil, "go:embed pattern escapes the package directory"
	}
	absPattern := filepath.Join(source.Dir, clean)
	if !isWithinRoot(s.root, absPattern) {
		return nil, "go:embed pattern escapes the scan root"
	}
	matches, err := expandEmbedPattern(s.root, source.Dir, filepath.ToSlash(clean))
	if err != nil {
		return nil, "invalid go:embed pattern " + strconv.Quote(original)
	}
	resultSet := map[string]bool{}
	for _, match := range matches {
		if !embedTargetAllowed(s.root, match) {
			continue
		}
		info, err := os.Lstat(match)
		if err != nil {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if info.IsDir() {
			_ = filepath.WalkDir(match, func(path string, entry fs.DirEntry, walkErr error) error {
				if walkErr != nil {
					return nil
				}
				if path != match && isVersionControlName(entry.Name()) {
					if entry.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
				if path != match && entry.IsDir() && !includeHidden && (strings.HasPrefix(entry.Name(), ".") || strings.HasPrefix(entry.Name(), "_")) {
					return filepath.SkipDir
				}
				if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
					return nil
				}
				if !includeHidden && (strings.HasPrefix(entry.Name(), ".") || strings.HasPrefix(entry.Name(), "_")) {
					return nil
				}
				if embedTargetAllowed(s.root, path) {
					resultSet[path] = true
				}
				return nil
			})
		} else if info.Mode().IsRegular() {
			base := filepath.Base(match)
			if includeHidden || (!strings.HasPrefix(base, ".") && !strings.HasPrefix(base, "_")) {
				resultSet[match] = true
			}
		}
	}
	results := make([]string, 0, len(resultSet))
	for match := range resultSet {
		if !s.inventory.excluded(relativePath(s.root, match)) {
			results = append(results, match)
		}
	}
	sort.Strings(results)
	if len(results) == 0 {
		return nil, "go:embed pattern matched no files"
	}
	return results, ""
}

func (s *scannerState) extractGenerateDirectives(source *sourceFile) {
	if !bytes.Contains(source.Source, goGenerateDirectiveBytes) {
		return
	}
	lines := bytes.Split(source.Source, []byte("\n"))
	for index, lineBytes := range lines {
		line := strings.TrimSpace(string(lineBytes))
		if !strings.HasPrefix(line, "//go:generate") {
			continue
		}
		s.diagnostics = append(s.diagnostics, Diagnostic{
			Code: "go_generate_not_executed", Severity: "info", Recoverable: true, Path: source.RelPath,
			Message:  "go:generate invocation was recorded but not executed",
			Evidence: sourceEvidence(source.RelPath, index+1, 1, index+1, len(line)+1, line),
		})
	}
}

func (s *scannerState) extractCallGraphBoundaryDirectives(source *sourceFile) {
	for _, declaration := range source.AST.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if !ok || function.Body != nil || function.Name == nil {
			continue
		}
		start := source.FileSet.PositionFor(function.Pos(), false)
		end := source.FileSet.PositionFor(function.End(), false)
		resolver := strings.TrimSuffix(source.ImportPath, "/") + "." + function.Name.Name
		evidence := sourceEvidence(source.RelPath, start.Line, start.Column, end.Line, end.Column, resolver)
		s.addUnresolvedCallGraphBoundary(
			source, resolver, "assembly_declaration", "assembly_or_external_implementation_boundary",
			"bodyless Go declaration may be implemented by assembly or native code outside the SSA call graph", evidence,
		)
	}

	for _, group := range source.AST.Comments {
		for _, comment := range group.List {
			text := strings.TrimSpace(comment.Text)
			start := source.FileSet.PositionFor(comment.Pos(), false)
			end := source.FileSet.PositionFor(comment.End(), false)
			evidence := sourceEvidence(source.RelPath, start.Line, start.Column, end.Line, end.Column, text)
			switch {
			case strings.HasPrefix(text, "//go:linkname"):
				fields := strings.Fields(text)
				specifier := strings.TrimSpace(strings.TrimPrefix(text, "//go:linkname"))
				if len(fields) >= 3 {
					specifier = fields[1] + "->" + fields[2]
				}
				if specifier == "" {
					specifier = "go:linkname"
				}
				s.addUnresolvedCallGraphBoundary(
					source, specifier, "go_linkname", "linkname_target_boundary",
					"go:linkname can redirect calls to symbols outside the repository call graph", evidence,
				)
			case strings.HasPrefix(text, "//export "):
				name := strings.TrimSpace(strings.TrimPrefix(text, "//export "))
				if name == "" {
					continue
				}
				boundaryEvidence := goCallGraphBoundaryEvidence(evidence, "native_callback", "cgo_exported_callback_boundary")
				siteID := s.addExternalSite(
					source, "native_callback", name, "exports_to", "native_callback", "native-callback:"+name, name,
					boundaryEvidence, map[string]any{
						"language": "c", "cgo": true, "native_kind": "callback", "callback_name": name,
					},
				)
				s.addCallGraphLimitDiagnostic(
					siteID, "native_callback", "cgo_exported_callback_boundary",
					"exported cgo callback can be entered from native code outside the Go call graph",
				)
			}
		}
	}
}

func (s *scannerState) extractCgoDirectives(source *sourceFile) {
	for _, preamble := range cgoPreambleLines(source) {
		line := preamble.Text
		evidence := sourceEvidence(source.RelPath, preamble.Line, preamble.Column, preamble.Line, preamble.EndColumn, line)
		if directive, arguments, directiveCondition, ok := parseCgoDirective(line); ok {
			condition := combineConditions(source.Condition, directiveCondition)
			libraries := cgoLibraries(arguments)
			for _, library := range libraries {
				boundaryEvidence := goCallGraphBoundaryEvidence(evidence, "native_library", "cgo_native_library_boundary")
				siteID := s.addExternalSiteWithCondition(
					source, "cgo_library", library, "links", "native_library", "native-library:"+library, library,
					condition, boundaryEvidence, map[string]any{
						"directive": directive, "arguments": arguments, "link_flag": "-l" + library,
						"cgo": true, "native_kind": "library",
					},
				)
				s.addCallGraphLimitDiagnostic(
					siteID, "native_library", "cgo_native_library_boundary",
					"native library calls are outside the closed-world Go call graph",
				)
			}
			if len(libraries) == 0 {
				specifier := directive + ":" + arguments
				boundaryEvidence := goCallGraphBoundaryEvidence(evidence, "cgo_directive", "cgo_native_boundary")
				siteID := s.addExternalSiteWithCondition(
					source, "cgo_directive", specifier, "build_depends_on", "external_system",
					"cgo-directive:"+strings.ToLower(directive), directive, condition, boundaryEvidence,
					map[string]any{"directive": directive, "arguments": arguments, "cgo": true, "native_kind": "directive"},
				)
				s.addCallGraphLimitDiagnostic(
					siteID, "cgo_directive", "cgo_native_boundary",
					"cgo compiler and linker directives can introduce native call graph boundaries",
				)
			}
			continue
		}
		if strings.HasPrefix(line, "#include") {
			header := strings.TrimSpace(strings.TrimPrefix(line, "#include"))
			if header != "" {
				boundaryEvidence := goCallGraphBoundaryEvidence(evidence, "native_header", "cgo_native_header_boundary")
				siteID := s.addExternalSite(
					source, "cgo_header", header, "build_depends_on", "native_header", "native-header:"+header, header,
					boundaryEvidence, map[string]any{"language": "c", "cgo": true, "native_kind": "header", "header": header},
				)
				s.addCallGraphLimitDiagnostic(
					siteID, "native_header", "cgo_native_header_boundary",
					"native declarations from cgo headers are outside the closed-world Go call graph",
				)
			}
		}
	}
}

type cgoPreambleLine struct {
	Text      string
	Line      int
	Column    int
	EndColumn int
}

// cgoPreambleLines only reads comments attached to an import "C"
// declaration. It handles both the common // form and multiline /* */ form
// without interpreting comment-looking text elsewhere in the source.
func cgoPreambleLines(source *sourceFile) []cgoPreambleLine {
	groups := map[*ast.CommentGroup]bool{}
	for _, declaration := range source.AST.Decls {
		imports, ok := declaration.(*ast.GenDecl)
		if !ok || imports.Tok != token.IMPORT {
			continue
		}
		containsC := false
		for _, rawSpec := range imports.Specs {
			spec, ok := rawSpec.(*ast.ImportSpec)
			if !ok {
				continue
			}
			value, err := strconv.Unquote(spec.Path.Value)
			if err != nil || value != "C" {
				continue
			}
			containsC = true
			if spec.Doc != nil {
				groups[spec.Doc] = true
			}
			if spec.Comment != nil {
				groups[spec.Comment] = true
			}
		}
		if containsC && imports.Doc != nil {
			groups[imports.Doc] = true
		}
	}

	var lines []cgoPreambleLine
	for group := range groups {
		for _, comment := range group.List {
			position := source.FileSet.Position(comment.Slash)
			if strings.HasPrefix(comment.Text, "//") {
				text := strings.TrimSpace(strings.TrimPrefix(comment.Text, "//"))
				if text != "" {
					lines = append(lines, cgoPreambleLine{Text: text, Line: position.Line, Column: position.Column, EndColumn: position.Column + len(comment.Text)})
				}
				continue
			}
			if !strings.HasPrefix(comment.Text, "/*") {
				continue
			}
			parts := strings.Split(comment.Text, "\n")
			for index, part := range parts {
				if index == 0 {
					part = strings.TrimPrefix(part, "/*")
				}
				if index == len(parts)-1 {
					part = strings.TrimSuffix(part, "*/")
				}
				part = strings.TrimSpace(part)
				part = strings.TrimSpace(strings.TrimPrefix(part, "*"))
				if part == "" {
					continue
				}
				column := 1
				if index == 0 {
					column = position.Column
				}
				lines = append(lines, cgoPreambleLine{Text: part, Line: position.Line + index, Column: column, EndColumn: column + len(part)})
			}
		}
	}
	sort.Slice(lines, func(i, j int) bool {
		if lines[i].Line != lines[j].Line {
			return lines[i].Line < lines[j].Line
		}
		if lines[i].Column != lines[j].Column {
			return lines[i].Column < lines[j].Column
		}
		return lines[i].Text < lines[j].Text
	})
	return lines
}

func parseCgoDirective(line string) (directive, arguments string, condition Condition, ok bool) {
	if !strings.HasPrefix(line, "#cgo ") {
		return "", "", AlwaysCondition(), false
	}
	rest := strings.TrimSpace(strings.TrimPrefix(line, "#cgo"))
	colon := strings.IndexByte(rest, ':')
	if colon < 0 {
		return "", "", AlwaysCondition(), false
	}
	head := strings.Fields(strings.TrimSpace(rest[:colon]))
	if len(head) == 0 {
		return "", "", AlwaysCondition(), false
	}
	directive = head[len(head)-1]
	arguments = strings.TrimSpace(rest[colon+1:])
	var options []Condition
	for _, expression := range head[:len(head)-1] {
		var terms []Condition
		for _, rawTerm := range strings.Split(expression, ",") {
			term := strings.TrimSpace(rawTerm)
			if term == "" {
				continue
			}
			if strings.HasPrefix(term, "!") && len(term) > 1 {
				child := buildTagCondition(strings.TrimPrefix(term, "!"))
				terms = append(terms, Condition{Op: "not", Condition: &child})
			} else {
				terms = append(terms, buildTagCondition(term))
			}
		}
		if len(terms) > 0 {
			options = append(options, canonicalCondition(Condition{Op: "all", Conditions: terms}))
		}
	}
	if len(options) == 0 {
		return directive, arguments, AlwaysCondition(), true
	}
	return directive, arguments, canonicalCondition(Condition{Op: "any", Conditions: options}), true
}

func cgoLibraries(arguments string) []string {
	seen := map[string]bool{}
	var libraries []string
	for _, field := range strings.Fields(arguments) {
		if !strings.HasPrefix(field, "-l") || len(field) <= 2 {
			continue
		}
		library := strings.TrimPrefix(field, "-l")
		if library == "" || seen[library] {
			continue
		}
		seen[library] = true
		libraries = append(libraries, library)
	}
	sort.Strings(libraries)
	return libraries
}

func parseBuildCondition(source []byte) (Condition, string, error) {
	scanner := bufio.NewScanner(bytes.NewReader(source))
	var goBuild string
	var plusBuild []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "package ") {
			break
		}
		if strings.HasPrefix(line, "//go:build ") {
			goBuild = line
		}
		if strings.HasPrefix(line, "// +build ") {
			plusBuild = append(plusBuild, line)
		}
	}
	if err := scanner.Err(); err != nil {
		return AlwaysCondition(), "", err
	}
	if goBuild != "" {
		expr, err := constraint.Parse(goBuild)
		if err != nil {
			return AlwaysCondition(), goBuild, err
		}
		return conditionFromConstraint(expr), strings.TrimSpace(strings.TrimPrefix(goBuild, "//go:build")), nil
	}
	if len(plusBuild) > 0 {
		conditions := make([]Condition, 0, len(plusBuild))
		texts := make([]string, 0, len(plusBuild))
		for _, line := range plusBuild {
			expr, err := constraint.Parse(line)
			if err != nil {
				return AlwaysCondition(), strings.Join(texts, " && "), err
			}
			conditions = append(conditions, conditionFromConstraint(expr))
			texts = append(texts, strings.TrimSpace(strings.TrimPrefix(line, "// +build")))
		}
		return canonicalCondition(Condition{Op: "all", Conditions: conditions}), strings.Join(texts, " && "), nil
	}
	return AlwaysCondition(), "", nil
}

func conditionFromConstraint(expr constraint.Expr) Condition {
	switch value := expr.(type) {
	case *constraint.TagExpr:
		return buildTagCondition(value.Tag)
	case *constraint.NotExpr:
		condition := conditionFromConstraint(value.X)
		return Condition{Op: "not", Condition: &condition}
	case *constraint.AndExpr:
		return canonicalCondition(Condition{Op: "all", Conditions: []Condition{conditionFromConstraint(value.X), conditionFromConstraint(value.Y)}})
	case *constraint.OrExpr:
		return canonicalCondition(Condition{Op: "any", Conditions: []Condition{conditionFromConstraint(value.X), conditionFromConstraint(value.Y)}})
	default:
		return AlwaysCondition()
	}
}

func splitDirectiveArguments(input string) ([]string, error) {
	var result []string
	for len(strings.TrimSpace(input)) > 0 {
		input = strings.TrimSpace(input)
		if input[0] == '`' || input[0] == '"' {
			quote := input[0]
			end := 1
			escaped := false
			for end < len(input) {
				if quote == '"' && input[end] == '\\' && !escaped {
					escaped = true
					end++
					continue
				}
				if input[end] == quote && !escaped {
					break
				}
				escaped = false
				end++
			}
			if end >= len(input) {
				return nil, fmt.Errorf("unterminated quoted go:embed pattern")
			}
			value, err := strconv.Unquote(input[:end+1])
			if err != nil {
				return nil, err
			}
			result = append(result, value)
			input = input[end+1:]
			continue
		}
		end := strings.IndexAny(input, " \t")
		if end < 0 {
			result = append(result, input)
			break
		}
		result = append(result, input[:end])
		input = input[end:]
	}
	return result, nil
}

func moduleForPath(modules []Module, path string) *Module {
	best := -1
	for i := range modules {
		if !isWithinRoot(modules[i].Dir, path) {
			continue
		}
		if best == -1 || len(modules[i].Dir) > len(modules[best].Dir) {
			best = i
		}
	}
	if best < 0 {
		return nil
	}
	return &modules[best]
}

// memoizedModuleForSource resolves repository-relative source paths to their
// modules once per directory; a unit can name thousands of files.
func memoizedModuleForSource(absRoot string, modules []Module) func(string) *Module {
	moduleByDir := map[string]*Module{}
	return func(sourcePath string) *Module {
		relDir := slashDir(sourcePath)
		module, cached := moduleByDir[relDir]
		if !cached {
			module = moduleForPath(modules, filepath.Join(absRoot, filepath.FromSlash(relDir)))
			moduleByDir[relDir] = module
		}
		return module
	}
}

func resolveLocalGroups(importer *Module, importPath string, groups map[string][]*packageGroup, resolution localModuleResolution) []*packageGroup {
	vendorRoot := filepath.Join(importer.Dir, "vendor")
	var vendor []*packageGroup
	var ordinary []*packageGroup
	for _, group := range groups[importPath] {
		if !resolution.directlyVisible(importer.Dir, group.Module.Dir) {
			continue
		}
		if isWithinRoot(vendorRoot, group.Dir) {
			vendor = append(vendor, group)
		} else {
			ordinary = append(ordinary, group)
		}
	}
	if len(vendor) > 0 {
		sort.Slice(vendor, func(i, j int) bool { return vendor[i].PackageNode.ID < vendor[j].PackageNode.ID })
		return vendor
	}
	if targetDir, rewritten, replaced := resolution.replacementImport(importer.Dir, importPath); replaced {
		var targets []*packageGroup
		for _, group := range groups[rewritten] {
			if group.Module.Dir == targetDir {
				targets = append(targets, group)
			}
		}
		sort.Slice(targets, func(i, j int) bool { return targets[i].PackageNode.ID < targets[j].PackageNode.ID })
		return targets
	}
	sort.Slice(ordinary, func(i, j int) bool { return ordinary[i].PackageNode.ID < ordinary[j].PackageNode.ID })
	return ordinary
}

func packageImportPath(root string, module Module, dir string) string {
	normalized := cleanSlash(dir)
	marker := "/vendor/"
	if index := strings.LastIndex(normalized, marker); index >= 0 {
		return strings.TrimPrefix(normalized[index+len(marker):], "/")
	}
	if strings.HasSuffix(normalized, "/vendor") {
		return "vendor"
	}
	rel, err := filepath.Rel(module.Dir, dir)
	if err != nil || rel == "." {
		return module.Path
	}
	if strings.HasPrefix(rel, "..") {
		rootRel := relativePath(root, dir)
		return "local.invalid/" + strings.TrimPrefix(rootRel, "./")
	}
	return strings.TrimSuffix(module.Path, "/") + "/" + cleanSlash(rel)
}

func isVendorDirectory(root, dir string) bool {
	rel := "/" + cleanSlash(relativePath(root, dir)) + "/"
	return strings.Contains(rel, "/vendor/")
}

func variantsForGroup(group *packageGroup) []string {
	hasNormal := false
	hasInternal := false
	hasExternal := false
	for _, source := range group.Files {
		if !source.IsTest {
			hasNormal = true
			continue
		}
		if source.PackageName == group.BaseName {
			hasInternal = true
		} else {
			hasExternal = true
		}
	}
	var variants []string
	if hasNormal || hasInternal {
		variants = append(variants, "normal")
	}
	if hasInternal {
		variants = append(variants, "internal_test")
	}
	if hasExternal {
		variants = append(variants, "external_test")
	}
	if len(variants) == 0 {
		variants = append(variants, "normal")
	}
	return variants
}

var (
	knownGOOS = map[string]bool{
		"aix": true, "android": true, "darwin": true, "dragonfly": true, "freebsd": true, "hurd": true,
		"illumos": true, "ios": true, "js": true, "linux": true, "netbsd": true, "openbsd": true,
		"plan9": true, "solaris": true, "wasip1": true, "windows": true,
	}
	knownGOARCH = map[string]bool{
		"386": true, "amd64": true, "arm": true, "arm64": true, "loong64": true, "mips": true,
		"mips64": true, "mips64le": true, "mipsle": true, "ppc64": true, "ppc64le": true,
		"riscv64": true, "s390x": true, "wasm": true,
	}
)

func buildConditionFromFilename(name string) (Condition, string, bool) {
	base := strings.TrimSuffix(name, filepath.Ext(name))
	base = strings.TrimSuffix(base, "_test")
	parts := strings.Split(base, "_")
	if len(parts) < 2 {
		return Condition{}, "", false
	}
	last := parts[len(parts)-1]
	conditions := []Condition{}
	labels := []string{}
	if knownGOARCH[last] {
		conditions = append(conditions, buildTagCondition(last))
		labels = append(labels, last)
		if len(parts) >= 3 {
			previous := parts[len(parts)-2]
			if knownGOOS[previous] {
				conditions = append(conditions, buildTagCondition(previous))
				labels = append(labels, previous)
			}
		}
	} else if knownGOOS[last] {
		conditions = append(conditions, buildTagCondition(last))
		labels = append(labels, last)
	}
	if len(conditions) == 0 {
		return Condition{}, "", false
	}
	sort.Strings(labels)
	if len(conditions) == 1 {
		return conditions[0], labels[0], true
	}
	return canonicalCondition(Condition{Op: "all", Conditions: conditions}), strings.Join(labels, " && "), true
}

func combineConditions(left, right Condition) Condition {
	isAlways := func(condition Condition) bool {
		return condition.Op == "all" && len(condition.Conditions) == 0 && condition.Condition == nil && condition.Key == "" && condition.Value == ""
	}
	if isAlways(left) {
		return canonicalCondition(right)
	}
	if isAlways(right) {
		return canonicalCondition(left)
	}
	return canonicalCondition(Condition{Op: "all", Conditions: []Condition{left, right}})
}

func joinConditionText(left, right string) string {
	if left == "" {
		return right
	}
	if right == "" {
		return left
	}
	return left + " && " + right
}

func deduplicateSortedStrings(values []string) []string {
	if len(values) < 2 {
		return values
	}
	result := values[:1]
	for _, value := range values[1:] {
		if value != result[len(result)-1] {
			result = append(result, value)
		}
	}
	return result
}

func variantsForFile(group *packageGroup, source *sourceFile) []string {
	if !source.IsTest {
		variants := []string{"normal"}
		if _, ok := group.Variants["internal_test"]; ok {
			variants = append(variants, "internal_test")
		}
		if _, ok := group.Variants["external_test"]; ok {
			variants = append(variants, "external_test")
		}
		return variants
	}
	if source.PackageName == group.BaseName {
		return []string{"internal_test"}
	}
	return []string{"external_test"}
}

func importSiteKind(spec *ast.ImportSpec) string {
	if spec.Name != nil && spec.Name.Name == "_" {
		return "side_effect_import"
	}
	return "import"
}

// importBindingEvidence records the explicit import name of spec on a copy of
// its primary evidence. An alias becomes `local_name` (the key TypeScript
// evidence uses); a dot import binds no local name and records `glob`, as Rust
// `use path::*` evidence does. Blank imports are already side_effect_import
// sites, and an omitted name is left implicit rather than guessed.
func importBindingEvidence(spec *ast.ImportSpec, evidence []Evidence) []Evidence {
	if spec.Name == nil || spec.Name.Name == "_" || len(evidence) == 0 {
		return evidence
	}
	result := append([]Evidence(nil), evidence...)
	primary := result[0]
	properties := make(map[string]any, len(primary.Properties)+1)
	for key, value := range primary.Properties {
		properties[key] = value
	}
	if spec.Name.Name == "." {
		properties["glob"] = true
	} else {
		properties["local_name"] = spec.Name.Name
	}
	primary.Properties = properties
	result[0] = primary
	return result
}

func importEdgeKind(spec *ast.ImportSpec) string {
	if spec.Name != nil && spec.Name.Name == "_" {
		return "side_effect_imports"
	}
	return "imports"
}

func edgeKindForSite(kind string) string {
	switch kind {
	case "embed":
		return "loads"
	case "cgo_import", "cgo_library":
		return "links"
	case "cgo_header":
		return "build_depends_on"
	case "callgraph_boundary":
		return "bounded_by"
	case "native_callback":
		return "exports_to"
	case "module_requirement":
		return "depends_on"
	case "side_effect_import":
		return "side_effect_imports"
	default:
		return "imports"
	}
}

func hasCgoImport(file *ast.File) bool {
	for _, spec := range file.Imports {
		if value, err := strconv.Unquote(spec.Path.Value); err == nil && value == "C" {
			return true
		}
	}
	return false
}

func looksLikeStandardLibrary(importPath string) bool {
	first := importPath
	if slash := strings.IndexByte(first, '/'); slash >= 0 {
		first = first[:slash]
	}
	return !strings.Contains(first, ".")
}

func findReplacement(replacements map[string]Replacement, requirement Requirement) (Replacement, bool) {
	if replacement, ok := replacements[requirement.Path+"@"+requirement.Version]; ok {
		return replacement, true
	}
	replacement, ok := replacements[requirement.Path+"@"]
	return replacement, ok
}

// indirectRequirementReason marks a requirement with an "// indirect" comment. No
// package of the module has to be imported here. depgraph-core reads this value.
const indirectRequirementReason = "go_indirect_requirement"

func sourceEvidence(path string, startLine, startColumn, endLine, endColumn int, snippet string) []Evidence {
	return []Evidence{{
		Kind: "source", Extractor: "go-static-worker", ExtractorVersion: AdapterVersion,
		Path: cleanSlash(path), StartLine: startLine, StartColumn: startColumn,
		EndLine: endLine, EndColumn: endColumn, Detail: snippet, Properties: map[string]any{},
	}}
}

func buildTagCondition(tag string) Condition {
	return Condition{Op: "defined", Key: "go.build_tag:" + tag}
}

func isGenerated(source []byte) bool {
	scanner := bufio.NewScanner(bytes.NewReader(source))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "package ") {
			return false
		}
		if strings.HasPrefix(line, "// Code generated ") && strings.HasSuffix(line, " DO NOT EDIT.") {
			return true
		}
	}
	return false
}

type goProfileConfig struct {
	Tags      []string
	CallGraph string
}

func configuredGoProfile() goProfileConfig {
	var config struct {
		GoTags      []string `json:"go_tags"`
		GoCallGraph string   `json:"go_call_graph"`
	}
	if raw := os.Getenv("DEPGRAPH_PROFILE_CONFIG"); raw != "" {
		_ = json.Unmarshal([]byte(raw), &config)
	}
	seen := map[string]bool{}
	tags := make([]string, 0, len(config.GoTags))
	for _, tag := range config.GoTags {
		tag = strings.TrimSpace(tag)
		if tag == "" || seen[tag] {
			continue
		}
		seen[tag] = true
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	callGraph := strings.TrimSpace(config.GoCallGraph)
	if callGraph != "vta" {
		callGraph = "rta-cha"
	}
	return goProfileConfig{Tags: tags, CallGraph: callGraph}
}

func goProfileID(goos, goarch, cgo string, tags []string, callGraph, dependencyStatus, dependencyFingerprint string) string {
	seen := map[string]bool{}
	canonicalTags := make([]string, 0, len(tags))
	for _, tag := range tags {
		tag = strings.TrimSpace(tag)
		if tag == "" || seen[tag] {
			continue
		}
		seen[tag] = true
		canonicalTags = append(canonicalTags, tag)
	}
	sort.Strings(canonicalTags)
	parts := []string{
		"command=scan",
		"target=" + strings.TrimSpace(goos) + "-" + strings.TrimSpace(goarch),
		"cgo=" + strings.TrimSpace(cgo),
		"variants=normal,internal_test,external_test",
		"dependency_snapshot_status=" + strings.TrimSpace(dependencyStatus),
		"dependency_snapshot_fingerprint=" + strings.TrimSpace(dependencyFingerprint),
	}
	for _, tag := range canonicalTags {
		parts = append(parts, "tag="+tag)
	}
	if strings.TrimSpace(callGraph) == "vta" {
		parts = append(parts, "call_graph=vta")
	}
	return stableID("profile", "go-profile-v2", parts...)
}
