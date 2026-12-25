package worker

import (
	"fmt"
	"go/token"
	"go/types"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/cha"
	"golang.org/x/tools/go/callgraph/rta"
	"golang.org/x/tools/go/callgraph/vta"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

const goVTACallGraphEngine = "golang.org/x/tools/go/callgraph/vta@v0.54.0"

// Heartbeat cadence for SSA candidate mapping. The Go APIs expose no
// finer checkpoint inside packages.Load or ssa.Program.Build, so the
// inactivity deadline can only be extended between inputs and while
// mapping pending call sites onto repository symbols.
const goSSAMappingProgressInterval = 64

type goSSACallKey struct {
	input       *goSSAInput
	callerTypes *types.Package
	position    token.Pos
}

type goSSAGraphIndex struct {
	sites   map[goSSACallKey]bool
	targets map[goSSACallKey]map[*ssa.Function]bool
}

type goSSABuild struct {
	program *ssa.Program
	initial []*ssa.Package
	// complete reports a whole program: every dependency carries bodies, so
	// RTA (and VTA on request) may run. It is never true for a declared
	// package scope, whose dependencies are declaration-only by construction.
	complete bool
	reason   string
	scope    goSSAProgramScope
}

type goSSAOutcome struct {
	requestedVTA       bool
	pendingSites       int
	vtaSelections      int
	fallbackSelections int
	algorithms         map[string]bool
	fallbackReasons    map[string]bool
}

func (e *goSemanticExtractor) emitSSACalls() {
	e.recordSSAPolicy()
	outcome := &goSSAOutcome{
		requestedVTA: e.state.profile.Properties["go_call_graph_requested"] == "vta",
		pendingSites: len(e.pendingCalls), algorithms: map[string]bool{}, fallbackReasons: map[string]bool{},
	}
	defer e.recordSSAOutcome(outcome)
	if len(e.pendingCalls) == 0 {
		e.state.reportProgress("go_ssa_mapping", "completed", 0)
		return
	}

	inputs := make([]*goSSAInput, 0)
	seenInputs := map[*goSSAInput]bool{}
	pendingKeysByInput := map[*goSSAInput]map[goSSACallKey]struct{}{}
	pendingPkgsByInput := map[*goSSAInput]map[*types.Package]struct{}{}
	rtaPkgsByInput := map[*goSSAInput]map[*types.Package]bool{}
	for _, pending := range e.pendingCalls {
		input := pending.context.typed.SSAInput
		if input == nil {
			continue
		}
		if !seenInputs[input] {
			seenInputs[input] = true
			inputs = append(inputs, input)
			pendingKeysByInput[input] = map[goSSACallKey]struct{}{}
			pendingPkgsByInput[input] = map[*types.Package]struct{}{}
		}
		callerTypes := pending.context.typed.Types
		key := goSSACallKey{input: input, callerTypes: callerTypes, position: pending.call.Lparen}
		pendingKeysByInput[input][key] = struct{}{}
		if callerTypes != nil {
			pendingPkgsByInput[input][callerTypes] = struct{}{}
			if pending.context.typed.Name == "main" || pending.context.typed.ForTest != "" {
				if rtaPkgsByInput[input] == nil {
					rtaPkgsByInput[input] = map[*types.Package]bool{}
				}
				rtaPkgsByInput[input][callerTypes] = true
			}
		}
	}
	sort.Slice(inputs, func(left, right int) bool {
		if inputs[left].ModuleRelativeDir != inputs[right].ModuleRelativeDir {
			return inputs[left].ModuleRelativeDir < inputs[right].ModuleRelativeDir
		}
		return inputs[left].ModulePath < inputs[right].ModulePath
	})

	chaByInput := map[*goSSAInput]goSSAGraphIndex{}
	rtaByInput := map[*goSSAInput]goSSAGraphIndex{}
	vtaByInput := map[*goSSAInput]goSSAGraphIndex{}
	vtaFallbackByInput := map[*goSSAInput]string{}
	completeByInput := map[*goSSAInput]bool{}
	scopeByInput := map[*goSSAInput]goSSAProgramScope{}
	buildFailures := map[*goSSAInput]bool{}
	completedInputs := 0
	reportInputCompleted := func() {
		completedInputs++
		e.state.reportProgress("go_ssa", "progress", completedInputs)
	}
	for _, input := range inputs {
		scopeByInput[input] = input.programScope()
		build, err := buildGoSSA(input)
		if err != nil {
			buildFailures[input] = true
			if outcome.requestedVTA {
				outcome.fallbackReasons["ssa_build_failed_unresolved"] = true
			}
			e.complete = false
			e.addSSABuildDiagnostic(input, err)
			releaseGoSSASyntaxAfterBuild(input, e)
			reportInputCompleted()
			continue
		}
		// SSA has copied the syntax it needs. Drop the loader's Syntax and
		// TypesInfo before CHA and candidate mapping so a large package does
		// not retain the typed AST beside the SSA program.
		releaseGoSSASyntaxAfterBuild(input, e)
		completeByInput[input] = build.complete
		switch {
		case build.scope == goSSAProgramScopePackage:
			// A declared package scope is complete by its own contract: the
			// loader promised declaration-only dependencies, so CHA is the
			// sound choice and no partial-program diagnostic is warranted.
			if outcome.requestedVTA {
				vtaFallbackByInput[input] = "vta_package_scope_fallback"
				outcome.fallbackReasons[vtaFallbackByInput[input]] = true
			}
		case !build.complete:
			e.complete = false
			e.addSSAPartialDiagnostic(input, build.reason, outcome.requestedVTA)
			if outcome.requestedVTA {
				vtaFallbackByInput[input] = "vta_incomplete_program_fallback"
				outcome.fallbackReasons[vtaFallbackByInput[input]] = true
			}
		}

		pendingKeys := pendingKeysByInput[input]
		pendingPkgs := pendingPkgsByInput[input]

		// Build the raw CHA graph without mutating it (synthetic wrappers are
		// resolved on demand during indexing) so VTA can reuse the exact same
		// CHA graph instead of computing cha.CallGraph(program) a second time.
		chaGraph, err := buildGoCHAGraphRaw(build.program, build.scope, input, pendingKeys, pendingPkgs)
		if err != nil {
			buildFailures[input] = true
			e.complete = false
			e.addSSABuildDiagnostic(input, fmt.Errorf("CHA construction failed: %w", err))
			reportInputCompleted()
			continue
		}
		chaByInput[input] = indexGoSSAGraphForKeys(input, chaGraph, pendingKeys, pendingPkgs)

		if outcome.requestedVTA && build.complete {
			vtaGraph, vtaErr := buildGoVTAGraphRaw(build.program, chaGraph)
			if vtaErr != nil {
				vtaFallbackByInput[input] = "vta_construction_failed_fallback"
				outcome.fallbackReasons[vtaFallbackByInput[input]] = true
				e.addSSAVTAFallbackDiagnostic(input, vtaErr)
			} else {
				vtaByInput[input] = indexGoSSAGraphForKeys(input, vtaGraph, pendingKeys, pendingPkgs)
			}
		}

		rtaIndex := newGoSSAGraphIndex()
		rtaTargets := rtaPkgsByInput[input]
		if build.complete && len(rtaTargets) > 0 {
			mains := goSSAMainPackages(build.initial)
			for _, mainPackage := range mains {
				if !goSSAMainReachesAnyPackage(mainPackage, rtaTargets) {
					continue
				}
				roots := goSSAMainRoots(mainPackage)
				if len(roots) == 0 {
					continue
				}
				rtaGraph, rtaErr := buildGoRTAGraphRaw(roots)
				if rtaErr != nil {
					buildFailures[input] = true
					e.complete = false
					e.addSSABuildDiagnostic(input, fmt.Errorf("RTA construction failed: %w", rtaErr))
					break
				}
				mergeGoSSAGraphIndex(&rtaIndex, indexGoSSAGraphForKeys(input, rtaGraph, pendingKeys, pendingPkgs))
			}
		}
		if !buildFailures[input] {
			rtaByInput[input] = rtaIndex
		}
		reportInputCompleted()
	}

	mapped := 0
	for _, pending := range e.pendingCalls {
		mapped++
		if mapped == 1 || mapped%goSSAMappingProgressInterval == 0 {
			e.state.reportProgress("go_ssa_mapping", "progress", mapped)
		}
		input := pending.context.typed.SSAInput
		if input == nil || buildFailures[input] {
			e.emitPendingUnresolved(pending)
			continue
		}
		key := goSSACallKey{input: input, callerTypes: pending.context.typed.Types, position: pending.call.Lparen}
		scope := scopeByInput[input]
		algorithm, selectionReason, fallbackReason, index := e.selectGoSSAIndex(
			pending, key, scope, completeByInput[input], chaByInput[input], rtaByInput[input],
			outcome.requestedVTA, vtaByInput[input], vtaFallbackByInput[input],
		)
		outcome.algorithms[algorithm] = true
		if algorithm == "vta" {
			outcome.vtaSelections++
		}
		if fallbackReason != "none" && fallbackReason != "not_requested" {
			outcome.fallbackSelections++
			outcome.fallbackReasons[fallbackReason] = true
		}
		functions := index.targets[key]
		if len(functions) == 0 {
			e.emitPendingUnresolved(pending)
			continue
		}

		targetSet := map[string]bool{}
		unmappable := make([]string, 0)
		for function := range functions {
			nodeIDs, ok, relevant := e.mapGoSSAFunction(pending, function, index, map[*ssa.Function]bool{})
			if !relevant {
				continue
			}
			if !ok || len(nodeIDs) == 0 {
				unmappable = append(unmappable, function.String())
				continue
			}
			for _, nodeID := range nodeIDs {
				targetSet[nodeID] = true
			}
		}
		if len(unmappable) > 0 || len(targetSet) == 0 {
			if len(unmappable) > 0 {
				examples, count, truncated := goSSAUnmappableExamples(unmappable, 20)
				message := fmt.Sprintf(
					"SSA %s has %d candidate(s) that cannot be represented as repository symbols: %s",
					algorithm, count, strings.Join(examples, ", "),
				)
				if truncated {
					message += fmt.Sprintf(" (and %d more)", count-len(examples))
				}
				e.addSSASiteDiagnostic(
					pending,
					"go_ssa_candidate_incomplete",
					message,
					map[string]any{
						"algorithm": algorithm, "reason": "unmappable_candidate",
						"unmappable_count": count, "examples": examples, "truncated": truncated,
					},
				)
			}
			e.emitPendingUnresolved(pending)
			continue
		}
		targetIDs := make([]string, 0, len(targetSet))
		for targetID := range targetSet {
			targetIDs = append(targetIDs, targetID)
		}
		sort.Strings(targetIDs)
		evidence := goSSACandidateEvidence(
			pending, algorithm, selectionReason, fallbackReason, scope, len(targetIDs), outcome.requestedVTA,
		)
		if !e.addCandidateCall(pending, targetIDs, evidence) {
			siteID := goSSAPendingSiteID(e.state.identityProfileID(), pending, evidence)
			if _, exists := e.state.sites[siteID]; !exists {
				e.addSSASiteDiagnostic(
					pending,
					"go_ssa_candidate_emit_failed",
					"SSA candidates could not be emitted under the semantic call-site contract",
					map[string]any{"algorithm": algorithm, "reason": "candidate_emit_failed"},
				)
				e.emitPendingUnresolved(pending)
			}
		}
	}
	e.state.reportProgress("go_ssa_mapping", "completed", mapped)

	// The packages.Package graph is only needed while this pass runs. Dropping
	// the roots here keeps a completed scan from retaining the full dependency
	// syntax graph through its Result.
	for _, input := range inputs {
		input.Roots = nil
	}
}

// releaseGoSSASyntaxAfterBuild drops the loader's Syntax and TypesInfo after
// ssa.Program.Build. The SSA program keeps the function syntax it needs for
// mapping; CHA and candidate mapping do not consult the typed AST. Clearing
// the AST-retaining maps on the extractor context lets the garbage collector
// reclaim the typed trees before call-graph construction on a large package.
func releaseGoSSASyntaxAfterBuild(input *goSSAInput, extractor *goSemanticExtractor) {
	if input == nil {
		return
	}
	seen := map[*packages.Package]bool{}
	var walk func(*packages.Package)
	walk = func(pkg *packages.Package) {
		if pkg == nil || seen[pkg] {
			return
		}
		seen[pkg] = true
		pkg.Syntax = nil
		pkg.TypesInfo = nil
		for _, imported := range pkg.Imports {
			walk(imported)
		}
	}
	for _, root := range input.Roots {
		walk(root)
	}
	if extractor == nil {
		return
	}
	for _, context := range extractor.contexts {
		if context == nil || context.typed.SSAInput != input {
			continue
		}
		context.typed.TypesInfo = nil
		for i := range context.typed.Files {
			context.typed.Files[i].Syntax = nil
		}
		for i := range context.files {
			context.files[i].Syntax = nil
		}
		for i := range context.universeFiles {
			context.universeFiles[i].Syntax = nil
		}
		context.parents = nil
		context.owners = nil
		context.instanceNodes = nil
		context.callInitializers = nil
		context.typeSpecNodes = nil
	}
	for i := range extractor.state.goPackages.TypedPackages {
		pkg := &extractor.state.goPackages.TypedPackages[i]
		if pkg.SSAInput != input {
			continue
		}
		pkg.TypesInfo = nil
		for j := range pkg.Files {
			pkg.Files[j].Syntax = nil
		}
	}
}

func goSSAPendingSiteID(profileID string, pending goSemanticPendingCall, evidence []Evidence) string {
	if pending.callerID == "" || len(evidence) == 0 {
		return ""
	}
	primary := evidence[0]
	return stableSemanticSiteID(canonicalCondition(pending.condition), "call", primary.Path, profileID, pending.callerID, primary)
}

func goSSAUnmappableExamples(values []string, limit int) ([]string, int, bool) {
	set := make(map[string]bool, len(values))
	for _, value := range values {
		if value != "" {
			set[value] = true
		}
	}
	ordered := make([]string, 0, len(set))
	for value := range set {
		ordered = append(ordered, value)
	}
	sort.Strings(ordered)
	count := len(ordered)
	if limit < 0 {
		limit = 0
	}
	if len(ordered) > limit {
		ordered = ordered[:limit]
	}
	return ordered, count, count > len(ordered)
}

func (e *goSemanticExtractor) recordSSAPolicy() {
	if e.state.profile.Properties == nil {
		e.state.profile.Properties = map[string]string{}
	}
	if e.state.profile.Properties["go_call_graph_requested"] == "" {
		e.state.profile.Properties["go_call_graph_requested"] = "rta-cha"
	}
	e.state.profile.Properties["go_ssa_builder_mode"] = "instantiate-generics,serial"
	e.state.profile.Properties["go_call_graph_main_test"] = "rta"
	e.state.profile.Properties["go_call_graph_library_partial"] = "cha"
	e.state.profile.Properties["go_call_graph_vta_prerequisites"] = "complete-program,instantiate-generics,serial-ssa"
	e.state.profile.Properties["go_call_graph_vta_engine"] = goVTACallGraphEngine
	// The declaration is explicit only when a package-scoped input took part;
	// its absence means whole-program, which keeps module-whole-program
	// streams byte-identical to earlier workers and their golden fixtures.
	if scope := e.declaredProgramScope(); scope != goSSAProgramScopeWholeProgram {
		e.state.profile.Properties["go_call_graph_program_scope"] = string(scope)
	}
	if e.state.analysisUnit != nil {
		e.state.profile.Properties["go_typed_load_progress_granularity"] = "package-boundary-after-packages-load"
		e.state.profile.Properties["go_ssa_progress_granularity"] = "input-boundary-after-program-build,mapping-every-64-sites"
		e.state.profile.Properties["go_analysis_atomic_operations"] = "go_packages_load,ssa_program_build"
	}
}

func (e *goSemanticExtractor) recordSSAOutcome(outcome *goSSAOutcome) {
	if outcome == nil {
		return
	}
	algorithms := make([]string, 0, len(outcome.algorithms))
	for algorithm := range outcome.algorithms {
		algorithms = append(algorithms, algorithm)
	}
	sort.Strings(algorithms)
	reasons := make([]string, 0, len(outcome.fallbackReasons))
	for reason := range outcome.fallbackReasons {
		reasons = append(reasons, reason)
	}
	sort.Strings(reasons)
	e.state.profile.Properties["go_call_graph_effective_algorithms"] = strings.Join(algorithms, ",")
	if !outcome.requestedVTA {
		e.state.profile.Properties["go_call_graph_vta_status"] = "not-requested"
		return
	}
	status := "fallback"
	switch {
	case outcome.pendingSites == 0:
		status = "not-applicable"
	case outcome.vtaSelections > 0 && len(reasons) == 0:
		status = "applied"
	case outcome.vtaSelections > 0:
		status = "partial"
	}
	e.state.profile.Properties["go_call_graph_vta_status"] = status
	e.state.profile.Properties["go_call_graph_vta_site_count"] = strconv.Itoa(outcome.vtaSelections)
	e.state.profile.Properties["go_call_graph_vta_fallback_site_count"] = strconv.Itoa(outcome.fallbackSelections)
	e.state.profile.Properties["go_call_graph_vta_fallback_reasons"] = strings.Join(reasons, ",")
}

// declaredProgramScope aggregates the loader declarations of every typed
// package in this extraction to the weakest value: one package-scoped input is
// enough to make the unit's call graph declaration-deps precise only.
func (e *goSemanticExtractor) declaredProgramScope() goSSAProgramScope {
	scope := goSSAProgramScopeWholeProgram
	for _, context := range e.contexts {
		if context.typed.SSAInput.programScope() == goSSAProgramScopePackage {
			scope = goSSAProgramScopePackage
		}
	}
	return scope
}

func buildGoSSA(input *goSSAInput) (build goSSABuild, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("SSA build panicked: %v", recovered)
			build = goSSABuild{}
		}
	}()
	if input == nil || len(input.Roots) == 0 {
		return goSSABuild{}, fmt.Errorf("SSA input has no packages")
	}
	initialPackages := make([]*packages.Package, 0, len(input.Roots))
	for _, root := range input.Roots {
		if root != nil {
			initialPackages = append(initialPackages, root)
		}
	}
	if len(initialPackages) == 0 {
		return goSSABuild{}, fmt.Errorf("SSA input has no non-nil packages")
	}
	mode := ssa.InstantiateGenerics | ssa.BuildSerially
	scope := input.programScope()
	if scope == goSSAProgramScopePackage {
		// The loader declared declaration-only dependencies. Verify the
		// declaration rather than inferring completeness from the graph, then
		// build only the targets with bodies: ssautil.Packages creates every
		// dependency as an importable package without functions (blocks=0), so
		// rta.Analyze must never see this program.
		if reason := goSSAPackageScopeInputCheck(initialPackages); reason != "" {
			return goSSABuild{}, fmt.Errorf("package-scope SSA input violates its declaration: %s", reason)
		}
		program, initial := ssautil.Packages(initialPackages, mode)
		if program == nil {
			return goSSABuild{}, fmt.Errorf("SSA program is unavailable")
		}
		program.Build()
		return goSSABuild{program: program, initial: initial, complete: false, scope: scope}, nil
	}
	complete, reason := goSSAInputCompleteness(initialPackages)
	var program *ssa.Program
	var initial []*ssa.Package
	if complete {
		program, initial = ssautil.AllPackages(initialPackages, mode)
	} else {
		program, initial = ssautil.Packages(initialPackages, mode)
	}
	if program == nil {
		return goSSABuild{}, fmt.Errorf("SSA program is unavailable")
	}
	program.Build()
	return goSSABuild{program: program, initial: initial, complete: complete, reason: reason, scope: scope}, nil
}

// goSSAPackageScopeInputCheck validates a package-with-declaration-deps input:
// every root carries syntax for all of its compiled files plus full type
// information, and every transitive dependency carries a type package without
// load errors. Dependencies are expected to have no syntax; a dependency that
// does carry syntax is not an error because the SSA builder ignores non-root
// bodies in this mode.
func goSSAPackageScopeInputCheck(roots []*packages.Package) string {
	isRoot := map[*packages.Package]bool{}
	for _, root := range roots {
		isRoot[root] = true
	}
	queue := append([]*packages.Package(nil), roots...)
	seen := map[*packages.Package]bool{}
	for len(queue) > 0 {
		pkg := queue[0]
		queue = queue[1:]
		if pkg == nil {
			return "the package graph contains a nil package"
		}
		if seen[pkg] {
			continue
		}
		seen[pkg] = true
		label := pkg.ID
		if label == "" {
			label = pkg.PkgPath
		}
		switch {
		case len(pkg.Errors) > 0:
			return fmt.Sprintf("package %q reports load errors", label)
		case pkg.IllTyped:
			return fmt.Sprintf("package %q is ill-typed", label)
		case pkg.Types == nil:
			return fmt.Sprintf("package %q has no type package", label)
		}
		if isRoot[pkg] {
			switch {
			case pkg.TypesSizes == nil:
				return fmt.Sprintf("target %q has no type-size information", label)
			case pkg.Fset == nil:
				return fmt.Sprintf("target %q has no file set", label)
			case pkg.TypesInfo == nil:
				return fmt.Sprintf("target %q has no type information", label)
			case len(pkg.Syntax) != len(pkg.CompiledGoFiles):
				return fmt.Sprintf("target %q syntax count %d does not match compiled file count %d", label, len(pkg.Syntax), len(pkg.CompiledGoFiles))
			}
			for _, syntax := range pkg.Syntax {
				if syntax == nil {
					return fmt.Sprintf("target %q contains nil syntax", label)
				}
			}
		}
		importPaths := make([]string, 0, len(pkg.Imports))
		for importPath := range pkg.Imports {
			importPaths = append(importPaths, importPath)
		}
		sort.Strings(importPaths)
		for _, importPath := range importPaths {
			imported := pkg.Imports[importPath]
			if imported == nil {
				return fmt.Sprintf("package %q has no metadata for import %q", label, importPath)
			}
			queue = append(queue, imported)
		}
	}
	return ""
}

func goSSAInputCompleteness(roots []*packages.Package) (bool, string) {
	queue := append([]*packages.Package(nil), roots...)
	seen := map[*packages.Package]bool{}
	for len(queue) > 0 {
		pkg := queue[0]
		queue = queue[1:]
		if pkg == nil {
			return false, "the package graph contains a nil package"
		}
		if seen[pkg] {
			continue
		}
		seen[pkg] = true
		label := pkg.ID
		if label == "" {
			label = pkg.PkgPath
		}
		switch {
		case len(pkg.Errors) > 0:
			return false, fmt.Sprintf("package %q reports load errors", label)
		case pkg.IllTyped:
			return false, fmt.Sprintf("package %q is ill-typed", label)
		case pkg.Types == nil:
			return false, fmt.Sprintf("package %q has no type package", label)
		case pkg.TypesSizes == nil:
			return false, fmt.Sprintf("package %q has no type-size information", label)
		case len(pkg.CompiledGoFiles) > 0 && len(pkg.Syntax) != len(pkg.CompiledGoFiles):
			return false, fmt.Sprintf(
				"package %q dependency syntax count %d does not match compiled file count %d",
				label, len(pkg.Syntax), len(pkg.CompiledGoFiles),
			)
		case len(pkg.Syntax) > 0 && pkg.Fset == nil:
			return false, fmt.Sprintf("package %q has no file set", label)
		case len(pkg.Syntax) > 0 && pkg.TypesInfo == nil:
			return false, fmt.Sprintf("package %q has no type information", label)
		}
		for _, syntax := range pkg.Syntax {
			if syntax == nil {
				return false, fmt.Sprintf("package %q contains nil dependency syntax", label)
			}
		}
		importPaths := make([]string, 0, len(pkg.Imports))
		for importPath := range pkg.Imports {
			importPaths = append(importPaths, importPath)
		}
		sort.Strings(importPaths)
		for _, importPath := range importPaths {
			imported := pkg.Imports[importPath]
			if imported == nil {
				return false, fmt.Sprintf("package %q has no metadata for import %q", label, importPath)
			}
			queue = append(queue, imported)
		}
	}
	return true, ""
}

func buildGoCHAGraph(program *ssa.Program, scope goSSAProgramScope) (graph *callgraph.Graph, err error) {
	graph, err = buildGoCHAGraphRaw(program, scope, nil, nil, nil)
	if err != nil {
		return nil, err
	}
	inlineGoSSASyntheticWrappers(graph)
	return graph, nil
}

func buildGoCHAGraphRaw(
	program *ssa.Program,
	scope goSSAProgramScope,
	input *goSSAInput,
	pendingKeys map[goSSACallKey]struct{},
	pendingPkgs map[*types.Package]struct{},
) (graph *callgraph.Graph, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("%v", recovered)
			graph = nil
		}
	}()
	if program == nil {
		return nil, fmt.Errorf("SSA program is unavailable")
	}
	if scope == goSSAProgramScopePackage {
		// Dependencies carry declarations only; restore the whole-program
		// candidate universe from their method sets (see semantic_cha_scope.go).
		graph = goPackageScopeCallGraphForKeys(program, input, pendingKeys, pendingPkgs)
	} else {
		graph = cha.CallGraph(program)
	}
	return graph, nil
}

func buildGoRTAGraph(roots []*ssa.Function) (graph *callgraph.Graph, err error) {
	graph, err = buildGoRTAGraphRaw(roots)
	if err != nil {
		return nil, err
	}
	inlineGoSSASyntheticWrappers(graph)
	return graph, nil
}

func buildGoRTAGraphRaw(roots []*ssa.Function) (graph *callgraph.Graph, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("%v", recovered)
			graph = nil
		}
	}()
	result := rta.Analyze(roots, true)
	if result == nil || result.CallGraph == nil {
		return nil, fmt.Errorf("RTA returned no call graph")
	}
	return result.CallGraph, nil
}

func buildGoVTAGraph(program *ssa.Program) (graph *callgraph.Graph, err error) {
	graph, err = buildGoVTAGraphRaw(program, nil)
	if err != nil {
		return nil, err
	}
	inlineGoSSASyntheticWrappers(graph)
	return graph, nil
}

func buildGoVTAGraphRaw(program *ssa.Program, baseCHA *callgraph.Graph) (graph *callgraph.Graph, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("%v", recovered)
			graph = nil
		}
	}()
	if program == nil {
		return nil, fmt.Errorf("SSA program is unavailable")
	}
	functions := ssautil.AllFunctions(program)
	if len(functions) == 0 {
		return nil, fmt.Errorf("SSA program contains no functions")
	}
	// VTA uses the sound CHA graph as its refinement boundary. Reuse an
	// unmutated CHA graph when available to avoid computing CHA twice.
	if baseCHA == nil {
		baseCHA = cha.CallGraph(program)
	}
	graph = vta.CallGraph(functions, baseCHA)
	if graph == nil {
		return nil, fmt.Errorf("VTA returned no call graph")
	}
	return graph, nil
}

func goSSAMainReachesAnyPackage(mainPackage *ssa.Package, targetPkgs map[*types.Package]bool) bool {
	if mainPackage == nil || mainPackage.Pkg == nil || len(targetPkgs) == 0 {
		return false
	}
	seen := map[*types.Package]bool{mainPackage.Pkg: true}
	queue := []*types.Package{mainPackage.Pkg}
	for len(queue) > 0 {
		pkg := queue[0]
		queue = queue[1:]
		if targetPkgs[pkg] {
			return true
		}
		for _, imp := range pkg.Imports() {
			if imp != nil && !seen[imp] {
				seen[imp] = true
				queue = append(queue, imp)
			}
		}
	}
	return false
}

func isInlineableSyntheticWrapper(graph *callgraph.Graph, node *callgraph.Node) bool {
	if node == nil || node == graph.Root || node.Func == nil {
		return false
	}
	return node.Func.Syntax() == nil && !goSSAFunctionIsPackageInit(node.Func) && len(node.Out) > 0
}

func resolveNonWrapperTargets(
	graph *callgraph.Graph,
	start *callgraph.Node,
	memo map[*callgraph.Node][]*ssa.Function,
) []*ssa.Function {
	if cached, ok := memo[start]; ok {
		return cached
	}
	visited := map[*callgraph.Node]bool{start: true}
	queue := []*callgraph.Node{start}
	seenFuncs := map[*ssa.Function]bool{}
	var targets []*ssa.Function
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for _, edge := range current.Out {
			if edge == nil || edge.Callee == nil || edge.Callee.Func == nil {
				continue
			}
			next := edge.Callee
			if !isInlineableSyntheticWrapper(graph, next) {
				if !seenFuncs[next.Func] {
					seenFuncs[next.Func] = true
					targets = append(targets, next.Func)
				}
				continue
			}
			if !visited[next] {
				visited[next] = true
				queue = append(queue, next)
			}
		}
	}
	memo[start] = targets
	return targets
}

// inlineGoSSASyntheticWrappers applies the reachability-preserving part of
// callgraph.Graph.DeleteSyntheticNodes, but deliberately keeps synthetic leaf
// functions. Deleting a leaf would silently remove an unknown candidate; by
// retaining it, the mapping pass can conservatively leave the source call
// unresolved when that target cannot be represented as a repository symbol.
func inlineGoSSASyntheticWrappers(graph *callgraph.Graph) {
	if graph == nil {
		return
	}
	edges := map[callgraph.Edge]bool{}
	for _, node := range graph.Nodes {
		for _, edge := range node.Out {
			edges[*edge] = true
		}
	}
	candidates := make([]*callgraph.Node, 0)
	for function, node := range graph.Nodes {
		if node == nil || node == graph.Root || function == nil || function.Syntax() != nil ||
			goSSAFunctionIsPackageInit(function) || len(node.Out) == 0 {
			continue
		}
		candidates = append(candidates, node)
	}
	sort.Slice(candidates, func(left, right int) bool {
		return candidates[left].Func.String() < candidates[right].Func.String()
	})
	for _, node := range candidates {
		if node == nil || node.Func == nil || graph.Nodes[node.Func] != node {
			continue
		}
		for _, incoming := range append([]*callgraph.Edge(nil), node.In...) {
			for _, outgoing := range append([]*callgraph.Edge(nil), node.Out...) {
				edge := callgraph.Edge{Caller: incoming.Caller, Site: incoming.Site, Callee: outgoing.Callee}
				if edges[edge] {
					continue
				}
				callgraph.AddEdge(edge.Caller, edge.Site, edge.Callee)
				edges[edge] = true
			}
		}
		graph.DeleteNode(node)
	}
}

func goSSAFunctionIsPackageInit(function *ssa.Function) bool {
	if function == nil || function.Package() == nil {
		return false
	}
	return function.Package().Func("init") == function
}

func goSSAMainPackages(initial []*ssa.Package) []*ssa.Package {
	filtered := make([]*ssa.Package, 0, len(initial))
	for _, pkg := range initial {
		if pkg != nil {
			filtered = append(filtered, pkg)
		}
	}
	mains := ssautil.MainPackages(filtered)
	sort.Slice(mains, func(left, right int) bool {
		leftPath, rightPath := "", ""
		if mains[left] != nil && mains[left].Pkg != nil {
			leftPath = mains[left].Pkg.Path()
		}
		if mains[right] != nil && mains[right].Pkg != nil {
			rightPath = mains[right].Pkg.Path()
		}
		if leftPath != rightPath {
			return leftPath < rightPath
		}
		return mains[left].String() < mains[right].String()
	})
	return mains
}

func goSSAMainRoots(mainPackage *ssa.Package) []*ssa.Function {
	if mainPackage == nil {
		return nil
	}
	var roots []*ssa.Function
	for _, name := range []string{"init", "main"} {
		if function := mainPackage.Func(name); function != nil {
			roots = append(roots, function)
		}
	}
	return roots
}

func newGoSSAGraphIndex() goSSAGraphIndex {
	return goSSAGraphIndex{
		sites:   map[goSSACallKey]bool{},
		targets: map[goSSACallKey]map[*ssa.Function]bool{},
	}
}

func indexGoSSAGraphForKeys(
	input *goSSAInput,
	graph *callgraph.Graph,
	pendingKeys map[goSSACallKey]struct{},
	pendingPkgs map[*types.Package]struct{},
) goSSAGraphIndex {
	index := newGoSSAGraphIndex()
	if graph == nil || len(pendingKeys) == 0 {
		return index
	}
	wrapperMemo := map[*callgraph.Node][]*ssa.Function{}
	for _, node := range graph.Nodes {
		if node == nil || node.Func == nil || isInlineableSyntheticWrapper(graph, node) {
			continue
		}
		callerTypes := goSSAFunctionPackage(node.Func)
		if callerTypes == nil {
			continue
		}
		if _, wanted := pendingPkgs[callerTypes]; !wanted {
			continue
		}
		for _, block := range node.Func.Blocks {
			for _, instruction := range block.Instrs {
				site, ok := instruction.(ssa.CallInstruction)
				if !ok || site.Common().Pos() == token.NoPos {
					continue
				}
				key := goSSACallKey{input: input, callerTypes: callerTypes, position: site.Common().Pos()}
				if _, wanted := pendingKeys[key]; wanted {
					index.sites[key] = true
				}
			}
		}
		for _, edge := range node.Out {
			if edge == nil || edge.Site == nil || edge.Callee == nil || edge.Callee.Func == nil {
				continue
			}
			pos := edge.Site.Common().Pos()
			if pos == token.NoPos {
				continue
			}
			key := goSSACallKey{input: input, callerTypes: callerTypes, position: pos}
			if _, wanted := pendingKeys[key]; !wanted {
				continue
			}
			targets := index.targets[key]
			if targets == nil {
				targets = map[*ssa.Function]bool{}
				index.targets[key] = targets
			}
			if !isInlineableSyntheticWrapper(graph, edge.Callee) {
				targets[edge.Callee.Func] = true
			} else {
				for _, fn := range resolveNonWrapperTargets(graph, edge.Callee, wrapperMemo) {
					targets[fn] = true
				}
			}
		}
	}
	return index
}

func indexGoSSAGraph(input *goSSAInput, graph *callgraph.Graph) goSSAGraphIndex {
	index := newGoSSAGraphIndex()
	if graph == nil {
		return index
	}
	for _, node := range graph.Nodes {
		if node == nil || node.Func == nil {
			continue
		}
		callerTypes := goSSAFunctionPackage(node.Func)
		if callerTypes == nil {
			continue
		}
		for _, block := range node.Func.Blocks {
			for _, instruction := range block.Instrs {
				site, ok := instruction.(ssa.CallInstruction)
				if !ok || site.Common().Pos() == token.NoPos {
					continue
				}
				index.sites[goSSACallKey{input: input, callerTypes: callerTypes, position: site.Common().Pos()}] = true
			}
		}
	}
	for _, node := range graph.Nodes {
		if node == nil {
			continue
		}
		for _, edge := range node.Out {
			if edge == nil || edge.Site == nil || edge.Caller == nil || edge.Caller.Func == nil || edge.Callee == nil || edge.Callee.Func == nil {
				continue
			}
			if edge.Site.Common().Pos() == token.NoPos {
				continue
			}
			callerTypes := goSSAFunctionPackage(edge.Caller.Func)
			if callerTypes == nil {
				continue
			}
			key := goSSACallKey{input: input, callerTypes: callerTypes, position: edge.Site.Common().Pos()}
			if index.targets[key] == nil {
				index.targets[key] = map[*ssa.Function]bool{}
			}
			index.targets[key][edge.Callee.Func] = true
		}
	}
	return index
}

func mergeGoSSAGraphIndex(destination *goSSAGraphIndex, source goSSAGraphIndex) {
	for key := range source.sites {
		destination.sites[key] = true
	}
	for key, functions := range source.targets {
		if destination.targets[key] == nil {
			destination.targets[key] = map[*ssa.Function]bool{}
		}
		for function := range functions {
			destination.targets[key][function] = true
		}
	}
}

func goSSAFunctionPackage(function *ssa.Function) *types.Package {
	for current := function; current != nil; current = current.Parent() {
		if pkg := current.Package(); pkg != nil && pkg.Pkg != nil {
			return pkg.Pkg
		}
		if object := goSSAFunctionObject(current); object != nil && object.Pkg() != nil {
			return object.Pkg()
		}
	}
	return nil
}

func (e *goSemanticExtractor) selectGoSSAIndex(
	pending goSemanticPendingCall,
	key goSSACallKey,
	scope goSSAProgramScope,
	complete bool,
	chaIndex goSSAGraphIndex,
	rtaIndex goSSAGraphIndex,
	vtaRequested bool,
	vtaIndex goSSAGraphIndex,
	vtaFallback string,
) (string, string, string, goSSAGraphIndex) {
	if vtaRequested && vtaFallback == "" {
		if len(vtaIndex.targets[key]) > 0 {
			return "vta", "explicit_vta_profile", "none", vtaIndex
		}
		if vtaIndex.sites[key] {
			vtaFallback = "vta_empty_candidate_set_fallback"
		} else {
			vtaFallback = "vta_site_unavailable_fallback"
		}
	}
	algorithm, reason, index := e.selectDefaultGoSSAIndex(pending, key, scope, complete, chaIndex, rtaIndex)
	if !vtaRequested {
		return algorithm, reason, "not_requested", index
	}
	return algorithm, reason, vtaFallback, index
}

func (e *goSemanticExtractor) selectDefaultGoSSAIndex(
	pending goSemanticPendingCall,
	key goSSACallKey,
	scope goSSAProgramScope,
	complete bool,
	chaIndex goSSAGraphIndex,
	rtaIndex goSSAGraphIndex,
) (string, string, goSSAGraphIndex) {
	if scope == goSSAProgramScopePackage {
		// Declared package scope: dependencies have no bodies, so RTA cannot
		// run regardless of the package kind. CHA over the declared method
		// sets is the only sound choice, for main and test packages too.
		return "cha", "package_scope_declaration_deps", chaIndex
	}
	if pending.context.typed.Name == "main" || pending.context.typed.ForTest != "" {
		if !complete {
			return "cha", "incomplete_program_fallback", chaIndex
		}
		if rtaIndex.sites[key] {
			return "rta", "main_or_test_program", rtaIndex
		}
		return "cha", "rta_site_unreachable_fallback", chaIndex
	}
	return "cha", "library_or_partial_program", chaIndex
}

func (e *goSemanticExtractor) mapGoSSAFunction(
	pending goSemanticPendingCall,
	function *ssa.Function,
	index goSSAGraphIndex,
	seen map[*ssa.Function]bool,
) ([]string, bool, bool) {
	if function == nil || seen[function] {
		return nil, false, true
	}
	seen[function] = true
	defer delete(seen, function)
	if pending.context.typed.ForTest == "" && goSSAFunctionIsTestOnly(function) {
		return nil, true, false
	}
	if goSSAFunctionHasAbstractReceiver(function) {
		// CHA may expose the abstract interface declaration next to the
		// concrete callees. It is not itself a callable repository target.
		return nil, true, false
	}

	if len(function.TypeArgs()) > 0 && goSSAFunctionHasOwnTypeParameters(function) {
		resolver := goSSAFunctionInstanceResolver(pending.context, function)
		nodeID := pending.context.visibleGoSSAFunctionInstance(resolver, goSSAFunctionObject(function))
		if nodeID == "" {
			return nil, false, true
		}
		return e.mappedGoSSANode(pending, nodeID)
	}
	if object := goSSAFunctionObject(function); object != nil {
		packagePath := goSemanticFunctionPackagePath(object)
		pending.context.ensureReferencePackagesForImport(packagePath)
		nodeID := e.symbolNodesByObject[object]
		if nodeID != "" && pending.context.ssaSymbolVisible(nodeID, object) {
			return e.mappedGoSSANode(pending, nodeID)
		}
		resolver := goSemanticFunctionResolver(object)
		if nodeID = pending.context.visibleSymbolNode(resolver, packagePath); nodeID != "" {
			return e.mappedGoSSANode(pending, nodeID)
		}
	}
	if syntax := function.Syntax(); syntax != nil {
		if nodeID := e.symbolNodesBySyntax[syntax]; nodeID != "" {
			return e.mappedGoSSANode(pending, nodeID)
		}
	}
	if key, ok := e.goSSAFunctionSourceSpan(function); ok {
		if nodeID := e.closureNodesBySpan[key]; nodeID != "" {
			pkg := goSSAFunctionPackage(function)
			if pkg == nil || !pending.context.symbolNodeVisible(nodeID, pkg.Path()) {
				return nil, false, true
			}
			return e.mappedGoSSANode(pending, nodeID)
		}
	}
	return nil, false, true
}

func (e *goSemanticExtractor) goSSAFunctionSourceSpan(function *ssa.Function) (goSemanticSourceSpanKey, bool) {
	if function == nil || function.Syntax() == nil || function.Prog == nil || function.Prog.Fset == nil {
		return goSemanticSourceSpanKey{}, false
	}
	syntax := function.Syntax()
	start := function.Prog.Fset.PositionFor(syntax.Pos(), false)
	end := function.Prog.Fset.PositionFor(syntax.End(), false)
	resolveFile := func(filename string) (string, bool) {
		if e.state.confinedFiles != nil {
			return e.state.confinedFiles.resolve(filename)
		}
		return confinedMetadataFile(e.state.root, filename)
	}
	startFile, ok := resolveFile(start.Filename)
	if !ok {
		return goSemanticSourceSpanKey{}, false
	}
	if end.Filename != start.Filename {
		endFile, ok := resolveFile(end.Filename)
		if !ok || endFile != startFile {
			return goSemanticSourceSpanKey{}, false
		}
	}
	return goSemanticSourceSpanFromEvidence(Evidence{
		Path:        relativePath(e.state.root, startFile),
		StartLine:   start.Line,
		StartColumn: start.Column,
		EndLine:     end.Line,
		EndColumn:   end.Column,
	})
}

func (p *goSemanticPackage) visibleGoSSAFunctionInstance(resolver string, object *types.Func) string {
	if p == nil || object == nil {
		return ""
	}
	for _, nodeID := range p.extractor.functionInstances[resolver] {
		if p.ssaSymbolVisible(nodeID, object) {
			return nodeID
		}
	}
	importPath := goSemanticFunctionPackagePath(object)
	if _, rewritten, replaced := p.extractor.state.moduleResolution.replacementImport(p.moduleDir(), importPath); replaced {
		if rewrittenResolver := goSemanticRewriteResolver(resolver, importPath, rewritten); rewrittenResolver != resolver {
			for _, nodeID := range p.extractor.functionInstances[rewrittenResolver] {
				if p.ssaSymbolVisible(nodeID, object) {
					return nodeID
				}
			}
		}
	}
	return ""
}

func (e *goSemanticExtractor) mappedGoSSANode(pending goSemanticPendingCall, nodeID string) ([]string, bool, bool) {
	if nodeID == "" || e.state.nodes[nodeID].Kind != "symbol" {
		return nil, false, true
	}
	pendingVariant := goSemanticConditionValue(pending.condition, "go.package_variant")
	variants := e.symbolVariants[nodeID]
	if len(variants) > 0 && !variants[""] && !variants[pendingVariant] {
		return nil, true, false
	}
	return []string{nodeID}, true, true
}

func (e *goSemanticExtractor) registerSymbolVariant(nodeID string, condition Condition) {
	if nodeID == "" || e.state.nodes[nodeID].Kind != "symbol" {
		return
	}
	if e.symbolVariants[nodeID] == nil {
		e.symbolVariants[nodeID] = map[string]bool{}
	}
	variant := goSemanticConditionValue(condition, "go.package_variant")
	e.symbolVariants[nodeID][variant] = true
}

func goSSAFunctionHasAbstractReceiver(function *ssa.Function) bool {
	if function == nil {
		return false
	}
	object := goSSAFunctionObject(function)
	if object == nil {
		return false
	}
	signature, _ := object.Type().(*types.Signature)
	return signature != nil && signature.Recv() != nil && goSemanticDynamicReceiver(signature.Recv().Type())
}

func goSSAFunctionObject(function *ssa.Function) *types.Func {
	if function == nil {
		return nil
	}
	if object, ok := function.Object().(*types.Func); ok {
		return object
	}
	if origin := function.Origin(); origin != nil {
		object, _ := origin.Object().(*types.Func)
		return object
	}
	return nil
}

func goSSAFunctionHasOwnTypeParameters(function *ssa.Function) bool {
	object := goSSAFunctionObject(function)
	if object == nil {
		return false
	}
	signature, _ := object.Type().(*types.Signature)
	return signature != nil && signature.TypeParams() != nil && signature.TypeParams().Len() > 0
}

func goSSAFunctionInstanceResolver(context *goSemanticPackage, function *ssa.Function) string {
	object := goSSAFunctionObject(function)
	if context == nil || object == nil {
		return ""
	}
	arguments := make([]string, 0, len(function.TypeArgs()))
	for _, argument := range function.TypeArgs() {
		arguments = append(arguments, context.typeArgumentIdentity(argument))
	}
	return goSemanticFunctionResolver(object) + "[" + strings.Join(arguments, ",") + "]"
}

func goSSAFunctionIsTestOnly(function *ssa.Function) bool {
	if function == nil || function.Prog == nil || function.Prog.Fset == nil {
		return false
	}
	positions := []token.Pos{function.Pos()}
	if syntax := function.Syntax(); syntax != nil {
		positions = append(positions, syntax.Pos())
	}
	if object := goSSAFunctionObject(function); object != nil {
		positions = append(positions, object.Pos())
	}
	if function.Signature != nil && function.Signature.Recv() != nil {
		if named, _ := goSemanticReceiverNamed(function.Signature.Recv().Type()); named != nil && named.Obj() != nil {
			positions = append(positions, named.Obj().Pos())
		}
	}
	for _, position := range positions {
		if position == token.NoPos {
			continue
		}
		filename := function.Prog.Fset.PositionFor(position, false).Filename
		if strings.HasSuffix(filepath.ToSlash(filename), "_test.go") {
			return true
		}
	}
	return false
}

func (p *goSemanticPackage) ssaSymbolVisible(nodeID string, object *types.Func) bool {
	if object == nil || object.Pkg() == nil {
		return p.extractor.state.nodes[nodeID].Kind == "symbol"
	}
	return p.symbolNodeVisible(nodeID, object.Pkg().Path())
}

func goSSACandidateEvidence(
	pending goSemanticPendingCall,
	algorithm, selectionReason, fallbackReason string,
	scope goSSAProgramScope,
	candidateCount int,
	vtaRequested bool,
) []Evidence {
	evidence := append([]Evidence(nil), pending.evidence...)
	if len(evidence) == 0 {
		return evidence
	}
	primary := evidence[0]
	properties := make(map[string]any, len(primary.Properties)+7)
	for key, value := range primary.Properties {
		properties[key] = value
	}
	properties["algorithm"] = algorithm
	properties["selection_reason"] = selectionReason
	properties["analysis_scope"] = map[string]string{
		"rta": "complete_program", "cha": "partial_program", "vta": "complete_program",
	}[algorithm]
	if scope != "" && scope != goSSAProgramScopeWholeProgram {
		// Absent means whole-program; see recordSSAPolicy.
		properties["program_scope"] = string(scope)
	}
	properties["candidate_count"] = candidateCount
	properties["fallback_reason"] = fallbackReason
	if vtaRequested {
		properties["requested_algorithm"] = "vta"
	} else {
		properties["requested_algorithm"] = "rta-cha"
	}
	primary.Extractor = "go-ssa"
	primary.ExtractorVersion = AdapterVersion
	primary.Properties = properties
	evidence[0] = primary
	return evidence
}

func (e *goSemanticExtractor) addSSABuildDiagnostic(input *goSSAInput, err error) {
	path := "go.mod"
	if input != nil && input.ModuleRelativeDir != "" && input.ModuleRelativeDir != "." {
		path = filepath.ToSlash(filepath.Join(input.ModuleRelativeDir, "go.mod"))
	}
	detail := normalizeGoPackagesMessage(e.state.root, err.Error())
	message := "Go SSA call graph could not be constructed; dynamic calls remain unresolved: " + detail
	identity := map[string]any{"code": "go_ssa_build_failed", "path": path, "profile_id": e.state.identityProfileID(), "message": message}
	diagnostic := Diagnostic{
		ID: stableIDFromValue("diagnostic", identity), Code: "go_ssa_build_failed", Severity: "warning",
		Message: message, ProfileID: e.state.profile.ID, Path: path, Recoverable: true,
	}
	if !e.diagnosticIDs[diagnostic.ID] {
		e.diagnosticIDs[diagnostic.ID] = true
		e.state.diagnostics = append(e.state.diagnostics, diagnostic)
	}
}

func (e *goSemanticExtractor) addSSAPartialDiagnostic(input *goSSAInput, reason string, vtaRequested bool) {
	path := "go.mod"
	if input != nil && input.ModuleRelativeDir != "" && input.ModuleRelativeDir != "." {
		path = filepath.ToSlash(filepath.Join(input.ModuleRelativeDir, "go.mod"))
	}
	requested := "RTA"
	fallbackReason := "incomplete_program_fallback"
	if vtaRequested {
		requested = "VTA/RTA"
		fallbackReason = "vta_incomplete_program_fallback"
	}
	message := "Go SSA dependency bodies are incomplete; CHA is used instead of " + requested + ": " + normalizeGoPackagesMessage(e.state.root, reason)
	identity := map[string]any{
		"code": "go_ssa_partial_program", "path": path, "profile_id": e.state.identityProfileID(),
		"reason": reason,
	}
	diagnostic := Diagnostic{
		ID: stableIDFromValue("diagnostic", identity), Code: "go_ssa_partial_program", Severity: "warning",
		Message: message, ProfileID: e.state.profile.ID, Path: path,
		Properties: map[string]any{
			"algorithm": "cha", "reason": "incomplete_program", "fallback_reason": fallbackReason,
		}, Recoverable: true,
	}
	if !e.diagnosticIDs[diagnostic.ID] {
		e.diagnosticIDs[diagnostic.ID] = true
		e.state.diagnostics = append(e.state.diagnostics, diagnostic)
	}
}

func (e *goSemanticExtractor) addSSAVTAFallbackDiagnostic(input *goSSAInput, err error) {
	path := "go.mod"
	if input != nil && input.ModuleRelativeDir != "" && input.ModuleRelativeDir != "." {
		path = filepath.ToSlash(filepath.Join(input.ModuleRelativeDir, "go.mod"))
	}
	detail := normalizeGoPackagesMessage(e.state.root, err.Error())
	message := "Go VTA construction failed; the default RTA/CHA policy is used: " + detail
	identity := map[string]any{
		"code": "go_ssa_vta_fallback", "path": path, "profile_id": e.state.identityProfileID(),
		"reason": "vta_construction_failed_fallback", "message": message,
	}
	diagnostic := Diagnostic{
		ID: stableIDFromValue("diagnostic", identity), Code: "go_ssa_vta_fallback", Severity: "warning",
		Message: message, ProfileID: e.state.profile.ID, Path: path, Recoverable: true,
		Properties: map[string]any{
			"requested_algorithm": "vta", "fallback_algorithm": "rta-cha",
			"fallback_reason": "vta_construction_failed_fallback",
		},
	}
	if !e.diagnosticIDs[diagnostic.ID] {
		e.diagnosticIDs[diagnostic.ID] = true
		e.state.diagnostics = append(e.state.diagnostics, diagnostic)
	}
}

func (e *goSemanticExtractor) addSSASiteDiagnostic(pending goSemanticPendingCall, code, message string, properties map[string]any) {
	if len(pending.evidence) == 0 {
		return
	}
	primary := pending.evidence[0]
	identity := map[string]any{
		"code": code, "path": pending.file.Path, "profile_id": e.state.identityProfileID(),
		"span": goSemanticSpan(primary),
	}
	diagnostic := Diagnostic{
		ID: stableIDFromValue("diagnostic", identity), Code: code, Severity: "warning", Message: message,
		ProfileID: e.state.profile.ID, Path: pending.file.Path,
		StartLine: primary.StartLine, StartColumn: primary.StartColumn,
		EndLine: primary.EndLine, EndColumn: primary.EndColumn,
		Evidence: append([]Evidence(nil), pending.evidence...), Properties: properties, Recoverable: true,
	}
	if !e.diagnosticIDs[diagnostic.ID] {
		e.diagnosticIDs[diagnostic.ID] = true
		e.state.diagnostics = append(e.state.diagnostics, diagnostic)
	}
}
