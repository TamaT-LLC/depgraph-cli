package worker

import (
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// TestGoReferenceNodesCarryTheOwningUnitLocation pins #596 across analysis
// units: a dependency loaded from export data emits reference nodes with the
// same IDs as the unit that owns the declarations, and the core rejects a node
// whose properties differ between units. Every node the package-scope unit
// emits must therefore equal the module-whole-program node, including
// source_path and source_span of top-level declarations, methods (value,
// pointer and generic receivers), named and embedded fields, interface
// methods, grouped constants and variables, and generic instances.
func TestGoReferenceNodesCarryTheOwningUnitLocation(t *testing.T) {
	const module = "example.com/loc"
	root := goLoaderTestFixture(t, map[string]string{
		"go.mod": "module " + module + "\n\ngo 1.26.1\n",
		"dep/dep.go": `package dep

type Base struct{ ID int }

type Generic[T any] struct{ Value T }

func (g *Generic[T]) Get() T { return g.Value }

type Pair[K comparable, V any] struct {
	Key K
	Val V
}

func (p Pair[K, V]) First() K { return p.Key }

type Iface interface {
	Run() int
}

type Wrapper struct {
	Base
	*Generic[int]
	Name, Tag string
}

func (w Wrapper) Run() int { return w.ID }

const (
	A = 1
	B = 2
)

var X, Y = 3, 4

func Make[T any](v T) Generic[T] { return Generic[T]{Value: v} }
`,
		"use/use.go": `package use

import "example.com/loc/dep"

func Use() int {
	w := dep.Wrapper{Name: "n", Tag: "t", Generic: &dep.Generic[int]{}}
	w.ID = dep.A + dep.B + dep.X + dep.Y
	w.Value = w.Get()
	g := dep.Make(1)
	p := dep.Pair[string, int]{Key: "k", Val: 1}
	var i dep.Iface = w
	return i.Run() + g.Get() + w.Run() + len(w.Tag+w.Name+p.First()) + w.Base.ID
}
`,
	})
	request := AnalysisUnitRequest{
		ContractVersion:    AnalysisUnitContractVersion,
		UnitID:             "analysis-unit:use",
		Adapter:            AdapterName,
		UnitRoot:           ".",
		SourcePaths:        []string{"use/use.go"},
		Stage:              AnalysisUnitStageSemantic,
		ContextPaths:       []string{"dep/dep.go", "use/use.go"},
		ChunkID:            "use",
		ChunkCount:         1,
		ContextFingerprint: "use-context",
	}
	if err := request.Validate(); err != nil {
		t.Fatalf("request.Validate() error = %v", err)
	}
	scan := func(options scanOptions) Result {
		t.Helper()
		result, err := scanWithOptions(root, nil, &request, nil, options)
		if err != nil {
			t.Fatalf("scanWithOptions(%+v) error = %v", options, err)
		}
		if !containsString(result.Coverage.Completeness, "semantic-complete") {
			t.Fatalf("scan(%+v) coverage = %+v, diagnostics = %+v", options, result.Coverage, result.Diagnostics)
		}
		return result
	}
	whole := scan(scanOptions{})
	scoped := scan(scanOptions{loaderMode: goLoaderModePackage, loaderTargets: []goLoaderTargetSpec{{Dir: "use"}}})
	if got := scoped.Profile.Properties["go_loader_reference_packages_in_repo"]; got != "1" {
		t.Fatalf("go_loader_reference_packages_in_repo = %q, want 1", got)
	}

	wholeNodes := goLoaderNodesByID(whole)
	depLocator := goSemanticPackageLocator(goTypedPackage{ID: module + "/dep", PkgPath: module + "/dep", ModulePath: module, ModuleRelativeDir: "."})
	located := map[string]bool{}
	for _, node := range scoped.Nodes {
		counterpart, ok := wholeNodes[node.ID]
		if !ok {
			t.Fatalf("package-scope node is missing from the whole-program run: %+v", node)
		}
		if !reflect.DeepEqual(node, counterpart) {
			t.Fatalf("node %s differs between units:\n scoped=%+v\n whole =%+v", node.ID, node, counterpart)
		}
		if node.Properties["package_locator"] != depLocator || (node.Kind != "symbol" && node.Kind != "type") {
			continue
		}
		if node.Properties["source_path"] != "dep/dep.go" || node.Properties["source_span"] == nil {
			t.Fatalf("dependency node has no declaration location: %+v", node)
		}
		located[node.Locator] = true
	}
	for _, locator := range []string{
		"go-type:" + module + "/dep.Wrapper",
		"go-type:" + module + "/dep.Iface",
		"go-symbol:" + module + "/dep.Wrapper.Base",
		"go-symbol:" + module + "/dep.Wrapper.Generic",
		"go-symbol:" + module + "/dep.Wrapper.Tag",
		"go-symbol:" + module + "/dep.Base.ID",
		"go-symbol:" + module + "/dep.(Wrapper).Run",
		"go-symbol:" + module + "/dep.(*Generic).Get",
		"go-symbol:" + module + "/dep.(Pair).First",
		"go-symbol:" + module + "/dep.A",
		"go-symbol:" + module + "/dep.Y",
		"go-symbol:" + module + "/dep.Generic.Value",
		"go-symbol:" + module + "/dep.Make[int]",
		"go-type:" + module + "/dep.Generic[int]",
		"go-type:" + module + "/dep.Pair[string,int]",
	} {
		if !located[locator] {
			t.Errorf("located dependency nodes do not include %s; got %v", locator, located)
		}
	}
}

func TestGoReferenceDeclarationLocationsDropAmbiguousKeys(t *testing.T) {
	root := goLoaderTestFixture(t, map[string]string{
		"dep/a.go": "package dep\n\nfunc init() {}\n\nvar Shared = 1\n\ntype T struct{ _ int }\n",
		"dep/b.go": "package dep\n\nfunc init() {}\n\nvar Shared = 2\n\nfunc (*T) M() {}\n",
	})
	locations := goReferenceDeclarationLocations(root, []string{root + "/dep/a.go", root + "/dep/b.go", root + "/../outside.go"})
	if _, ok := locations["Shared"]; ok {
		t.Fatalf("a key declared twice was located: %+v", locations["Shared"])
	}
	for _, key := range []string{"init", "T._"} {
		if _, ok := locations[key]; ok {
			t.Fatalf("%s was located", key)
		}
	}
	want := goSemanticSourceSpanKey{path: "dep/b.go", startLine: 7, startColumn: 11, endLine: 7, endColumn: 12}
	if got := locations["T.M"]; got != want {
		t.Fatalf("T.M = %+v, want %+v", got, want)
	}

	filtered := goReferenceDeclarationLocationsForKeys(
		root,
		[]string{root + "/dep/a.go", root + "/dep/b.go"},
		map[string]struct{}{"Shared": {}, "T.M": {}},
		newConfinedMetadataCache(root),
	)
	if _, ok := filtered["Shared"]; ok {
		t.Fatalf("filtered locations failed to drop ambiguous Shared: %+v", filtered["Shared"])
	}
	if got := filtered["T.M"]; got != want {
		t.Fatalf("filtered T.M = %+v, want %+v", got, want)
	}
	if len(filtered) != 1 {
		t.Fatalf("filtered location count = %d, want 1 (%+v)", len(filtered), filtered)
	}
}

func typeCheckTestPackage(t *testing.T, pkgPath string, files map[string]string) *types.Package {
	t.Helper()
	fset := token.NewFileSet()
	var parsed []*ast.File
	for name, src := range files {
		file, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		parsed = append(parsed, file)
	}
	cfg := types.Config{Importer: importer.Default()}
	pkg, err := cfg.Check(pkgPath, fset, parsed, nil)
	if err != nil {
		t.Fatalf("type-check %s: %v", pkgPath, err)
	}
	return pkg
}

func TestGoReferenceNodeCollisionBetweenVariantsAndTargetOwnership(t *testing.T) {
	const modPath = "example.com/refcoll"
	const pkgPath = modPath + "/q"
	root := goLoaderTestFixture(t, map[string]string{
		"go.mod":       "module " + modPath + "\n\ngo 1.26.1\n",
		"q/q.go":       "package q\n\ntype Item struct{ Value int }\n\nfunc Shared() int { return 1 }\n",
		"q/q_extra.go": "package q\n\nfunc Extra() int { return 2 }\n",
	})
	qFile := filepath.Join(root, "q", "q.go")
	qExtra := filepath.Join(root, "q", "q_extra.go")
	qBytes, err := os.ReadFile(qFile)
	if err != nil {
		t.Fatal(err)
	}
	extraBytes, err := os.ReadFile(qExtra)
	if err != nil {
		t.Fatal(err)
	}

	pkgNormal := typeCheckTestPackage(t, pkgPath, map[string]string{qFile: string(qBytes)})
	pkgTestVariantSameFiles := typeCheckTestPackage(t, pkgPath, map[string]string{qFile: string(qBytes)})
	pkgTestVariantExtraFiles := typeCheckTestPackage(t, pkgPath, map[string]string{
		qFile:  string(qBytes),
		qExtra: string(extraBytes),
	})

	newExtractor := func(refs []goReferencePackage) *goSemanticExtractor {
		state := &scannerState{
			root:          root,
			confinedFiles: newConfinedMetadataCache(root),
			nodes:         map[string]Node{},
			sites:         map[string]Site{},
			edges:         map[string]Edge{},
			goPackages: goPackagesInventory{
				ReferencePackages: refs,
			},
		}
		return &goSemanticExtractor{
			state:                   state,
			typeNodesByResolver:     map[string][]string{},
			symbolNodesByResolver:   map[string][]string{},
			nodeResolvers:           map[string]string{},
			symbolOrigins:           map[string][]goSemanticSymbolOrigin{},
			typeOrigins:             map[string][]goSemanticSymbolOrigin{},
			typeNodesByObject:       map[types.Object]string{},
			symbolNodesByObject:     map[types.Object]string{},
			referenceNodeIDs:        map[string]bool{},
			referenceNamedTypes:     map[string]goSemanticNamedType{},
			referencePackagesByPath: map[string][]*goSemanticReferenceContext{},
			declaredReferencePaths:  map[string]bool{},
			referenceNodeLocs:       map[string]goReferenceNodeLocationRef{},
			failDiagnosticKeys:      map[goFailDiagnosticKey]struct{}{},
			complete:                true,
		}
	}

	// Case (a): Two ReferencePackages share PkgPath & ModuleRelativeDir (both same
	// and distinct CompiledGoFiles sets). Neither should trigger a conflict, and
	// surviving nodes must carry exact source_path/source_span after pruning.
	extA := newExtractor([]goReferencePackage{
		{ModulePath: modPath, ModuleRelativeDir: ".", ID: pkgPath, PkgPath: pkgPath, Name: "q", Types: pkgNormal, CompiledGoFiles: []string{qFile}},
		{ModulePath: modPath, ModuleRelativeDir: ".", ID: pkgPath + " [p.test]", PkgPath: pkgPath, Name: "q", Types: pkgTestVariantSameFiles, CompiledGoFiles: []string{qFile}},
		{ModulePath: modPath, ModuleRelativeDir: ".", ID: pkgPath + " [r.test]", PkgPath: pkgPath, Name: "q", Types: pkgTestVariantExtraFiles, CompiledGoFiles: []string{qFile, qExtra}},
	})
	extA.registerReferencePackages()
	extA.ensureReferencePackageDeclared(pkgPath)
	if !extA.complete || len(extA.state.diagnostics) != 0 {
		t.Fatalf("case (a) unexpected conflict/diagnostics: complete=%v diags=%+v", extA.complete, extA.state.diagnostics)
	}
	sharedIDs := extA.symbolNodesByResolver[pkgPath+".Shared"]
	if len(sharedIDs) != 1 {
		t.Fatalf("case (a) Shared node IDs = %v, want 1", sharedIDs)
	}
	sharedID := sharedIDs[0]
	// Mark Shared as referenced so pruneReferenceNodes retains and locates it.
	extA.state.edges["keep-shared"] = Edge{ID: "keep-shared", Source: "caller", Target: sharedID}
	extA.pruneReferenceNodes()
	sharedNode, ok := extA.state.nodes[sharedID]
	if !ok {
		t.Fatalf("case (a) surviving Shared node %s was pruned", sharedID)
	}
	if sharedNode.Properties["source_path"] != "q/q.go" || sharedNode.Properties["source_span"] == nil {
		t.Fatalf("case (a) surviving Shared node lacks location: %+v", sharedNode.Properties)
	}

	// Case (b1): Target package already declared Shared (located, unreferenced),
	// then a lazy reference variant declares Shared. Must not conflict AND
	// pruneReferenceNodes must not delete the target-owned node.
	extB1 := newExtractor([]goReferencePackage{
		{ModulePath: modPath, ModuleRelativeDir: ".", ID: pkgPath + " [p.test]", PkgPath: pkgPath, Name: "q", Types: pkgTestVariantSameFiles, CompiledGoFiles: []string{qFile}},
	})
	if !extB1.addNode(sharedNode, "q/q.go") {
		t.Fatalf("case (b1) target addNode failed: %+v", extB1.state.diagnostics)
	}
	extB1.registerReferencePackages()
	extB1.ensureReferencePackageDeclared(pkgPath)
	if !extB1.complete || len(extB1.state.diagnostics) != 0 {
		t.Fatalf("case (b1) unexpected conflict/diagnostics: complete=%v diags=%+v", extB1.complete, extB1.state.diagnostics)
	}
	extB1.pruneReferenceNodes()
	if _, survives := extB1.state.nodes[sharedID]; !survives {
		t.Fatalf("case (b1) target-owned Shared node %s was wrongly pruned", sharedID)
	}

	// Case (b2): Reference package declares Shared first (unlocated), then target
	// package declares Shared (located, unreferenced). Must not conflict AND
	// pruneReferenceNodes must not delete the target-owned node.
	extB2 := newExtractor([]goReferencePackage{
		{ModulePath: modPath, ModuleRelativeDir: ".", ID: pkgPath + " [p.test]", PkgPath: pkgPath, Name: "q", Types: pkgTestVariantSameFiles, CompiledGoFiles: []string{qFile}},
	})
	extB2.registerReferencePackages()
	extB2.ensureReferencePackageDeclared(pkgPath)
	if !extB2.addNode(sharedNode, "q/q.go") {
		t.Fatalf("case (b2) target addNode failed: %+v", extB2.state.diagnostics)
	}
	if !extB2.complete || len(extB2.state.diagnostics) != 0 {
		t.Fatalf("case (b2) unexpected conflict/diagnostics: complete=%v diags=%+v", extB2.complete, extB2.state.diagnostics)
	}
	extB2.pruneReferenceNodes()
	if _, survives := extB2.state.nodes[sharedID]; !survives {
		t.Fatalf("case (b2) target-owned Shared node %s was wrongly pruned", sharedID)
	}

	// Verify collision resolution populates and reuses the cached declaration
	// location table per CompiledGoFiles set rather than reparsing per symbol.
	if len(extB1.referenceLocationCache) != 1 {
		t.Fatalf("case (b1) referenceLocationCache entries = %d, want 1", len(extB1.referenceLocationCache))
	}
	for _, ctx := range extB1.referencePackagesByPath[pkgPath] {
		if ctx.allLocations == nil {
			t.Fatalf("case (b1) expected ctx.allLocations to be populated and cached")
		}
		if _, ok := ctx.allLocations["Shared"]; !ok {
			t.Fatalf("case (b1) cached allLocations missing Shared: %+v", ctx.allLocations)
		}
	}
}
