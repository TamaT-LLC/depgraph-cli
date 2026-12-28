package worker

import (
	"context"
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

func dependencyLoadConfig(root string) *packages.Config {
	return &packages.Config{
		Context: context.Background(), Dir: root, Tests: true,
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles | packages.NeedImports | packages.NeedDeps |
			packages.NeedModule | packages.NeedForTest | packages.NeedSyntax | packages.NeedTypes | packages.NeedTypesInfo |
			packages.NeedTypesSizes,
	}
}

func loadWithDependencies(t *testing.T, root string) *goSSAInput {
	t.Helper()
	load, useDependencies := goDependencyLoader(true, nil)
	roots, err := load(dependencyLoadConfig(root), "./...")
	if err != nil {
		t.Fatalf("goDependencyLoader() error = %v", err)
	}
	input := &goSSAInput{Roots: roots}
	useDependencies([]*goSSAInput{input})
	return input
}

// describeLoad says what a load tells about each package.
func describeLoad(roots []*packages.Package) map[string]string {
	described := map[string]string{}
	packages.Visit(roots, nil, func(pkg *packages.Package) {
		var facts strings.Builder
		fmt.Fprintln(&facts, pkg.Name, pkg.PkgPath, pkg.ForTest, pkg.IllTyped, pkg.Errors, len(pkg.TypeErrors), pkg.CompiledGoFiles)
		fmt.Fprintln(&facts, slices.Sorted(maps.Keys(pkg.Imports)), pkg.Types.Complete())
		for _, name := range pkg.Types.Scope().Names() {
			object := pkg.Types.Scope().Lookup(name)
			fmt.Fprintln(&facts, types.ObjectString(object, nil), pkg.Fset.Position(object.Pos()))
		}
		if slices.Contains(roots, pkg) {
			fmt.Fprintln(&facts, len(pkg.Syntax), len(pkg.TypesInfo.Types), len(pkg.TypesInfo.Uses), len(pkg.TypesInfo.Defs))
			for _, file := range pkg.Syntax {
				fmt.Fprintln(&facts, pkg.Fset.Position(file.Package), len(file.Comments), file.Scope != nil)
			}
		}
		described[pkg.ID] = facts.String()
	})
	return described
}

func TestGoDependencyLoaderKeepsImportedWorkspaceMembers(t *testing.T) {
	root := t.TempDir()
	work := filepath.Join(root, "go.work")
	writeTestFile(t, work, "go 1.26.1\n\nuse (\n\t./app\n\t./lib\n)\n")
	t.Setenv("GOWORK", work)
	for _, name := range []string{"app", "lib"} {
		writeTestFile(t, filepath.Join(root, name, "go.mod"), "module example.com/"+name+"\n\ngo 1.26.1\n")
	}
	writeTestFile(t, filepath.Join(root, "app", "app.go"), "package app\nimport \"example.com/lib\"\nvar X = lib.X\n")
	writeTestFile(t, filepath.Join(root, "lib", "lib.go"), "// Package lib is a workspace member.\npackage lib\nconst X = 1\n")
	for _, buildsSSA := range []bool{false, true} {
		load, useDependencies := goDependencyLoader(buildsSSA, map[string]bool{filepath.Join(root, "lib"): true})
		roots, err := load(dependencyLoadConfig(filepath.Join(root, "app")), "./...")
		useDependencies(nil)
		if err != nil || len(roots) != 1 || roots[0].IllTyped {
			t.Fatalf("workspace load: roots = %v, err = %v", roots, err)
		}
		lib := roots[0].Imports["example.com/lib"]
		if lib == nil || lib.TypesInfo == nil || len(lib.Syntax) != 1 || lib.Syntax[0].Doc == nil {
			t.Errorf("missing workspace source or type information (buildsSSA=%v)", buildsSSA)
		}
	}
}

func TestGoDependencyLoaderReturnsWhatPackagesLoadReturns(t *testing.T) {
	for name, test := range map[string]struct {
		modulePath     string
		files          map[string]string
		asksTheLibrary bool
	}{
		"correct": {modulePath: "example.com/calls", files: callProgramFiles},
		"errors of all kinds": {modulePath: "example.com/loads", files: map[string]string{
			"used/used.go":        "package used\n\nfunc Used() int { return missing }\n",
			"uses/uses.go":        "package uses\n\nimport \"example.com/loads/used\"\n\nvar Value string = used.Used()\n",
			"syntax/syntax.go":    "package syntax\n\nfunc Broken( { return }\n",
			"syntax/rest.go":      "package syntax\n\nfunc Rest() {}\n",
			"tested/tested.go":    "package tested\n\nfunc Tested() {}\n",
			"tested/more_test.go": "package tested\n\nimport \"testing\"\n\nfunc TestMore(t *testing.T) { var unused int }\n",
			"good/good.go":        "package good\n\nimport \"strings\"\n\nvar Upper = strings.ToUpper(\"good\")\n",
			"newer/newer.go":      "//go:build go1.21\n\npackage newer\n\nfunc All(yield func(int) bool) {}\nfunc Range() { for range All {} }\n",
		}},
		"a missing module": {modulePath: "example.com/loads", files: map[string]string{
			"needs/needs.go": "package needs\n\nimport \"example.invalid/missing\"\n\nvar Value = missing.Value\n",
			"uses/uses.go":   "package uses\n\nimport \"example.com/loads/needs\"\n\nvar Value = needs.Value\n",
			"good/good.go":   "package good\n\nimport \"strings\"\n\nvar Upper = strings.ToUpper(\"good\")\n",
		}},
		"an import cycle": {modulePath: "example.com/loads", asksTheLibrary: true, files: map[string]string{
			"one/one.go":   "package one\n\nimport \"example.com/loads/two\"\n\nvar One = two.Two\n",
			"two/two.go":   "package two\n\nimport \"example.com/loads/one\"\n\nvar Two = one.One\n",
			"good/good.go": "package good\n\nimport \"strings\"\n\nvar Upper = strings.ToUpper(\"good\")\n",
		}},
	} {
		t.Run(name, func(t *testing.T) {
			root := ssaTestModule(t, test.modulePath, test.files)
			loaded, err := packages.Load(dependencyLoadConfig(root), "./...")
			if err != nil {
				t.Fatalf("packages.Load() error = %v", err)
			}
			got := loadWithDependencies(t, root)
			want, described := describeLoad(loaded), describeLoad(got.Roots)
			if !maps.Equal(want, described) {
				for id := range want {
					if want[id] != described[id] {
						t.Errorf("%s:\n%s\nwant:\n%s", id, described[id], want[id])
					}
				}
				t.Fatalf("%d packages, want %d", len(described), len(want))
			}
			var wrong []string
			for pkg := range packages.Postorder(got.Roots) {
				keepsSyntax := test.asksTheLibrary || pkg.IllTyped || slices.Contains(got.Roots, pkg)
				if keepsSyntax != (pkg.Syntax != nil) {
					wrong = append(wrong, pkg.ID)
				}
			}
			if len(wrong) > 0 {
				t.Errorf("packages with syntax that is not needed, or without: %v", wrong)
			}
		})
	}
}

// The targets must not depend on when the dependencies are built.
func TestGoCallTargetsWithDependenciesThatAreBuiltWhileLoading(t *testing.T) {
	root := ssaTestModule(t, "example.com/calls", callProgramFiles)
	loaded, err := packages.Load(dependencyLoadConfig(root), "./...")
	if err != nil {
		t.Fatalf("packages.Load() error = %v", err)
	}
	targets := func(input *goSSAInput) map[string][]string {
		callerPkgs := map[*types.Package]struct{}{}
		for _, pkg := range input.Roots {
			callerPkgs[pkg.Types] = struct{}{}
		}
		var facts *goCallFacts
		build, err := buildGoSSAWith(input, func(program *ssa.Program) {
			facts = input.Dependencies.callFacts(program, callerPkgs)
			facts.buildAndCondense()
		})
		if err != nil || !build.complete {
			t.Fatalf("buildGoSSAWith() = %+v, %v", build, err)
		}
		return namedCallTargets(t, facts, build.initial, func(pkg *ssa.Package) bool {
			_, isCaller := callerPkgs[pkg.Pkg]
			return isCaller
		})
	}
	want, got := targets(&goSSAInput{Roots: loaded}), targets(loadWithDependencies(t, root))
	if len(want) == 0 || !maps.EqualFunc(want, got, slices.Equal[[]string]) {
		t.Errorf("targets = %v, want %v", got, want)
	}
}

func TestGoSSAReportsAFailureOfADependency(t *testing.T) {
	root := ssaTestModule(t, "example.com/calls", callProgramFiles)
	input := loadWithDependencies(t, root)
	broken := input.Roots[0]
	dependencies := startGoSSADependencies(broken.Fset, 1, newGoSSABuilding())
	packages.Visit(input.Roots, nil, func(pkg *packages.Package) { dependencies.taken[pkg] = true })
	// go/ssa panics on syntax without type information.
	takes := dependencies.take(&packages.Package{Types: broken.Types, Syntax: broken.Syntax, TypesInfo: newGoTypesInfo()})
	dependencies.finish()
	input.Dependencies = dependencies
	_, err := buildGoSSAWith(input, (*ssa.Program).Build)
	if !takes || err == nil || !strings.HasPrefix(err.Error(), "SSA build panicked: ") {
		t.Errorf("taken = %t, buildGoSSAWith() error = %v", takes, err)
	}
}

func TestGoDependencyLoaderStopsAtTheDeadline(t *testing.T) {
	root := ssaTestModule(t, "example.com/calls", callProgramFiles)
	ctx, cancel := context.WithCancel(context.Background())
	listing := dependencyLoadConfig(root)
	listing.Mode &^= goPackagesSourceModes
	roots, err := packages.Load(listing, "./...")
	if err != nil {
		t.Fatalf("packages.Load() error = %v", err)
	}
	cancel()
	dependenciesFirst := slices.Collect(packages.Postorder(roots))
	dependencies := startGoSSADependencies(token.NewFileSet(), len(dependenciesFirst), newGoSSABuilding())
	checkGoPackages(ctx, dependencies.program.Fset, "go1.26", roots, dependenciesFirst, dependencies)
	dependencies.finish()
	<-dependencies.done
	if index := slices.IndexFunc(roots, func(root *packages.Package) bool { return root.Syntax != nil }); index >= 0 {
		t.Errorf("%s was parsed after the deadline", roots[index])
	}
	config := dependencyLoadConfig(root)
	config.Context = ctx
	load, _ := goDependencyLoader(true, nil)
	if loaded, err := load(config, "./..."); err == nil {
		t.Errorf("load() = %d packages, %v", len(loaded), err)
	}
}

func TestDropGoSSASyntaxKeepsWhatInstancesAreBuiltFrom(t *testing.T) {
	program, _ := callProgramSSA(t, (*ssa.Program).Build)
	pkg := program.ImportedPackage("example.com/calls/shape")
	dropGoSSASyntax(pkg)
	statements := map[string]int{}
	for _, function := range goSSADeclaredFunctions(pkg) {
		if syntax, ok := function.Syntax().(*ast.FuncDecl); ok {
			statements[function.Name()] = len(syntax.Body.List)
		}
	}
	want := map[string]int{
		"Area": 0, "String": 0, "Hidden": 0, "Name": 0, "Measure": 0, "TestMeasure": 0, "Unused": 0,
		"Push": 1, "Total": 3, "Sum": 3, "Show": 1, "Lookup": 1,
	}
	if !maps.Equal(statements, want) {
		t.Errorf("statements = %v, want %v", statements, want)
	}
}

func TestGoSSADependenciesOfUnusedModulesAreAbandoned(t *testing.T) {
	load, useDependencies := goDependencyLoader(true, nil)
	var inputs []*goSSAInput
	for range 3 {
		roots, err := load(dependencyLoadConfig(ssaTestModule(t, "example.com/calls", callProgramFiles)), "./...")
		if err != nil {
			t.Fatalf("load() error = %v", err)
		}
		inputs = append(inputs, &goSSAInput{Roots: roots})
	}
	useDependencies(inputs)
	discarded, uncalled, called := inputs[0].Dependencies, inputs[1].Dependencies, inputs[2].Dependencies
	useDependencies(inputs[1:])
	if !discarded.abandoned.Load() || uncalled.abandoned.Load() || called.abandoned.Load() {
		t.Error("want only the module that is not used abandoned")
	}
	extractor := &goSemanticExtractor{}
	for _, input := range inputs[1:] {
		extractor.contexts = append(extractor.contexts, &goSemanticPackage{typed: goTypedPackage{SSAInput: input}})
	}
	extractor.releaseGoSSADependenciesExcept(map[*goSSAInput]bool{inputs[2]: true})
	if !uncalled.abandoned.Load() || inputs[1].Dependencies != nil || inputs[2].Dependencies != called || called.abandoned.Load() {
		t.Error("want only the module without a call released")
	}
}

func TestGoCHAFunctionsAreTheOnesOfTheLibrary(t *testing.T) {
	files := maps.Clone(callProgramFiles)
	files["only/types.go"] = `package only

import "example.com/calls/shape"

type Embeds struct{ shape.Square }
type Holds struct{ *shape.Stack[*shape.Circle] }
type hidden struct{ shape.Square }
`
	program, _ := loadCallProgram(t, files, (*ssa.Program).Build)
	got := goCHAFunctions(newGoCallFacts(program, nil), goSSAProgramScopeWholeProgram)
	want := ssautil.AllFunctions(program)
	for function := range want {
		if !got[function] {
			t.Fatalf("%s in %s is missing", function, filepath.Base(program.Fset.Position(function.Pos()).Filename))
		}
	}
	if len(got) != len(want) {
		t.Errorf("%d functions, want %d", len(got), len(want))
	}
}

func TestMapInParallelKeepsTheOrderAndPassesPanicsOn(t *testing.T) {
	numbers := make([]int, 1_000)
	for index := range numbers {
		numbers[index] = index
	}
	doubled := mapInParallel(numbers, func(number int) int { return 2 * number })
	for index, number := range doubled {
		if number != 2*index {
			t.Fatalf("result %d = %d", index, number)
		}
	}
	defer func() {
		if recovered := recover(); recovered != "stop" {
			t.Errorf("recovered %v", recovered)
		}
	}()
	mapInParallel(numbers, func(number int) int {
		if number == 500 {
			panic("stop")
		}
		return number
	})
}
