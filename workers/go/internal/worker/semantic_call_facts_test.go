package worker

import (
	"fmt"
	"go/token"
	"go/types"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/callgraph/cha"
	"golang.org/x/tools/go/callgraph/rta"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

// callProgramFiles use every kind of call that the call graphs tell apart:
// embedded and bound methods, method expressions, closures, generic functions
// and types, function values, reflection and types that only one of the main
// packages converts to an interface.
var callProgramFiles = map[string]string{
	"shape/shape.go": `package shape

import "fmt"

type Shape interface{ Area() int }
type Named interface { Shape; fmt.Stringer }

type Square struct{ side int }
func (s Square) Area() int { return s.side * s.side }
func (s Square) String() string { return "square" }

type Circle struct{ radius int }
func (c *Circle) Area() int { return c.radius }

type Framed struct { Shape; label string }
type Deep struct{ *Framed }

type hidden struct{}
func (hidden) Area() int { return 0 }
func Hidden() Shape { return hidden{} }

type Stack[T Shape] struct{ items []T }
func (s *Stack[T]) Push(item T) { s.items = append(s.items, item) }
func (s *Stack[T]) Total() int {
	total := 0
	for _, item := range s.items { total += item.Area() }
	return total
}

func Sum[T any](values []T, of func(T) int) int {
	total := 0
	for _, value := range values { total += of(value) }
	return total
}

// A constraint can also ask for the kind of type, or for a comparable one.
type Code interface { ~int; fmt.Stringer }
type Digit int
func (d Digit) String() string { return string(rune('0' + d)) }
func Show[T Code](value T) string { return value.String() }

type Key interface { comparable; Name() string }
type Slices struct{ parts []string }
func (s Slices) Name() string { return s.parts[0] }
type Plain struct{ name string }
func (p Plain) Name() string { return p.name }
func Lookup[K Key](key K) string { return key.Name() }

var measure = Shape.Area
func Measure(shape Shape) int { return measure(shape) }
func Unused(shape Shape) func() int { return shape.Area }
`,
	"shape/shape_test.go": `package shape

import "testing"

type fake struct{}
func (fake) Area() int { return 9 }

func TestMeasure(t *testing.T) {
	if Measure(fake{}) != 9 { t.Fatal("area") }
	stack := &Stack[Shape]{}
	stack.Push(Framed{Shape: fake{}})
	if stack.Total() != 9 { t.Fatal("total") }
}
`,
	"cmd/one/main.go": `package main

import (
	"fmt"
	"reflect"

	"example.com/calls/shape"
)

type local struct{ shape.Named }

func apply(run func() int) int { return run() }

func main() {
	square := shape.Square{}
	fmt.Println(shape.Measure(shape.Deep{Framed: &shape.Framed{Shape: square}}))
	fmt.Println(apply(square.Area), apply((&shape.Circle{}).Area), apply(func() int { return 3 }))
	fmt.Println(shape.Sum([]shape.Square{square}, shape.Square.Area), local{square})
	defer apply(shape.Unused(shape.Hidden()))
	reflect.ValueOf(apply).Call(nil)
}
`,
	"cmd/two/main.go": `package main

import "example.com/calls/shape"

func main() {
	stack := &shape.Stack[*shape.Circle]{}
	stack.Push(&shape.Circle{})
	go stack.Total()
	println(shape.Measure(&shape.Circle{}))
}
`,
}

// The rapid type analysis and the class hierarchy analysis must name the
// targets that the library call graphs name, for every call site of the whole
// program, the standard library included.
func TestGoCallTargetsMatchTheLibraryCallGraphs(t *testing.T) {
	program, initial := callProgramSSA(t, (*ssa.Program).Build)
	input := &goSSAInput{}
	pendingKeys, pendingPkgs := callProgramSites(input, program)
	if len(pendingKeys) < 10_000 {
		t.Fatalf("%d call sites, want the ones of the standard library as well", len(pendingKeys))
	}
	facts := newGoCallFacts(program, pendingPkgs)

	want := indexGoSSAGraphForKeys(input, cha.CallGraph(program), pendingKeys, pendingPkgs)
	got, err := buildGoCHAIndex(facts, goSSAProgramScopeWholeProgram, input, pendingKeys)
	if err != nil {
		t.Fatalf("buildGoCHAIndex() error = %v", err)
	}
	compareCallTargets(t, program, "CHA", want, got)

	mains := goSSAMainPackages(initial)
	if len(mains) != 3 {
		t.Fatalf("%d main packages, want two commands and one test", len(mains))
	}
	all := newGoSSAGraphIndex()
	for _, mainPackage := range mains {
		roots := goSSAMainRoots(mainPackage)
		want := indexGoSSAGraphForKeys(input, rta.Analyze(roots, true).CallGraph, pendingKeys, pendingPkgs)
		got, err := buildGoRTAIndex(facts, []*ssa.Package{mainPackage}, callProgramTargets(pendingPkgs), input, pendingKeys)
		if err != nil {
			t.Fatalf("buildGoRTAIndex(%s) error = %v", mainPackage, err)
		}
		compareCallTargets(t, program, "RTA of "+mainPackage.String(), want, got)
		for key, targets := range want.targets {
			if all.targets[key] == nil {
				all.targets[key] = map[*ssa.Function]bool{}
			}
			for target := range targets {
				all.targets[key][target] = true
			}
		}
		for key := range want.sites {
			all.sites[key] = true
		}
	}
	// One analysis goes through all main packages. Nothing of one may show up
	// in the next.
	got, err = buildGoRTAIndex(facts, initial, callProgramTargets(pendingPkgs), input, pendingKeys)
	if err != nil {
		t.Fatalf("buildGoRTAIndex() error = %v", err)
	}
	compareCallTargets(t, program, "RTA of all main packages", all, got)
}

// Dropping the bodies of the dependencies must not change the targets.
func TestGoCallTargetsDoNotNeedTheBodiesOfDependencies(t *testing.T) {
	isLocal := func(pkg *ssa.Package) bool { return pkg.Pkg.Path() == "example.com/calls/shape" }
	targets := func(condense bool) (map[string][]string, int) {
		var facts *goCallFacts
		_, initial := callProgramSSA(t, func(program *ssa.Program) {
			callerPkgs := map[*types.Package]struct{}{}
			for _, pkg := range program.AllPackages() {
				if isLocal(pkg) {
					callerPkgs[pkg.Pkg] = struct{}{}
				}
			}
			facts = newGoCallFacts(program, callerPkgs)
			if condense {
				facts.buildAndCondense()
			} else {
				program.Build()
			}
		})
		named := namedCallTargets(t, facts, initial, isLocal)
		blocks := 0
		for _, function := range facts.functions {
			blocks += len(function.function.Blocks)
		}
		return named, blocks
	}
	want, allBlocks := targets(false)
	got, keptBlocks := targets(true)
	byAlgorithm := map[string]int{}
	for name := range want {
		algorithm, _, _ := strings.Cut(name, " ")
		byAlgorithm[algorithm]++
	}
	if byAlgorithm["cha"] == 0 || byAlgorithm["rta"] == 0 || len(got) != len(want) {
		t.Fatalf("%d call sites have targets without the bodies, %v with them", len(got), byAlgorithm)
	}
	for name := range want {
		if !slices.Equal(got[name], want[name]) {
			t.Errorf("%s: targets = %v, want %v", name, got[name], want[name])
		}
	}
	if keptBlocks*10 > allBlocks {
		t.Errorf("%d of %d blocks were kept, want the ones of the calling package and the wrappers", keptBlocks, allBlocks)
	}
}

// namedCallTargets lists the CHA and RTA targets of the call sites in the
// calling packages by position.
func namedCallTargets(t *testing.T, facts *goCallFacts, initial []*ssa.Package, isCaller func(*ssa.Package) bool) map[string][]string {
	t.Helper()
	input := &goSSAInput{}
	pendingKeys := map[goSSACallKey]struct{}{}
	for _, pkg := range facts.program.AllPackages() {
		if isCaller(pkg) {
			for _, function := range goSSADeclaredFunctions(pkg) {
				addCallSiteKeys(pendingKeys, input, function)
			}
		}
	}
	chaIndex, err := buildGoCHAIndex(facts, goSSAProgramScopeWholeProgram, input, pendingKeys)
	if err != nil {
		t.Fatalf("buildGoCHAIndex() error = %v", err)
	}
	rtaIndex, err := buildGoRTAIndex(facts, initial, callProgramTargets(facts.callerPkgs), input, pendingKeys)
	if err != nil {
		t.Fatalf("buildGoRTAIndex() error = %v", err)
	}
	named := map[string][]string{}
	for algorithm, index := range map[string]goSSAGraphIndex{"cha": chaIndex, "rta": rtaIndex} {
		for key, functions := range index.targets {
			position := facts.program.Fset.Position(key.position)
			name := fmt.Sprintf("%s %s:%d:%d", algorithm, filepath.Base(position.Filename), position.Line, position.Column)
			for function := range functions {
				named[name] = append(named[name], function.String())
			}
			// The package and its test variant share the positions.
			slices.Sort(named[name])
		}
	}
	return named
}

// A method that nothing in the package refers to is a caller as well.
func TestGoCHAResolvesCallsOfMethodsThatNothingRefersTo(t *testing.T) {
	program, _ := loadCallProgram(t, map[string]string{"job/job.go": `package job

type Runner interface{ Run() }
type Fast struct{}
func (Fast) Run() {}

type client struct{ runner Runner }
func (c *client) Do() { c.runner.Run() }
var Default = &client{runner: Fast{}}
`}, (*ssa.Program).Build)
	job := program.ImportedPackage("example.com/calls/job")
	input := &goSSAInput{}
	pendingKeys, pendingPkgs := map[goSSACallKey]struct{}{}, map[*types.Package]struct{}{job.Pkg: {}}
	addCallSiteKeys(pendingKeys, input, program.FuncValue(job.Type("client").Type().(*types.Named).Method(0)))
	if len(pendingKeys) != 1 {
		t.Fatalf("%d call sites in Do, want 1", len(pendingKeys))
	}
	got, err := buildGoCHAIndex(newGoCallFacts(program, pendingPkgs), goSSAProgramScopePackage, input, pendingKeys)
	if err != nil {
		t.Fatalf("buildGoCHAIndex() error = %v", err)
	}
	want := newGoSSAGraphIndex()
	for key := range pendingKeys {
		want.sites[key] = true
		fastRun := job.Type("Fast").Type().(*types.Named).Method(0)
		want.targets[key] = map[*ssa.Function]bool{program.FuncValue(fastRun): true}
	}
	compareCallTargets(t, program, "package scope", want, got)
}

func callProgramSSA(t *testing.T, build func(*ssa.Program)) (*ssa.Program, []*ssa.Package) {
	t.Helper()
	return loadCallProgram(t, callProgramFiles, build)
}

func loadCallProgram(t *testing.T, files map[string]string, build func(*ssa.Program)) (*ssa.Program, []*ssa.Package) {
	t.Helper()
	root := ssaTestModule(t, "example.com/calls", files)
	loaded, err := packages.Load(&packages.Config{
		Dir: root, Tests: true,
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles | packages.NeedImports | packages.NeedDeps |
			packages.NeedForTest | packages.NeedSyntax | packages.NeedTypes | packages.NeedTypesInfo | packages.NeedTypesSizes,
	}, "./...")
	if err != nil {
		t.Fatalf("packages.Load() error = %v", err)
	}
	if packages.PrintErrors(loaded) > 0 {
		t.Fatal("the packages have errors")
	}
	program, initial := ssautil.AllPackages(loaded, ssa.InstantiateGenerics|ssa.BuildSerially)
	build(program)
	return program, initial
}

func callProgramSites(input *goSSAInput, program *ssa.Program) (map[goSSACallKey]struct{}, map[*types.Package]struct{}) {
	keys, pkgs := map[goSSACallKey]struct{}{}, map[*types.Package]struct{}{}
	for function := range ssautil.AllFunctions(program) {
		if pkg := goSSAFunctionPackage(function); pkg != nil {
			pkgs[pkg] = struct{}{}
			addCallSiteKeys(keys, input, function)
		}
	}
	return keys, pkgs
}

func addCallSiteKeys(keys map[goSSACallKey]struct{}, input *goSSAInput, function *ssa.Function) {
	for site := range goSSACallSites(function) {
		if position := site.Common().Pos(); position != token.NoPos {
			keys[goSSACallKey{input: input, callerTypes: goSSAFunctionPackage(function), position: position}] = struct{}{}
		}
	}
}

func callProgramTargets(pkgs map[*types.Package]struct{}) map[*types.Package]bool {
	targets := map[*types.Package]bool{}
	for pkg := range pkgs {
		targets[pkg] = true
	}
	return targets
}

func compareCallTargets(t *testing.T, program *ssa.Program, name string, want, got goSSAGraphIndex) {
	t.Helper()
	if len(want.targets) == 0 {
		t.Fatalf("%s: the library finds no targets", name)
	}
	if len(got.sites) != len(want.sites) || len(got.targets) != len(want.targets) {
		t.Errorf("%s: %d sites and %d with targets, want %d and %d",
			name, len(got.sites), len(got.targets), len(want.sites), len(want.targets))
	}
	different := 0
	for key, functions := range want.targets {
		same := len(got.targets[key]) == len(functions)
		for function := range functions {
			same = same && got.targets[key][function]
		}
		if !same && different < 5 {
			t.Errorf("%s: %s has %d targets, want %d", name, program.Fset.Position(key.position), len(got.targets[key]), len(functions))
		}
		if !same {
			different++
		}
	}
	for key := range want.sites {
		if !got.sites[key] {
			t.Fatalf("%s: %s is missing", name, program.Fset.Position(key.position))
		}
	}
	if different > 0 {
		t.Errorf("%s: %d of %d call sites differ", name, different, len(want.targets))
	}
}
