package worker

import (
	"go/ast"
	"go/token"
	"go/types"
	"runtime"
	"sync"
	"sync/atomic"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
)

// goSSAMode is how all SSA programs of the worker are built.
const goSSAMode = ssa.InstantiateGenerics | ssa.BuildSerially

// goSSADependencies is the part of an SSA program that is built while its
// packages are still being type-checked: the dependencies that need no root
// package. What call-graph analysis needs of them is kept in facts, so their
// syntax, type information and function bodies can go at once.
type goSSADependencies struct {
	mutex sync.Mutex
	taken map[*packages.Package]bool

	// checked has room for all packages, so building never holds up the type
	// checker.
	checked chan goSSASource
	// building limits how many packages are built at a time.
	building  goSSABuilding
	abandoned atomic.Bool
	done      chan struct{}

	// The fields below belong to the goroutine that builds until done is closed.
	program *ssa.Program
	facts   *goCallFacts
	// failure is what building a package panicked with.
	failure any
}

// goSSASource is what a type-checked package is built from.
type goSSASource struct {
	types *types.Package
	files []*ast.File
	info  *types.Info
}

// goSSABuilding holds a value for each thread that builds packages, or that is
// not to build any.
type goSSABuilding chan struct{}

func newGoSSABuilding() goSSABuilding { return make(goSSABuilding, runtime.GOMAXPROCS(0)) }

// besideLoading leaves a part of the threads to building until resume is called,
// because loading has a time limit.
func (building goSSABuilding) besideLoading() (resume func()) {
	loading := cap(building) - max(cap(building)/4, 1)
	for range loading {
		building <- struct{}{}
	}
	return sync.OnceFunc(func() {
		for range loading {
			<-building
		}
	})
}

// startGoSSADependencies builds up to packageCount packages.
func startGoSSADependencies(fileSet *token.FileSet, packageCount int, building goSSABuilding) *goSSADependencies {
	program := ssa.NewProgram(fileSet, goSSAMode)
	dependencies := &goSSADependencies{
		taken:    map[*packages.Package]bool{},
		checked:  make(chan goSSASource, packageCount),
		building: building,
		done:     make(chan struct{}),
		program:  program, facts: newGoCallFacts(program, nil),
	}
	go dependencies.run()
	return dependencies
}

// take reports whether the package will be built, so that its syntax and type
// information are not needed any more. The packages have to come after the ones
// that they import.
func (d *goSSADependencies) take(pkg *packages.Package) bool {
	d.mutex.Lock()
	defer d.mutex.Unlock()
	takes := !pkg.IllTyped
	for _, imported := range pkg.Imports {
		takes = takes && d.taken[imported]
	}
	if takes {
		d.taken[pkg] = true
		d.checked <- goSSASource{types: pkg.Types, files: pkg.Syntax, info: pkg.TypesInfo}
	}
	return takes
}

// has reports whether the program holds the package without its syntax.
func (d *goSSADependencies) has(pkg *packages.Package) bool {
	if d == nil {
		return false
	}
	d.mutex.Lock()
	defer d.mutex.Unlock()
	return d.taken[pkg]
}

// finish ends the list of packages. It does not wait for the last ones.
func (d *goSSADependencies) finish() { close(d.checked) }

// abandon says that nothing will use the program.
func (d *goSSADependencies) abandon() {
	if d != nil {
		d.abandoned.Store(true)
	}
}

func (d *goSSADependencies) run() {
	defer close(d.done)
	defer func() { d.failure = recover() }()
	const packagesPerBatch = 128
	for source := range d.checked {
		if d.abandoned.Load() {
			continue
		}
		// go/ssa can build packages concurrently, but not while others are
		// created.
		var pkgs []*ssa.Package
		create := func(source goSSASource) {
			pkgs = append(pkgs, d.program.CreatePackage(source.types, source.files, source.info, true))
		}
		create(source)
		for len(d.checked) > 0 && len(pkgs) < packagesPerBatch {
			create(<-d.checked)
		}
		buildGoSSAPackages(pkgs, d.building, func(pkg *ssa.Package) {
			d.facts.condense(pkg)
			dropGoSSASyntax(pkg)
		})
	}
}

// dropGoSSASyntax empties the function bodies in the syntax of a dependency
// whose functions are built: go/ssa keeps the syntax of every function. Instances
// of generic functions are still built from it.
func dropGoSSASyntax(pkg *ssa.Package) {
	pending := goSSADeclaredFunctions(pkg)
	for len(pending) > 0 {
		last := len(pending) - 1
		function := pending[last]
		pending = pending[:last]
		if function.TypeParams().Len() > 0 || function.Signature.RecvTypeParams().Len() > 0 {
			continue
		}
		pending = append(pending, function.AnonFuncs...)
		var body *ast.BlockStmt
		switch syntax := function.Syntax().(type) {
		case *ast.FuncDecl:
			body = syntax.Body
		case *ast.FuncLit:
			body = syntax.Body
		case *ast.RangeStmt:
			body = syntax.Body
		}
		if body != nil {
			body.List = nil
		}
	}
}

// complete adds the remaining packages to the program and returns the ones of
// the roots, like ssautil.AllPackages does. Their functions are not built yet.
func (d *goSSADependencies) complete(roots []*packages.Package) (*ssa.Program, []*ssa.Package) {
	<-d.done
	if d.failure != nil {
		panic(d.failure)
	}
	packages.Visit(roots, nil, func(pkg *packages.Package) {
		if pkg.Types != nil && !pkg.IllTyped && d.program.Package(pkg.Types) == nil {
			d.program.CreatePackage(pkg.Types, pkg.Syntax, pkg.TypesInfo, true)
		}
	})
	initial := make([]*ssa.Package, len(roots))
	for index, root := range roots {
		initial[index] = d.program.Package(root.Types)
	}
	return d.program, initial
}

// callFacts returns the facts about a program, with the ones that are known
// already if it is the program of these dependencies.
func (d *goSSADependencies) callFacts(program *ssa.Program, callerPkgs map[*types.Package]struct{}) *goCallFacts {
	if d == nil || d.program != program {
		return newGoCallFacts(program, callerPkgs)
	}
	d.facts.callerPkgs = callerPkgs
	return d.facts
}

// buildGoSSAPackages builds packages on several goroutines and yields them in
// their order. The bodies of the packages that wait to be yielded take memory, so
// their number is limited. The capacity of building limits the goroutines.
func buildGoSSAPackages(pkgs []*ssa.Package, building goSSABuilding, yield func(*ssa.Package)) {
	type packageBuild struct {
		pkg   *ssa.Package
		built chan struct{}
	}
	builds := make(chan packageBuild, 8*runtime.GOMAXPROCS(0))
	stop := make(chan struct{})
	defer close(stop)
	// A package that fails can leave others waiting for its functions forever, so
	// nothing waits for them after a failure.
	failures := make(chan any, len(pkgs))
	go func() {
		defer close(builds)
		for _, pkg := range pkgs {
			build := packageBuild{pkg: pkg, built: make(chan struct{})}
			select {
			case builds <- build:
			case <-stop:
				return
			}
			go func() {
				defer func() {
					if failure := recover(); failure != nil {
						failures <- failure
					}
				}()
				building <- struct{}{}
				defer func() { <-building }()
				pkg.Build()
				close(build.built)
			}()
		}
	}()
	for build := range builds {
		select {
		case <-build.built:
			yield(build.pkg)
		case failure := <-failures:
			panic(failure)
		}
	}
}
