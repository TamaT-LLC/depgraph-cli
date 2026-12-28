package worker

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"go/types"
	"go/version"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"

	"golang.org/x/tools/go/packages"
)

const goPackagesSourceModes = packages.NeedSyntax | packages.NeedTypes | packages.NeedTypesInfo

// goDependencyContents says what a load keeps of the packages that it returns no
// roots for.
type goDependencyContents int

const (
	// goDependencyTypes is enough for the typed stage.
	goDependencyTypes goDependencyContents = iota
	// goDependencyCallFacts are what CHA and RTA need of the SSA functions.
	goDependencyCallFacts
	// goDependencySyntax is for VTA, which reads the bodies of all functions.
	goDependencySyntax
)

// goDependencyLoader is packages.Load for a module and its dependencies, except
// that it releases dependency syntax and type information unless the workspace
// inventory needs them for a member without a load of its own.
// packages.Load can only return them for all packages at once, and for a large
// module that is most of the memory of the worker.
//
// buildsSSA has the SSA functions of the dependencies built from them first.
// useDependencies, which is called after all loads, hands them to the modules that
// are used and stops the others.
//
// The packages, their types and their errors are the ones of packages.Load. When
// the package list alone does not tell what packages.Load would do, it is called
// instead.
func goDependencyLoader(buildsSSA bool, keepMembers map[string]bool) (load goPackagesLoadFunc, useDependencies func(inputs []*goSSAInput)) {
	dependenciesByRoot := map[*packages.Package]*goSSADependencies{}
	goCommand := ""
	building := newGoSSABuilding()
	resumeBuilding := building.besideLoading()
	load = func(config *packages.Config, patterns ...string) ([]*packages.Package, error) {
		if goCommand == "" {
			goCommand = goCommandVersionIn(config.Context, config.Dir, config.Env)
		}
		// The library adds an error of its own when the Go command is newer.
		language := version.Lang(goCommand)
		isNewer := version.Compare(language, version.Lang(runtime.Version())) > 0
		if language == "" || isNewer || len(config.Overlay) > 0 {
			return packages.Load(config, patterns...)
		}
		listing := *config
		listing.Mode &^= goPackagesSourceModes
		roots, err := packages.Load(&listing, patterns...)
		if err != nil {
			return nil, err
		}
		fileSet := token.NewFileSet()
		dependenciesFirst := slices.Collect(packages.Postorder(roots))
		var dependencies *goSSADependencies
		if buildsSSA {
			dependencies = startGoSSADependencies(fileSet, len(dependenciesFirst), building)
			defer dependencies.finish()
		}
		// A go.work member can be reached even without a require directive.
		// Keep its declarations like a root, without adding it to the load's
		// actual roots or retaining members that will be loaded separately.
		keep := slices.Clip(roots)
		for _, pkg := range dependenciesFirst {
			if pkg.Module != nil && pkg.Module.Main && keepMembers[pkg.Module.Dir] {
				keep = append(keep, pkg)
			}
		}
		isSame := checkGoPackages(config.Context, fileSet, language, keep, dependenciesFirst, dependencies)
		if err := config.Context.Err(); err != nil {
			dependencies.abandon()
			return nil, err
		}
		if !isSame {
			dependencies.abandon()
			return packages.Load(config, patterns...)
		}
		if slices.ContainsFunc(roots, func(root *packages.Package) bool { return root.IllTyped }) {
			// A module with errors is not used.
			dependencies.abandon()
			return roots, nil
		}
		for _, root := range roots {
			dependenciesByRoot[root] = dependencies
		}
		return roots, nil
	}
	return load, func(inputs []*goSSAInput) {
		defer resumeBuilding()
		used := map[*goSSADependencies]bool{}
		for _, input := range inputs {
			input.Dependencies = dependenciesByRoot[input.Roots[0]]
			used[input.Dependencies] = true
		}
		for _, dependencies := range dependenciesByRoot {
			if !used[dependencies] {
				dependencies.abandon()
			}
		}
	}
}

// goPackageCheck parses and type-checks listed packages, dependencies first.
type goPackageCheck struct {
	context context.Context
	fileSet *token.FileSet
	// language is the version of packages without a module, such as the standard
	// library: the one of the Go command that listed them.
	language string
	roots    map[*packages.Package]bool
	// dependencies is nil when only the types of dependencies are needed.
	dependencies *goSSADependencies

	rootFiles map[string]bool
	// shared parses the files of more than one package once. The test variants of
	// a package share files.
	shared map[string]func() (*ast.File, error)
	// running limits how many files and packages are worked on at a time.
	running chan struct{}
	unclear atomic.Bool
}

// checkGoPackages type-checks the roots of a listing and their dependencies. It
// reports whether they are now the ones of packages.Load.
func checkGoPackages(ctx context.Context, fileSet *token.FileSet, language string, roots, dependenciesFirst []*packages.Package, dependencies *goSSADependencies) bool {
	c := &goPackageCheck{
		context: ctx, fileSet: fileSet, language: language, roots: map[*packages.Package]bool{}, dependencies: dependencies,
		rootFiles: map[string]bool{}, shared: map[string]func() (*ast.File, error){},
		running: make(chan struct{}, runtime.GOMAXPROCS(0)),
	}
	for _, root := range roots {
		c.roots[root] = true
		for _, name := range root.CompiledGoFiles {
			c.rootFiles[name] = true
		}
	}
	seenFiles := map[string]bool{}
	checked := map[*packages.Package]chan struct{}{}
	for _, pkg := range dependenciesFirst {
		checked[pkg] = make(chan struct{})
		for _, name := range pkg.CompiledGoFiles {
			if seenFiles[name] && c.shared[name] == nil {
				c.shared[name] = sync.OnceValues(func() (*ast.File, error) { return c.parseFile(name) })
			}
			seenFiles[name] = true
		}
	}
	var group sync.WaitGroup
	for _, pkg := range dependenciesFirst {
		group.Go(func() {
			for _, imported := range pkg.Imports {
				<-checked[imported]
			}
			c.check(pkg)
			close(checked[pkg])
		})
	}
	group.Wait()
	return !c.unclear.Load()
}

func (c *goPackageCheck) check(pkg *packages.Package) {
	pkg.Fset = c.fileSet
	if c.unclear.Load() || c.context.Err() != nil {
		pkg.Types = types.NewPackage(pkg.PkgPath, pkg.Name)
		return
	}
	needsInfo := c.roots[pkg] || c.dependencies != nil
	if pkg.PkgPath == "unsafe" {
		pkg.Types = types.Unsafe
		pkg.Syntax = []*ast.File{}
		pkg.TypesInfo = newGoTypesInfo()
	} else {
		c.parse(pkg)
		c.checkTypes(pkg, needsInfo)
	}
	for _, imported := range pkg.Imports {
		pkg.IllTyped = pkg.IllTyped || imported.IllTyped
	}
	pkg.IllTyped = pkg.IllTyped || len(pkg.Errors) > 0
	if c.roots[pkg] {
		return
	}
	if c.dependencies != nil && !c.dependencies.take(pkg) {
		return
	}
	pkg.Syntax, pkg.TypesInfo = nil, nil
}

func (c *goPackageCheck) parse(pkg *packages.Package) {
	files := make([]*ast.File, len(pkg.CompiledGoFiles))
	parseErrors := make([]error, len(files))
	var group sync.WaitGroup
	for index, name := range pkg.CompiledGoFiles {
		group.Go(func() {
			if parse := c.shared[name]; parse != nil {
				files[index], parseErrors[index] = parse()
			} else {
				files[index], parseErrors[index] = c.parseFile(name)
			}
		})
	}
	group.Wait()
	for _, err := range parseErrors {
		addGoPackageError(pkg, err)
	}
	pkg.Syntax = slices.DeleteFunc(files, func(file *ast.File) bool { return file == nil })
}

func (c *goPackageCheck) parseFile(name string) (*ast.File, error) {
	c.running <- struct{}{}
	defer func() { <-c.running }()
	source, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	mode := parser.AllErrors | parser.SkipObjectResolution
	if c.rootFiles[name] {
		mode = parser.AllErrors | parser.ParseComments
	}
	return parser.ParseFile(c.fileSet, name, source, mode)
}

func (c *goPackageCheck) checkTypes(pkg *packages.Package, needsInfo bool) {
	c.running <- struct{}{}
	defer func() { <-c.running }()
	pkg.Types = types.NewPackage(pkg.PkgPath, pkg.Name)
	if needsInfo {
		pkg.TypesInfo = newGoTypesInfo()
	}
	language := c.language
	if pkg.Module != nil && pkg.Module.GoVersion != "" {
		language = "go" + pkg.Module.GoVersion
	}
	checker := types.NewChecker(&types.Config{
		Importer: goImporter(func(path string) (*types.Package, error) {
			if path == "unsafe" {
				return types.Unsafe, nil
			}
			imported := pkg.Imports[path]
			if imported == nil || imported.Types == nil || !imported.Types.Complete() {
				// packages.Load knows why.
				c.unclear.Store(true)
				return nil, fmt.Errorf("no metadata for %s", path)
			}
			return imported.Types, nil
		}),
		Error:     func(err error) { addGoPackageError(pkg, err) },
		Sizes:     pkg.TypesSizes,
		GoVersion: language,
	}, c.fileSet, pkg.Types, pkg.TypesInfo)
	if err := checker.Files(pkg.Syntax); err != nil && len(pkg.Errors) == 0 {
		addGoPackageError(pkg, err)
	}
}

type goImporter func(path string) (*types.Package, error)

func (importer goImporter) Import(path string) (*types.Package, error) { return importer(path) }

// addGoPackageError records an error the way packages.Load does.
func addGoPackageError(pkg *packages.Package, err error) {
	switch err := err.(type) {
	case nil:
	case *os.PathError:
		pkg.Errors = append(pkg.Errors, packages.Error{
			Pos: err.Path + ":1", Msg: err.Err.Error(), Kind: packages.ParseError,
		})
	case scanner.ErrorList:
		for _, syntaxError := range err {
			pkg.Errors = append(pkg.Errors, packages.Error{
				Pos: syntaxError.Pos.String(), Msg: syntaxError.Msg, Kind: packages.ParseError,
			})
		}
	case types.Error:
		pkg.TypeErrors = append(pkg.TypeErrors, err)
		pkg.Errors = append(pkg.Errors, packages.Error{
			Pos: err.Fset.Position(err.Pos).String(), Msg: err.Msg, Kind: packages.TypeError,
		})
	default:
		pkg.Errors = append(pkg.Errors, packages.Error{Pos: "-", Msg: err.Error(), Kind: packages.UnknownError})
	}
}

func newGoTypesInfo() *types.Info {
	return &types.Info{
		Types:        map[ast.Expr]types.TypeAndValue{},
		Defs:         map[*ast.Ident]types.Object{},
		Uses:         map[*ast.Ident]types.Object{},
		Implicits:    map[ast.Node]types.Object{},
		Instances:    map[*ast.Ident]types.Instance{},
		Scopes:       map[ast.Node]*types.Scope{},
		Selections:   map[*ast.SelectorExpr]*types.Selection{},
		FileVersions: map[*ast.File]string{},
	}
}
