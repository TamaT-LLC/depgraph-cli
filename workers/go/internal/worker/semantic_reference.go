package worker

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// goSemanticReferenceContext registers the canonical node identities of an
// in-repo dependency that the package-scope loader satisfied from export data
// (or from a source load without bodies). Symbol and type identities are
// string-keyed on the package locator and the resolver, never on positions or
// go/types pointers, so the identities derived here are exactly the ones the
// unit that owns the dependency emits for its own declarations. The reference
// context emits nodes only: declarations, members and implements relations of
// the dependency belong to its owning unit.
type goSemanticReferenceContext struct {
	extractor      *goSemanticExtractor
	reference      goReferencePackage
	stub           goTypedPackage
	packageLocator string
	moduleDir      string
	structOwners   map[*types.Struct]*types.TypeName
	allLocations   map[string]goSemanticSourceSpanKey
	declared       bool
}

type goReferenceNodeLocationRef struct {
	ctx *goSemanticReferenceContext
	key string
}

// registerReferencePackages indexes in-repo export-data dependency packages so
// their canonical identities can be declared lazily on demand (only for
// packages actually imported or referenced by this unit) and their source
// locations parsed only for surviving referenced nodes.
func (e *goSemanticExtractor) registerReferencePackages() {
	if len(e.state.goPackages.ReferencePackages) == 0 {
		return
	}
	references := append([]goReferencePackage(nil), e.state.goPackages.ReferencePackages...)
	sort.SliceStable(references, func(left, right int) bool {
		if references[left].ModuleRelativeDir != references[right].ModuleRelativeDir {
			return references[left].ModuleRelativeDir < references[right].ModuleRelativeDir
		}
		return references[left].ID < references[right].ID
	})
	for _, reference := range references {
		if reference.Types == nil || reference.Types.Scope() == nil {
			continue
		}
		stub := goTypedPackage{
			ID: reference.ID, PkgPath: reference.PkgPath, Name: reference.Name,
			ModulePath: reference.ModulePath, ModuleRelativeDir: reference.ModuleRelativeDir,
		}
		context := &goSemanticReferenceContext{
			extractor: e, reference: reference, stub: stub,
			packageLocator: goSemanticPackageLocator(stub),
			moduleDir:      filepath.Clean(filepath.Join(e.state.root, filepath.FromSlash(cleanSlash(reference.ModuleRelativeDir)))),
		}
		pkgPath := reference.Types.Path()
		e.referencePackagesByPath[pkgPath] = append(e.referencePackagesByPath[pkgPath], context)
		if reference.PkgPath != "" && reference.PkgPath != pkgPath {
			e.referencePackagesByPath[reference.PkgPath] = append(e.referencePackagesByPath[reference.PkgPath], context)
		}
	}
}

func (e *goSemanticExtractor) ensureReferencePackageDeclared(pkgPath string) {
	if pkgPath == "" || len(e.referencePackagesByPath) == 0 {
		return
	}
	if e.declaredReferencePaths[pkgPath] {
		return
	}
	e.declaredReferencePaths[pkgPath] = true
	contexts := e.referencePackagesByPath[pkgPath]
	for _, ctx := range contexts {
		if ctx.declared {
			continue
		}
		ctx.declared = true
		ctx.declare()
	}
}

func (p *goSemanticPackage) ensureReferencePackagesForImport(importPath string) {
	if len(p.extractor.referencePackagesByPath) == 0 || importPath == "" {
		return
	}
	p.extractor.ensureReferencePackageDeclared(importPath)
	sourceDir := p.moduleDir()
	if _, rewritten, replaced := p.extractor.state.moduleResolution.replacementImport(sourceDir, importPath); replaced && rewritten != importPath {
		p.extractor.ensureReferencePackageDeclared(rewritten)
	}
}

func (c *goSemanticReferenceContext) declare() {
	scope := c.reference.Types.Scope()
	names := append([]string(nil), scope.Names()...)
	sort.Strings(names)
	c.indexStructOwners(scope, names)
	packagePath := c.reference.Types.Path()
	for _, name := range names {
		object := scope.Lookup(name)
		if object == nil || object.Pkg() != c.reference.Types {
			continue
		}
		resolver := packagePath + "." + name
		switch typed := object.(type) {
		case *types.TypeName:
			// Unexported types stay reachable through exported constructors, so
			// their exported members need identities as well.
			nodeID := c.declareType(typed, resolver)
			if nodeID != "" {
				c.declareMembers(typed, resolver)
			}
		case *types.Func:
			if typed.Exported() {
				c.declareSymbol(typed, "function", resolver, name)
			}
		case *types.Var:
			if typed.Exported() {
				c.declareSymbol(typed, "variable", resolver, name)
			}
		case *types.Const:
			if typed.Exported() {
				c.declareSymbol(typed, "constant", resolver, name)
			}
		}
	}
}

// indexStructOwners decides which named type declares a struct literal. The
// owning unit attaches fields to the type whose declaration spells the struct
// (`type B struct{...}`), never to `type A B`, which shares the same
// *types.Struct. Without syntax the declaring type is the candidate declared
// closest before the first field in the shared file set.
func (c *goSemanticReferenceContext) indexStructOwners(scope *types.Scope, names []string) {
	candidates := map[*types.Struct][]*types.TypeName{}
	for _, name := range names {
		typed, ok := scope.Lookup(name).(*types.TypeName)
		if !ok || typed.IsAlias() || typed.Pkg() != c.reference.Types {
			continue
		}
		named, ok := typed.Type().(*types.Named)
		if !ok {
			continue
		}
		if structType, ok := named.Underlying().(*types.Struct); ok {
			candidates[structType] = append(candidates[structType], typed)
		}
	}
	c.structOwners = make(map[*types.Struct]*types.TypeName, len(candidates))
	for structType, owners := range candidates {
		if len(owners) == 1 {
			c.structOwners[structType] = owners[0]
			continue
		}
		if structType.NumFields() == 0 {
			continue
		}
		firstField := structType.Field(0).Pos()
		if firstField == token.NoPos {
			continue
		}
		var best *types.TypeName
		for _, owner := range owners {
			if owner.Pos() == token.NoPos || owner.Pos() >= firstField {
				continue
			}
			if best == nil || owner.Pos() > best.Pos() {
				best = owner
			}
		}
		if best != nil {
			c.structOwners[structType] = best
		}
	}
}

func (c *goSemanticReferenceContext) declareType(object *types.TypeName, resolver string) string {
	typeKind := goSemanticTypeKind(object)
	identity := map[string]any{
		"language": "go", "package_locator": c.packageLocator,
		"type_kind": typeKind, "resolver_identity": resolver,
	}
	nodeID := stableIDFromValue("type", identity)
	nodeValue := Node{
		ID: nodeID, Kind: "type", Locator: "go-type:" + resolver,
		DisplayName: object.Name(),
		Properties: map[string]any{
			"language": "go", "package_locator": c.packageLocator,
			"type_kind": typeKind, "canonical_identity": identity,
		},
	}
	if !c.addReferenceNode(nodeValue, object.Name()) {
		return ""
	}
	extractor := c.extractor
	extractor.typeNodesByObject[object] = nodeID
	extractor.nodeResolvers[nodeID] = resolver
	extractor.registerResolver(extractor.typeNodesByResolver, resolver, nodeID, "")
	extractor.registerTypeOrigin(nodeID, c.stub)
	if named := goSemanticNamedFromType(object.Type()); named != nil && named.Obj() == object {
		if _, exists := extractor.referenceNamedTypes[nodeID]; !exists {
			record := goSemanticNamedType{
				nodeID: nodeID, named: named, moduleDir: c.moduleDir, packagePath: c.reference.PkgPath,
				condition: AlwaysCondition(),
			}
			if interfaceType, ok := named.Underlying().(*types.Interface); ok {
				record.interfaceType = interfaceType.Complete()
			}
			extractor.referenceNamedTypes[nodeID] = record
		}
	}
	return nodeID
}

func (c *goSemanticReferenceContext) declareMembers(object *types.TypeName, ownerResolver string) {
	if object.IsAlias() {
		// An alias declares no members of its own; they belong to the aliased
		// type's declaration, which is registered under that type's resolver.
		return
	}
	named, ok := object.Type().(*types.Named)
	if !ok {
		return
	}
	for index := 0; index < named.NumMethods(); index++ {
		method := named.Method(index)
		if method == nil || !method.Exported() || method.Pkg() != c.reference.Types {
			continue
		}
		signature, ok := method.Type().(*types.Signature)
		if !ok || signature.Recv() == nil {
			continue
		}
		_, pointer := goSemanticReceiverNamed(signature.Recv().Type())
		c.declareSymbol(method, "method", goSemanticMethodResolver(ownerResolver, method.Name(), pointer), object.Name()+"."+method.Name())
	}
	switch underlying := named.Underlying().(type) {
	case *types.Struct:
		if c.structOwners[underlying] != object {
			return
		}
		for index := 0; index < underlying.NumFields(); index++ {
			field := underlying.Field(index)
			if field == nil || !field.Exported() || field.Pkg() != c.reference.Types {
				continue
			}
			c.declareSymbol(field, "field", ownerResolver+"."+field.Name(), object.Name()+"."+field.Name())
		}
	case *types.Interface:
		for index := 0; index < underlying.NumExplicitMethods(); index++ {
			method := underlying.ExplicitMethod(index)
			if method == nil || !method.Exported() || method.Pkg() != c.reference.Types {
				continue
			}
			c.declareSymbol(method, "method", goSemanticMethodResolver(ownerResolver, method.Name(), false), object.Name()+"."+method.Name())
		}
	}
}

func (c *goSemanticReferenceContext) declareSymbol(object types.Object, symbolKind, resolver, locationKey string) string {
	identity := map[string]any{
		"language": "go", "package_locator": c.packageLocator,
		"symbol_kind": symbolKind, "identity_kind": "named", "resolver_identity": resolver,
	}
	nodeID := stableIDFromValue("symbol", identity)
	nodeValue := Node{
		ID: nodeID, Kind: "symbol", Locator: "go-symbol:" + resolver, DisplayName: object.Name(),
		Properties: map[string]any{
			"language": "go", "package_locator": c.packageLocator,
			"symbol_kind": symbolKind, "canonical_identity": identity,
		},
	}
	if !c.addReferenceNode(nodeValue, locationKey) {
		return ""
	}
	extractor := c.extractor
	extractor.symbolNodesByObject[object] = nodeID
	extractor.nodeResolvers[nodeID] = resolver
	extractor.registerResolver(extractor.symbolNodesByResolver, resolver, nodeID, "")
	extractor.registerSymbolOrigin(nodeID, c.stub)
	return nodeID
}

// addReferenceNode inserts or reconciles a lazily located reference node.
// When nodeValue.ID is new, it is stored without source_path/source_span and
// queued in referenceNodeLocs for post-pruning resolution. When it collides
// with another pending reference node (e.g. a package and its test-recompiled
// variant), both are compared without prematurely mutating the existing entry
// when their source file sets and keys match, or both are resolved before
// comparison otherwise. When it collides with an already-located or target-owned
// node, nodeValue's location is resolved first and target ownership is preserved.
func (c *goSemanticReferenceContext) addReferenceNode(nodeValue Node, locationKey string) bool {
	e := c.extractor
	old, exists := e.state.nodes[nodeValue.ID]
	if !exists {
		e.state.nodes[nodeValue.ID] = nodeValue
		e.referenceNodeIDs[nodeValue.ID] = true
		e.referenceNodeLocs[nodeValue.ID] = goReferenceNodeLocationRef{ctx: c, key: locationKey}
		return true
	}
	if existingRef, pending := e.referenceNodeLocs[nodeValue.ID]; pending {
		if existingRef.key == locationKey &&
			existingRef.ctx != nil &&
			sameStringSlice(existingRef.ctx.reference.CompiledGoFiles, c.reference.CompiledGoFiles) {
			if !nodesJSONEqual(old, nodeValue) {
				e.fail("go_semantic_identity_conflict", "", "conflicting node identity "+nodeValue.ID)
				return false
			}
			return true
		}
		e.ensureSingleReferenceNodeLocation(nodeValue.ID)
	}
	c.applySingleLocation(nodeValue.Properties, locationKey)
	if err := addNode(e.state.nodes, nodeValue); err != nil {
		e.fail("go_semantic_identity_conflict", "", err.Error())
		return false
	}
	return true
}

func (c *goSemanticReferenceContext) declarationLocations() map[string]goSemanticSourceSpanKey {
	if c.allLocations != nil {
		return c.allLocations
	}
	cacheKey := strings.Join(c.reference.CompiledGoFiles, "\x00")
	if c.extractor.referenceLocationCache != nil {
		if cached, ok := c.extractor.referenceLocationCache[cacheKey]; ok {
			c.allLocations = cached
			return cached
		}
	}
	locations := goReferenceDeclarationLocationsForKeys(
		c.extractor.state.root,
		c.reference.CompiledGoFiles,
		nil,
		c.extractor.state.confinedFiles,
	)
	if locations == nil {
		locations = map[string]goSemanticSourceSpanKey{}
	}
	c.allLocations = locations
	if c.extractor.referenceLocationCache == nil {
		c.extractor.referenceLocationCache = map[string]map[string]goSemanticSourceSpanKey{}
	}
	c.extractor.referenceLocationCache[cacheKey] = locations
	return locations
}

func (c *goSemanticReferenceContext) applySingleLocation(properties map[string]any, key string) {
	applyGoReferenceLocation(properties, c.declarationLocations(), key)
}

func sameStringSlice(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

// pruneReferenceNodes drops reference identities that no retained site or
// edge of this unit points at, then attaches declaration source_path and
// source_span to only the surviving reference nodes. The owning unit emits the
// complete declaration set; this unit only needs the targets it actually
// references so that its graph is a subset of the module-whole-program graph
// rather than a superset.
func (e *goSemanticExtractor) pruneReferenceNodes() {
	if len(e.referenceNodeIDs) == 0 {
		return
	}
	referenced := e.state.referencedNodeIDs()
	survivingByCtx := map[*goSemanticReferenceContext][]string{}
	for nodeID := range e.referenceNodeIDs {
		if !referenced[nodeID] {
			delete(e.state.nodes, nodeID)
			delete(e.referenceNodeLocs, nodeID)
			continue
		}
		if ref, ok := e.referenceNodeLocs[nodeID]; ok && ref.ctx != nil {
			survivingByCtx[ref.ctx] = append(survivingByCtx[ref.ctx], nodeID)
		}
	}
	for ctx, nodeIDs := range survivingByCtx {
		var locations map[string]goSemanticSourceSpanKey
		if ctx.allLocations != nil {
			locations = ctx.allLocations
		} else {
			neededKeys := make(map[string]struct{}, len(nodeIDs))
			for _, nodeID := range nodeIDs {
				ref := e.referenceNodeLocs[nodeID]
				neededKeys[ref.key] = struct{}{}
			}
			locations = goReferenceDeclarationLocationsForKeys(
				e.state.root, ctx.reference.CompiledGoFiles, neededKeys, e.state.confinedFiles,
			)
		}
		for _, nodeID := range nodeIDs {
			ref := e.referenceNodeLocs[nodeID]
			delete(e.referenceNodeLocs, nodeID)
			if node, exists := e.state.nodes[nodeID]; exists {
				applyGoReferenceLocation(node.Properties, locations, ref.key)
			}
		}
	}
}

// ensureSingleReferenceNodeLocation resolves source_path/source_span for one
// reference node immediately (used when a generic instance copies its origin's
// declaration span or before checking an identity conflict).
func (e *goSemanticExtractor) ensureSingleReferenceNodeLocation(nodeID string) {
	ref, ok := e.referenceNodeLocs[nodeID]
	if !ok || ref.ctx == nil {
		return
	}
	delete(e.referenceNodeLocs, nodeID)
	node, exists := e.state.nodes[nodeID]
	if !exists {
		return
	}
	applyGoReferenceLocation(node.Properties, ref.ctx.declarationLocations(), ref.key)
}

// referencedNodeIDs is the set of node IDs that a retained site or edge of
// this unit names as an endpoint. The protocol validator requires each of them
// to be declared in the same stream.
func (s *scannerState) referencedNodeIDs() map[string]bool {
	referenced := make(map[string]bool, 2*len(s.edges)+len(s.sites))
	for _, site := range s.sites {
		referenced[site.Source] = true
		for _, targetID := range site.TargetIDs {
			referenced[targetID] = true
		}
	}
	for _, edge := range s.edges {
		referenced[edge.Source] = true
		referenced[edge.Target] = true
	}
	return referenced
}

// applyGoReferenceLocation gives a reference node the source_path and
// source_span that the unit owning the declaration records (#596). The core
// rejects a node whose properties differ between units, so a reference node
// must carry exactly the owner's values, or nothing when the declaration cannot
// be located.
func applyGoReferenceLocation(properties map[string]any, locations map[string]goSemanticSourceSpanKey, key string) {
	location, ok := locations[key]
	if !ok {
		return
	}
	properties["source_path"] = location.path
	properties["source_span"] = map[string]any{
		"start_line": location.startLine, "start_column": location.startColumn,
		"end_line": location.endLine, "end_column": location.endColumn,
	}
}

// goReferenceDeclarationLocations parses a dependency's compiled files and
// records the span of every package-scope declaring identifier. Export data
// only keeps line numbers, so positions are taken from the source the owning
// unit parses, with the same unadjusted (//line-free) positions and the same
// repository-relative paths. Keys are the package-scope name, or
// "Type.Member" for methods, struct fields and interface methods. A key
// declared twice is dropped rather than guessed.
func goReferenceDeclarationLocations(root string, compiledGoFiles []string) map[string]goSemanticSourceSpanKey {
	return goReferenceDeclarationLocationsForKeys(root, compiledGoFiles, nil, nil)
}

type goReferenceKeyNeedle struct {
	first  []byte
	second []byte
}

func goReferenceKeyNeedles(neededKeys map[string]struct{}) []goReferenceKeyNeedle {
	needles := make([]goReferenceKeyNeedle, 0, len(neededKeys))
	for key := range neededKeys {
		if dot := strings.IndexByte(key, '.'); dot >= 0 {
			needles = append(needles, goReferenceKeyNeedle{
				first:  []byte(key[:dot]),
				second: []byte(key[dot+1:]),
			})
		} else {
			needles = append(needles, goReferenceKeyNeedle{first: []byte(key)})
		}
	}
	return needles
}

func goReferenceSourceMayDeclareAny(source []byte, needles []goReferenceKeyNeedle) bool {
	for _, needle := range needles {
		if !bytes.Contains(source, needle.first) {
			continue
		}
		if len(needle.second) == 0 || bytes.Contains(source, needle.second) {
			return true
		}
	}
	return false
}

func goReferenceDeclarationLocationsForKeys(
	root string,
	compiledGoFiles []string,
	neededKeys map[string]struct{},
	confinedCache *confinedMetadataCache,
) map[string]goSemanticSourceSpanKey {
	locations := map[string]goSemanticSourceSpanKey{}
	ambiguous := map[string]bool{}
	var needles []goReferenceKeyNeedle
	if neededKeys != nil {
		if len(neededKeys) == 0 {
			return locations
		}
		needles = goReferenceKeyNeedles(neededKeys)
	}
	for _, file := range compiledGoFiles {
		var confined string
		var ok bool
		if confinedCache != nil {
			confined, ok = confinedCache.resolve(file)
		} else {
			confined, ok = confinedMetadataFile(root, file)
		}
		if !ok {
			continue
		}
		source, err := os.ReadFile(confined)
		if err != nil {
			continue
		}
		if needles != nil && !goReferenceSourceMayDeclareAny(source, needles) {
			continue
		}
		fset := token.NewFileSet()
		syntax, _ := parser.ParseFile(fset, confined, source, parser.AllErrors|parser.SkipObjectResolution)
		if syntax == nil {
			continue
		}
		path := relativePath(root, confined)
		record := func(key string, identifier *ast.Ident) {
			if identifier == nil || identifier.Name == "_" || ambiguous[key] {
				return
			}
			if neededKeys != nil {
				if _, want := neededKeys[key]; !want {
					return
				}
			}
			if _, exists := locations[key]; exists {
				delete(locations, key)
				ambiguous[key] = true
				return
			}
			start := fset.PositionFor(identifier.Pos(), false)
			end := fset.PositionFor(identifier.End(), false)
			locations[key] = goSemanticSourceSpanKey{
				path: path, startLine: start.Line, startColumn: start.Column,
				endLine: end.Line, endColumn: end.Column,
			}
		}
		for _, declaration := range syntax.Decls {
			switch typed := declaration.(type) {
			case *ast.FuncDecl:
				if typed.Name == nil || (typed.Recv == nil && typed.Name.Name == "init") {
					continue
				}
				if typed.Recv == nil {
					record(typed.Name.Name, typed.Name)
					continue
				}
				if len(typed.Recv.List) != 1 {
					continue
				}
				if receiver := goReferenceTypeIdentifier(typed.Recv.List[0].Type); receiver != nil {
					record(receiver.Name+"."+typed.Name.Name, typed.Name)
				}
			case *ast.GenDecl:
				for _, spec := range typed.Specs {
					switch spec := spec.(type) {
					case *ast.TypeSpec:
						if spec.Name == nil {
							continue
						}
						record(spec.Name.Name, spec.Name)
						recordGoReferenceMembers(spec, record)
					case *ast.ValueSpec:
						for _, name := range spec.Names {
							if name != nil {
								record(name.Name, name)
							}
						}
					}
				}
			}
		}
	}
	return locations
}

// recordGoReferenceMembers records the members a type spec spells directly,
// matching the owning unit's declareTypeMembers.
func recordGoReferenceMembers(spec *ast.TypeSpec, record func(string, *ast.Ident)) {
	owner := spec.Name.Name
	var fields *ast.FieldList
	switch typed := ast.Unparen(spec.Type).(type) {
	case *ast.StructType:
		fields = typed.Fields
	case *ast.InterfaceType:
		fields = typed.Methods
	}
	if fields == nil {
		return
	}
	_, isInterface := ast.Unparen(spec.Type).(*ast.InterfaceType)
	for _, field := range fields.List {
		if len(field.Names) == 0 {
			if isInterface {
				continue
			}
			// An embedded field is declared by its type name.
			if identifier := goReferenceTypeIdentifier(field.Type); identifier != nil {
				record(owner+"."+identifier.Name, identifier)
			}
			continue
		}
		for _, name := range field.Names {
			if name != nil {
				record(owner+"."+name.Name, name)
			}
		}
	}
}

// goReferenceTypeIdentifier returns the identifier naming a receiver or an
// embedded field type: T, *T, pkg.T, T[P] and (T).
func goReferenceTypeIdentifier(expression ast.Expr) *ast.Ident {
	for {
		switch typed := expression.(type) {
		case *ast.Ident:
			return typed
		case *ast.ParenExpr:
			expression = typed.X
		case *ast.StarExpr:
			expression = typed.X
		case *ast.IndexExpr:
			expression = typed.X
		case *ast.IndexListExpr:
			expression = typed.X
		case *ast.SelectorExpr:
			return typed.Sel
		default:
			return nil
		}
	}
}
