package worker

import (
	"fmt"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/types/typeutil"
)

// goCallFacts holds what call-graph algorithms need to know about an SSA
// program, computed once for all of them: what each function body uses, which
// types reflection reaches from a type, and which concrete types implement
// which interfaces. Functions, types, interfaces and signatures are numbered.
type goCallFacts struct {
	program *ssa.Program
	// callerPkgs are the packages whose call sites have to be resolved.
	callerPkgs map[*types.Package]struct{}
	callers    []*ssa.Function // the known functions of these packages
	// condensed are the packages whose functions are built and scanned. The value
	// tells whether the package was created from syntax.
	condensed map[*ssa.Package]bool

	functionIDs map[*ssa.Function]int
	functions   []goCallFunction

	typeIDs typeutil.Map // types.Type -> int
	types   []goCallType
	// concretes lists the types that were compared with the interfaces.
	concretes []int

	interfaceIDs typeutil.Map // *types.Interface -> int
	interfaces   []goCallInterface
	// interfacesByMethod lists the interfaces by their first method.
	interfacesByMethod map[int][]int

	invokeIDs map[goInvokeKey]int
	invokes   []goInvoke

	signatureIDs  typeutil.Map // *types.Signature -> int
	methodIDs     map[goMethodKey]int
	methodsByFunc map[*types.Func]int
	// invokedMethods holds the function that each looked-up invoke reaches on a
	// type.
	invokedMethods map[goInvokeOnType]int
}

// goCallFunction is a function and, once scanned, what its body uses.
type goCallFunction struct {
	function   *ssa.Function
	signature  int
	scanned    bool
	statics    []int // functions that it calls
	invokes    []int // interface methods that it calls
	signatures []int // signatures of the function values that it calls
	taken      []int // functions that it uses as a value
	converted  []int // types that it converts to an interface
}

// goCallType is a type and, once expanded, what reflection reaches from it.
type goCallType struct {
	typ      types.Type
	expanded bool
	elements []int
	exported []int // methods that reflection can call
	// compared reports whether methods and interfaces are known.
	compared   bool
	methods    []int // sorted method ids
	interfaces []int // the interfaces that the type implements
}

type goCallInterface struct {
	iface     *types.Interface
	methods   []int // sorted method ids
	invokes   []int
	concretes []int // the compared types that implement it
}

// goInvoke is one method of one interface.
type goInvoke struct {
	iface  int
	method *types.Func
}

type goInvokeKey struct {
	iface  int
	method string
}

type goInvokeOnType struct{ invoke, concrete int }

// goMethodKey is equal for two methods when one can implement the other.
type goMethodKey struct {
	name      string
	signature int
}

// goDynamicCall names what a dynamic call dispatches on. Two calls with the
// same value have the same targets under every call-graph algorithm.
type goDynamicCall struct {
	// invoke tells an interface method call from a call of a function value.
	invoke bool
	// id is an index into goCallFacts.invokes, or a signature id.
	id int
}

func newGoCallFacts(program *ssa.Program, callerPkgs map[*types.Package]struct{}) *goCallFacts {
	return &goCallFacts{
		program: program, callerPkgs: callerPkgs, condensed: map[*ssa.Package]bool{},
		functionIDs: map[*ssa.Function]int{}, interfacesByMethod: map[int][]int{},
		invokeIDs: map[goInvokeKey]int{}, methodIDs: map[goMethodKey]int{}, methodsByFunc: map[*types.Func]int{},
		invokedMethods: map[goInvokeOnType]int{},
	}
}

// buildAndCondense builds the SSA packages that are not built yet. It scans the
// functions of a package as soon as they are built and then drops the bodies
// that no call site has to be resolved in. The bodies of all dependencies
// together take more memory than the rest of the analysis.
func (facts *goCallFacts) buildAndCondense() {
	buildGoSSAPackages(slices.DeleteFunc(facts.program.AllPackages(), func(pkg *ssa.Package) bool {
		_, isCondensed := facts.condensed[pkg]
		return isCondensed
	}), newGoSSABuilding(), facts.condense)
}

// isSyntactic reports whether a built package was created from syntax. Only
// then its initialiser has a body.
func (facts *goCallFacts) isSyntactic(pkg *ssa.Package) bool {
	isSyntactic, isCondensed := facts.condensed[pkg]
	return isSyntactic || !isCondensed && len(pkg.Func("init").Blocks) > 0
}

// goSSADeclaredFunctions returns the functions and methods that a package
// declares, and its initialiser.
func goSSADeclaredFunctions(pkg *ssa.Package) []*ssa.Function {
	var functions []*ssa.Function
	for _, member := range pkg.Members {
		switch member := member.(type) {
		case *ssa.Function:
			functions = append(functions, member)
		case *ssa.Type:
			if named, ok := member.Type().(*types.Named); ok {
				for method := range named.Methods() {
					if function := pkg.Prog.FuncValue(method); function != nil {
						functions = append(functions, function)
					}
				}
			}
		}
	}
	return functions
}

// condense scans the functions of a built package, and the wrappers and
// instances that they use, and drops the bodies of dependencies.
func (facts *goCallFacts) condense(pkg *ssa.Package) {
	facts.condensed[pkg] = facts.isSyntactic(pkg)
	functions := goSSADeclaredFunctions(pkg)
	for len(functions) > 0 {
		last := len(functions) - 1
		function := functions[last]
		functions = functions[:last]
		if declaring := goSSADeclaringPackage(function); declaring != nil && declaring != pkg {
			// It may still be being built.
			continue
		}
		id := facts.functionID(function)
		if facts.functions[id].scanned || len(function.Blocks) == 0 {
			continue
		}
		facts.scan(id)
		for _, used := range facts.functions[id].statics {
			functions = append(functions, facts.functions[used].function)
		}
		for _, used := range facts.functions[id].taken {
			functions = append(functions, facts.functions[used].function)
		}
		if !goSSAFunctionIsSynthetic(function) && !facts.isCaller(function) {
			dropGoSSABody(function)
		}
	}
}

// goSSADeclaringPackage returns the package that a function is built with. It is
// nil for wrappers and instances: the packages that use one wait for it.
func goSSADeclaringPackage(function *ssa.Function) *ssa.Package {
	for function.Parent() != nil {
		function = function.Parent()
	}
	if goSSAFunctionIsSynthetic(function) || function.Origin() != nil {
		return nil
	}
	return function.Pkg
}

// dropGoSSABody removes the body of a function. Closures and free variables
// refer to instructions of the enclosing function, so the links between the
// instructions go as well.
func dropGoSSABody(function *ssa.Function) {
	dropReferrers := func(value ssa.Value) {
		if referrers := value.Referrers(); referrers != nil {
			*referrers = nil
		}
	}
	for _, block := range function.Blocks {
		for _, instruction := range block.Instrs {
			if value, ok := instruction.(ssa.Value); ok {
				dropReferrers(value)
			}
		}
		block.Instrs, block.Preds, block.Succs = nil, nil, nil
	}
	for _, parameter := range function.Params {
		dropReferrers(parameter)
	}
	for _, variable := range function.FreeVars {
		dropReferrers(variable)
	}
	dropReferrers(function)
	function.Blocks, function.Locals, function.Recover = nil, nil, nil
}

func (facts *goCallFacts) functionID(function *ssa.Function) int {
	id, known := facts.functionIDs[function]
	if !known {
		id = len(facts.functions)
		facts.functionIDs[function] = id
		facts.functions = append(facts.functions, goCallFunction{
			function: function, signature: facts.signatureID(function.Signature),
		})
		if facts.isCaller(function) {
			facts.callers = append(facts.callers, function)
		}
	}
	return id
}

func (facts *goCallFacts) isCaller(function *ssa.Function) bool {
	_, found := facts.callerPkgs[goSSAFunctionPackage(function)]
	return found
}

// scan returns what the body of a function uses.
func (facts *goCallFacts) scan(id int) goCallFunction {
	if facts.functions[id].scanned {
		return facts.functions[id]
	}
	scanned := facts.functions[id]
	scanned.scanned = true
	var space [32]*ssa.Value
	for _, block := range scanned.function.Blocks {
		for _, instruction := range block.Instrs {
			operands := instruction.Operands(space[:0])
			switch instruction := instruction.(type) {
			case ssa.CallInstruction:
				if callee := instruction.Common().StaticCallee(); callee != nil {
					scanned.statics = append(scanned.statics, facts.functionID(callee))
				} else if call, dynamic := facts.dynamicCall(instruction); dynamic {
					if call.invoke {
						scanned.invokes = append(scanned.invokes, call.id)
					} else {
						scanned.signatures = append(scanned.signatures, call.id)
					}
				}
				// The first operand is what the instruction calls. Calling a
				// function does not use it as a value.
				operands = operands[1:]
			case *ssa.MakeInterface:
				scanned.converted = append(scanned.converted, facts.typeID(instruction.X.Type()))
			}
			for _, operand := range operands {
				if taken, ok := (*operand).(*ssa.Function); ok {
					scanned.taken = append(scanned.taken, facts.functionID(taken))
				}
			}
		}
	}
	for _, used := range []*[]int{
		&scanned.statics, &scanned.invokes, &scanned.signatures, &scanned.taken, &scanned.converted,
	} {
		slices.Sort(*used)
		*used = slices.Clip(slices.Compact(*used))
	}
	facts.functions[id] = scanned
	return scanned
}

// dynamicCall returns what a call site without a static callee dispatches on.
// Builtins are not dispatched.
func (facts *goCallFacts) dynamicCall(site ssa.CallInstruction) (goDynamicCall, bool) {
	common := site.Common()
	if common.IsInvoke() {
		return goDynamicCall{invoke: true, id: facts.invokeID(common)}, true
	}
	if _, builtin := common.Value.(*ssa.Builtin); builtin {
		return goDynamicCall{}, false
	}
	return goDynamicCall{id: facts.signatureID(common.Signature())}, true
}

func (facts *goCallFacts) signatureID(signature *types.Signature) int {
	id, known := facts.signatureIDs.At(signature).(int)
	if !known {
		id = facts.signatureIDs.Len()
		facts.signatureIDs.Set(signature, id)
	}
	return id
}

func (facts *goCallFacts) invokeID(common *ssa.CallCommon) int {
	iface := facts.interfaceID(common.Value.Type().Underlying().(*types.Interface))
	key := goInvokeKey{iface: iface, method: common.Method.Id()}
	id, known := facts.invokeIDs[key]
	if !known {
		id = len(facts.invokes)
		facts.invokeIDs[key] = id
		facts.invokes = append(facts.invokes, goInvoke{iface: iface, method: common.Method})
		facts.interfaces[iface].invokes = append(facts.interfaces[iface].invokes, id)
	}
	return id
}

func (facts *goCallFacts) typeID(typ types.Type) int {
	typ = types.Unalias(typ)
	id, known := facts.typeIDs.At(typ).(int)
	if !known {
		id = len(facts.types)
		facts.typeIDs.Set(typ, id)
		facts.types = append(facts.types, goCallType{typ: typ})
	}
	return id
}

// invokedMethod returns the function that an interface method call reaches on a
// type that implements the interface.
func (facts *goCallFacts) invokedMethod(invoke, concrete int) int {
	key := goInvokeOnType{invoke: invoke, concrete: concrete}
	id, known := facts.invokedMethods[key]
	if !known {
		method := facts.invokes[invoke].method
		id = facts.functionID(facts.program.LookupMethod(facts.types[concrete].typ, method.Pkg(), method.Name()))
		facts.invokedMethods[key] = id
	}
	return id
}

// reflectCall returns (*reflect.Value).Call, or -1 when reflect is not part of
// the program.
func (facts *goCallFacts) reflectCall() int {
	reflectPkg := facts.program.ImportedPackage("reflect")
	if reflectPkg == nil {
		return -1
	}
	value := reflectPkg.Members["Value"].(*ssa.Type)
	return facts.functionID(facts.program.LookupMethod(value.Object().Type(), reflectPkg.Pkg, "Call"))
}

// methodSetIDs returns the sorted ids of the methods of a type. A type
// implements an interface when it has all ids of the interface.
func (facts *goCallFacts) methodSetIDs(typ types.Type) []int {
	methods := facts.program.MethodSets.MethodSet(typ)
	ids := make([]int, 0, methods.Len())
	for selection := range methods.Methods() {
		method := selection.Obj().(*types.Func)
		id, known := facts.methodsByFunc[method]
		if !known {
			key := goMethodKey{name: method.Id(), signature: facts.signatureID(method.Signature())}
			if id, known = facts.methodIDs[key]; !known {
				id = len(facts.methodIDs)
				facts.methodIDs[key] = id
			}
			facts.methodsByFunc[method] = id
		}
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func (facts *goCallFacts) interfaceID(iface *types.Interface) int {
	id, known := facts.interfaceIDs.At(iface).(int)
	if !known {
		id = len(facts.interfaces)
		facts.interfaceIDs.Set(iface, id)
		added := goCallInterface{iface: iface, methods: facts.methodSetIDs(iface)}
		for _, concrete := range facts.concretes {
			typ := &facts.types[concrete]
			if goTypeImplements(typ, &added) {
				typ.interfaces = append(typ.interfaces, id)
				added.concretes = append(added.concretes, concrete)
			}
		}
		facts.interfaces = append(facts.interfaces, added)
		if len(added.methods) > 0 {
			first := added.methods[0]
			facts.interfacesByMethod[first] = append(facts.interfacesByMethod[first], id)
		}
	}
	return id
}

// compareWithInterfaces makes a type known to the interfaces it implements,
// those that turn up later included.
func (facts *goCallFacts) compareWithInterfaces(id int) {
	if facts.types[id].compared {
		return
	}
	typ := &facts.types[id]
	typ.compared = true
	typ.methods = facts.methodSetIDs(typ.typ)
	facts.concretes = append(facts.concretes, id)
	for _, method := range typ.methods {
		for _, iface := range facts.interfacesByMethod[method] {
			if goTypeImplements(typ, &facts.interfaces[iface]) {
				typ.interfaces = append(typ.interfaces, iface)
				facts.interfaces[iface].concretes = append(facts.interfaces[iface].concretes, id)
			}
		}
	}
}

// goTypeImplements gives the answer of types.Implements. Comparing the method ids
// is enough for an interface that lists methods only. The constraint of a type
// parameter can also restrict the types themselves.
func goTypeImplements(typ *goCallType, iface *goCallInterface) bool {
	return containsSorted(typ.methods, iface.methods) &&
		(iface.iface.IsMethodSet() || types.Implements(typ.typ, iface.iface))
}

// containsSorted reports whether the sorted values contain all wanted ones.
func containsSorted(values, wanted []int) bool {
	if len(wanted) > len(values) {
		return false
	}
	for _, value := range values {
		if len(wanted) == 0 {
			return true
		}
		if value > wanted[0] {
			return false
		}
		if value == wanted[0] {
			wanted = wanted[1:]
		}
	}
	return len(wanted) == 0
}

// expand returns the types that reflection reaches from a type in one step, and
// the methods that it can call. The steps are the ones of
// typesinternal.ForEachElement in golang.org/x/tools, which rta.Analyze uses.
func (facts *goCallFacts) expand(id int) goCallType {
	if facts.types[id].expanded {
		return facts.types[id]
	}
	typ := facts.types[id].typ
	var elements, exported []int
	add := func(element types.Type) { elements = append(elements, facts.typeID(element)) }
	isInterface := types.IsInterface(typ)
	methods := facts.program.MethodSets.MethodSet(typ)
	for selection := range methods.Methods() {
		method := selection.Obj().(*types.Func)
		signature := method.Signature()
		if signature.TypeParams() != nil {
			// A generic method has no single function, and reflection cannot
			// call it.
			continue
		}
		add(signature.Params())
		add(signature.Results())
		if !isInterface && method.Exported() {
			exported = append(exported, facts.functionID(facts.program.MethodValue(selection)))
		}
	}
	switch typ := typ.(type) {
	case *types.Basic, *types.Interface:
	case *types.Pointer:
		add(typ.Elem())
	case *types.Slice:
		add(typ.Elem())
	case *types.Array:
		add(typ.Elem())
	case *types.Chan:
		add(typ.Elem())
	case *types.Map:
		add(typ.Key())
		add(typ.Elem())
	case *types.Signature:
		add(typ.Params())
		add(typ.Results())
	case *types.Named:
		// Reflection can derive *T from T, and *T may have more methods.
		add(types.NewPointer(typ))
		add(typ.Underlying())
	case *types.Struct:
		for field := range typ.Fields() {
			add(field.Type())
		}
	case *types.Tuple:
		for variable := range typ.Variables() {
			add(variable.Type())
		}
	default:
		panic(fmt.Sprintf("a runtime type contains %T", typ))
	}
	if !isInterface {
		facts.compareWithInterfaces(id)
	}
	facts.types[id].expanded = true
	facts.types[id].elements = elements
	facts.types[id].exported = exported
	return facts.types[id]
}
