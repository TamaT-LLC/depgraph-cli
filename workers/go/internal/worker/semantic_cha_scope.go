package worker

import (
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"
)

// buildGoCHAIndex finds the CHA candidates of the pending call sites.
func buildGoCHAIndex(
	facts *goCallFacts,
	scope goSSAProgramScope,
	input *goSSAInput,
	pendingKeys map[goSSACallKey]struct{},
) (index goSSAGraphIndex, err error) {
	defer recoverAsError(&err)
	index = newGoSSAGraphIndex()
	algorithm := newGoCHA(facts, goCHAFunctions(facts, scope))
	addGoSSACallTargets(index, input, facts.callers, algorithm, pendingKeys)
	return index, nil
}

// goCHAFunctions returns the functions that class hierarchy analysis considers.
// For a whole program they are the ones of ssautil.AllFunctions, which
// cha.CallGraph considers, but the methods are looked up on several goroutines,
// which is most of the work. For a declared package scope the method sets of the
// dependencies are added.
func goCHAFunctions(facts *goCallFacts, scope goSSAProgramScope) map[*ssa.Function]bool {
	functions := map[*ssa.Function]bool{}
	var pending []*ssa.Function
	add := func(function *ssa.Function) {
		if !functions[function] {
			functions[function] = true
			pending = append(pending, function)
		}
	}
	addMethods := func(receivers []types.Type) {
		for _, methods := range mapInParallel(receivers, func(receiver types.Type) []*ssa.Function {
			return goSSAMethods(facts.program, receiver)
		}) {
			for _, method := range methods {
				add(method)
			}
		}
	}

	var receivers []types.Type
	for _, pkg := range facts.program.AllPackages() {
		isSyntactic := facts.isSyntactic(pkg)
		for name, member := range pkg.Members {
			switch member := member.(type) {
			case *ssa.Function:
				add(member)
			case *ssa.Type:
				named, isNamed := member.Type().(*types.Named)
				if isNamed && isSyntactic && token.IsExported(name) && named.TypeParams() == nil {
					receivers = append(receivers, named, types.NewPointer(named))
				}
			}
		}
	}
	addMethods(receivers)
	// Building the methods above can have added runtime types.
	addMethods(facts.program.RuntimeTypes())

	for len(pending) > 0 {
		last := len(pending) - 1
		scanned := facts.scan(facts.functionID(pending[last]))
		pending = pending[:last]
		for _, used := range [][]int{scanned.statics, scanned.taken} {
			for _, id := range used {
				add(facts.functions[id].function)
			}
		}
	}
	if scope == goSSAProgramScopePackage {
		addGoPackageScopeMethods(facts.program, functions)
	}
	return functions
}

// goSSAMethods returns the functions of the methods of a type that is not an
// interface. Methods of a generic type that is not instantiated have none.
func goSSAMethods(program *ssa.Program, receiver types.Type) []*ssa.Function {
	if types.IsInterface(receiver) {
		return nil
	}
	var methods []*ssa.Function
	for selection := range program.MethodSets.MethodSet(receiver).Methods() {
		if selection.Obj().(*types.Func).Signature().TypeParams() == nil {
			methods = append(methods, program.MethodValue(selection))
		}
	}
	return methods
}

// addGoPackageScopeMethods adds the methods that a declared
// package-with-declaration-deps program has beside the ones that
// ssautil.AllFunctions finds.
//
// AllFunctions enumerates the method sets of named types only for packages
// loaded from syntax (plus whatever the built bodies materialise as runtime
// types). In a package-scope program every dependency is non-syntactic, so a
// dependency type that implements an interface but is never instantiated by the
// targets themselves would silently vanish from the invoke candidates, making
// the "overapprox" candidate set narrower than the module-whole-program CHA over
// the same repository. The universe is restored from declarations: the method
// sets of T and *T for every non-generic named type of every non-syntactic
// package. Only the targets have bodies, so only they contribute call sites;
// everything else is a callee.
func addGoPackageScopeMethods(program *ssa.Program, functions map[*ssa.Function]bool) {
	for _, pkg := range program.AllPackages() {
		if pkg == nil || goSSAPackageIsSyntactic(pkg) {
			continue
		}
		for _, member := range pkg.Members {
			typ, ok := member.(*ssa.Type)
			if !ok || typ.Type() == nil || types.IsInterface(typ.Type()) {
				continue
			}
			named, ok := typ.Type().(*types.Named)
			if !ok || named.TypeParams() != nil || named.TypeArgs() != nil {
				continue
			}
			for _, receiver := range []types.Type{named, types.NewPointer(named)} {
				for _, method := range goSSAMethods(program, receiver) {
					functions[method] = true
				}
			}
		}
	}
}

// goSSAPackageIsSyntactic reports whether a package was created from syntax.
// go/ssa keeps that flag private, so it is recovered from the members: only a
// syntactic package can own a function with an AST (the synthetic package
// initialiser never has one). A syntactic package without any declared
// function is misclassified as declaration-only, which merely re-adds method
// sets that ssautil.AllFunctions already enumerated.
func goSSAPackageIsSyntactic(pkg *ssa.Package) bool {
	for _, member := range pkg.Members {
		if function, ok := member.(*ssa.Function); ok && function.Syntax() != nil {
			return true
		}
	}
	return false
}

// newGoCHA is the class hierarchy analysis over the functions: an interface
// method call can reach every method of the same Id whose receiver implements
// the interface, and a call of a function value every function of the same
// signature. Package initialisers are never used as a value.
func newGoCHA(facts *goCallFacts, functions map[*ssa.Function]bool) goCallAlgorithm {
	type receiverMethod struct {
		receiver int
		method   string
	}
	methods := map[receiverMethod][]*ssa.Function{}
	bySignature := map[int][]*ssa.Function{}
	for function := range functions {
		// Numbering a function also adds it to the callers.
		id := facts.functionID(function)
		if receiver := function.Signature.Recv(); receiver == nil {
			if !goSSAFunctionIsPackageInit(function) {
				signature := facts.functions[id].signature
				bySignature[signature] = append(bySignature[signature], function)
			}
		} else if object, ok := function.Object().(*types.Func); ok {
			receiverID := facts.typeID(receiver.Type())
			facts.compareWithInterfaces(receiverID)
			key := receiverMethod{receiver: receiverID, method: object.Id()}
			methods[key] = append(methods[key], function)
		}
	}
	isConsidered := func(function *ssa.Function) bool { return functions[function] }
	return goCallAlgorithm{
		facts: facts, analyzed: isConsidered, linked: isConsidered,
		callees: func(call goDynamicCall) []*ssa.Function {
			if !call.invoke {
				return bySignature[call.id]
			}
			invoke := facts.invokes[call.id]
			key := receiverMethod{method: invoke.method.Id()}
			var callees []*ssa.Function
			for _, key.receiver = range facts.interfaces[invoke.iface].concretes {
				callees = append(callees, methods[key]...)
			}
			return callees
		},
	}
}
