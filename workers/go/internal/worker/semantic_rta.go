package worker

import (
	"go/types"
	"iter"

	"golang.org/x/tools/go/ssa"
)

// goRTA is a rapid type analysis from the entry points of one main package. It
// finds what rta.Analyze finds.
//
// rta.Analyze starts from nothing for every main package. A module has one test
// main per tested package, and they reach nearly the same dependencies, so most
// of that work repeats. Here goCallFacts keeps what does not depend on the main
// package, and an analysis only marks what it reaches.
type goRTA struct {
	facts    *goCallFacts
	worklist []int
	// reflectCall is (*reflect.Value).Call, which may call every function used
	// as a value. It is -1 when reflect is not part of the program.
	reflectCall int

	reached      goMarks // functions
	linked       goMarks // functions that are a root or the target of a call
	taken        goMarks // functions used as a value
	materialized goMarks // types
	invoked      goMarks // interface methods
	called       goMarks // signatures of function-value calls
	// takenBySignature lists the functions used as a value.
	takenBySignature map[int][]int
}

// goMarks is a set of ids.
type goMarks []bool

func (marks goMarks) has(id int) bool { return id < len(marks) && marks[id] }

// add marks the id and reports whether it was unmarked.
func (marks *goMarks) add(id int) bool {
	if marks.has(id) {
		return false
	}
	if missing := id + 1 - len(*marks); missing > 0 {
		*marks = append(*marks, make(goMarks, missing)...)
	}
	(*marks)[id] = true
	return true
}

// buildGoRTAIndex finds the RTA candidates of the pending call sites in the
// target packages, over all main packages that depend on one of them.
func buildGoRTAIndex(
	facts *goCallFacts,
	initial []*ssa.Package,
	targetPkgs map[*types.Package]bool,
	input *goSSAInput,
	pendingKeys map[goSSACallKey]struct{},
) (index goSSAGraphIndex, err error) {
	defer recoverAsError(&err)
	index = newGoSSAGraphIndex()
	for _, mainPackage := range goSSAMainPackages(initial) {
		if !goSSAMainReachesAnyPackage(mainPackage, targetPkgs) {
			continue
		}
		roots := goSSAMainRoots(mainPackage)
		if len(roots) == 0 {
			continue
		}
		algorithm := analyzeGoRTA(facts, roots)
		// The analysis can add functions to the callers.
		var callers []*ssa.Function
		for _, caller := range facts.callers {
			if targetPkgs[goSSAFunctionPackage(caller)] {
				callers = append(callers, caller)
			}
		}
		addGoSSACallTargets(index, input, callers, algorithm, pendingKeys)
	}
	return index, nil
}

func analyzeGoRTA(facts *goCallFacts, roots []*ssa.Function) goCallAlgorithm {
	r := &goRTA{facts: facts, reflectCall: facts.reflectCall(), takenBySignature: map[int][]int{}}
	r.linked.add(facts.functionID(roots[0]))
	for _, root := range roots {
		r.reach(facts.functionID(root))
	}
	for len(r.worklist) > 0 {
		last := len(r.worklist) - 1
		function := r.worklist[last]
		r.worklist = r.worklist[:last]
		r.visit(function)
	}
	marked := func(marks goMarks) func(*ssa.Function) bool {
		return func(function *ssa.Function) bool {
			id, known := facts.functionIDs[function]
			return known && marks.has(id)
		}
	}
	return goCallAlgorithm{
		facts: facts, analyzed: marked(r.reached), linked: marked(r.linked),
		callees: func(call goDynamicCall) []*ssa.Function {
			var callees []*ssa.Function
			for callee := range r.callees(call) {
				callees = append(callees, facts.functions[callee].function)
			}
			return callees
		},
	}
}

func (r *goRTA) reach(function int) {
	if r.reached.add(function) {
		r.worklist = append(r.worklist, function)
	}
}

func (r *goRTA) call(function int) {
	r.linked.add(function)
	r.reach(function)
}

func (r *goRTA) visit(id int) {
	function := r.facts.scan(id)
	for _, callee := range function.statics {
		r.call(callee)
	}
	for _, invoke := range function.invokes {
		if r.invoked.add(invoke) {
			for callee := range r.callees(goDynamicCall{invoke: true, id: invoke}) {
				r.call(callee)
			}
		}
	}
	for _, signature := range function.signatures {
		if r.called.add(signature) {
			for callee := range r.callees(goDynamicCall{id: signature}) {
				r.call(callee)
			}
		}
	}
	for _, taken := range function.taken {
		r.take(taken)
	}
	for _, typ := range function.converted {
		r.materialize(typ)
	}
}

func (r *goRTA) take(function int) {
	if !r.taken.add(function) {
		return
	}
	signature := r.facts.functions[function].signature
	r.takenBySignature[signature] = append(r.takenBySignature[signature], function)
	if r.called.has(signature) {
		r.call(function)
	}
	if r.reflectCall >= 0 {
		r.linked.add(r.reflectCall)
		r.call(function)
	}
}

// materialize marks a type, and every type that reflection reaches from it, as
// the possible dynamic type of an interface value.
func (r *goRTA) materialize(id int) {
	if !r.materialized.add(id) {
		return
	}
	typ := r.facts.expand(id)
	// Reflection reaches the methods without a call in the graph.
	for _, method := range typ.exported {
		r.reach(method)
	}
	if !types.IsInterface(typ.typ) {
		for _, iface := range typ.interfaces {
			for _, invoke := range r.facts.interfaces[iface].invokes {
				if r.invoked.has(invoke) {
					r.call(r.facts.invokedMethod(invoke, id))
				}
			}
		}
	}
	for _, element := range typ.elements {
		r.materialize(element)
	}
}

// callees yields the targets found so far for a dynamic call.
func (r *goRTA) callees(call goDynamicCall) iter.Seq[int] {
	return func(yield func(int) bool) {
		if !call.invoke {
			for _, taken := range r.takenBySignature[call.id] {
				if !yield(taken) {
					return
				}
			}
			return
		}
		for _, concrete := range r.facts.interfaces[r.facts.invokes[call.id].iface].concretes {
			if r.materialized.has(concrete) && !types.IsInterface(r.facts.types[concrete].typ) &&
				!yield(r.facts.invokedMethod(call.id, concrete)) {
				return
			}
		}
	}
}
