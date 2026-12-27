package worker

import (
	"fmt"
	"go/token"
	"iter"

	"golang.org/x/tools/go/ssa"
)

// goCallAlgorithm answers what one call-graph algorithm says about single
// functions and calls. The pending call sites can then be resolved without
// building the whole call graph, which is far larger than what they need.
type goCallAlgorithm struct {
	facts *goCallFacts
	// analyzed reports whether the algorithm looked at the calls in the body.
	analyzed func(function *ssa.Function) bool
	// linked reports whether the algorithm knows the function as a root or as
	// the target of a call.
	linked func(function *ssa.Function) bool
	// callees returns the targets of a dynamic call.
	callees func(call goDynamicCall) []*ssa.Function
}

// addGoSSACallTargets records the pending call sites of the callers and their
// targets. It gives the result of indexing the algorithm's call graph after
// inlining the synthetic wrappers.
func addGoSSACallTargets(
	index goSSAGraphIndex,
	input *goSSAInput,
	callers []*ssa.Function,
	algorithm goCallAlgorithm,
	pendingKeys map[goSSACallKey]struct{},
) {
	// Many call sites make the same call.
	callees := memoized(algorithm.callees)
	callsSomething := func(function *ssa.Function) bool {
		if !algorithm.analyzed(function) {
			return false
		}
		for site := range goSSACallSites(function) {
			if site.Common().StaticCallee() != nil {
				return true
			}
			if call, dynamic := algorithm.facts.dynamicCall(site); dynamic && len(callees(call)) > 0 {
				return true
			}
		}
		return false
	}
	// A synthetic function that calls nothing is not a wrapper: it stays a
	// target, so the mapping leaves the call unresolved.
	isWrapper := memoized(func(function *ssa.Function) bool {
		return goSSAFunctionIsSynthetic(function) && callsSomething(function)
	})
	// behindWrappers replaces the synthetic wrappers among the targets with what
	// they call, like resolveNonWrapperTargets does on a call graph.
	behindWrappers := func(functions []*ssa.Function) []*ssa.Function {
		var targets []*ssa.Function
		seen, seenCalls := map[*ssa.Function]bool{}, map[goDynamicCall]bool{}
		for len(functions) > 0 {
			function := functions[0]
			functions = functions[1:]
			if seen[function] {
				continue
			}
			seen[function] = true
			if !isWrapper(function) {
				targets = append(targets, function)
				continue
			}
			for site := range goSSACallSites(function) {
				if static := site.Common().StaticCallee(); static != nil {
					functions = append(functions, static)
				} else if call, dynamic := algorithm.facts.dynamicCall(site); dynamic && !seenCalls[call] {
					seenCalls[call] = true
					functions = append(functions, callees(call)...)
				}
			}
		}
		return targets
	}
	staticTargets := memoized(func(callee *ssa.Function) []*ssa.Function {
		return behindWrappers([]*ssa.Function{callee})
	})
	dynamicTargets := memoized(func(call goDynamicCall) []*ssa.Function {
		return behindWrappers(callees(call))
	})
	targetsOf := func(site ssa.CallInstruction) []*ssa.Function {
		if static := site.Common().StaticCallee(); static != nil {
			return staticTargets(static)
		}
		if call, dynamic := algorithm.facts.dynamicCall(site); dynamic {
			return dynamicTargets(call)
		}
		return nil
	}

	for _, caller := range callers {
		if !algorithm.linked(caller) && !callsSomething(caller) || isWrapper(caller) {
			continue
		}
		callerTypes, analyzed := goSSAFunctionPackage(caller), algorithm.analyzed(caller)
		for site := range goSSACallSites(caller) {
			key := goSSACallKey{input: input, callerTypes: callerTypes, position: site.Common().Pos()}
			if _, wanted := pendingKeys[key]; !wanted || key.position == token.NoPos {
				continue
			}
			index.sites[key] = true
			if !analyzed {
				continue
			}
			for _, target := range targetsOf(site) {
				if index.targets[key] == nil {
					index.targets[key] = map[*ssa.Function]bool{}
				}
				index.targets[key][target] = true
			}
		}
	}
}

func goSSACallSites(function *ssa.Function) iter.Seq[ssa.CallInstruction] {
	return func(yield func(ssa.CallInstruction) bool) {
		for _, block := range function.Blocks {
			for _, instruction := range block.Instrs {
				if site, ok := instruction.(ssa.CallInstruction); ok && !yield(site) {
					return
				}
			}
		}
	}
}

// memoized returns compute, remembering the results.
func memoized[K comparable, V any](compute func(K) V) func(K) V {
	results := map[K]V{}
	return func(key K) V {
		result, known := results[key]
		if !known {
			result = compute(key)
			results[key] = result
		}
		return result
	}
}

// recoverAsError turns a panic of the surrounding function into its error. It
// has to be deferred directly.
func recoverAsError(err *error) {
	if recovered := recover(); recovered != nil {
		*err = fmt.Errorf("%v", recovered)
	}
}
