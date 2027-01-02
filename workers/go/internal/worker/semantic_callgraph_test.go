package worker

import (
	"fmt"
	"go/token"
	"sort"

	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/cha"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
)

// The functions in this file build and index whole call graphs. The worker
// resolves single call sites instead, and tests compare the two.

func buildGoSSA(input *goSSAInput) (goSSABuild, error) {
	return buildGoSSAWith(input, (*ssa.Program).Build)
}

func buildGoCHAGraph(program *ssa.Program, scope goSSAProgramScope) (graph *callgraph.Graph, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("%v", recovered)
			graph = nil
		}
	}()
	if program == nil {
		return nil, fmt.Errorf("SSA program is unavailable")
	}
	if scope == goSSAProgramScopePackage {
		// Dependencies carry declarations only; restore the whole-program
		// candidate universe from their method sets (see semantic_cha_scope.go).
		graph = goPackageScopeCallGraph(program)
	} else {
		graph = cha.CallGraph(program)
	}
	inlineGoSSASyntheticWrappers(graph)
	return graph, nil
}

func buildGoVTAGraph(program *ssa.Program) (graph *callgraph.Graph, err error) {
	graph, err = buildGoVTAGraphRaw(program)
	if err != nil {
		return nil, err
	}
	inlineGoSSASyntheticWrappers(graph)
	return graph, nil
}

// goPackageScopeCallGraph computes the CHA call graph of a declared
// package-with-declaration-deps program.
func goPackageScopeCallGraph(program *ssa.Program) *callgraph.Graph {
	facts := newGoCallFacts(program, nil)
	functions := goCHAFunctions(facts, goSSAProgramScopePackage)
	algorithm := newGoCHA(facts, functions)
	graph := callgraph.New(nil)
	for function := range functions {
		node := graph.CreateNode(function)
		for site := range goSSACallSites(function) {
			var callees []*ssa.Function
			if static := site.Common().StaticCallee(); static != nil {
				callees = []*ssa.Function{static}
			} else if call, dynamic := facts.dynamicCall(site); dynamic {
				callees = algorithm.callees(call)
			}
			for _, callee := range callees {
				callgraph.AddEdge(node, site, graph.CreateNode(callee))
			}
		}
	}
	return graph
}

// inlineGoSSASyntheticWrappers applies the reachability-preserving part of
// callgraph.Graph.DeleteSyntheticNodes, but deliberately keeps synthetic leaf
// functions. Deleting a leaf would silently remove an unknown candidate; by
// retaining it, the mapping pass can conservatively leave the source call
// unresolved when that target cannot be represented as a repository symbol.
func inlineGoSSASyntheticWrappers(graph *callgraph.Graph) {
	if graph == nil {
		return
	}
	edges := map[callgraph.Edge]bool{}
	for _, node := range graph.Nodes {
		for _, edge := range node.Out {
			edges[*edge] = true
		}
	}
	candidates := make([]*callgraph.Node, 0)
	for function, node := range graph.Nodes {
		if node == nil || node == graph.Root || function == nil || function.Syntax() != nil ||
			goSSAFunctionIsPackageInit(function) || len(node.Out) == 0 {
			continue
		}
		candidates = append(candidates, node)
	}
	sort.Slice(candidates, func(left, right int) bool {
		return candidates[left].Func.String() < candidates[right].Func.String()
	})
	for _, node := range candidates {
		if node == nil || node.Func == nil || graph.Nodes[node.Func] != node {
			continue
		}
		for _, incoming := range append([]*callgraph.Edge(nil), node.In...) {
			for _, outgoing := range append([]*callgraph.Edge(nil), node.Out...) {
				edge := callgraph.Edge{Caller: incoming.Caller, Site: incoming.Site, Callee: outgoing.Callee}
				if edges[edge] {
					continue
				}
				callgraph.AddEdge(edge.Caller, edge.Site, edge.Callee)
				edges[edge] = true
			}
		}
		graph.DeleteNode(node)
	}
}

func indexGoSSAGraph(input *goSSAInput, graph *callgraph.Graph) goSSAGraphIndex {
	index := newGoSSAGraphIndex()
	if graph == nil {
		return index
	}
	for _, node := range graph.Nodes {
		if node == nil || node.Func == nil {
			continue
		}
		callerTypes := goSSAFunctionPackage(node.Func)
		if callerTypes == nil {
			continue
		}
		for _, block := range node.Func.Blocks {
			for _, instruction := range block.Instrs {
				site, ok := instruction.(ssa.CallInstruction)
				if !ok || site.Common().Pos() == token.NoPos {
					continue
				}
				index.sites[goSSACallKey{input: input, callerTypes: callerTypes, position: site.Common().Pos()}] = true
			}
		}
	}
	for _, node := range graph.Nodes {
		if node == nil {
			continue
		}
		for _, edge := range node.Out {
			if edge == nil || edge.Site == nil || edge.Caller == nil || edge.Caller.Func == nil || edge.Callee == nil || edge.Callee.Func == nil {
				continue
			}
			if edge.Site.Common().Pos() == token.NoPos {
				continue
			}
			callerTypes := goSSAFunctionPackage(edge.Caller.Func)
			if callerTypes == nil {
				continue
			}
			key := goSSACallKey{input: input, callerTypes: callerTypes, position: edge.Site.Common().Pos()}
			if index.targets[key] == nil {
				index.targets[key] = map[*ssa.Function]bool{}
			}
			index.targets[key][edge.Callee.Func] = true
		}
	}
	return index
}

func goSSAInputCompleteness(roots []*packages.Package) (bool, string) {
	return goSSAProgramCompleteness(roots, nil)
}
