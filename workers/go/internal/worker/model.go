package worker

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
)

const (
	ProtocolVersion             = "1.0"
	AdapterName                 = "go"
	AdapterVersion              = "0.8.0"
	AnalysisUnitCapability      = "analysis-source-batch-v1"
	AnalysisUnitTypedCapability = "analysis-unit-typed-v1"
)

// AnalysisUnitCapabilities is kept in the strictly ascending order the core
// handshake parser requires; an unsorted list is rejected as a whole and the
// core falls back to the repository-wide worker. The source-batch capability
// remains available to older cores, the typed capability opts a v2 scheduler
// into the typed checkpoint boundary, and the loader-scope pair lets a
// pre-split planner bind typed and semantic requests to the package-scoped
// hybrid loader of go_loader.go.
var AnalysisUnitCapabilities = []string{
	AnalysisGoPackageLoaderCapability,
	AnalysisLoaderScopeCapability,
	AnalysisUnitCapability,
	AnalysisUnitTypedCapability,
}

type Condition struct {
	Op         string      `json:"op"`
	Conditions []Condition `json:"conditions,omitempty"`
	Condition  *Condition  `json:"condition,omitempty"`
	Key        string      `json:"key,omitempty"`
	Value      string      `json:"value,omitempty"`
	Values     []string    `json:"values,omitempty"`
}

func AlwaysCondition() Condition {
	return Condition{Op: "all", Conditions: []Condition{}}
}

func (c Condition) MarshalJSON() ([]byte, error) {
	buf := appendConditionMarshalJSON(make([]byte, 0, 64), c)
	return buf, nil
}

func isAlwaysCondition(c Condition) bool {
	return c.Op == "all" && len(c.Conditions) == 0
}

func canonicalCondition(c Condition) Condition {
	if isAlwaysCondition(c) {
		return AlwaysCondition()
	}
	if len(c.Conditions) > 0 {
		children := make([]Condition, len(c.Conditions))
		for i := range c.Conditions {
			children[i] = canonicalCondition(c.Conditions[i])
		}
		c.Conditions = children
	}
	if c.Condition != nil {
		v := canonicalCondition(*c.Condition)
		if c.Op == "not" && v.Op == "not" && v.Condition != nil {
			return canonicalCondition(*v.Condition)
		}
		c.Condition = &v
	}
	if c.Op == "all" || c.Op == "any" {
		flattened := make([]Condition, 0, len(c.Conditions))
		for _, child := range c.Conditions {
			if isAlwaysCondition(child) {
				if c.Op == "any" {
					return AlwaysCondition()
				}
				continue
			}
			if child.Op == c.Op && child.Condition == nil && child.Key == "" && child.Value == "" {
				flattened = append(flattened, child.Conditions...)
			} else {
				flattened = append(flattened, child)
			}
		}
		if len(flattened) > 1 {
			type keyedCondition struct {
				key  string
				cond Condition
			}
			bufPtr := acquireCanonicalBuf()
			items := make([]keyedCondition, len(flattened))
			for i, cond := range flattened {
				buf := appendConditionMarshalJSON((*bufPtr)[:0], cond)
				items[i] = keyedCondition{key: string(buf), cond: cond}
				*bufPtr = buf
			}
			releaseCanonicalBuf(bufPtr)
			sort.Slice(items, func(i, j int) bool {
				return items[i].key < items[j].key
			})
			unique := make([]Condition, 0, len(items))
			for i, item := range items {
				if i == 0 || item.key != items[i-1].key {
					unique = append(unique, item.cond)
				}
			}
			flattened = unique
		}
		c.Conditions = flattened
		if c.Op == "all" && len(c.Conditions) == 0 {
			return AlwaysCondition()
		}
		if len(c.Conditions) == 1 {
			return c.Conditions[0]
		}
	}
	if c.Op == "in" && len(c.Values) > 0 {
		values := append([]string(nil), c.Values...)
		sort.Strings(values)
		unique := values[:0]
		for _, value := range values {
			if len(unique) == 0 || unique[len(unique)-1] != value {
				unique = append(unique, value)
			}
		}
		c.Values = unique
		if len(c.Values) == 1 {
			return Condition{Op: "eq", Key: c.Key, Value: c.Values[0]}
		}
	}
	return c
}

type Evidence struct {
	Kind             string         `json:"kind"`
	Extractor        string         `json:"extractor"`
	ExtractorVersion string         `json:"extractor_version"`
	Path             string         `json:"path"`
	StartLine        int            `json:"start_line"`
	StartColumn      int            `json:"start_column"`
	EndLine          int            `json:"end_line"`
	EndColumn        int            `json:"end_column"`
	Detail           string         `json:"detail,omitempty"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type Node struct {
	ID          string         `json:"id"`
	Kind        string         `json:"kind"`
	Locator     string         `json:"locator"`
	DisplayName string         `json:"display_name"`
	Properties  map[string]any `json:"properties,omitempty"`
}

type Site struct {
	ID               string     `json:"id"`
	Source           string     `json:"source"`
	Kind             string     `json:"kind"`
	Specifier        string     `json:"specifier"`
	ResolutionStatus string     `json:"resolution_status"`
	TargetIDs        []string   `json:"target_ids"`
	ProfileID        string     `json:"profile_id"`
	Condition        Condition  `json:"condition"`
	Precision        string     `json:"precision"`
	Evidence         []Evidence `json:"evidence"`
	Reason           string     `json:"reason,omitempty"`
}

type Edge struct {
	ID               string     `json:"id"`
	Source           string     `json:"source"`
	Target           string     `json:"target"`
	Kind             string     `json:"kind"`
	SiteID           string     `json:"site_id,omitempty"`
	Phase            string     `json:"phase"`
	Environment      string     `json:"environment"`
	ResolutionStatus string     `json:"resolution_status"`
	ProfileID        string     `json:"profile_id"`
	Condition        Condition  `json:"condition"`
	Precision        string     `json:"precision"`
	Generated        bool       `json:"generated"`
	Evidence         []Evidence `json:"evidence"`
}

type Profile struct {
	ID             string            `json:"id"`
	Language       string            `json:"language"`
	Toolchain      string            `json:"toolchain"`
	Command        string            `json:"command"`
	Target         string            `json:"target"`
	Features       []string          `json:"features"`
	Environment    map[string]string `json:"environment"`
	SourceRevision *string           `json:"source_revision,omitempty"`
	Properties     map[string]string `json:"properties"`
}

type Diagnostic struct {
	ID          string         `json:"id"`
	Code        string         `json:"code"`
	Severity    string         `json:"severity"`
	Message     string         `json:"message"`
	ProfileID   string         `json:"profile_id,omitempty"`
	Path        string         `json:"path,omitempty"`
	StartLine   int            `json:"start_line,omitempty"`
	StartColumn int            `json:"start_column,omitempty"`
	EndLine     int            `json:"end_line,omitempty"`
	EndColumn   int            `json:"end_column,omitempty"`
	Evidence    []Evidence     `json:"evidence,omitempty"`
	Properties  map[string]any `json:"properties,omitempty"`
	Recoverable bool           `json:"recoverable"`
}

type Coverage struct {
	Profiles            int      `json:"profiles"`
	FilesDiscovered     int      `json:"files_discovered"`
	FilesAnalyzed       int      `json:"files_analyzed"`
	FilesSkipped        int      `json:"files_skipped"`
	DependencySites     int      `json:"dependency_sites"`
	Resolved            int      `json:"resolved"`
	Candidates          int      `json:"candidates"`
	External            int      `json:"external"`
	Unresolved          int      `json:"unresolved"`
	UnsupportedSyntax   int      `json:"unsupported_syntax"`
	ProjectCodeExecuted bool     `json:"project_code_executed"`
	Completeness        []string `json:"completeness"`
	Reasons             []string `json:"reasons"`
}

type FileCompletion struct {
	Path            string `json:"path"`
	DiscoveredSites int    `json:"discovered_sites"`
	EmittedSites    int    `json:"emitted_sites"`
	SkippedSites    int    `json:"skipped_sites"`
	Skipped         bool   `json:"skipped"`
	Reason          string `json:"reason,omitempty"`
}

type Result struct {
	Root        string
	Profile     Profile
	Nodes       []Node
	Sites       []Site
	Edges       []Edge
	Diagnostics []Diagnostic
	Files       []FileCompletion
	Coverage    Coverage
}

func stableID(kind, workspace string, parts ...string) string {
	// Matches Go 1.26's json.Marshal(map[string]any{"kind": kind, "parts": parts, "workspace": workspace})
	// byte-for-byte, including HTML escaping and nil-vs-empty slice representation.
	bufPtr := acquireCanonicalBuf()
	buf := *bufPtr
	buf = append(buf, `{"kind":`...)
	buf = appendJSONString(buf, kind, true, false)
	buf = append(buf, `,"parts":`...)
	if parts == nil {
		buf = append(buf, "null"...)
	} else {
		buf = append(buf, '[')
		for i, part := range parts {
			if i > 0 {
				buf = append(buf, ',')
			}
			buf = appendJSONString(buf, part, true, false)
		}
		buf = append(buf, ']')
	}
	buf = append(buf, `,"workspace":`...)
	buf = appendJSONString(buf, workspace, true, false)
	buf = append(buf, '}')
	sum := sha256.Sum256(buf)
	*bufPtr = buf
	releaseCanonicalBuf(bufPtr)
	return formatSHA256ID(kind, sum)
}

func contentHash(contents []byte) string {
	sum := sha256.Sum256(contents)
	var encoded [64]byte
	hex.Encode(encoded[:], sum[:])
	return "sha256:" + string(encoded[:])
}

func profileScopedID(kind, workspace, profileID string, parts ...string) string {
	var stackParts [8]string
	var canonicalParts []string
	if len(parts)+2 <= len(stackParts) {
		canonicalParts = stackParts[:0]
	} else {
		canonicalParts = make([]string, 0, len(parts)+2)
	}
	canonicalParts = append(canonicalParts, "profile", profileID)
	canonicalParts = append(canonicalParts, parts...)
	return stableID(kind, workspace, canonicalParts...)
}

func edgeID(workspace string, edge Edge) string {
	return profileScopedID("edge", workspace, edge.ProfileID, edge.Source, edge.Target, edge.Kind, edge.SiteID)
}

func addNode(nodes map[string]Node, node Node) error {
	if old, ok := nodes[node.ID]; ok {
		if !nodesJSONEqual(old, node) {
			return fmt.Errorf("conflicting node identity %s", node.ID)
		}
		return nil
	}
	nodes[node.ID] = node
	return nil
}

func nodesJSONEqual(left, right Node) bool {
	if left.ID != right.ID ||
		left.Kind != right.Kind ||
		left.Locator != right.Locator ||
		left.DisplayName != right.DisplayName {
		return false
	}
	return jsonOmitEmptyMapEqual(left.Properties, right.Properties)
}

func sitesJSONEqual(left, right Site) bool {
	if left.ID != right.ID ||
		left.Source != right.Source ||
		left.Kind != right.Kind ||
		left.Specifier != right.Specifier ||
		left.ResolutionStatus != right.ResolutionStatus ||
		left.ProfileID != right.ProfileID ||
		left.Precision != right.Precision ||
		left.Reason != right.Reason {
		return false
	}
	if !jsonStringSliceEqual(left.TargetIDs, right.TargetIDs) {
		return false
	}
	if !conditionsJSONEqual(left.Condition, right.Condition) {
		return false
	}
	return evidenceSliceJSONEqual(left.Evidence, right.Evidence)
}

func edgesJSONEqual(left, right Edge) bool {
	if left.ID != right.ID ||
		left.Source != right.Source ||
		left.Target != right.Target ||
		left.Kind != right.Kind ||
		left.SiteID != right.SiteID ||
		left.Phase != right.Phase ||
		left.Environment != right.Environment ||
		left.ResolutionStatus != right.ResolutionStatus ||
		left.ProfileID != right.ProfileID ||
		left.Precision != right.Precision ||
		left.Generated != right.Generated {
		return false
	}
	if !conditionsJSONEqual(left.Condition, right.Condition) {
		return false
	}
	return evidenceSliceJSONEqual(left.Evidence, right.Evidence)
}

func conditionsJSONEqual(left, right Condition) bool {
	if left.Op != right.Op {
		return false
	}
	if left.Op == "all" || left.Op == "any" {
		if len(left.Conditions) != len(right.Conditions) {
			return false
		}
		for i := range left.Conditions {
			if !conditionsJSONEqual(left.Conditions[i], right.Conditions[i]) {
				return false
			}
		}
		return true
	}
	if left.Key != right.Key || left.Value != right.Value {
		return false
	}
	if (left.Condition == nil) != (right.Condition == nil) {
		return false
	}
	if left.Condition != nil && !conditionsJSONEqual(*left.Condition, *right.Condition) {
		return false
	}
	if len(left.Conditions) != len(right.Conditions) {
		return false
	}
	for i := range left.Conditions {
		if !conditionsJSONEqual(left.Conditions[i], right.Conditions[i]) {
			return false
		}
	}
	if len(left.Values) != len(right.Values) {
		return false
	}
	for i := range left.Values {
		if left.Values[i] != right.Values[i] {
			return false
		}
	}
	return true
}

func evidenceSliceJSONEqual(left, right []Evidence) bool {
	if (left == nil) != (right == nil) || len(left) != len(right) {
		return false
	}
	for i := range left {
		a, b := left[i], right[i]
		if a.Kind != b.Kind ||
			a.Extractor != b.Extractor ||
			a.ExtractorVersion != b.ExtractorVersion ||
			a.Path != b.Path ||
			a.StartLine != b.StartLine ||
			a.StartColumn != b.StartColumn ||
			a.EndLine != b.EndLine ||
			a.EndColumn != b.EndColumn ||
			a.Detail != b.Detail {
			return false
		}
		if !jsonOmitEmptyMapEqual(a.Properties, b.Properties) {
			return false
		}
	}
	return true
}

func jsonStringSliceEqual(left, right []string) bool {
	if (left == nil) != (right == nil) || len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func jsonOmitEmptyMapEqual(left, right map[string]any) bool {
	if len(left) == 0 && len(right) == 0 {
		return true
	}
	if len(left) != len(right) {
		return false
	}
	for k, lv := range left {
		rv, ok := right[k]
		if !ok || !jsonAnyEqual(lv, rv) {
			return false
		}
	}
	return true
}

func jsonAnyEqual(left, right any) bool {
	if left == nil && right == nil {
		return true
	}
	if left == nil || right == nil {
		return false
	}
	switch l := left.(type) {
	case string:
		r, ok := right.(string)
		return ok && l == r
	case bool:
		r, ok := right.(bool)
		return ok && l == r
	case int:
		if r, ok := right.(int); ok {
			return l == r
		}
	case int64:
		if r, ok := right.(int64); ok {
			return l == r
		}
	case uint64:
		if r, ok := right.(uint64); ok {
			return l == r
		}
	case float64:
		if r, ok := right.(float64); ok {
			if !math.IsNaN(l) && !math.IsInf(l, 0) && !math.IsNaN(r) && !math.IsInf(r, 0) {
				return math.Float64bits(l) == math.Float64bits(r)
			}
		}
	case Condition:
		if r, ok := right.(Condition); ok {
			return conditionsJSONEqual(l, r)
		}
	case *Condition:
		if r, ok := right.(*Condition); ok {
			if (l == nil) != (r == nil) {
				return false
			}
			return l == nil || conditionsJSONEqual(*l, *r)
		}
	case []string:
		if r, ok := right.([]string); ok {
			return jsonStringSliceEqual(l, r)
		}
	case []any:
		if r, ok := right.([]any); ok {
			if (l == nil) != (r == nil) || len(l) != len(r) {
				return false
			}
			for i := range l {
				if !jsonAnyEqual(l[i], r[i]) {
					return false
				}
			}
			return true
		}
	case map[string]any:
		if r, ok := right.(map[string]any); ok {
			if (l == nil) != (r == nil) || len(l) != len(r) {
				return false
			}
			for k, lv := range l {
				rv, exists := r[k]
				if !exists || !jsonAnyEqual(lv, rv) {
					return false
				}
			}
			return true
		}
	case map[string]string:
		if r, ok := right.(map[string]string); ok {
			if (l == nil) != (r == nil) || len(l) != len(r) {
				return false
			}
			for k, lv := range l {
				rv, exists := r[k]
				if !exists || lv != rv {
					return false
				}
			}
			return true
		}
	}
	leftJSON, leftErr := json.Marshal(left)
	rightJSON, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && string(leftJSON) == string(rightJSON)
}

func sortResult(result *Result) {
	sort.Slice(result.Nodes, func(i, j int) bool { return result.Nodes[i].ID < result.Nodes[j].ID })
	sort.Slice(result.Sites, func(i, j int) bool { return result.Sites[i].ID < result.Sites[j].ID })
	sort.Slice(result.Edges, func(i, j int) bool { return result.Edges[i].ID < result.Edges[j].ID })
	sort.Slice(result.Diagnostics, func(i, j int) bool {
		return result.Diagnostics[i].ID < result.Diagnostics[j].ID
	})
	sort.Slice(result.Files, func(i, j int) bool { return result.Files[i].Path < result.Files[j].Path })
	for i := range result.Sites {
		sort.Strings(result.Sites[i].TargetIDs)
		result.Sites[i].Condition = canonicalCondition(result.Sites[i].Condition)
	}
	for i := range result.Edges {
		result.Edges[i].Condition = canonicalCondition(result.Edges[i].Condition)
	}
}

func cleanSlash(path string) string {
	path = strings.ReplaceAll(path, "\\", "/")
	path = strings.TrimPrefix(path, "./")
	if path == "" {
		return "."
	}
	return path
}
