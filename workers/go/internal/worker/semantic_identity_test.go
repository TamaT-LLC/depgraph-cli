package worker

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestStableIDFromValueMatchesProtocolKnownHash(t *testing.T) {
	got := stableIDFromValue("file", map[string]any{"path": "src/lib.rs"})
	const want = "file:sha256:54047b442992a19c4f9c11c7c70f2fe9a8344276b07cdbe6b65c218cffa37ecd"
	if got != want {
		t.Fatalf("stable ID = %q, want %q", got, want)
	}
}

func TestCanonicalJSONSortsNestedKeysWithoutEscapingHTML(t *testing.T) {
	value := map[string]any{
		"z": []any{map[string]any{"b": 2, "a": "<&>"}, 3},
		"a": true,
	}
	got, err := canonicalJSON(value)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"a":true,"z":[{"a":"<&>","b":2},3]}`
	if string(got) != want {
		t.Fatalf("canonical JSON = %s, want %s", got, want)
	}
	if bytes.HasSuffix(got, []byte{'\n'}) {
		t.Fatalf("canonical JSON retains encoder newline: %q", got)
	}
}

func TestStableIDFromValuePreservesArrayOrder(t *testing.T) {
	forward := stableIDFromValue("instance", map[string]any{
		"type_arguments": []any{"example.com/p.A", "example.com/p.B"},
	})
	reversed := stableIDFromValue("instance", map[string]any{
		"type_arguments": []any{"example.com/p.B", "example.com/p.A"},
	})
	if forward == reversed {
		t.Fatalf("array order was erased: both IDs are %q", forward)
	}
}

func TestCanonicalJSONResortsCustomMarshalJSONObjects(t *testing.T) {
	got, err := canonicalJSON(map[string]any{"condition": AlwaysCondition()})
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"condition":{"conditions":[],"op":"all"}}`
	if string(got) != want {
		t.Fatalf("canonical JSON = %s, want %s", got, want)
	}
}

// referenceStableID hashes the encoding/json form that published IDs use.
func referenceStableID(kind, workspace string, parts ...string) string {
	partsJSON := "null"
	if parts != nil {
		encoded := make([]string, len(parts))
		for index, part := range parts {
			encoded[index] = referenceStringJSON(part)
		}
		partsJSON = "[" + strings.Join(encoded, ",") + "]"
	}
	sum := sha256.Sum256([]byte(`{"kind":` + referenceStringJSON(kind) + `,"parts":` + partsJSON + `,"workspace":` + referenceStringJSON(workspace) + `}`))
	return kind + ":sha256:" + hex.EncodeToString(sum[:])
}

// referenceStringJSON encodes a string as encoding/json did until Go 1.26,
// which wrote an invalid UTF-8 byte as the escape `\ufffd`. Go 1.27 writes the
// replacement rune itself, so only the valid runes go through that encoder.
func referenceStringJSON(value string) string {
	var encoded strings.Builder
	encoded.WriteByte('"')
	for index := 0; index < len(value); {
		r, size := utf8.DecodeRuneInString(value[index:])
		if r == utf8.RuneError && size == 1 {
			encoded.WriteString(`\ufffd`)
		} else {
			quoted, err := json.Marshal(value[index : index+size])
			if err != nil {
				panic(err)
			}
			encoded.Write(quoted[1 : len(quoted)-1])
		}
		index += size
	}
	encoded.WriteByte('"')
	return encoded.String()
}

func referenceConditionMarshalJSON(c Condition) ([]byte, error) {
	if c.Op == "all" || c.Op == "any" {
		conditions := c.Conditions
		if conditions == nil {
			conditions = []Condition{}
		}
		return json.Marshal(struct {
			Op         string      `json:"op"`
			Conditions []Condition `json:"conditions"`
		}{Op: c.Op, Conditions: conditions})
	}
	type conditionAlias Condition
	return json.Marshal(conditionAlias(c))
}

func TestCanonicalJSONByteEquivalenceWithReference(t *testing.T) {
	allASCII := make([]byte, 128)
	for i := range allASCII {
		allASCII[i] = byte(i)
	}
	trickyStrings := []string{
		"",
		"plain/path.go",
		"<script>&\"\\'\b\f\n\r\t",
		string(allASCII),
		"line\u2028sep\u2029para",
		"invalid-\xff-\xfe-utf8",
		"日本語/🚀/a&b<c>d",
	}
	condNot := Condition{Op: "eq", Key: "go.os", Value: "linux<&>"}
	condCases := []Condition{
		AlwaysCondition(),
		{Op: "all", Conditions: nil},
		{Op: "any", Conditions: nil},
		{Op: "any", Conditions: []Condition{}},
		{Op: "eq", Key: "go.package_variant", Value: "internal_test"},
		{Op: "defined", Key: "go.build_tag:cgo"},
		{Op: "not", Condition: &condNot},
		{Op: "in", Key: "go.arch", Values: []string{"amd64", "arm64"}},
		{Op: "all", Conditions: []Condition{
			{Op: "eq", Key: "a", Value: "<&>"},
			{Op: "not", Condition: &Condition{Op: "defined", Key: "b\u2028c"}},
		}},
		{Op: "custom", Conditions: []Condition{condNot}, Condition: &condNot, Key: "k", Value: "v", Values: []string{"x"}},
	}

	var nilStrSlice []string
	var nilAnySlice []any
	var nilCondSlice []Condition
	var nilAnyMap map[string]any
	var nilStrMap map[string]string
	var nilCondPtr *Condition

	cases := []any{
		nil, true, false, 0, -42, int64(1 << 40), uint64(1 << 41),
		nilStrSlice, []string{}, trickyStrings,
		nilAnySlice, []any{},
		nilCondSlice, []Condition{}, condCases,
		nilAnyMap, map[string]any{},
		nilStrMap, map[string]string{},
		nilCondPtr, &condNot,
		map[string]any{
			"z":         trickyStrings,
			"a":         condCases,
			"nil_slice": nilStrSlice,
			"empty_arr": []string{},
			"nil_map":   nilAnyMap,
			"empty_map": map[string]any{},
			"str_map":   map[string]string{"b": "<&>", "a": "x\u2028y"},
			"nested":    map[string]any{"end_column": 9, "end_line": 8, "start_column": 2, "start_line": 1},
			"many_keys": map[string]any{"k17": 17, "k01": 1, "k16": 16, "k02": 2, "k15": 15, "k03": 3, "k14": 14, "k04": 4, "k13": 13, "k05": 5, "k12": 12, "k06": 6, "k11": 11, "k07": 7, "k10": 10, "k08": 8, "k09": 9, "k18": 18},
		},
	}
	for _, s := range trickyStrings {
		cases = append(cases, s, map[string]any{s: s})
	}
	for _, c := range condCases {
		cases = append(cases, c, map[string]any{"condition": c, "z": "1", "a": "2"})
		gotMarshal, err := c.MarshalJSON()
		if err != nil {
			t.Fatalf("Condition.MarshalJSON(%+v): %v", c, err)
		}
		wantMarshal, err := referenceConditionMarshalJSON(c)
		if err != nil {
			t.Fatalf("referenceConditionMarshalJSON(%+v): %v", c, err)
		}
		if !bytes.Equal(gotMarshal, wantMarshal) {
			t.Fatalf("Condition.MarshalJSON mismatch:\ngot:  %s\nwant: %s", gotMarshal, wantMarshal)
		}
	}

	for i, tc := range cases {
		got, err := canonicalJSON(tc)
		if err != nil {
			t.Fatalf("case %d canonicalJSON error: %v", i, err)
		}
		want, err := canonicalJSONFallback(tc)
		if err != nil {
			t.Fatalf("case %d canonicalJSONFallback error: %v", i, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("case %d canonicalJSON mismatch:\ngot:  %s\nwant: %s", i, got, want)
		}
	}
}

func TestStableIDByteEquivalenceWithReference(t *testing.T) {
	tricky := []struct {
		kind      string
		workspace string
		parts     []string
	}{
		{"node", "ws", nil},
		{"node", "ws", []string{}},
		{"site", "ws<&>", []string{"a<b", "c>d", "e&f", "g\u2028h\u2029i", "bad\xff"}},
		{"edge", "go-profile-v2", []string{"profile", "id", "src", "dst", "calls", ""}},
	}
	for _, tc := range tricky {
		got := stableID(tc.kind, tc.workspace, tc.parts...)
		want := referenceStableID(tc.kind, tc.workspace, tc.parts...)
		if got != want {
			t.Fatalf("stableID(%q, %q, %#v) = %q, want %q", tc.kind, tc.workspace, tc.parts, got, want)
		}
	}
	// Also test zero-arg variadic call (parts == nil).
	if got, want := stableID("node", "ws"), referenceStableID("node", "ws"); got != want {
		t.Fatalf("stableID zero parts = %q, want %q", got, want)
	}
}

func TestSemanticTypedStableIDsMatchStableIDFromValue(t *testing.T) {
	ev := Evidence{Path: "pkg/<a&b>/file.go", StartLine: 12, StartColumn: 3, EndLine: 14, EndColumn: 25}
	cond := canonicalCondition(Condition{
		Op: "all",
		Conditions: []Condition{
			{Op: "eq", Key: "go.package_variant", Value: "internal_test"},
			{Op: "defined", Key: "go.build_tag:linux<&>"},
		},
	})
	gotSite := stableSemanticSiteID(cond, "call", ev.Path, "profile:<1&2>", "symbol:src", ev)
	wantSite := stableIDFromValue("site", map[string]any{
		"condition": cond, "kind": "call", "path": ev.Path,
		"profile_id": "profile:<1&2>", "source": "symbol:src",
		"span": goSemanticSpan(ev),
	})
	if gotSite != wantSite {
		t.Fatalf("stableSemanticSiteID = %q, want %q", gotSite, wantSite)
	}

	gotSiteEdge := stableSemanticSiteEdgeID("calls", gotSite, "symbol:<tgt&1>")
	wantSiteEdge := stableIDFromValue("edge", map[string]any{
		"kind": "calls", "site_id": gotSite, "target": "symbol:<tgt&1>",
	})
	if gotSiteEdge != wantSiteEdge {
		t.Fatalf("stableSemanticSiteEdgeID = %q, want %q", gotSiteEdge, wantSiteEdge)
	}

	gotRelEdge := stableSemanticRelationEdgeID(cond, "implements", ev.Path, "profile:<1&2>", "type:src", ev, "type:dst")
	wantRelEdge := stableIDFromValue("edge", map[string]any{
		"condition": cond, "kind": "implements", "profile_id": "profile:<1&2>",
		"source": "type:src", "target": "type:dst", "path": ev.Path,
		"span": goSemanticSpan(ev),
	})
	if gotRelEdge != wantRelEdge {
		t.Fatalf("stableSemanticRelationEdgeID = %q, want %q", gotRelEdge, wantRelEdge)
	}
}

func TestStructuralJSONEqualityMatchesMarshal(t *testing.T) {
	n1 := Node{ID: "n", Kind: "type", Locator: "l", DisplayName: "d", Properties: nil}
	n2 := Node{ID: "n", Kind: "type", Locator: "l", DisplayName: "d", Properties: map[string]any{}}
	if !nodesJSONEqual(n1, n2) {
		t.Fatal("nil and empty Properties should be JSON-equal for omitempty")
	}
	s1 := Site{ID: "s", TargetIDs: nil, Condition: AlwaysCondition(), Evidence: []Evidence{}}
	s2 := Site{ID: "s", TargetIDs: []string{}, Condition: Condition{Op: "all"}, Evidence: []Evidence{}}
	if sitesJSONEqual(s1, s2) {
		t.Fatal("nil and empty TargetIDs must differ because TargetIDs is not omitempty")
	}
	s1.TargetIDs = []string{}
	if !sitesJSONEqual(s1, s2) {
		t.Fatal("empty TargetIDs with nil vs empty AlwaysCondition should be JSON-equal")
	}
	negZero := math.Copysign(0, -1)
	if jsonAnyEqual(negZero, 0.0) {
		t.Fatal("-0.0 and +0.0 marshal differently in Go JSON and must not compare equal")
	}
	if !jsonAnyEqual(int(5), int64(5)) {
		t.Fatal("int(5) and int64(5) marshal identically and must compare equal")
	}
}

func FuzzCanonicalJSONByteEquivalence(f *testing.F) {
	f.Add("path/a.go", "key<&>", "val\u2028\x00\xff", 42)
	f.Add("node", "ws", "\ufdd0\ufffd", 0)
	f.Fuzz(func(t *testing.T, s1, s2, s3 string, n int) {
		cond := Condition{
			Op: "all",
			Conditions: []Condition{
				{Op: "eq", Key: s1, Value: s2},
				{Op: "defined", Key: s3},
			},
		}
		val := map[string]any{
			"condition": cond,
			"s1":        s1,
			s2:          []string{s1, s3},
			"n":         n,
		}
		got, err := canonicalJSON(val)
		if err != nil {
			t.Fatalf("canonicalJSON error: %v", err)
		}
		want, err := canonicalJSONFallback(val)
		if err != nil {
			t.Fatalf("canonicalJSONFallback error: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("canonicalJSON mismatch for (%q, %q, %q, %d):\ngot:  %s\nwant: %s", s1, s2, s3, n, got, want)
		}
		if gotID, wantID := stableID(s1, s2, s3), referenceStableID(s1, s2, s3); gotID != wantID {
			t.Fatalf("stableID mismatch: got %q want %q", gotID, wantID)
		}
	})
}
