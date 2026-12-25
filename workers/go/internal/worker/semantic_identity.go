package worker

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strconv"
	"sync"
	"unicode/utf8"
)

const jsonHexDigits = "0123456789abcdef"

var canonicalJSONBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 0, 512)
		return &buf
	},
}

func acquireCanonicalBuf() *[]byte {
	ptr := canonicalJSONBufPool.Get().(*[]byte)
	*ptr = (*ptr)[:0]
	return ptr
}

func releaseCanonicalBuf(ptr *[]byte) {
	if cap(*ptr) <= 64*1024 {
		*ptr = (*ptr)[:0]
		canonicalJSONBufPool.Put(ptr)
	}
}

func formatSHA256ID(namespace string, digest [sha256.Size]byte) string {
	var encoded [64]byte
	hex.Encode(encoded[:], digest[:])
	return namespace + ":sha256:" + string(encoded[:])
}

// canonicalJSON serializes a value using the canonical JSON rules shared with
// depgraph-protocol: object keys are sorted recursively, array order is
// preserved, insignificant whitespace is omitted, and HTML characters remain
// unescaped. json.Encoder appends one newline, which is not part of the
// canonical representation.
func canonicalJSON(value any) ([]byte, error) {
	bufPtr := acquireCanonicalBuf()
	buf, err := appendCanonicalJSON(*bufPtr, value)
	if err != nil {
		*bufPtr = buf
		releaseCanonicalBuf(bufPtr)
		return nil, err
	}
	out := make([]byte, len(buf))
	copy(out, buf)
	*bufPtr = buf
	releaseCanonicalBuf(bufPtr)
	return out, nil
}

// canonicalJSONFallback normalizes arbitrary types (structs, floats, custom
// json.Marshaler implementations) through encoding/json so object keys are
// recursively sorted and HTML characters remain unescaped.
func canonicalJSONFallback(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var normalized any
	if err := decoder.Decode(&normalized); err != nil {
		return nil, err
	}
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(normalized); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(encoded.Bytes(), []byte{'\n'}), nil
}

// stableIDFromValue produces the protocol ID
// <namespace>:sha256:<lowercase hex> from a canonicalizable JSON value.
func stableIDFromValue(namespace string, value any) string {
	bufPtr := acquireCanonicalBuf()
	buf, err := appendCanonicalJSON(*bufPtr, value)
	if err != nil {
		*bufPtr = buf
		releaseCanonicalBuf(bufPtr)
		panic(err)
	}
	digest := sha256.Sum256(buf)
	*bufPtr = buf
	releaseCanonicalBuf(bufPtr)
	return formatSHA256ID(namespace, digest)
}

// stableSemanticSiteID produces the exact same canonical ID as
// stableIDFromValue("site", map[string]any{
//
//	"condition": condition, "kind": kind, "path": primary.Path,
//	"profile_id": profileID, "source": sourceID, "span": goSemanticSpan(primary),
//
// }) without intermediate map allocations.
func stableSemanticSiteID(condition Condition, kind, path, profileID, sourceID string, primary Evidence) string {
	bufPtr := acquireCanonicalBuf()
	buf := *bufPtr
	buf = append(buf, `{"condition":`...)
	buf = appendCanonicalCondition(buf, condition)
	buf = append(buf, `,"kind":`...)
	buf = appendJSONString(buf, kind, false, true)
	buf = append(buf, `,"path":`...)
	buf = appendJSONString(buf, path, false, true)
	buf = append(buf, `,"profile_id":`...)
	buf = appendJSONString(buf, profileID, false, true)
	buf = append(buf, `,"source":`...)
	buf = appendJSONString(buf, sourceID, false, true)
	buf = append(buf, `,"span":{"end_column":`...)
	buf = strconv.AppendInt(buf, int64(primary.EndColumn), 10)
	buf = append(buf, `,"end_line":`...)
	buf = strconv.AppendInt(buf, int64(primary.EndLine), 10)
	buf = append(buf, `,"start_column":`...)
	buf = strconv.AppendInt(buf, int64(primary.StartColumn), 10)
	buf = append(buf, `,"start_line":`...)
	buf = strconv.AppendInt(buf, int64(primary.StartLine), 10)
	buf = append(buf, "}}"...)
	digest := sha256.Sum256(buf)
	*bufPtr = buf
	releaseCanonicalBuf(bufPtr)
	return formatSHA256ID("site", digest)
}

// stableSemanticSiteEdgeID produces the exact same canonical ID as
// stableIDFromValue("edge", map[string]any{"kind": kind, "site_id": siteID, "target": targetID}).
func stableSemanticSiteEdgeID(kind, siteID, targetID string) string {
	bufPtr := acquireCanonicalBuf()
	buf := *bufPtr
	buf = append(buf, `{"kind":`...)
	buf = appendJSONString(buf, kind, false, true)
	buf = append(buf, `,"site_id":`...)
	buf = appendJSONString(buf, siteID, false, true)
	buf = append(buf, `,"target":`...)
	buf = appendJSONString(buf, targetID, false, true)
	buf = append(buf, '}')
	digest := sha256.Sum256(buf)
	*bufPtr = buf
	releaseCanonicalBuf(bufPtr)
	return formatSHA256ID("edge", digest)
}

// stableSemanticRelationEdgeID produces the exact same canonical ID as
// stableIDFromValue("edge", map[string]any{
//
//	"condition": condition, "kind": kind, "profile_id": profileID,
//	"source": sourceID, "target": targetID, "path": primary.Path,
//	"span": goSemanticSpan(primary),
//
// }) without intermediate map allocations.
func stableSemanticRelationEdgeID(condition Condition, kind, path, profileID, sourceID string, primary Evidence, targetID string) string {
	bufPtr := acquireCanonicalBuf()
	buf := *bufPtr
	buf = append(buf, `{"condition":`...)
	buf = appendCanonicalCondition(buf, condition)
	buf = append(buf, `,"kind":`...)
	buf = appendJSONString(buf, kind, false, true)
	buf = append(buf, `,"path":`...)
	buf = appendJSONString(buf, path, false, true)
	buf = append(buf, `,"profile_id":`...)
	buf = appendJSONString(buf, profileID, false, true)
	buf = append(buf, `,"source":`...)
	buf = appendJSONString(buf, sourceID, false, true)
	buf = append(buf, `,"span":{"end_column":`...)
	buf = strconv.AppendInt(buf, int64(primary.EndColumn), 10)
	buf = append(buf, `,"end_line":`...)
	buf = strconv.AppendInt(buf, int64(primary.EndLine), 10)
	buf = append(buf, `,"start_column":`...)
	buf = strconv.AppendInt(buf, int64(primary.StartColumn), 10)
	buf = append(buf, `,"start_line":`...)
	buf = strconv.AppendInt(buf, int64(primary.StartLine), 10)
	buf = append(buf, `},"target":`...)
	buf = appendJSONString(buf, targetID, false, true)
	buf = append(buf, '}')
	digest := sha256.Sum256(buf)
	*bufPtr = buf
	releaseCanonicalBuf(bufPtr)
	return formatSHA256ID("edge", digest)
}

func appendCanonicalJSON(dst []byte, value any) ([]byte, error) {
	switch v := value.(type) {
	case nil:
		return append(dst, "null"...), nil
	case bool:
		if v {
			return append(dst, "true"...), nil
		}
		return append(dst, "false"...), nil
	case string:
		return appendJSONString(dst, v, false, true), nil
	case int:
		return strconv.AppendInt(dst, int64(v), 10), nil
	case int8:
		return strconv.AppendInt(dst, int64(v), 10), nil
	case int16:
		return strconv.AppendInt(dst, int64(v), 10), nil
	case int32:
		return strconv.AppendInt(dst, int64(v), 10), nil
	case int64:
		return strconv.AppendInt(dst, v, 10), nil
	case uint:
		return strconv.AppendUint(dst, uint64(v), 10), nil
	case uint8:
		return strconv.AppendUint(dst, uint64(v), 10), nil
	case uint16:
		return strconv.AppendUint(dst, uint64(v), 10), nil
	case uint32:
		return strconv.AppendUint(dst, uint64(v), 10), nil
	case uint64:
		return strconv.AppendUint(dst, v, 10), nil
	case uintptr:
		return strconv.AppendUint(dst, uint64(v), 10), nil
	case Condition:
		return appendCanonicalCondition(dst, v), nil
	case *Condition:
		if v == nil {
			return append(dst, "null"...), nil
		}
		return appendCanonicalCondition(dst, *v), nil
	case []string:
		if v == nil {
			return append(dst, "null"...), nil
		}
		dst = append(dst, '[')
		for i, item := range v {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst = appendJSONString(dst, item, false, true)
		}
		return append(dst, ']'), nil
	case []Condition:
		if v == nil {
			return append(dst, "null"...), nil
		}
		dst = append(dst, '[')
		for i, item := range v {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst = appendCanonicalCondition(dst, item)
		}
		return append(dst, ']'), nil
	case []any:
		if v == nil {
			return append(dst, "null"...), nil
		}
		dst = append(dst, '[')
		var err error
		for i, item := range v {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst, err = appendCanonicalJSON(dst, item)
			if err != nil {
				return dst, err
			}
		}
		return append(dst, ']'), nil
	case map[string]any:
		if v == nil {
			return append(dst, "null"...), nil
		}
		n := len(v)
		if n == 0 {
			return append(dst, "{}"...), nil
		}
		var stackKeys [16]string
		var keys []string
		if n <= len(stackKeys) {
			keys = stackKeys[:0]
		} else {
			keys = make([]string, 0, n)
		}
		for k := range v {
			keys = append(keys, k)
		}
		sortSmallStrings(keys)
		dst = append(dst, '{')
		var err error
		for i, k := range keys {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst = appendJSONString(dst, k, false, true)
			dst = append(dst, ':')
			dst, err = appendCanonicalJSON(dst, v[k])
			if err != nil {
				return dst, err
			}
		}
		return append(dst, '}'), nil
	case map[string]string:
		if v == nil {
			return append(dst, "null"...), nil
		}
		n := len(v)
		if n == 0 {
			return append(dst, "{}"...), nil
		}
		var stackKeys [16]string
		var keys []string
		if n <= len(stackKeys) {
			keys = stackKeys[:0]
		} else {
			keys = make([]string, 0, n)
		}
		for k := range v {
			keys = append(keys, k)
		}
		sortSmallStrings(keys)
		dst = append(dst, '{')
		for i, k := range keys {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst = appendJSONString(dst, k, false, true)
			dst = append(dst, ':')
			dst = appendJSONString(dst, v[k], false, true)
		}
		return append(dst, '}'), nil
	default:
		fallback, err := canonicalJSONFallback(value)
		if err != nil {
			return dst, err
		}
		return append(dst, fallback...), nil
	}
}

func sortSmallStrings(keys []string) {
	if len(keys) <= 16 {
		for i := 1; i < len(keys); i++ {
			key := keys[i]
			j := i - 1
			for j >= 0 && keys[j] > key {
				keys[j+1] = keys[j]
				j--
			}
			keys[j+1] = key
		}
		return
	}
	sort.Strings(keys)
}

// appendCanonicalCondition encodes Condition identically to Condition.MarshalJSON
// re-encoded with sorted object keys and escapeHTML=false.
func appendCanonicalCondition(dst []byte, c Condition) []byte {
	if c.Op == "all" || c.Op == "any" {
		dst = append(dst, `{"conditions":[`...)
		for i, child := range c.Conditions {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst = appendCanonicalCondition(dst, child)
		}
		dst = append(dst, `],"op":`...)
		dst = appendJSONString(dst, c.Op, false, true)
		return append(dst, '}')
	}
	// Alphabetical field order for conditionAlias:
	// condition, conditions, key, op, value, values.
	dst = append(dst, '{')
	wrote := false
	if c.Condition != nil {
		dst = append(dst, `"condition":`...)
		dst = appendCanonicalCondition(dst, *c.Condition)
		wrote = true
	}
	if len(c.Conditions) > 0 {
		if wrote {
			dst = append(dst, ',')
		}
		dst = append(dst, `"conditions":[`...)
		for i, child := range c.Conditions {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst = appendCanonicalCondition(dst, child)
		}
		dst = append(dst, ']')
		wrote = true
	}
	if c.Key != "" {
		if wrote {
			dst = append(dst, ',')
		}
		dst = append(dst, `"key":`...)
		dst = appendJSONString(dst, c.Key, false, true)
		wrote = true
	}
	if wrote {
		dst = append(dst, ',')
	}
	dst = append(dst, `"op":`...)
	dst = appendJSONString(dst, c.Op, false, true)
	if c.Value != "" {
		dst = append(dst, `,"value":`...)
		dst = appendJSONString(dst, c.Value, false, true)
	}
	if len(c.Values) > 0 {
		dst = append(dst, `,"values":[`...)
		for i, val := range c.Values {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst = appendJSONString(dst, val, false, true)
		}
		dst = append(dst, ']')
	}
	return append(dst, '}')
}

// appendConditionMarshalJSON encodes Condition as Go 1.26's json.Marshal(c) did
// (struct field order, escapeHTML=true) for deterministic sorting in canonicalCondition.
func appendConditionMarshalJSON(dst []byte, c Condition) []byte {
	if c.Op == "all" || c.Op == "any" {
		dst = append(dst, `{"op":`...)
		dst = appendJSONString(dst, c.Op, true, false)
		dst = append(dst, `,"conditions":[`...)
		for i, child := range c.Conditions {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst = appendConditionMarshalJSON(dst, child)
		}
		return append(dst, "]}"...)
	}
	// Struct field order in Condition: op, conditions, condition, key, value, values.
	dst = append(dst, `{"op":`...)
	dst = appendJSONString(dst, c.Op, true, false)
	if len(c.Conditions) > 0 {
		dst = append(dst, `,"conditions":[`...)
		for i, child := range c.Conditions {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst = appendConditionMarshalJSON(dst, child)
		}
		dst = append(dst, ']')
	}
	if c.Condition != nil {
		dst = append(dst, `,"condition":`...)
		dst = appendConditionMarshalJSON(dst, *c.Condition)
	}
	if c.Key != "" {
		dst = append(dst, `,"key":`...)
		dst = appendJSONString(dst, c.Key, true, false)
	}
	if c.Value != "" {
		dst = append(dst, `,"value":`...)
		dst = appendJSONString(dst, c.Value, true, false)
	}
	if len(c.Values) > 0 {
		dst = append(dst, `,"values":[`...)
		for i, val := range c.Values {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst = appendJSONString(dst, val, true, false)
		}
		dst = append(dst, ']')
	}
	return append(dst, '}')
}

func canonicalConditionKey(c Condition) string {
	bufPtr := acquireCanonicalBuf()
	buf := appendCanonicalCondition(*bufPtr, c)
	key := string(buf)
	*bufPtr = buf
	releaseCanonicalBuf(bufPtr)
	return key
}

// appendJSONString appends a JSON-encoded string byte-for-byte as encoding/json
// did in Go 1.26. Published IDs hash these bytes, so they stay fixed although
// Go 1.27's json.Marshal writes invalid UTF-8 as the raw U+FFFD. When
// rawReplacement is true, invalid UTF-8 bytes emit the literal UTF-8
// replacement rune U+FFFD (matching a json.Marshal -> json.Decoder ->
// json.Encoder round-trip); when false, they emit `\ufffd` (matching a
// single-pass json.Marshal of Go 1.26).
func appendJSONString(dst []byte, src string, escapeHTML, rawReplacement bool) []byte {
	dst = append(dst, '"')
	start := 0
	for i := 0; i < len(src); {
		if b := src[i]; b < utf8.RuneSelf {
			if b >= 0x20 && b != '"' && b != '\\' && (!escapeHTML || (b != '<' && b != '>' && b != '&')) {
				i++
				continue
			}
			dst = append(dst, src[start:i]...)
			switch b {
			case '\\', '"':
				dst = append(dst, '\\', b)
			case '\b':
				dst = append(dst, '\\', 'b')
			case '\f':
				dst = append(dst, '\\', 'f')
			case '\n':
				dst = append(dst, '\\', 'n')
			case '\r':
				dst = append(dst, '\\', 'r')
			case '\t':
				dst = append(dst, '\\', 't')
			default:
				dst = append(dst, '\\', 'u', '0', '0', jsonHexDigits[b>>4], jsonHexDigits[b&0xF])
			}
			i++
			start = i
			continue
		}
		c, size := utf8.DecodeRuneInString(src[i:])
		if c == utf8.RuneError && size == 1 {
			dst = append(dst, src[start:i]...)
			if rawReplacement {
				dst = append(dst, "\ufffd"...)
			} else {
				dst = append(dst, `\ufffd`...)
			}
			i += size
			start = i
			continue
		}
		if c == '\u2028' || c == '\u2029' {
			dst = append(dst, src[start:i]...)
			dst = append(dst, '\\', 'u', '2', '0', '2', jsonHexDigits[c&0xF])
			i += size
			start = i
			continue
		}
		i += size
	}
	dst = append(dst, src[start:]...)
	return append(dst, '"')
}
