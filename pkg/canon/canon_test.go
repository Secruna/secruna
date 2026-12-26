// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package canon

import (
	"bufio"
	"bytes"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

const vectorFile = "../../testdata/conformance/canon/vectors.jsonl"

// sourceFile holds the vectors extracted from the RFC text.
const sourceFile = "../../docs/examples/canon/vectors.jsonl"

// rfcVectors is the number of vectors in sourceFile, which form the first lines of
// vectorFile.
const rfcVectors = 29

type vector struct {
	ID                 string   `json:"id"`
	Kind               string   `json:"kind"`
	Input              string   `json:"input"`
	ExpectedHex        string   `json:"expected_hex"`
	ExpectedValueOrder []string `json:"expected_value_order"`
	IEEE754Hex         string   `json:"ieee754_hex"`
	Expected           string   `json:"expected"`
	ExpectedError      bool     `json:"expected_error"`
}

func loadVectors(tb testing.TB) []vector {
	tb.Helper()
	f, err := os.Open(vectorFile)
	if err != nil {
		tb.Fatalf("open vectors: %v", err)
	}
	defer func() { _ = f.Close() }()
	var out []vector
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		var v vector
		if err := json.Unmarshal(sc.Bytes(), &v); err != nil {
			tb.Fatalf("vector line %d: %v", len(out)+1, err)
		}
		out = append(out, v)
	}
	if err := sc.Err(); err != nil {
		tb.Fatalf("read vectors: %v", err)
	}
	return out
}

func vectorByID(tb testing.TB, id string) vector {
	tb.Helper()
	for _, v := range loadVectors(tb) {
		if v.ID == id {
			return v
		}
	}
	tb.Fatalf("vector %q not found", id)
	return vector{}
}

// TestVectors checks every conformance vector: transform vectors byte for byte, number
// vectors by the serialisation of the IEEE 754 value, error vectors by an error.
func TestVectors(t *testing.T) {
	t.Parallel()
	vs := loadVectors(t)
	const totalVectors = 42 // 29 RFC + 5 fingerprint + 8 launch_id vectors.
	if len(vs) != totalVectors {
		t.Fatalf("got %d vectors, want exactly %d", len(vs), totalVectors)
	}
	rfc := 0
	for _, v := range vs[:rfcVectors] {
		if strings.HasPrefix(v.ID, "rfc8785-") {
			rfc++
		}
	}
	if rfc != rfcVectors {
		t.Fatalf("first %d vectors contain %d RFC vectors", rfcVectors, rfc)
	}
	passed := 0
	for _, v := range vs {
		ok := t.Run(v.ID, func(t *testing.T) {
			switch v.Kind {
			case "transform":
				checkTransformVector(t, v)
			case "number":
				checkNumberVector(t, v)
			default:
				t.Fatalf("unknown vector kind %q", v.Kind)
			}
		})
		if ok {
			passed++
		}
	}
	t.Logf("vectors: %d of %d passed (%d from RFC 8785, %d appended)", passed, len(vs), rfcVectors, len(vs)-rfcVectors)
}

// TestVectorSource checks the copied RFC lines including whitespace and line endings.
func TestVectorSource(t *testing.T) {
	t.Parallel()
	source, err := os.ReadFile(sourceFile)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(source, []byte{'\n'}) != rfcVectors || !bytes.HasSuffix(source, []byte{'\n'}) {
		t.Fatalf("design source must contain exactly %d newline-terminated lines", rfcVectors)
	}
	copied, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(copied, source) {
		t.Fatal("first 29 conformance lines differ from the design source")
	}
	t.Log("first 29 conformance lines are byte-identical to the design source")
}

func checkTransformVector(t *testing.T, v vector) {
	t.Helper()
	want, err := hex.DecodeString(v.ExpectedHex)
	if err != nil {
		t.Fatalf("expected_hex: %v", err)
	}
	got, err := Transform([]byte(v.Input))
	if err != nil {
		t.Fatalf("Transform: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Transform =\n%s\nwant\n%s", got, want)
	}
	if v.ExpectedValueOrder != nil {
		if order := memberValues(t, got); !reflect.DeepEqual(order, v.ExpectedValueOrder) {
			t.Fatalf("value order = %q, want %q", order, v.ExpectedValueOrder)
		}
	}
}

// memberValues returns the string values of a flat object in document order.
func memberValues(t *testing.T, obj []byte) []string {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(obj))
	var vals []string
	for i := 0; ; i++ {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return vals
		}
		if err != nil {
			t.Fatalf("token: %v", err)
		}
		// Token 0 is '{'; then name, value, name, value, ...; the last is '}'.
		if s, ok := tok.(string); ok && i%2 == 0 {
			vals = append(vals, s)
		}
	}
}

func checkNumberVector(t *testing.T, v vector) {
	t.Helper()
	bits, err := strconv.ParseUint(v.IEEE754Hex, 16, 64)
	if err != nil {
		t.Fatalf("ieee754_hex: %v", err)
	}
	f := math.Float64frombits(bits)
	got, err := formatNumber(f)
	if v.ExpectedError {
		if err == nil {
			t.Fatalf("formatNumber(%x) = %q, want an error", bits, got)
		}
		if out, err := Marshal(f); err == nil || out != nil {
			t.Fatalf("Marshal(%x) = %q, %v; want no bytes and an error", bits, out, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("formatNumber(%x): %v", bits, err)
	}
	if got != v.Expected {
		t.Fatalf("formatNumber(%x) = %q, want %q", bits, got, v.Expected)
	}
	// The serialisation parses back to a value whose serialisation is itself.
	out, err := Transform([]byte(v.Expected))
	if err != nil || string(out) != v.Expected {
		t.Fatalf("Transform(%q) = %q, %v", v.Expected, out, err)
	}
}

// TestScanEngineExamples reproduces the five canonical strings of the worked-example table
// of scan-engine §5.5 from the fingerprint fields.
func TestScanEngineExamples(t *testing.T) {
	t.Parallel()
	type fingerprintInput struct {
		V             int    `json:"v"`
		RuleID        string `json:"rule_id"`
		Path          string `json:"path"`
		Anchor        string `json:"anchor"`
		Discriminator string `json:"discriminator"`
	}
	cases := map[string]fingerprintInput{
		"scan-engine-5.5-01": {1, "SCN-501", ".mcp.json", "key:/mcpServers/linear/env/LINEAR_API_KEY", ""},
		"scan-engine-5.5-02": {1, "SCN-101", ".claude/settings.json", "key:/hooks/PreToolUse/*/hooks/*", "PreToolUse|sha256:2ab67899116a2aa9aa38b7e04cbfc4681c5dbdb87b518f8d1d2a64751ccc1f96"},
		"scan-engine-5.5-03": {1, "SCN-702", "~/.zshrc", "line:21a1d56cd5dee535cfe3e664d672f1814c276607afd0b1f007a2609bde1946c1", ""},
		"scan-engine-5.5-04": {1, "SCN-501", ".mcp.json", "key:/mcpServers/linear/args/*", "#1"},
		"scan-engine-5.5-05": {1, "SCN-704", ".", "unit:", ""},
	}
	for id, in := range cases {
		t.Run(id, func(t *testing.T) {
			t.Parallel()
			want, err := hex.DecodeString(vectorByID(t, id).ExpectedHex)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Marshal(in)
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("Marshal =\n%s\nwant\n%s", got, want)
			}
		})
	}
}

// numbersFile holds IEEE 754 values with their ECMAScript rendering, written by
// testdata/numbers.mjs.
const numbersFile = "testdata/numbers.tsv"

// TestNumberCorpus compares number rendering with that of an ECMAScript implementation.
func TestNumberCorpus(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(numbersFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	const totalNumbers = 2740
	if len(lines) != totalNumbers {
		t.Fatalf("got %d numbers, want exactly %d", len(lines), totalNumbers)
	}
	for i, line := range lines {
		bitsHex, want, ok := strings.Cut(line, "\t")
		if !ok {
			t.Fatalf("line %d: no tab", i+1)
		}
		bits, err := strconv.ParseUint(bitsHex, 16, 64)
		if err != nil {
			t.Fatalf("line %d: %v", i+1, err)
		}
		if got, err := formatNumber(math.Float64frombits(bits)); err != nil || got != want {
			t.Errorf("line %d: formatNumber(%s) = %q, %v; want %q", i+1, bitsHex, got, err, want)
		}
		if got, err := Transform([]byte(want)); err != nil || string(got) != want {
			t.Errorf("line %d: Transform(%q) = %q, %v", i+1, want, got, err)
		}
	}
}

// TestTransformRejects checks that malformed or non-canonicalisable input returns an error
// and no bytes.
func TestTransformRejects(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"duplicate member":            `{"a":1,"a":2}`,
		"duplicate member nested":     `{"x":[{"b":true,"b":true}]}`,
		"duplicate member by escape":  `{"a":1,"\u0061":2}`,
		"invalid UTF-8 in string":     "\"\xff\"",
		"invalid UTF-8 in name":       "{\"\xc3\":1}",
		"truncated UTF-8":             "\"\xe2\x82\"",
		"overlong UTF-8":              "\"\xc0\xaf\"",
		"UTF-8 encoded surrogate":     "\"\xed\xa0\x80\"",
		"lone high surrogate escape":  `"\ud83d"`,
		"lone low surrogate escape":   `"\ude00x"`,
		"high surrogate then non-low": `"\ud83dA"`,
		"bad escape":                  `"\x"`,
		"short unicode escape":        `"\u12"`,
		"raw control character":       "\"a\nb\"",
		"unterminated string":         `"abc`,
		"number overflow":             `1e400`,
		"NaN literal":                 `NaN`,
		"Infinity literal":            `[Infinity]`,
		"leading zero":                `01`,
		"leading plus":                `+1`,
		"bare fraction":               `.5`,
		"empty fraction":              `1.`,
		"empty exponent":              `1e`,
		"trailing comma array":        `[1,]`,
		"trailing comma object":       `{"a":1,}`,
		"missing colon":               `{"a" 1}`,
		"non-string name":             `{1:1}`,
		"unclosed object":             `{"a":1`,
		"trailing content":            `{} x`,
		"two values":                  `1 2`,
		"empty input":                 ``,
		"only white space":            " \n\t",
		"bad literal":                 `tru`,
		"too deep":                    strings.Repeat("[", maxDepth+1) + strings.Repeat("]", maxDepth+1),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out, err := Transform([]byte(in))
			if err == nil || out != nil {
				t.Fatalf("Transform(%q) = %q, %v; want no bytes and an error", in, out, err)
			}
		})
	}
}

// TestTransformAccepts covers inputs that are valid and their canonical bytes.
func TestTransformAccepts(t *testing.T) {
	t.Parallel()
	cases := map[string]struct{ in, want string }{
		"scalar true":             {` true `, `true`},
		"scalar string":           {`"a\/b"`, `"a/b"`},
		"empty containers":        {`{ "b" : [ ] , "a" : { } }`, `{"a":{},"b":[]}`},
		"nested sort":             {`{"z":{"y":1,"x":2},"a":[{"d":0,"c":-0}]}`, `{"a":[{"c":0,"d":0}],"z":{"x":2,"y":1}}`},
		"escapes":                 {"\"\\b\\f\\n\\r\\t\\u001f\\u007f\u2028\"", "\"\\b\\f\\n\\r\\t\\u001f\x7f\u2028\""},
		"surrogate pair":          {`"\ud83d\ude00"`, "\"\U0001F600\""},
		"numbers":                 {`[1E2,-0.0,1e-7,100e-2,123456789012345678901234]`, `[100,0,1e-7,1,1.2345678901234569e+23]`},
		"integer above 2^53":      {`9007199254740993`, `9007199254740992`},
		"utf16 order non-BMP":     {"{\"\U0001F600\":1,\"\ufb33\":2}", "{\"\U0001F600\":1,\"\ufb33\":2}"},
		"utf16 order shorter 1st": {`{"ab":1,"a":2}`, `{"a":2,"ab":1}`},
		"objects in objects":      {`{"b":{"d":[{"f":1,"e":"x"},2],"c":{}},"a":{"h":null,"g":{"j":3,"i":4}}}`, `{"a":{"g":{"i":4,"j":3},"h":null},"b":{"c":{},"d":[{"e":"x","f":1},2]}}`},
		"max depth":               {strings.Repeat("[", maxDepth) + strings.Repeat("]", maxDepth), strings.Repeat("[", maxDepth) + strings.Repeat("]", maxDepth)},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := Transform([]byte(c.in))
			if err != nil {
				t.Fatalf("Transform(%q): %v", c.in, err)
			}
			if string(got) != c.want {
				t.Fatalf("Transform(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

// TestMarshal checks Marshal on Go values, including the inputs it must refuse.
func TestMarshal(t *testing.T) {
	t.Parallel()
	type tagged struct {
		B    string `json:"b"`
		A    []any  `json:"a"`
		Omit string `json:"omit,omitempty"`
	}
	ok := map[string]struct {
		in   any
		want string
	}{
		"map":                    {map[string]any{"b": 1, "a": []any{"x", true, nil}}, `{"a":["x",true,null],"b":1}`},
		"struct":                 {tagged{B: "<&>", A: []any{1.5}}, `{"a":[1.5],"b":"<&>"}`},
		"line separator":         {"\u2028", "\"\u2028\""},
		"replacement character":  {"\ufffd", "\"\ufffd\""},
		"largest exact integer":  {int64(1 << 53), `9007199254740992`},
		"exact float above 2^53": {float64(1 << 60), `1152921504606847000`},
		"negative zero":          {math.Copysign(0, -1), `0`},
		"raw message":            {json.RawMessage(`{"b":1, "a":2}`), `{"a":2,"b":1}`},
	}
	for name, c := range ok {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := Marshal(c.in)
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			if string(got) != c.want {
				t.Fatalf("Marshal = %q, want %q", got, c.want)
			}
		})
	}
	bad := map[string]any{
		"NaN":                          math.NaN(),
		"infinity":                     math.Inf(1),
		"invalid UTF-8 string":         "a\xffb",
		"invalid UTF-8 map key":        map[string]int{"\xc3": 1},
		"invalid UTF-8 in struct":      tagged{B: "\xed\xa0\x80"},
		"integer beyond 2^53":          int64(1<<53 + 1),
		"unsigned integer beyond 2^53": uint64(math.MaxUint64),
		"function":                     func() {},
		"duplicate in raw message":     json.RawMessage(`{"a":1,"a":2}`),
	}
	for name, in := range bad {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out, err := Marshal(in)
			if err == nil || out != nil {
				t.Fatalf("Marshal = %q, %v; want no bytes and an error", out, err)
			}
		})
	}
}

type textValue struct{ text string }

func (v textValue) MarshalText() ([]byte, error) { return []byte(v.text), nil }

type textPointer struct{ text string }

func (v *textPointer) MarshalText() ([]byte, error) { return []byte(v.text), nil }

type textAndJSON struct{ textValue }

func (textAndJSON) MarshalJSON() ([]byte, error) { return []byte(`"json"`), nil }

// Two embedded marshalers at the same depth promote no method, so that encoding/json
// flattens their exported fields instead of calling MarshalText or MarshalJSON.
// The types are exported because reflection cannot call methods on unexported embedded ones.
type EmbeddedTextA struct{ A string }

func (EmbeddedTextA) MarshalText() ([]byte, error) { return []byte("ok"), nil }

type EmbeddedTextB struct{ B string }

func (EmbeddedTextB) MarshalText() ([]byte, error) { return []byte("ok"), nil }

type EmbeddedJSONA struct{ A string }

func (EmbeddedJSONA) MarshalJSON() ([]byte, error) { return []byte("1"), nil }

type EmbeddedJSONB struct{ B string }

func (EmbeddedJSONB) MarshalJSON() ([]byte, error) { return []byte("1"), nil }

type flattenedText struct {
	EmbeddedTextA
	*EmbeddedTextB
}

type flattenedJSON struct {
	EmbeddedJSONA
	EmbeddedJSONB
}

type EmbeddedText struct{ text string }

func (v EmbeddedText) MarshalText() ([]byte, error) { return []byte(v.text), nil }

// namedEmbedded has a tag name on one embedded marshaler, which is then not flattened.
type namedEmbedded struct {
	EmbeddedTextA
	EmbeddedText `json:"b"`
}

type hiddenString string

type HiddenStruct struct{ Text string }

// ignoredFields has invalid UTF-8 only in fields that encoding/json never encodes.
type ignoredFields struct {
	hiddenString
	private      string
	Skipped      string `json:"-"`
	HiddenStruct `json:"-"`
	V            int
}

type Chain struct {
	*Chain `json:"next"`
	S      string
}

type textString string

func (textString) MarshalText() ([]byte, error) { return []byte("marker\xff"), nil }

// TestMarshalTextUTF8 covers text emitted by custom marshalers, not their Go fields.
func TestMarshalTextUTF8(t *testing.T) {
	t.Parallel()
	bad := textValue{"marker\xff"}
	for name, in := range map[string]any{
		"value":                  bad,
		"pointer":                &textPointer{"marker\xff"},
		"map value":              map[string]any{"v": bad},
		"map key":                map[textValue]int{bad: 1},
		"pointer map key":        map[*textPointer]int{{"marker\xff"}: 1},
		"dual map key":           map[textAndJSON]int{{bad}: 1},
		"interface map key":      map[encoding.TextMarshaler]int{textAndJSON{bad}: 1},
		"flattened text":         flattenedText{EmbeddedTextA{"marker\xff"}, nil},
		"flattened text pointer": flattenedText{EmbeddedTextA{}, &EmbeddedTextB{"marker\xff"}},
		"flattened JSON":         flattenedJSON{EmbeddedJSONA{}, EmbeddedJSONB{"marker\xff"}},
		"named embedded":         namedEmbedded{EmbeddedTextA{}, EmbeddedText{"marker\xff"}},
		"slice":                  []textValue{bad},
		"array":                  [1]textValue{bad},
		"string value":           textString("valid"),
		"struct":                 struct{ V textValue }{bad},
		"pointer field":          &struct{ V textPointer }{textPointer{"marker\xff"}},
		"pointer in slice":       []textPointer{{"marker\xff"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out, err := Marshal(in)
			if !errors.Is(err, ErrInvalid) || out != nil {
				t.Fatalf("Marshal = %q, %v; want no bytes and ErrInvalid", out, err)
			}
			if strings.Contains(err.Error(), "marker") {
				t.Fatal("error echoes marshaled text")
			}
		})
	}
}

func TestMarshalTextValid(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		in   any
		want string
	}{
		"value":                   {textValue{"\u00e9\ufffd\n<&>"}, "\"\u00e9\ufffd\\n<&>\""},
		"pointer":                 {&textPointer{"ok"}, `"ok"`},
		"map key":                 {map[textValue]int{{"\u00e9\ufffd"}: 1}, "{\"\u00e9\ufffd\":1}"},
		"string key ignores text": {map[textString]int{"key": 1}, `{"key":1}`},
		"JSON takes precedence":   {textAndJSON{textValue{"marker\xff"}}, `"json"`},
		"interface map key":       {map[encoding.TextMarshaler]int{textAndJSON{textValue{"k"}}: 1}, `{"k":1}`},
		"flattened text":          {flattenedText{EmbeddedTextA{"a"}, &EmbeddedTextB{"b"}}, `{"A":"a","B":"b"}`},
		"flattened nil pointer":   {flattenedText{EmbeddedTextA{"a"}, nil}, `{"A":"a"}`},
		"flattened JSON":          {flattenedJSON{EmbeddedJSONA{"a"}, EmbeddedJSONB{"b"}}, `{"A":"a","B":"b"}`},
		"named embedded":          {namedEmbedded{EmbeddedTextA{"a"}, EmbeddedText{"b"}}, `{"A":"a","b":"b"}`},
		"nil pointer":             {(*textPointer)(nil), `null`},
		"nil map key":             {map[*textPointer]int{nil: 1}, `{"":1}`},
		"unaddressable field":     {struct{ V textPointer }{textPointer{"marker\xff"}}, `{"V":{}}`},
		"unaddressable map value": {map[string]textPointer{"v": {"marker\xff"}}, `{"v":{}}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := Marshal(c.in)
			if err != nil || string(got) != c.want {
				t.Fatalf("Marshal = %q, %v; want %q", got, err, c.want)
			}
		})
	}
}

// TestMarshalIgnoredFields checks that a field that is never encoded cannot make Marshal
// refuse a value, and that a field with the JSON name "-" is still checked.
func TestMarshalIgnoredFields(t *testing.T) {
	t.Parallel()
	in := ignoredFields{"\xff", "\xff", "\xff", HiddenStruct{"\xff"}, 1}
	got, err := Marshal(in)
	if err != nil || string(got) != `{"V":1}` {
		t.Fatalf("Marshal = %q, %v; want the encoded field only", got, err)
	}
	// Built by reflection because linters read this tag as a mistyped "-".
	dash := reflect.New(reflect.StructOf([]reflect.StructField{
		{Name: "V", Type: reflect.TypeFor[string](), Tag: `json:"-,"`},
	})).Elem()
	dash.Field(0).SetString("v")
	if got, err := Marshal(dash.Interface()); err != nil || string(got) != `{"-":"v"}` {
		t.Fatalf("Marshal = %q, %v; want a member named \"-\"", got, err)
	}
	dash.Field(0).SetString("\xff")
	if out, err := Marshal(dash.Interface()); !errors.Is(err, ErrInvalid) || out != nil {
		t.Fatalf("Marshal = %q, %v; want no bytes and ErrInvalid", out, err)
	}
}

// TestMarshalEmbeddedChain checks that a long chain of embedded pointers is walked once;
// walking each link twice would not finish.
func TestMarshalEmbeddedChain(t *testing.T) {
	t.Parallel()
	const links = 100
	c := &Chain{S: "\xff"}
	for range links {
		c = &Chain{Chain: c}
	}
	if out, err := Marshal(c); !errors.Is(err, ErrInvalid) || out != nil {
		t.Fatalf("Marshal = %q, %v; want no bytes and ErrInvalid", out, err)
	}
	c = &Chain{}
	for range links {
		c = &Chain{Chain: c}
	}
	if _, err := Marshal(c); err != nil {
		t.Fatalf("Marshal: %v", err)
	}
}

// TestErrorsDoNotEchoInput checks that an error message carries no part of the input.
func TestErrorsDoNotEchoInput(t *testing.T) {
	t.Parallel()
	const marker = "zq-marker-value"
	for _, in := range []string{
		`{"` + marker + `":1,"` + marker + `":2}`,
		`{"` + marker + `":` + marker + `}`,
		"\"" + marker + "\xff\"",
	} {
		_, err := Transform([]byte(in))
		if err == nil {
			t.Fatalf("Transform(%q): want an error", in)
		}
		if strings.Contains(err.Error(), "marker") {
			t.Fatalf("error %q echoes the input", err)
		}
	}
}

type failingJSON string

func (v failingJSON) MarshalJSON() ([]byte, error) { return nil, errors.New(string(v)) }

type failingText struct{ text string }

func (v failingText) MarshalText() ([]byte, error) { return nil, errors.New(v.text) }

func TestMarshalErrorsDoNotEchoInput(t *testing.T) {
	t.Parallel()
	for name, in := range map[string]any{
		"JSON marshaler": failingJSON("zq-marker-value"),
		"text marshaler": failingText{"zq-marker-value"},
		"text map key":   map[failingText]int{{"zq-marker-value"}: 1},
		"raw message":    json.RawMessage(`zq-marker-value`),
		"number":         json.Number("zq-marker-value"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out, err := Marshal(in)
			if out != nil || !errors.Is(err, ErrInvalid) {
				t.Fatal("want no bytes and ErrInvalid")
			}
			if strings.Contains(err.Error(), "marker") || strings.Contains(err.Error(), "'z'") {
				t.Fatal("Marshal error echoes input content")
			}
		})
	}
}

// TestTransformMemory checks that nesting does not multiply the memory that Transform
// allocates, also when the members of every level are out of order. It is not parallel,
// because the allocation counter covers the whole process.
func TestTransformMemory(t *testing.T) {
	const levels = maxDepth - 1
	core := `"` + strings.Repeat("x", 1<<18) + `"`
	allocated := func(in string) uint64 {
		raw := []byte(in)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err := Transform(raw)
		runtime.ReadMemStats(&after)
		if err != nil {
			t.Fatal(err)
		}
		return after.TotalAlloc - before.TotalAlloc
	}
	limit := 4 * allocated("["+core+"]")
	for name, in := range map[string]string{
		"arrays":            strings.Repeat("[", levels) + core + strings.Repeat("]", levels),
		"unordered objects": strings.Repeat(`{"b":`, levels) + core + strings.Repeat(`,"a":0}`, levels),
	} {
		if got := allocated(in); got > limit {
			t.Errorf("%s: %d bytes allocated for %d bytes of input, want at most %d", name, got, len(in), limit)
		}
	}
}

// BenchmarkTransform measures a wide document and the same one at the depth limit, in arrays
// and in objects whose members are out of order at every level.
func BenchmarkTransform(b *testing.B) {
	member := `{"rule_id":"SCN-501","path":".mcp.json","anchor":"key:/a","v":1,"note":"\u00e9"}`
	wide := "[" + strings.Repeat(member+",", 999) + member + "]"
	deep := strings.Repeat("[", maxDepth-2) + wide + strings.Repeat("]", maxDepth-2)
	unordered := strings.Repeat(`{"b":`, maxDepth-2) + wide + strings.Repeat(`,"a":0}`, maxDepth-2)
	for _, c := range []struct{ name, in string }{{"small", member}, {"wide", wide}, {"deep", deep}, {"unordered", unordered}} {
		b.Run(c.name, func(b *testing.B) {
			in := []byte(c.in)
			b.SetBytes(int64(len(in)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := Transform(in); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// FuzzTransform checks that Transform never panics, that an accepted input and its output
// decode to equal values, and that the output is its own canonical form.
func FuzzTransform(f *testing.F) {
	for _, v := range loadVectors(f) {
		if v.Kind == "transform" {
			f.Add([]byte(v.Input))
		} else if v.Expected != "" {
			f.Add([]byte(v.Expected))
		}
	}
	for _, s := range []string{`{"a":1,"a":2}`, "\"\xff\"", `"\ud83d"`, `[1e400]`, `{"b":[{}],"a":"é"}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		out, err := Transform(in)
		if err != nil {
			if out != nil {
				t.Fatalf("Transform returned bytes with an error")
			}
			return
		}
		var a, b any
		if err := json.Unmarshal(in, &a); err != nil {
			t.Fatalf("Transform accepted input that encoding/json rejects: %v", err)
		}
		if err := json.Unmarshal(out, &b); err != nil {
			t.Fatalf("output does not parse: %v", err)
		}
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("output decodes to %#v, input to %#v", b, a)
		}
		again, err := Transform(out)
		if err != nil || !bytes.Equal(again, out) {
			t.Fatalf("Transform(output) = %q, %v; want %q", again, err, out)
		}
	})
}
