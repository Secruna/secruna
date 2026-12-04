// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/pkg/canon"
)

// TestMain adds the flag -update-merge, which rewrites testdata/merge/golden from
// MergeJSON: tools/go test ./internal/guard/apply -run TestMergeGoldenCorpus -update-merge,
// and -update-applied, which rewrites testdata/applied.json (TestManifestGolden).
func TestMain(m *testing.M) {
	flag.Bool("update-merge", false, "rewrite internal/guard/apply/testdata/merge/golden from MergeJSON")
	flag.Bool("update-applied", false, "rewrite internal/guard/apply/testdata/applied.json")
	os.Exit(m.Run())
}

const (
	userSettings = "~/.claude/settings.json"
	binA         = "/opt/homebrew/bin/secruna"
	binB         = "/usr/local/Cellar/secruna/2.0/bin/secruna"
)

// testPlan mirrors the shape of compile.ClaudeCode output for user scope: hook
// groups appended to hooks.<Event>, strings appended to permissions.deny and a
// scalar written only when absent.
func testPlan(t testing.TB, bin string) []Element {
	t.Helper()
	group := func(event, matcher string) json.RawMessage {
		type hook struct {
			Type          string   `json:"type"`
			Command       string   `json:"command"`
			Args          []string `json:"args"`
			Timeout       int      `json:"timeout"`
			StatusMessage string   `json:"statusMessage"`
		}
		type grp struct {
			Matcher string `json:"matcher,omitempty"`
			Hooks   []hook `json:"hooks"`
		}
		b, err := json.Marshal([]grp{{Matcher: matcher, Hooks: []hook{{
			Type: "command", Command: bin, Timeout: 10, StatusMessage: "Secruna Guard",
			Args: []string{"guard", "hook", "--client", "claude-code", "--event", event, "--home", "/home/alice/.secruna"},
		}}}})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return []Element{
		{Path: []string{"hooks", "PreToolUse"}, Value: group("PreToolUse", "*"), Append: true},
		{Path: []string{"hooks", "SessionStart"}, Value: group("SessionStart", ""), Append: true},
		{Path: []string{"permissions", "deny"}, Value: json.RawMessage(`["Read(./secrets/**)","Edit(./secrets/**)","Bash(secruna guard remove:*)"]`), Append: true},
		{Path: []string{"permissions", "disableBypassPermissionsMode"}, Value: json.RawMessage(`"disable"`)},
	}
}

func readFixture(t *testing.T, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "merge", rel))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func corpusNames(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join("testdata", "merge", "corpus"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	if len(names) < 12 {
		t.Fatalf("corpus has %d files, want at least 12 (B.14 row 2)", len(names))
	}
	return names
}

// report is the golden form of the merge's records.
type report struct {
	Owned     []Owned  `json:"owned"`
	Conflicts []Report `json:"conflicts"`
	Present   []Report `json:"present"`
}

// TestMergeGoldenCorpus merges the plan into every corpus file and compares
// the result and its records with the golden files (B.14 row 2).
func TestMergeGoldenCorpus(t *testing.T) {
	t.Parallel()
	for _, name := range corpusNames(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			in := readFixture(t, filepath.Join("corpus", name))
			got, err := MergeJSON(t.Context(), userSettings, in, testPlan(t, binA), nil)
			if err != nil {
				t.Fatalf("MergeJSON: %v", err)
			}
			rep, err := json.MarshalIndent(report{got.Owned, got.Conflicts, got.Present}, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			rep = append(rep, '\n')
			out := filepath.Join("testdata", "merge", "golden", name)
			if flag.Lookup("update-merge").Value.String() == "true" {
				if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(out, got.Data, 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(out+".report", rep, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if diff := cmp.Diff(string(readFixture(t, filepath.Join("golden", name))), string(got.Data)); diff != "" {
				t.Errorf("merged bytes differ from golden (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(string(readFixture(t, filepath.Join("golden", name+".report"))), string(rep)); diff != "" {
				t.Errorf("records differ from golden (-want +got):\n%s", diff)
			}
			if _, err := json.Marshal(json.RawMessage(standardJSON(t, got.Data))); err != nil {
				t.Errorf("merged file is not valid JSON after standardisation: %v", err)
			}
		})
	}
}

// TestMergeBytesOutsideOwnedRanges is the byte-range diff of B.14 row 2: with
// every Guard-owned range cut out of the input and of the output, the remaining
// bytes are identical.
func TestMergeBytesOutsideOwnedRanges(t *testing.T) {
	t.Parallel()
	for _, name := range corpusNames(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			in := readFixture(t, filepath.Join("corpus", name))
			got, err := MergeJSON(t.Context(), userSettings, in, testPlan(t, binA), nil)
			if err != nil {
				t.Fatalf("MergeJSON: %v", err)
			}
			assertOutsideEqual(t, in, nil, got)
		})
	}
}

// TestMergeReapplyNewBinaryPath re-applies with a different binary path: the
// registration is replaced, never duplicated, and the result equals a fresh
// apply with the new path (B.14 row 3). Re-applying the same plan is idempotent.
func TestMergeReapplyNewBinaryPath(t *testing.T) {
	t.Parallel()
	for _, name := range corpusNames(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			in := readFixture(t, filepath.Join("corpus", name))
			first, err := MergeJSON(t.Context(), userSettings, in, testPlan(t, binA), nil)
			if err != nil {
				t.Fatalf("first apply: %v", err)
			}
			second, err := MergeJSON(t.Context(), userSettings, first.Data, testPlan(t, binB), first.Owned)
			if err != nil {
				t.Fatalf("re-apply: %v", err)
			}
			fresh, err := MergeJSON(t.Context(), userSettings, in, testPlan(t, binB), nil)
			if err != nil {
				t.Fatalf("fresh apply: %v", err)
			}
			if diff := cmp.Diff(string(fresh.Data), string(second.Data)); diff != "" {
				t.Errorf("re-apply differs from a fresh apply (-fresh +reapply):\n%s", diff)
			}
			if diff := cmp.Diff(fresh.Owned, second.Owned); diff != "" {
				t.Errorf("re-apply records differ (-fresh +reapply):\n%s", diff)
			}
			if bytes.Contains(second.Data, []byte(binA)) {
				t.Errorf("re-apply kept the earlier binary path")
			}
			for _, event := range []string{"PreToolUse", "SessionStart"} {
				if n := guardGroups(t, second.Data, event); n != 1 {
					t.Errorf("hooks.%s has %d Guard groups after re-apply, want 1", event, n)
				}
			}
			again, err := MergeJSON(t.Context(), userSettings, second.Data, testPlan(t, binB), second.Owned)
			if err != nil {
				t.Fatalf("idempotent re-apply: %v", err)
			}
			if !bytes.Equal(again.Data, second.Data) {
				t.Errorf("re-applying the same plan changed the file:\n%s", cmp.Diff(string(second.Data), string(again.Data)))
			}
		})
	}
}

// TestMergeReplacesEarlierRegistration replaces registrations an earlier
// release wrote at another binary path, found by the marker alone.
func TestMergeReplacesEarlierRegistration(t *testing.T) {
	t.Parallel()
	in := readFixture(t, "corpus/08-earlier-guard.json")
	got, err := MergeJSON(t.Context(), userSettings, in, testPlan(t, binA), nil)
	if err != nil {
		t.Fatalf("MergeJSON: %v", err)
	}
	if bytes.Contains(got.Data, []byte("/opt/old-release")) {
		t.Errorf("earlier registration still present:\n%s", got.Data)
	}
	for _, event := range []string{"PreToolUse", "SessionStart"} {
		if n := guardGroups(t, got.Data, event); n != 1 {
			t.Errorf("hooks.%s has %d Guard groups, want 1", event, n)
		}
	}
	// The registration is the last element of the event array, never inside another group.
	root := mustParse(t, got.Data)
	arr := root.Get("hooks").Get("PreToolUse")
	last := arr.Elements[len(arr.Elements)-1]
	if !OwnedHookGroup(standardJSON(t, rawNode(got.Data, last))) {
		t.Errorf("the last PreToolUse element is not the Guard group")
	}
}

// TestMergeWeakerScalarConflict leaves a weaker existing scalar unchanged and
// reports it as a conflict with the required value (B.14 row 6).
func TestMergeWeakerScalarConflict(t *testing.T) {
	t.Parallel()
	in := readFixture(t, "corpus/11-weaker-scalar.json")
	got, err := MergeJSON(t.Context(), userSettings, in, testPlan(t, binA), nil)
	if err != nil {
		t.Fatalf("MergeJSON: %v", err)
	}
	want := []Report{{Pointer: "/permissions/disableBypassPermissionsMode", Value: json.RawMessage(`"disable"`)}}
	if diff := cmp.Diff(want, got.Conflicts); diff != "" {
		t.Errorf("conflicts (-want +got):\n%s", diff)
	}
	if !bytes.Contains(got.Data, []byte(`"disableBypassPermissionsMode": "enable",`)) {
		t.Errorf("the existing value was changed:\n%s", got.Data)
	}
	for _, o := range got.Owned {
		if o.Pointer == "/permissions/disableBypassPermissionsMode" {
			t.Errorf("a conflicting scalar is recorded as owned: %+v", o)
		}
	}
}

// TestMergeScalarRules writes an absent scalar as an owned member and leaves
// an equal or stricter one alone without a record.
func TestMergeScalarRules(t *testing.T) {
	t.Parallel()
	version := []Element{{Path: []string{"requiredMinimumVersion"}, Value: json.RawMessage(`"2.1.295"`)}}
	tests := []struct {
		name      string
		in        string
		elems     []Element
		owned     int
		conflicts int
	}{
		{"absent is created", "{}\n", version, 1, 0},
		{"equal is left", `{"requiredMinimumVersion": "2.1.295"}`, version, 0, 0},
		{"newer is stricter", `{"requiredMinimumVersion": "2.3.0"}`, version, 0, 0},
		{"older is weaker", `{"requiredMinimumVersion": "2.0.9"}`, version, 0, 1},
		{"unparsable is a conflict", `{"requiredMinimumVersion": "latest"}`, version, 0, 1},
		{"wrong type is a conflict", `{"requiredMinimumVersion": 3}`, version, 0, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := MergeJSON(t.Context(), userSettings, []byte(tt.in), tt.elems, nil)
			if err != nil {
				t.Fatalf("MergeJSON: %v", err)
			}
			if len(got.Owned) != tt.owned || len(got.Conflicts) != tt.conflicts {
				t.Fatalf("owned %d conflicts %d, want %d and %d", len(got.Owned), len(got.Conflicts), tt.owned, tt.conflicts)
			}
			if tt.owned == 0 && !bytes.Equal(got.Data, []byte(tt.in)) {
				t.Errorf("file changed: %q", got.Data)
			}
			if tt.owned == 1 {
				sum := sha256.Sum256([]byte(`"2.1.295"`))
				want := Owned{Pointer: "/requiredMinimumVersion", Kind: "member", ValueSHA256: hex.EncodeToString(sum[:]), Prior: "absent"}
				if diff := cmp.Diff(want, got.Owned[0]); diff != "" {
					t.Errorf("record (-want +got):\n%s", diff)
				}
			}
		})
	}
}

// TestMergeSkipsIdenticalUserString leaves a string the user already has as
// the user's and reports it as already present (B.4 rule 4).
func TestMergeSkipsIdenticalUserString(t *testing.T) {
	t.Parallel()
	in := readFixture(t, "corpus/12-user-deny-list.json")
	got, err := MergeJSON(t.Context(), userSettings, in, testPlan(t, binA), nil)
	if err != nil {
		t.Fatalf("MergeJSON: %v", err)
	}
	want := []Report{{Pointer: "/permissions/deny", Value: json.RawMessage(`"Read(./secrets/**)"`)}}
	if diff := cmp.Diff(want, got.Present); diff != "" {
		t.Errorf("present (-want +got):\n%s", diff)
	}
	if n := bytes.Count(got.Data, []byte(`"Read(./secrets/**)"`)); n != 1 {
		t.Errorf("the string appears %d times, want 1", n)
	}
	for _, o := range got.Owned {
		if o.Kind == "array_element" && o.Pointer == "/permissions/deny" {
			if o.ValueSHA256 == hexSum(t, `"Read(./secrets/**)"`) {
				t.Errorf("the user's string is recorded as owned")
			}
			if o.Prior != "present" {
				t.Errorf("element appended into an existing array has prior %q, want present", o.Prior)
			}
		}
	}
}

// TestMergeRefuses refuses duplicate member names and unparsable files with a
// message naming the file, and returns no bytes.
func TestMergeRefuses(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"duplicate-member.json", "duplicate-nested.json", "truncated.json"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			in := readFixture(t, filepath.Join("refuse", name))
			got, err := MergeJSON(t.Context(), userSettings, in, testPlan(t, binA), nil)
			if !errors.Is(err, ErrRefused) {
				t.Fatalf("err = %v, want ErrRefused", err)
			}
			if !strings.Contains(err.Error(), userSettings) {
				t.Errorf("message %q does not name the file", err)
			}
			if strings.HasPrefix(name, "duplicate") && !strings.Contains(err.Error(), "duplicate member name") {
				t.Errorf("message %q does not say why", err)
			}
			if strings.Contains(err.Error(), "sonnet") || strings.Contains(err.Error(), "Read(./x)") {
				t.Errorf("message %q echoes file content", err)
			}
			if got.Data != nil || got.Owned != nil {
				t.Errorf("refused merge returned data or records")
			}
		})
	}
	for _, tt := range []struct{ name, in string }{
		{"empty", ""},
		{"array root", "[]"},
		{"hooks not an object", `{"hooks": []}`},
		{"event not an array", `{"hooks": {"PreToolUse": {}}}`},
		{"double BOM", "\xef\xbb\xbf\xef\xbb\xbf{}"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := MergeJSON(t.Context(), userSettings, []byte(tt.in), testPlan(t, binA), nil)
			if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), userSettings) {
				t.Fatalf("err = %v, want ErrRefused naming the file", err)
			}
		})
	}
}

// TestMergeKeepsUserHooks checks US-3.2 row 3: every user matcher group in
// ~/.claude/settings.json is present, byte for byte, in the same event array
// after merge, and the Guard group follows it.
func TestMergeKeepsUserHooks(t *testing.T) {
	t.Parallel()
	checked := 0
	for _, name := range corpusNames(t) {
		in := readFixture(t, filepath.Join("corpus", name))
		got, err := MergeJSON(t.Context(), userSettings, in, testPlan(t, binA), nil)
		if err != nil {
			t.Fatalf("%s: MergeJSON: %v", name, err)
		}
		before, after := mustParse(t, in).Get("hooks"), mustParse(t, got.Data).Get("hooks")
		if before == nil {
			continue
		}
		for _, m := range before.Members {
			var want []string
			for _, g := range m.Value.Elements {
				if raw := rawNode(in, g); !OwnedHookGroup(standardJSON(t, raw)) {
					want = append(want, string(raw))
				}
			}
			var have []string
			for _, g := range after.Get(m.Name).Elements {
				if raw := rawNode(got.Data, g); !OwnedHookGroup(standardJSON(t, raw)) {
					have = append(have, string(raw))
				}
			}
			if diff := cmp.Diff(want, have); diff != "" {
				t.Errorf("%s: user groups of hooks.%s changed (-before +after):\n%s", name, m.Name, diff)
			}
			checked += len(want)
		}
	}
	if checked < 4 {
		t.Fatalf("only %d user groups checked; the corpus lost its user hooks", checked)
	}
}

// assertOutsideEqual cuts the Guard-owned ranges out of in (found by the
// marker and the prior records) and out of the merge result (found by its
// records) and requires the rest to be byte-identical.
func assertOutsideEqual(t *testing.T, in []byte, prior []Owned, got Merged) {
	t.Helper()
	inBody, inBOM := bytes.CutPrefix(in, []byte("\xef\xbb\xbf"))
	outBody, outBOM := bytes.CutPrefix(got.Data, []byte("\xef\xbb\xbf"))
	if inBOM != outBOM {
		t.Fatalf("BOM presence changed: before %v after %v", inBOM, outBOM)
	}
	outSpans, filled := ownedSpans(t, outBody, ownedBy(t, outBody, got.Owned, false), nil)
	inSpans, _ := ownedSpans(t, inBody, ownedBy(t, inBody, prior, true), filled)
	a, b := cut(inBody, inSpans), cut(outBody, outSpans)
	if a != b {
		t.Errorf("bytes outside Guard-owned ranges differ (-before +after):\n%s", cmp.Diff(a, b))
	}
}

// ownedBy returns the ownership test of the oracle: manifest records by
// pointer (members) or pointer and value_sha256 (array elements), and, for the
// input, hook groups recognised by the marker.
func ownedBy(t *testing.T, body []byte, records []Owned, marker bool) func(string, *parse.Node) bool {
	t.Helper()
	return func(ptr string, n *parse.Node) bool {
		parent := ptr[:strings.LastIndex(ptr, "/")]
		raw := rawNode(body, n)
		jcs, err := canon.Transform(raw)
		for _, o := range records {
			switch {
			case o.Kind == "member" && o.Pointer == ptr:
				return true
			case o.Kind == "array_element" && o.Pointer == parent && err == nil && o.ValueSHA256 == hexSum(t, string(jcs)):
				return true
			}
		}
		return marker && strings.HasPrefix(parent, "/hooks/") && strings.Count(parent, "/") == 2 && OwnedHookGroup(raw)
	}
}

// ownedSpans returns the byte ranges of owned children. A child at index i>0
// spans from the end of its predecessor to its own end; a first child with a
// successor spans to the successor's start; when every child is owned the
// whole container interior is owned. Containers in emptyFilled that are empty here contribute
// their interior (an empty container the merge filled). It also returns the
// pointers of containers whose every child is owned.
func ownedSpans(t *testing.T, body []byte, owned func(string, *parse.Node) bool, emptyFilled map[string]bool) ([][2]int, map[string]bool) {
	t.Helper()
	var spans [][2]int
	full := map[string]bool{}
	var walk func(n *parse.Node)
	walk = func(n *parse.Node) {
		type kid struct {
			start, end int
			node       *parse.Node
		}
		var kids []kid
		for _, m := range n.Members {
			kids = append(kids, kid{m.NameStartOffset, m.Value.EndOffset, m.Value})
		}
		for _, e := range n.Elements {
			kids = append(kids, kid{e.StartOffset, e.EndOffset, e})
		}
		if n.Kind != parse.KindObject && n.Kind != parse.KindArray {
			return
		}
		if len(kids) == 0 && emptyFilled[n.Pointer] {
			spans = append(spans, [2]int{n.StartOffset + 1, n.EndOffset - 1})
		}
		all := len(kids) > 0
		for i, k := range kids {
			if !owned(k.node.Pointer, k.node) {
				all = false
				walk(k.node)
				continue
			}
			switch {
			case i > 0:
				spans = append(spans, [2]int{kids[i-1].end, k.end})
			case len(kids) > 1:
				spans = append(spans, [2]int{k.start, kids[1].start})
			default:
				spans = append(spans, [2]int{n.StartOffset + 1, n.EndOffset - 1})
			}
		}
		if all {
			full[n.Pointer] = true
			spans = append(spans, [2]int{n.StartOffset + 1, n.EndOffset - 1})
		}
	}
	walk(mustParse(t, body))
	return spans, full
}

// cut returns body without the (possibly overlapping) spans.
func cut(body []byte, spans [][2]int) string {
	slices.SortFunc(spans, func(a, b [2]int) int { return a[0] - b[0] })
	var out strings.Builder
	at := 0
	for _, s := range spans {
		if s[0] > at {
			out.Write(body[at:s[0]])
		}
		at = max(at, s[1])
	}
	out.Write(body[at:])
	return out.String()
}

func mustParse(t testing.TB, data []byte) *parse.Node {
	t.Helper()
	tree, diags := parse.JSONC(t.Context(), parse.Input{Data: data, Syntax: parse.SyntaxJSON})
	if tree == nil {
		t.Fatalf("parse: %v", diags)
	}
	return tree.Root
}

// rawNode returns the source bytes of a node (offsets are after the BOM).
func rawNode(data []byte, n *parse.Node) []byte {
	body := bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	return body[n.StartOffset:n.EndOffset]
}

// standardJSON strips comments and trailing commas by re-encoding the tree.
func standardJSON(t testing.TB, data []byte) []byte {
	t.Helper()
	var enc func(n *parse.Node) any
	enc = func(n *parse.Node) any {
		switch n.Kind {
		case parse.KindObject:
			m := map[string]any{}
			for _, mem := range n.Members {
				m[mem.Name] = enc(mem.Value)
			}
			return m
		case parse.KindArray:
			a := []any{}
			for _, e := range n.Elements {
				a = append(a, enc(e))
			}
			return a
		case parse.KindString:
			return n.String
		case parse.KindNumber:
			return json.Number(n.Number)
		case parse.KindBool:
			return n.Bool
		case parse.KindNull:
			return nil
		default:
			t.Fatalf("unknown kind %d", n.Kind)
			return nil
		}
	}
	b, err := json.Marshal(enc(mustParse(t, data)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func guardGroups(t *testing.T, data []byte, event string) int {
	t.Helper()
	n := 0
	for _, g := range mustParse(t, data).Get("hooks").Get(event).Elements {
		if OwnedHookGroup(standardJSON(t, rawNode(data, g))) {
			n++
		}
	}
	return n
}

func hexSum(t testing.TB, s string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// FuzzMergeJSON checks that any input is either refused or merged into a file
// that parses, never a panic or an unparsable result (S2).
func FuzzMergeJSON(f *testing.F) {
	entries, err := os.ReadDir(filepath.Join("testdata", "merge", "corpus"))
	if err != nil {
		f.Fatal(err)
	}
	for _, e := range entries {
		if b, err := os.ReadFile(filepath.Join("testdata", "merge", "corpus", e.Name())); err == nil {
			f.Add(b)
		}
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		got, err := MergeJSON(t.Context(), userSettings, in, testPlan(t, binA), nil)
		if err != nil {
			if !errors.Is(err, ErrRefused) {
				t.Fatalf("error is not ErrRefused: %v", err)
			}
			return
		}
		if _, err := parseDocument(t.Context(), bytes.TrimPrefix(got.Data, []byte("\xef\xbb\xbf"))); err != nil {
			t.Fatalf("merged file does not parse: %v", err)
		}
	})
}
