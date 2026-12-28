// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/schema"
)

// checkPDFStrings fails for every string of the data file that holds a character the terminal rule
// removes or shows as a code. The policy text is the only member of several lines.
func checkPDFStrings(t *testing.T, data []byte) {
	t.Helper()

	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("data.json does not decode: %v", err)
	}

	var walk func(member string, v any)

	walk = func(member string, v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, e := range v {
				walk(member+"/"+k, e)
			}
		case []any:
			for _, e := range v {
				walk(member, e)
			}
		case string:
			for _, r := range v {
				if forbiddenRune(r) || r == '\n' && member != "/policy" {
					t.Errorf("%s: rune %U reaches the data file", member, r)

					return
				}
			}
		}
	}
	walk("", doc)
}

// TestPDFDataHostileNames: SEC-14 for the PDF. The shared hostile-names result gives a data file
// with no control, bidirectional or zero-width character in any string, the visible \u{…} forms
// instead, and the 10,000-character name cut.
func TestPDFDataHostileNames(t *testing.T) {
	t.Parallel()

	data, err := PDFData(loadResult(t, hostileResult), PDFOptions{})
	if err != nil {
		t.Fatal(err)
	}

	checkPDFStrings(t, data)

	var doc struct {
		Findings []struct{ Where, Why string }
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}

	var got strings.Builder
	for _, f := range doc.Findings {
		got.WriteString(f.Where + "\n" + f.Why + "\n")
	}

	for _, want := range []string{
		`src/\u{202E}gnp.exe:4`, `server "docs\u{200B}"`, `\u{2066}isolate\u{2069} \u{FEFF}bom \u{E0041}tag`,
		".claude/[31mred[0m.json:3", "…[+9488]",
	} {
		if !strings.Contains(got.String(), want) {
			t.Errorf("the findings lack %q", want)
		}
	}
}

// TestPDFDataNeutralisesEveryString: hostile characters in every free-text string of a full result
// and in the cover fields reach no string of the data file, so a member that is added to the report
// without the terminal rule fails here.
func TestPDFDataNeutralisesEveryString(t *testing.T) {
	t.Parallel()

	raw, err := json.Marshal(loadResult(t, "testdata/multi-client-result.json"))
	if err != nil {
		t.Fatal(err)
	}

	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}

	const hostile = "\x1b[31m\n\u202e\u200b\u0085"

	// Members with a fixed set of values, and the version that the starter policy refuses.
	fixed := []string{"schema", "severity", "class", "status", "version"}

	var taint func(v any) any

	taint = func(v any) any {
		switch v := v.(type) {
		case map[string]any:
			for k, e := range v {
				if !slices.Contains(fixed, k) {
					v[k] = taint(e)
				}
			}
		case []any:
			for i, e := range v {
				v[i] = taint(e)
			}
		case string:
			return v + hostile
		}

		return v
	}
	taint(doc)

	if raw, err = json.Marshal(doc); err != nil {
		t.Fatal(err)
	}

	var res schema.Result
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}

	bad := res.Findings[0]
	bad.RuleID = "SCN-702" // a row of the bypass inventory
	res.Findings = append(res.Findings, bad)
	res.Suppressed = append(res.Suppressed, schema.Suppressed{
		Finding: bad, Suppression: schema.Suppression{Reason: "reviewed" + hostile, Expires: "2027-01-31" + hostile},
	})
	res.NotAssessed = append(res.NotAssessed, schema.NotAssessed{
		RuleID: "SCN-801" + hostile, Unit: "u" + hostile, Path: "p" + hostile, Reason: "input_unparsed" + hostile, Detail: "d" + hostile,
	})
	res.Diagnostics = append(res.Diagnostics, schema.Diagnostic{
		Code: "parse_error" + hostile, Class: "error", Path: "p" + hostile, Message: "m" + hostile,
	})

	data, err := PDFData(res, PDFOptions{
		Title: "T" + hostile, ClientName: "Acme" + hostile, Assessor: "Alice" + hostile, Generator: "0.1.0" + hostile,
	})
	if err != nil {
		t.Fatal(err)
	}

	checkPDFStrings(t, data)
}

// TestPDFDataMerged: a merged result is accepted as the input of the PDF report. The data file
// lists every device, and it names every rules version and every version of a rule that the merged
// results used, not only those of the first or the last one.
func TestPDFDataMerged(t *testing.T) {
	t.Parallel()

	second := loadUserResult(t, userFixture{host: "bob", rulesVersion: "2026.12"})
	second.Findings[0].RuleVersion = 2

	newer, err := RenderJSON(second)
	if err != nil {
		t.Fatal(err)
	}

	merged, err := RenderJSON(mustMerge(t, userResult(t, userFixture{host: "alice"}), newer))
	if err != nil {
		t.Fatal(err)
	}

	res, err := ReadResult(merged)
	if err != nil {
		t.Fatalf("ReadResult of a merged result: %v", err)
	}

	data, err := PDFData(res, PDFOptions{})
	if err != nil {
		t.Fatal(err)
	}

	var got struct {
		Meta struct {
			Rules string `json:"rules_version"`
		} `json:"meta"`
		Scope struct{ Units, Tools [][]string } `json:"scope"`
		Rules struct {
			Rows [][]string
			Note string
		} `json:"rules"`
		Suppressed struct{ Baselined string } `json:"suppressed"`
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}

	const rules = "2026.11, 2026.12 (the merged results used different rules versions)"
	if got.Meta.Rules != rules || !strings.Contains(got.Rules.Note, rules) {
		t.Errorf("rules version on the cover %q, in appendix A %q; want %q in both", got.Meta.Rules, got.Rules.Note, rules)
	}

	if diff := cmp.Diff([]string{"Rules", rules}, got.Scope.Tools[1]); diff != "" {
		t.Errorf("tools (-want +got):\n%s", diff)
	}

	if diff := cmp.Diff([][]string{{"user:alice", "user", "3"}, {"user:bob", "user", "3"}}, got.Scope.Units); diff != "" {
		t.Errorf("units (-want +got):\n%s", diff)
	}

	if want := []string{"SCN-501", "1, 2"}; !slices.ContainsFunc(got.Rules.Rows, func(r []string) bool { return slices.Equal(r, want) }) {
		t.Errorf("rule catalogue %q lacks %q", got.Rules.Rows, want)
	}

	if got.Suppressed.Baselined != "2 findings are baselined." {
		t.Errorf("baselined = %q, want the sum of the merged results", got.Suppressed.Baselined)
	}
}

// loadUserResult is userResult decoded.
func loadUserResult(t *testing.T, fx userFixture) schema.Result {
	t.Helper()

	var res schema.Result
	if err := json.Unmarshal(userResult(t, fx), &res); err != nil {
		t.Fatal(err)
	}

	return res
}

// TestPDFInputProperties feeds PDFData a result with one member or element at a time replaced or
// removed, and ReadResult a result with one top-level member set to null, cut, or with one byte
// changed (few, because each call compiles the schema). Properties: no panic; a refusal is ErrInvalid or ErrUploadProjection and gives no
// result or data; a data file has its "not assessed" and "limits" texts. PDFData gets results that
// ReadResult would refuse as well, and a policy, because the starter policy has its own property
// test. It is a deterministic property test, not a fuzz target, because every fuzz target must be
// on the nightly fuzz schedule.
func TestPDFInputProperties(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("testdata/multi-client-result.json")
	if err != nil {
		t.Fatal(err)
	}

	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}

	rendered, refused, last := 0, 0, ""

	mutateJSON(doc, func(where string) {
		input, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}

		if strings.Count(where, "/") == 1 && where != last { // the first value is null
			checkReadResult(t, where, input)
		}

		last = where

		var res schema.Result
		if json.Unmarshal(input, &res) != nil {
			return // ReadResult refuses it
		}

		if checkPDFData(t, where, res) {
			rendered++
		} else {
			refused++
		}
	})

	if rendered == 0 || refused == 0 {
		t.Errorf("%d results rendered and %d refused; want some of both", rendered, refused)
	}

	for i := 0; i < len(raw); i += 8999 {
		checkReadResult(t, "cut at "+strconv.Itoa(i), raw[:i])

		m := slices.Clone(raw)
		m[i] = 0xff
		checkReadResult(t, "byte "+strconv.Itoa(i), m)
	}
}

// mutateJSON calls check with the JSON pointer of each member below v and of the first element of
// each array, once per replacement value; a member is removed once as well. v is unchanged after it.
func mutateJSON(v any, check func(where string)) {
	values := []any{nil, "", -1, []any{}}

	var walk func(where string, v any)

	walk = func(where string, v any) {
		switch v := v.(type) {
		case map[string]any:
			for _, k := range slices.Sorted(maps.Keys(v)) {
				at, old := where+"/"+k, v[k]
				for _, value := range values {
					v[k] = value
					check(at)
				}

				delete(v, k)
				check(at)

				v[k] = old
				walk(at, old)
			}
		case []any:
			if len(v) == 0 {
				return
			}

			at, old := where+"/0", v[0]
			for _, value := range values {
				v[0] = value
				check(at)
			}

			v[0] = old
			walk(at, old)
		}
	}
	walk("", v)
}

func checkReadResult(t *testing.T, where string, input []byte) {
	t.Helper()

	res, err := ReadResult(input)
	if err != nil && (!errors.Is(err, ErrInvalid) && !errors.Is(err, ErrUploadProjection) || !reflect.DeepEqual(res, schema.Result{})) {
		t.Errorf("%s: ReadResult error %v with result %+v", where, err, res)
	}
}

// checkPDFData reports whether PDFData gave a data file.
func checkPDFData(t *testing.T, where string, res schema.Result) bool {
	t.Helper()

	data, err := PDFData(res, PDFOptions{Policy: []byte("version: 1\n")})
	if err != nil {
		if !errors.Is(err, ErrInvalid) || data != nil {
			t.Errorf("%s: PDFData error %v with %d bytes", where, err, len(data))
		}

		return false
	}

	var got struct {
		NotAssessed struct{ Fixed []string } `json:"not_assessed"`
		Limits      []string
	}
	if err := json.Unmarshal(data, &got); err != nil || len(got.NotAssessed.Fixed) == 0 || len(got.Limits) == 0 {
		t.Errorf("%s: the data file lacks a fixed text (%v)", where, err)
	}

	return true
}
