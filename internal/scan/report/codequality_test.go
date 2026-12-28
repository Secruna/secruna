// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

func ciFixture(t *testing.T) (schema.Result, map[string][]RuleInfo) {
	t.Helper()
	in := skeletonInput()
	in.Units = []Unit{{ID: "acme/a", Kind: "repository"}, {ID: "acme/b", Kind: "repository"}}
	in.Run.Deterministic = true
	in.Findings = nil
	in.NotAssessed = []schema.NotAssessed{{Unit: "acme/b", RuleID: "SCN-106", Reason: "input_unparsed"}}
	selected := map[string][]RuleInfo{}
	for _, unit := range in.Units {
		for i := range 7 {
			selected[unit.ID] = append(selected[unit.ID], RuleInfo{ID: fmt.Sprintf("SCN-%d", 101+i), ASI: []string{"ASI01"}})
		}
	}
	for i, severity := range []string{"critical", "high", "medium", "low", "info"} {
		f := skeletonInput().Findings[0]
		f.ID, f.RuleID = fmt.Sprintf("f_%012x", i+1), fmt.Sprintf("SCN-%d", 101+i)
		f.Severity, f.Confidence, f.Title, f.Target = severity, "high", "Rule "+severity, "acme"
		f.Unit, f.Location = "acme/a", schema.Location{Path: "config.json", StartLine: i + 1}
		f.Remediation = "Review configuration."
		f.Fingerprint = "sha256:" + fmt.Sprintf("%064x", i+1)
		in.Findings = append(in.Findings, f)
	}
	res, err := Assemble(in)
	if err != nil {
		t.Fatal(err)
	}
	return res, selected
}

func ciRender(t *testing.T, format string, res schema.Result, selected map[string][]RuleInfo) []byte {
	t.Helper()
	var data []byte
	var err error
	if format == "codequality" {
		data, err = RenderCodeQuality(res)
	} else {
		data, err = RenderJUnit(res, selected)
	}
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	ds, err := (SafeWriter{Stdout: &out, StrictLate: true}).ToStdout(t.Context(), Output{Format: format, Data: data, Findings: res.Findings})
	if err != nil || len(ds) != 0 {
		t.Fatalf("late scan: diagnostics=%d error=%v", len(ds), err)
	}
	return out.Bytes()
}

func ciGolden(t *testing.T, name string, data []byte) {
	t.Helper()
	want, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want, data) {
		t.Fatalf("golden %s differs:\n%s", name, data)
	}
}

func TestCodeQualityGolden(t *testing.T) {
	res, selected := ciFixture(t)
	data := ciRender(t, "codequality", res, selected)
	ciGolden(t, "codequality.json", data)
	var entries []struct {
		Severity, CheckName, Fingerprint string
		Location                         struct {
			Path  string
			Lines struct{ Begin int }
		}
	}
	if err := json.Unmarshal(data, &entries); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"blocker", "critical", "major", "minor", "info"} {
		if entries[i].Severity != want || entries[i].Location.Path != "config.json" || entries[i].Location.Lines.Begin != i+1 {
			t.Fatalf("entry %d differs", i)
		}
	}
	res.Findings = []schema.Finding{}
	if got := string(ciRender(t, "codequality", res, selected)); got != "[]\n" {
		t.Fatalf("empty: %s", got)
	}
}

func TestCIInjectionAndDeterminism(t *testing.T) {
	for _, format := range []string{"codequality", "junit"} {
		t.Run(format, func(t *testing.T) {
			res, selected := ciFixture(t)
			res.Findings[0].Title = "</failure><testcase/>\x00\n\"&"
			res.Findings[0].Location.Path = "dir/\"&<name>\x01.json"
			first := ciRender(t, format, res, selected)
			if format == "codequality" {
				if !json.Valid(first) || !bytes.Contains(first, []byte(`\u0000`)) {
					t.Fatal("JSON control not escaped")
				}
			} else {
				doc := decodeJUnit(t, first)
				if len(doc.Suites[0].Cases) != 7 || len(doc.Suites[0].Cases[0].Failures) != 1 {
					t.Fatal("XML injection changed structure")
				}
				if !strings.Contains(doc.Suites[0].Cases[0].Failures[0].Message, "</failure>") {
					t.Fatal("title missing")
				}
			}
			slices.Reverse(res.Findings)
			if second := ciRender(t, format, res, selected); !bytes.Equal(first, second) {
				t.Fatal("output depends on input order")
			}
		})
	}
}

func TestCIRedactionCorpus(t *testing.T) {
	r := rand.New(rand.NewPCG(494, 1)) //nolint:gosec // G404: deterministic synthetic corpus.
	cases := 0
	for _, p := range secrets.Patterns() {
		if p.Profile == secrets.ProfileRedact {
			continue
		}
		value, core := synthetic(r, p.ID)
		if core == "" {
			t.Fatalf("missing corpus pattern %s", p.ID)
		}
		for _, field := range []string{"title", "target", "path", "remediation", "unit", "rule", "reason"} {
			for _, format := range []string{"codequality", "junit"} {
				res, selected := ciFixture(t)
				f := &res.Findings[0]
				switch field {
				case "title":
					f.Title = value
				case "target":
					f.Target = value
				case "path":
					f.Location.Path = "config/" + value
				case "remediation":
					f.Remediation = value
				case "unit":
					res.Units, _ = json.Marshal([]Unit{{ID: value, Kind: "repository"}, {ID: "acme/b", Kind: "repository"}})
					selected[value] = selected["acme/a"]
					delete(selected, "acme/a")
					for i := range res.Findings {
						res.Findings[i].Unit = value
					}
				case "rule":
					f.RuleID = value
					selected["acme/a"][0].ID = value
				case "reason":
					res.NotAssessed[0].Detail = value
				}
				data := ciRender(t, format, res, selected)
				if shows(data, core) {
					t.Fatalf("secret survived: %s %s %s", p.ID, field, format)
				}
				if format == "junit" {
					decodeJUnit(t, data)
				} else if !json.Valid(data) {
					t.Fatal("invalid JSON")
				}
				cases++
			}
		}
	}
	t.Logf("%d corpus renderings; 0 secret values", cases)
}

func TestCIInvalidInput(t *testing.T) {
	for _, change := range []func(*schema.Result){
		func(r *schema.Result) { r.Units = nil },
		func(r *schema.Result) { r.Findings[0].Severity = "unknown" },
		func(r *schema.Result) { r.Findings[0].Unit = "absent" },
		func(r *schema.Result) { r.Findings[0].Location.Path = "../outside" },
		func(r *schema.Result) { r.Findings[0].Location.Path = "/outside" },
		func(r *schema.Result) { r.Findings[0].RuleID = "" },
		func(r *schema.Result) { r.Findings[0].Title = "" },
		func(r *schema.Result) { r.Findings[0].Fingerprint = "" },
	} {
		res, selected := ciFixture(t)
		change(&res)
		for _, render := range []func() ([]byte, error){func() ([]byte, error) { return RenderCodeQuality(res) }, func() ([]byte, error) { return RenderJUnit(res, selected) }} {
			data, err := render()
			if !errors.Is(err, ErrInvalid) || len(data) != 0 {
				t.Fatal("invalid input did not fail closed")
			}
		}
	}
}

func TestCIUnitRelativePaths(t *testing.T) {
	for _, tc := range []struct{ unit, path, want string }{
		{"acme/a", "./sub/.mcp.json", "sub/.mcp.json"},
		{"acme/a", "sub/.mcp.json", "sub/.mcp.json"},
		{"user", "~/.claude/settings.json", ".claude/settings.json"},
		{"user:laptop", "~/.claude/settings.json", ".claude/settings.json"},
		{"acme/a", "~/.claude/settings.json", ""},
		{"userland/app", "~/.claude/settings.json", ""},
		{"user", "/etc/claude-code/managed-settings.json", ""},
		{"user", "$CODEX_HOME/config.toml", ""},
	} {
		res, _ := ciFixture(t)
		res.Findings = res.Findings[:1]
		res.Findings[0].Unit, res.Findings[0].Location.Path = tc.unit, tc.path
		res.Units, _ = json.Marshal([]Unit{{ID: tc.unit, Kind: "repository"}})
		res.NotAssessed = nil
		_, findings, err := ciInputs(res)
		if tc.want == "" {
			if !errors.Is(err, ErrInvalid) || !errors.Is(err, ErrNoUnitPath) {
				t.Errorf("%s %s: error %v, want ErrInvalid and ErrNoUnitPath", tc.unit, tc.path, err)
			}
			continue
		}
		if err != nil || findings[0].Location.Path != tc.want {
			t.Errorf("%s %s: %+v, error %v; want %s", tc.unit, tc.path, findings, err, tc.want)
			continue
		}
		if data := ciRender(t, "codequality", res, nil); !bytes.Contains(data, []byte(`"path": "`+tc.want+`"`)) {
			t.Errorf("codequality path differs: %s", data)
		}
		doc := decodeJUnit(t, ciRender(t, "junit", res, nil))
		if got := doc.Suites[0].Cases[0].Failures[0].Text; !strings.HasPrefix(got, tc.want+":1\n") {
			t.Errorf("junit location %q, want %s", got, tc.want)
		}
	}
}

// TestCIHostileValues renders random text from the characters that JSON, XML,
// the display rules and UTF-8 treat apart in every field: each document
// stays well-formed, keeps its records and does not show a display control.
func TestCIHostileValues(t *testing.T) {
	r := rand.New(rand.NewPCG(494, 2)) //nolint:gosec // G404: deterministic synthetic values.
	parts := []string{
		"<", ">", "&", "\"", "'", "\\", "]]>", "<!--", "<?", "</failure>", "&#0;", "\x00", "\x1b", "\x7f", "\u0085", "\u2028",
		"\ufffe", "\uffff", "\xff", "\xed\xa0\x80", "\n", "\r", "\t", "\u202e", "\U000e0041", "é", "界", "a", " ",
	}
	hostile := func() string {
		s := "x"
		for range 1 + r.IntN(12) {
			s += parts[r.IntN(len(parts))]
		}
		return s
	}
	for range 500 {
		res, _ := ciFixture(t)
		res.Findings = res.Findings[:1]
		f := &res.Findings[0]
		f.Title, f.Target, f.Remediation, f.Fingerprint, f.RuleID = hostile(), hostile(), hostile(), hostile(), hostile()
		f.Location.Path = "dir/" + hostile()
		res.NotAssessed = []schema.NotAssessed{{Unit: "acme/b", RuleID: f.RuleID, Reason: hostile(), Detail: hostile()}}
		selected := map[string][]RuleInfo{"acme/a": {{ID: f.RuleID}}, "acme/b": {{ID: f.RuleID}}}

		data := ciRender(t, "codequality", res, selected)
		var entries []map[string]any
		if err := json.Unmarshal(data, &entries); err != nil || len(entries) != 1 || len(entries[0]) != 5 {
			t.Fatalf("codequality for %+v: %d entries, error %v", f, len(entries), err)
		}
		if bytes.ContainsAny(data, "\u202e\U000e0041") {
			t.Fatalf("codequality shows a display control:\n%s", data)
		}

		data = ciRender(t, "junit", res, selected)
		doc := decodeJUnit(t, data)
		if len(doc.Suites) != 2 || len(doc.Suites[0].Cases) != 1 || len(doc.Suites[0].Cases[0].Failures) != 1 ||
			len(doc.Suites[1].Cases) != 1 || doc.Suites[1].Cases[0].Skipped == nil {
			t.Fatalf("junit structure for %+v:\n%s", f, data)
		}
		if bytes.ContainsAny(data, "\u202e\U000e0041") {
			t.Fatalf("junit shows a display control:\n%s", data)
		}
	}
}

func TestCIValueLimit(t *testing.T) {
	for _, format := range []string{"codequality", "junit"} {
		res, selected := ciFixture(t)
		res.Findings[0].Title = strings.Repeat("é", 10000)
		data := ciRender(t, format, res, selected)
		if !bytes.Contains(data, []byte("…[+9494]")) || bytes.Contains(data, []byte(strings.Repeat("é", 513))) {
			t.Fatal("unbounded field")
		}
	}
}

func TestCITextDisplayControls(t *testing.T) {
	controls := []rune{'\u061c', '\u200e', '\u200f', '\u2060', '\ufeff', '\u00ad', '\u180e', '\u2028', '\u2029'}
	for _, span := range [][2]rune{{0x202a, 0x202e}, {0x2066, 0x2069}, {0x200b, 0x200d}, {0xe0000, 0xe007f}} {
		for r := span[0]; r <= span[1]; r++ {
			controls = append(controls, r)
		}
	}
	for _, r := range controls {
		t.Run(fmt.Sprintf("U+%04X", r), func(t *testing.T) {
			want := fmt.Sprintf(`é\u{%X}界`, r)
			if got := ciText("é" + string(r) + "界"); got != want {
				t.Fatalf("display control not neutralised: got %q want %q", got, want)
			}
		})
	}
	for _, tc := range []struct{ in, want string }{
		{strings.Repeat("a", 504) + "\u202e", strings.Repeat("a", 504) + `\u{202E}`},
		{strings.Repeat("a", 510) + "\u202e" + "bc", strings.Repeat("a", 510) + "…[+10]"},
	} {
		if got := ciText(tc.in); got != tc.want {
			t.Errorf("display limit: got %q want %q", got, tc.want)
		}
	}
}

func TestCIDisplayNeutralisation(t *testing.T) {
	const hostile = "é\u202e\u200b\U000e0041界"
	const visible = `é\u{202E}\u{200B}\u{E0041}界`
	for _, format := range []string{"codequality", "junit"} {
		t.Run(format, func(t *testing.T) {
			res, _ := ciFixture(t)
			res.Findings = res.Findings[:1]
			f := &res.Findings[0]
			f.Title, f.Target, f.Remediation = hostile, hostile, hostile
			f.RuleID, f.Fingerprint, f.Unit = hostile, hostile, hostile
			f.Location.Path = "dir/" + hostile + ".json"
			res.Units, _ = json.Marshal([]Unit{{ID: hostile, Kind: "repository"}})
			res.NotAssessed = []schema.NotAssessed{{Unit: hostile, RuleID: "unassessed", Reason: hostile, Detail: hostile}}
			selected := map[string][]RuleInfo{hostile: {{ID: hostile}, {ID: "unassessed"}}}
			first := ciRender(t, format, res, selected)
			if format == "codequality" {
				var entries []struct {
					Description string
					CheckName   string `json:"check_name"`
					Fingerprint string
					Location    struct{ Path string }
				}
				if err := json.Unmarshal(first, &entries); err != nil {
					t.Fatal(err)
				}
				if len(entries) != 1 || entries[0].Description != visible+": "+visible || entries[0].CheckName != visible || entries[0].Fingerprint != visible || entries[0].Location.Path != "dir/"+visible+".json" {
					t.Fatalf("display controls survived JSON decoding: %+v", entries)
				}
			} else {
				checkJUnitDisplayFields(t, first, visible)
			}
			slices.Reverse(selected[hostile])
			if second := ciRender(t, format, res, selected); !bytes.Equal(first, second) {
				t.Fatal("neutralised output depends on selection order")
			}
		})
	}
}
