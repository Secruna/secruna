// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package baseline_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/baseline"
	"github.com/secruna/secruna/internal/scan/config"
	"github.com/secruna/secruna/pkg/schema"
)

const (
	fpA    = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	fpB    = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	today  = "2026-11-25"
	head   = "schema: secruna.scan-config/v1\nsuppress:\n"
	reason = "accepted risk for the acme demo fixture"
	repo   = ".secruna/scan.yaml"
)

func finding(rule, path, fp, unit string) schema.Finding {
	return schema.Finding{RuleID: rule, Location: schema.Location{Path: path}, Fingerprint: fp, Unit: unit}
}

func mustParse(t *testing.T, yaml string) []baseline.Entry {
	t.Helper()

	entries, err := baseline.Parse([]byte(yaml), repo)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	return entries
}

func mustApply(t *testing.T, fs []schema.Finding, entries []baseline.Entry, day string) baseline.Outcome {
	t.Helper()

	out, err := baseline.Apply(fs, entries, day)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}

	return out
}

func codes(ds []schema.Diagnostic) []string {
	out := []string{}
	for _, d := range ds {
		out = append(out, d.Code)
	}

	return out
}

func diag(ds []schema.Diagnostic, code string) (schema.Diagnostic, bool) {
	for _, d := range ds {
		if d.Code == code {
			return d, true
		}
	}

	return schema.Diagnostic{}, false
}

func ruleAndPaths(fs []schema.Finding) []string {
	out := []string{}
	for _, f := range fs {
		out = append(out, f.RuleID+" "+f.Location.Path)
	}

	return out
}

func suppressedRuleAndPaths(ss []schema.Suppressed) []string {
	out := []string{}
	for _, s := range ss {
		out = append(out, s.Finding.RuleID+" "+s.Finding.Location.Path)
	}

	return out
}

// TestSuppressionSemantics is acceptance criterion 1: fields are AND within
// an entry and entries are OR across the list.
func TestSuppressionSemantics(t *testing.T) {
	t.Parallel()

	fs := []schema.Finding{
		finding("SCN-501", "a/x.json", fpA, "u1"),
		finding("SCN-501", "b/x.json", fpA, "u1"),
		finding("SCN-502", "a/x.json", fpA, "u1"),
		finding("SCN-503", "c/y.json", fpB, "u1"),
	}

	tests := map[string]struct {
		yaml           string
		kept, suppress []string
	}{
		"rule and path are both required": {
			yaml:     head + "  - rule: SCN-501\n    path: \"a/**\"\n    reason: " + reason + "\n",
			kept:     []string{"SCN-501 b/x.json", "SCN-502 a/x.json", "SCN-503 c/y.json"},
			suppress: []string{"SCN-501 a/x.json"},
		},
		"entries are OR across the list": {
			yaml: head + "  - rule: SCN-501\n    path: \"a/**\"\n    reason: " + reason + "\n" +
				"  - rule: SCN-50?\n    fingerprint: " + fpB + "\n    reason: " + reason + "\n",
			kept:     []string{"SCN-501 b/x.json", "SCN-502 a/x.json"},
			suppress: []string{"SCN-501 a/x.json", "SCN-503 c/y.json"},
		},
		"a unit that differs stops the match": {
			yaml:     head + "  - rule: \"*\"\n    path: \"**\"\n    unit: u2\n    reason: " + reason + "\n",
			kept:     []string{"SCN-501 a/x.json", "SCN-501 b/x.json", "SCN-502 a/x.json", "SCN-503 c/y.json"},
			suppress: []string{},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			out := mustApply(t, fs, mustParse(t, tc.yaml), today)
			if got := ruleAndPaths(out.Findings); !reflect.DeepEqual(got, tc.kept) {
				t.Errorf("findings = %q, want %q", got, tc.kept)
			}

			if got := suppressedRuleAndPaths(out.Suppressed); !reflect.DeepEqual(got, tc.suppress) {
				t.Errorf("suppressed = %q, want %q", got, tc.suppress)
			}
		})
	}
}

// TestSuppressionInvalid is acceptance criterion 2: a missing reason, a
// reason out of 10 to 500 characters or a date that does not exist is
// suppression_invalid with exit code 2, naming the line, never the value.
func TestSuppressionInvalid(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		body string
		line int
	}{
		"missing reason":    {"  - rule: SCN-501\n    path: a/x.json\n", 3},
		"short reason":      {"  - rule: SCN-501\n    reason: too-short\n", 3},
		"long reason":       {"  - rule: SCN-501\n    reason: " + strings.Repeat("r", 501) + "\n", 3},
		"number as reason":  {"  - rule: SCN-501\n    reason: 12345678901\n", 3},
		"impossible date":   {"  - rule: SCN-501\n    reason: " + reason + "\n    expires: 2026-02-30\n", 3},
		"malformed date":    {"  - rule: SCN-501\n    reason: " + reason + "\n    expires: 26-1-1\n", 3},
		"missing rule":      {"  - path: a/x.json\n    reason: " + reason + "\n", 3},
		"bad rule glob":     {"  - rule: scn-501\n    reason: " + reason + "\n", 3},
		"bad fingerprint":   {"  - rule: SCN-501\n    fingerprint: sha256:xyz\n    reason: " + reason + "\n", 3},
		"empty path":        {"  - rule: SCN-501\n    path: \"\"\n    reason: " + reason + "\n", 3},
		"unknown key":       {"  - rule: SCN-501\n    reasn: " + reason + "\n    reason: " + reason + "\n", 3},
		"second entry":      {"  - rule: SCN-501\n    reason: " + reason + "\n  - rule: SCN-502\n", 5},
		"entry not a map":   {"  - SCN-501\n", 3},
		"suppress not list": {"  rule: SCN-501\n", 3},
		"repeated key":      {"  - rule: SCN-501\n    rule: SCN-502\n    reason: " + reason + "\n", 3},
		"empty unit":        {"  - rule: SCN-501\n    unit: \"\"\n    reason: " + reason + "\n", 3},
		"long ticket":       {"  - rule: SCN-501\n    ticket: " + strings.Repeat("é", 201) + "\n    reason: " + reason + "\n", 3},
		"long owner":        {"  - rule: SCN-501\n    owner: " + strings.Repeat("é", 201) + "\n    reason: " + reason + "\n", 3},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := baseline.Parse([]byte(head+tc.body), repo)

			var inv *baseline.InvalidError
			if !errors.As(err, &inv) {
				t.Fatalf("Parse error = %v, want *InvalidError", err)
			}

			if inv.Code() != "suppression_invalid" || inv.ExitCode() != 2 {
				t.Errorf("code, exit = %q, %d; want suppression_invalid, 2", inv.Code(), inv.ExitCode())
			}

			if len(inv.Problems) == 0 || inv.Problems[0].Line != tc.line {
				t.Errorf("problems = %+v, want the first on line %d", inv.Problems, tc.line)
			}

			for _, secret := range []string{"too-short", "12345678901", "2026-02-30", "scn-501", "xyz", "reasn"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("error %q echoes the input %q", err, secret)
				}
			}
		})
	}
}

// TestSuppressionReasonBounds accepts the reason lengths 10 and 500,
// counted in characters.
func TestSuppressionReasonBounds(t *testing.T) {
	t.Parallel()

	for _, r := range []string{strings.Repeat("é", 10), strings.Repeat("r", 500)} {
		if _, err := baseline.Parse([]byte(head+"  - rule: SCN-501\n    reason: "+r+"\n"), repo); err != nil {
			t.Errorf("reason of %d characters: %v", len([]rune(r)), err)
		}
	}
}

// TestSuppressionExpiry is acceptance criterion 3: the entry applies
// through its expires date and not one day after it, when it yields
// suppression_expired on the entry's line and not suppression_unused.
func TestSuppressionExpiry(t *testing.T) {
	t.Parallel()

	yaml := head + "  - rule: SCN-501\n    path: a/x.json\n    reason: " + reason + "\n    expires: 2026-11-25\n" +
		"  - rule: SCN-501\n    path: a/x.json\n    reason: " + reason + "\n    expires: \"2026-11-26\"\n"
	entries := mustParse(t, yaml)
	fs := []schema.Finding{finding("SCN-501", "a/x.json", fpA, "u1")}

	on := mustApply(t, fs, entries[:1], "2026-11-25")
	if len(on.Suppressed) != 1 || len(on.Findings) != 0 {
		t.Errorf("on the expiry date: suppressed %d, findings %d; want 1, 0", len(on.Suppressed), len(on.Findings))
	}

	after := mustApply(t, fs, entries[:1], "2026-11-26")
	if len(after.Suppressed) != 0 || len(after.Findings) != 1 {
		t.Errorf("one day after: suppressed %d, findings %d; want 0, 1", len(after.Suppressed), len(after.Findings))
	}

	d, ok := diag(after.Diagnostics, "suppression_expired")
	if !ok || d.Line != 3 || d.Path != repo || d.Class != "warning" {
		t.Errorf("diagnostics = %+v, want suppression_expired (warning) at %s line 3", after.Diagnostics, repo)
	}

	if _, ok := diag(after.Diagnostics, "suppression_unused"); ok {
		t.Errorf("an expired entry is also reported unused: %v", codes(after.Diagnostics))
	}

	both := mustApply(t, fs, entries, "2026-11-26")
	if len(both.Suppressed) != 1 || both.Suppressed[0].Suppression.Expires != "2026-11-26" {
		t.Errorf("the entry still valid does not apply: %+v", both.Suppressed)
	}
}

// TestSuppressionToday refuses a run date that is absent or not a date:
// expiry cannot be judged, so nothing is suppressed.
func TestSuppressionToday(t *testing.T) {
	t.Parallel()

	entries := mustParse(t, head+"  - rule: SCN-501\n    reason: "+reason+"\n")
	for _, day := range []string{"", "2026-13-01", "25.11.2026"} {
		if _, err := baseline.Apply([]schema.Finding{finding("SCN-501", "a", fpA, "u1")}, entries, day); err == nil {
			t.Errorf("Apply with run date %q succeeded, want an error", day)
		}
	}
}

// TestSuppressionUnusedAndBroad checks suppression_unused (info) for an
// entry that matched nothing and suppression_broad (warning) for an entry
// with neither path nor fingerprint.
func TestSuppressionUnusedAndBroad(t *testing.T) {
	t.Parallel()

	yaml := head +
		"  - rule: SCN-501\n    reason: " + reason + "\n" + // line 3: broad, used
		"  - rule: SCN-777\n    path: z/**\n    reason: " + reason + "\n" + // line 5: unused
		"  - rule: SCN-502\n    fingerprint: " + fpA + "\n    reason: " + reason + "\n" // line 8: used
	out := mustApply(t, []schema.Finding{
		finding("SCN-501", "a/x.json", fpA, "u1"), finding("SCN-502", "a/x.json", fpA, "u1"),
	}, mustParse(t, yaml), today)

	type got struct {
		Code, Class string
		Line        int
	}

	var ds []got
	for _, d := range out.Diagnostics {
		ds = append(ds, got{d.Code, d.Class, d.Line})
	}

	want := []got{{"suppression_broad", "warning", 3}, {"suppression_unused", "info", 5}}
	if !reflect.DeepEqual(ds, want) {
		t.Errorf("diagnostics = %+v, want %+v", ds, want)
	}
}

// TestSuppressionBroadPath: a path glob that matches every path narrows
// nothing, so its entry is as broad as one without a path. A fingerprint
// still narrows the entry; a unit does not, as for an entry without a path.
func TestSuppressionBroadPath(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		entry baseline.Entry
		want  bool
	}{
		{"every rule and path", baseline.Entry{Rule: "*", Path: "**"}, true},
		{"one rule", baseline.Entry{Rule: "SCN-501", Path: "**"}, true},
		{"one unit", baseline.Entry{Rule: "*", Path: "**", Unit: "u1"}, true},
		{"repeated doublestar", baseline.Entry{Rule: "*", Path: "**/**"}, true},
		{"any file name", baseline.Entry{Rule: "*", Path: "**/*"}, true},
		{"any first segment", baseline.Entry{Rule: "*", Path: "*/**"}, true},
		{"any segment between", baseline.Entry{Rule: "*", Path: "**/*/**"}, true},
		{"three stars", baseline.Entry{Rule: "*", Path: "**/***"}, true},
		{"one character or more", baseline.Entry{Rule: "*", Path: "**/?*"}, true},
		{"fingerprint", baseline.Entry{Rule: "*", Path: "**", Fingerprint: fpA}, false},
		{"top level only", baseline.Entry{Rule: "*", Path: "*"}, false},
		{"two segments or more", baseline.Entry{Rule: "*", Path: "**/*/*"}, false},
		{"one-character names", baseline.Entry{Rule: "*", Path: "**/?"}, false},
		{"two characters or more", baseline.Entry{Rule: "*", Path: "**/??*"}, false},
		{"one directory", baseline.Entry{Rule: "*", Path: "a/**"}, false},
		{"one extension", baseline.Entry{Rule: "*", Path: "**/*.json"}, false},
	}

	paths := []string{"a", "x.json", "a/x.json", "b/c/d.yaml", ".claude/settings.json"}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fs := make([]schema.Finding, 0, len(paths))
			for _, p := range paths {
				fs = append(fs, finding("SCN-501", p, fpA, "u1"))
			}

			tc.entry.Reason, tc.entry.Source, tc.entry.Line = reason, repo, 3
			out := mustApply(t, fs, []baseline.Entry{tc.entry}, today)

			d, got := diag(out.Diagnostics, "suppression_broad")
			if got != tc.want {
				t.Fatalf("diagnostics = %q, want suppression_broad: %v", codes(out.Diagnostics), tc.want)
			}

			if got && (d.Class != "warning" || d.Path != repo || d.Line != 3) {
				t.Errorf("diagnostic = %+v, want a warning at %s line 3", d, repo)
			}

			// The warning changes no match; a broad entry does hide every path.
			if tc.want && len(out.Suppressed) != len(paths) {
				t.Errorf("suppressed %d of %d findings", len(out.Suppressed), len(paths))
			}
		})
	}
}

// TestSuppressionListing is acceptance criterion 4: each suppressed finding
// is in suppressed with the entry that matched, its reason included, in
// the JSON of the result.
func TestSuppressionListing(t *testing.T) {
	t.Parallel()

	yaml := head + "  - rule: SCN-5*\n    path: \"a/**\"\n    reason: " + reason +
		"\n    expires: 2026-12-31\n    ticket: SEC-1\n    owner: Alice\n"
	out := mustApply(t, []schema.Finding{
		finding("SCN-501", "a/x.json", fpA, "u1"), finding("SCN-502", "a/b/y.json", fpB, "u1"),
	}, mustParse(t, yaml), today)

	data, err := json.Marshal(schema.Result{Findings: out.Findings, Suppressed: out.Suppressed})
	if err != nil {
		t.Fatal(err)
	}

	var back struct {
		Findings   []json.RawMessage `json:"findings"`
		Suppressed []struct {
			Finding     struct{ Fingerprint string } `json:"finding"`
			Suppression map[string]string            `json:"suppression"`
		} `json:"suppressed"`
	}
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}

	if len(back.Findings) != 0 || len(back.Suppressed) != 2 {
		t.Fatalf("findings %d, suppressed %d; want 0, 2", len(back.Findings), len(back.Suppressed))
	}

	want := map[string]string{"rule": "SCN-5*", "path": "a/**", "reason": reason, "expires": "2026-12-31", "source": repo}
	for i, s := range back.Suppressed {
		if !reflect.DeepEqual(s.Suppression, want) {
			t.Errorf("suppressed[%d].suppression = %v, want %v", i, s.Suppression, want)
		}
	}

	if back.Suppressed[0].Finding.Fingerprint != fpA || back.Suppressed[1].Finding.Fingerprint != fpB {
		t.Errorf("suppressed findings are not in input order: %+v", back.Suppressed)
	}
}

// TestSuppressionSources is acceptance criterion 5: --ignore-repo-config
// drops the repository suppressions so that the finding is reported; a
// --config file replaces the repository file and is named as the source.
func TestSuppressionSources(t *testing.T) {
	t.Parallel()

	repoFile := []byte(head + "  - rule: SCN-501\n    reason: " + reason + "\n")
	fs := []schema.Finding{finding("SCN-501", "a/x.json", fpA, "u1")}

	entries, err := baseline.Load(baseline.Files{Repo: repoFile, IgnoreRepoConfig: true})
	if err != nil {
		t.Fatal(err)
	}

	if out := mustApply(t, fs, entries, today); len(out.Findings) != 1 || len(out.Suppressed) != 0 {
		t.Errorf("--ignore-repo-config: findings %d, suppressed %d; want 1, 0", len(out.Findings), len(out.Suppressed))
	}

	entries, err = baseline.Load(baseline.Files{Repo: repoFile})
	if err != nil {
		t.Fatal(err)
	}

	if out := mustApply(t, fs, entries, today); len(out.Suppressed) != 1 || out.Suppressed[0].Suppression.Source != repo {
		t.Errorf("repository file: suppressed = %+v, want one from %s", out.Suppressed, repo)
	}

	cfg := []byte(head + "  - rule: SCN-502\n    path: b/**\n    reason: " + reason + "\n")
	entries, err = baseline.Load(baseline.Files{Repo: repoFile, Config: cfg, ConfigName: "base/scan.yaml", IgnoreRepoConfig: true})
	if err != nil {
		t.Fatal(err)
	}

	if len(entries) != 1 || entries[0].Source != "base/scan.yaml" || entries[0].Rule != "SCN-502" {
		t.Errorf("--config entries = %+v, want only the SCN-502 entry of base/scan.yaml", entries)
	}

	if entries, err := baseline.Load(baseline.Files{Repo: []byte("schema: secruna.scan-config/v1\n")}); err != nil || len(entries) != 0 {
		t.Errorf("no suppress key: entries %v, err %v; want none", entries, err)
	}
}

func TestSuppressionWholeConfig(t *testing.T) {
	t.Parallel()

	valid := head + "  - rule: SCN-501\n    reason: " + reason + "\n"
	for name, data := range map[string]string{
		"missing schema":          strings.TrimPrefix(valid, "schema: secruna.scan-config/v1\n"),
		"unknown schema":          strings.Replace(valid, "/v1", "/v2", 1),
		"unknown key":             valid + "unrecognised: true\n",
		"duplicate suppress":      valid + "suppress: []\n",
		"duplicate schema":        valid + "schema: secruna.scan-config/v1\n",
		"unknown nested key":      valid + "rules:\n  unrecognised: true\n",
		"wrong nested type":       valid + "walk:\n  max_depth: false\n",
		"duplicate nested key":    valid + "rules:\n  custom: true\n  custom: false\n",
		"second document":         valid + "---\nschema: secruna.scan-config/v1\n",
		"no suppress unknown key": "schema: secruna.scan-config/v1\nunrecognised: true\n",
		"no schema no suppress":   "{}\n",
		"deep value":              valid + "walk: " + strings.Repeat("[", 65) + "0" + strings.Repeat("]", 65) + "\n",
		"cyclic alias":            valid + "rules: &cycle [*cycle]\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := config.Parse(context.Background(), []byte(data)); err == nil {
				t.Fatal("config.Parse accepted invalid fixture")
			}
			for _, explicit := range []bool{false, true} {
				files := baseline.Files{Repo: []byte(data)}
				if explicit {
					files = baseline.Files{Config: []byte(data), ConfigName: "base/scan.yaml"}
				}
				entries, err := baseline.Load(files)
				var inv *baseline.InvalidError
				if !errors.As(err, &inv) || inv.Code() != "suppression_invalid" || inv.ExitCode() != 2 || len(entries) != 0 {
					t.Fatalf("Load explicit=%v: entries=%d error=%v; want no entries, suppression_invalid, exit 2", explicit, len(entries), err)
				}
				if strings.Contains(err.Error(), "unrecognised") {
					t.Fatal("error echoes an unknown input key")
				}
			}
		})
	}
}

// TestSuppressionSyntaxErrorLine: a file that is not one YAML document is
// refused with the line of the fault, 0 when the YAML library names none, and
// without the library's text, which can quote the file.
func TestSuppressionSyntaxErrorLine(t *testing.T) {
	t.Parallel()

	const (
		syntax = "the configuration file is not valid YAML"
		second = "the configuration file must contain exactly one YAML document"
	)

	for name, tc := range map[string]struct {
		data string
		want baseline.Problem
	}{
		"nested value on one line": {head + "  - rule: SCN-501: marker\n", baseline.Problem{Line: 3, Reason: syntax}},
		"unclosed quote":           {head + "  - rule: \"marker\n", baseline.Problem{Line: 3, Reason: syntax}},
		"unknown anchor":           {head + "  - *marker\n", baseline.Problem{Line: 0, Reason: syntax}},
		"empty file":               {"", baseline.Problem{Line: 0, Reason: syntax}},
		"second document":          {head + "  []\n---\nmarker: 1\n", baseline.Problem{Line: 4, Reason: second}},
		"broken second document":   {head + "  []\n---\nrule: a: marker\n", baseline.Problem{Line: 5, Reason: syntax}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			entries, err := baseline.Parse([]byte(tc.data), repo)

			var inv *baseline.InvalidError
			if !errors.As(err, &inv) || entries != nil {
				t.Fatalf("Parse = %v, %v; want *InvalidError alone", entries, err)
			}

			if want := []baseline.Problem{tc.want}; !reflect.DeepEqual(inv.Problems, want) {
				t.Errorf("problems = %+v, want %+v", inv.Problems, want)
			}

			if strings.Contains(err.Error(), "marker") {
				t.Errorf("error %q echoes the input", err)
			}
		})
	}
}

func TestSuppressionConfigDatesAndBounds(t *testing.T) {
	t.Parallel()

	for _, date := range []string{today, `"` + today + `"`} {
		data := head + "  - rule: SCN-501\n    reason: " + reason + "\n    expires: " + date +
			"\n    ticket: " + strings.Repeat("é", 200) + "\n    owner: " + strings.Repeat("é", 200) +
			"\nrules:\n  custom: true\nwalk:\n  max_depth: 64\n"
		if _, err := config.Parse(context.Background(), []byte(data)); err != nil {
			t.Fatalf("config.Parse: %v", err)
		}
		entries := mustParse(t, data)
		if len(entries) != 1 || entries[0].Expires != today {
			t.Fatalf("entries = %+v, want one with unchanged date", entries)
		}
	}
}

// A deterministic bomb fixture; the test runner's timeout catches exponential
// backtracking without reading a clock in the test.
func TestSuppressionGlobBomb(t *testing.T) {
	t.Parallel()

	entries := mustParse(t, head+"  - rule: SCN-501\n    reason: "+reason+
		"\n    path: \""+strings.Repeat("**/a/", 30)+"b\"\n")
	fs := []schema.Finding{finding("SCN-501", strings.Repeat("a/", 60)+"c", fpA, "u1")}
	out := mustApply(t, fs, entries, today)
	if len(out.Findings) != 1 || len(out.Suppressed) != 0 {
		t.Fatal("nonmatching deep path was suppressed")
	}
	fs[0].Location.Path = strings.Repeat("a/", 60) + "b"
	out = mustApply(t, fs, entries, today)
	if len(out.Findings) != 0 || len(out.Suppressed) != 1 {
		t.Fatal("matching deep path was not suppressed")
	}
}

func TestSuppressionGlobSegments(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		pattern, path string
		want          bool
	}{
		{"a/**/b", "a/b", true},
		{"a/**/b", "a/x/y/b", true},
		{"a/**/b", "a/x/b/c", false},
		{"**/**", "a/b", true},
		{"**/a/**", "a", true},
		{"a/*/b", "a/b", false},
		{"a/[xy]?.json", "a/x1.json", true},
		{"a/[xy]?.json", "a/z1.json", false},
	} {
		entries := []baseline.Entry{{Rule: "SCN-501", Path: tc.pattern, Reason: reason}}
		out := mustApply(t, []schema.Finding{finding("SCN-501", tc.path, fpA, "u1")}, entries, today)
		if got := len(out.Suppressed) == 1; got != tc.want {
			t.Errorf("pattern %q path %q: suppressed=%v, want %v", tc.pattern, tc.path, got, tc.want)
		}
	}
}
