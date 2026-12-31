// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sarif

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/schema"
)

// withUnits returns oneResult(fs...) with the given unit ids.
func withUnits(ids []string, fs ...schema.Finding) *schema.Result {
	res := oneResult(fs...)

	list := make([]map[string]string, 0, len(ids))
	for _, id := range ids {
		list = append(list, map[string]string{"id": id})
	}

	res.Units, _ = json.Marshal(list)

	return res
}

func unitList(n int) []string {
	ids := make([]string, 0, n)
	for i := range n {
		ids = append(ids, fmt.Sprintf("github.com/acme/app%02d", i))
	}

	return ids
}

// TestRunLimit: more than 20 runs in one file is ErrTooManyRuns naming
// --sarif-split; 20 fit; with Split every run is its own file.
func TestRunLimit(t *testing.T) {
	t.Parallel()

	if _, _, err := Files(withUnits(unitList(21)), Options{}); !errors.Is(err, ErrTooManyRuns) || !strings.Contains(err.Error(), "--sarif-split") {
		t.Fatalf("21 units without split: err = %v, want ErrTooManyRuns naming --sarif-split", err)
	}

	files, _, err := Files(withUnits(unitList(20)), Options{})
	if err != nil || len(files) != 1 || files[0].Name != "" {
		t.Fatalf("20 units: files = %d, err = %v; want one unnamed file", len(files), err)
	}

	if n := len(decodeLog(t, files[0].Data).Runs); n != 20 {
		t.Errorf("20 units: runs = %d, want 20", n)
	}

	files, _, err = Files(withUnits(unitList(21)), Options{Split: true})
	if err != nil || len(files) != 21 {
		t.Fatalf("21 units with split: files = %d, err = %v; want 21", len(files), err)
	}

	for i, f := range files {
		l := decodeLog(t, f.Data)
		if len(l.Runs) != 1 || l.Runs[0].AutomationDetails.ID != "secruna-scan/"+unitList(21)[i]+"/" {
			t.Errorf("file %s: runs %d, id %q", f.Name, len(l.Runs), l.Runs[0].AutomationDetails.ID)
		}
	}

	// The user run counts towards the limit of one file.
	user := oneFinding()
	user.Scope, user.Location.Path = "user", "~/.claude/settings.json"

	if _, _, err := Files(withUnits(unitList(20), user), Options{IncludeUser: true}); !errors.Is(err, ErrTooManyRuns) {
		t.Errorf("20 units and the user run: err = %v, want ErrTooManyRuns", err)
	}
}

// TestSplitNames: a split file is named after its unit id with / replaced by
// _; ids that would collide or name a path are refused.
func TestSplitNames(t *testing.T) {
	t.Parallel()

	user := oneFinding()
	user.Scope, user.Location.Path = "user", "~/.claude/settings.json"

	files, _, err := Files(withUnits([]string{"github.com/acme/app", "local/tool"}, user), Options{Split: true, IncludeUser: true})
	if err != nil {
		t.Fatalf("Files: %v", err)
	}

	var names []string
	for _, f := range files {
		names = append(names, f.Name)
	}

	if want := []string{"github.com_acme_app.sarif", "local_tool.sarif", "user.sarif"}; !reflect.DeepEqual(names, want) {
		t.Errorf("names = %q, want %q", names, want)
	}

	for _, tc := range []struct {
		ids []string
		ok  bool
	}{
		{[]string{"a/b_c", "a_b/c"}, false},        // both a_b_c.sarif
		{[]string{`local/a\b`}, false},             // backslash
		{[]string{"local/a:b"}, false},             // drive or stream separator
		{[]string{"local/a\x00b"}, false},          // control character
		{[]string{"user", "github.com/a/b"}, true}, // the user unit's run is the logical user run: one user.sarif
		{[]string{"github.com/a/b", "local"}, true},
	} {
		_, _, err := Files(withUnits(tc.ids, user), Options{Split: true, IncludeUser: true})
		if tc.ok != (err == nil) || (!tc.ok && !errors.Is(err, ErrSplitName)) {
			t.Errorf("ids %q: err = %v, want ok %v or ErrSplitName", tc.ids, err, tc.ok)
		}
	}
}

// fp returns a distinct well-formed fingerprint for i.
func fp(i int) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%d", i))
	return fmt.Sprintf("sha256:%x", sum)
}

// TestTruncation: a run of 5,200 results keeps 5,000, drops the 200 lowest
// severity results (the later ones first within a severity) and warns
// sarif_truncated, in the run and to the caller.
func TestTruncation(t *testing.T) {
	t.Parallel()

	// 4,950 high, 100 medium and 150 low, interleaved: the 150 low and the
	// last 50 medium go.
	var fs []schema.Finding

	sev := func(i int) string {
		switch {
		case i%26 == 0 && i/26 < 150:
			return "low"
		case i%26 == 1 && i/26 < 100:
			return "medium"
		default:
			return "high"
		}
	}

	for i := range 5200 {
		f := oneFinding()
		f.ID, f.Severity, f.Fingerprint = fmt.Sprintf("f_%012d", i), sev(i), fp(i)
		fs = append(fs, f)
	}

	files, diags, err := Files(oneResult(fs...), Options{})
	if err != nil {
		t.Fatalf("Files: %v", err)
	}

	run := decodeLog(t, files[0].Data).Runs[0]
	if len(run.Results) != maxResults {
		t.Fatalf("results = %d, want %d", len(run.Results), maxResults)
	}

	count := map[string]int{}
	lastMedium := ""

	for _, r := range run.Results {
		count[r.Properties.SecrunaSeverity]++

		if r.Properties.SecrunaSeverity == "medium" {
			lastMedium = r.Properties.FindingID
		}
	}

	if want := map[string]int{"high": 4950, "medium": 50}; !reflect.DeepEqual(count, want) {
		t.Errorf("kept severities = %v, want %v", count, want)
	}

	if want := fmt.Sprintf("f_%012d", 49*26+1); lastMedium != want {
		t.Errorf("last kept medium = %s, want %s (earlier results win a tie)", lastMedium, want)
	}

	// Input order is kept for the results that stay.
	for i := 1; i < len(run.Results); i++ {
		if run.Results[i-1].Properties.FindingID >= run.Results[i].Properties.FindingID {
			t.Fatalf("results out of input order at %d", i)
		}
	}

	if len(diags) != 1 || diags[0].Code != CodeTruncated || diags[0].Class != "warning" || diags[0].Unit != "github.com/acme/app" ||
		!strings.Contains(diags[0].Message, "200") {
		t.Errorf("diagnostics = %+v, want one sarif_truncated warning for 200 results", diags)
	}

	found := false

	for _, n := range run.Invocations[0].Notifications {
		found = found || (n.Descriptor.ID == CodeTruncated && n.Level == "warning")
	}

	if !found {
		t.Error("run has no sarif_truncated notification")
	}

	// At the limit nothing is dropped and nothing is said.
	if _, diags, err := Files(oneResult(fs[:maxResults]...), Options{}); err != nil || len(diags) != 0 {
		t.Errorf("5,000 results: diags %v, err %v; want none", diags, err)
	}
}

// TestRuleLimit: truncation precedes descriptor collection, so even more than
// 25,000 distinct rules cannot exceed the code-scanning rule limit.
func TestRuleLimit(t *testing.T) {
	t.Parallel()

	fs := make([]schema.Finding, 25001)
	metadata := make(map[string]Rule, len(fs))
	for i := range fs {
		f := oneFinding()
		f.RuleID, f.Fingerprint = fmt.Sprintf("ACME-%05d", i), fp(i)
		fs[i] = f
		metadata[f.RuleID] = Rule{Title: "Rule metadata"}
	}

	files, diags, err := Files(oneResult(fs...), Options{Rules: metadata})
	if err != nil {
		t.Fatalf("Files: %v", err)
	}

	run := decodeLog(t, files[0].Data).Runs[0]
	if len(run.Results) != maxResults || len(run.Tool.Driver.Rules) != maxResults {
		t.Fatalf("results = %d, rules = %d; want %d each", len(run.Results), len(run.Tool.Driver.Rules), maxResults)
	}

	for i, result := range run.Results {
		d := run.Tool.Driver.Rules[result.RuleIndex]
		if d.ID != fs[i].RuleID || result.RuleID != d.ID || d.ShortDescription.Text != "Rule metadata" {
			t.Fatalf("result %d: descriptor does not match the retained finding and its metadata", i)
		}
	}

	if len(diags) != 1 || diags[0].Code != CodeTruncated {
		t.Errorf("diagnostics = %+v, want one sarif_truncated warning", diags)
	}
}

// TestSizeEstimate: a file whose gzip size exceeds the limit is ErrTooLarge
// naming --sarif-split; the estimate is the real gzip size, so compressible
// data passes where random data of the same length fails.
func TestSizeEstimate(t *testing.T) {
	t.Parallel()

	random := make([]byte, 0, 4096)
	for i := 0; len(random) < 4096; i++ {
		sum := sha256.Sum256(fmt.Appendf(nil, "%d", i))
		random = append(random, sum[:]...)
	}

	if err := checkSize(bytes.Repeat([]byte("a"), 4096), 1024); err != nil {
		t.Errorf("compressible 4 KiB under a 1 KiB limit: %v", err)
	}

	if err := checkSize(random, 1024); !errors.Is(err, ErrTooLarge) || !strings.Contains(err.Error(), "--sarif-split") {
		t.Errorf("random 4 KiB under a 1 KiB limit: err = %v, want ErrTooLarge naming --sarif-split", err)
	}

	if _, _, err := Files(oneResult(oneFinding()), Options{gzipLimit: 64}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("Files under a 64-byte limit: err = %v, want ErrTooLarge", err)
	}

	// A split file cannot be split further, so the error does not advise it.
	if _, _, err := Files(oneResult(oneFinding()), Options{Split: true, gzipLimit: 64}); !errors.Is(err, ErrUnitTooLarge) || strings.Contains(err.Error(), "--sarif-split") {
		t.Errorf("split file under a 64-byte limit: err = %v, want ErrUnitTooLarge without --sarif-split", err)
	}

	if _, _, err := Files(oneResult(oneFinding()), Options{}); err != nil {
		t.Errorf("Files under the 10 MB limit: %v", err)
	}

	if maxGzipBytes != 10*1024*1024 {
		t.Errorf("maxGzipBytes = %d, want 10 MiB", maxGzipBytes)
	}
}

// TestUserScopeRun: user-scope findings are absent by default; with
// IncludeUser they form a separate run with file:// URIs of the logical path
// and no %SRCROOT%.
func TestUserScopeRun(t *testing.T) {
	t.Parallel()

	project, user := oneFinding(), oneFinding()
	user.ID, user.Scope, user.RuleID = "f_000000000009", "user", "SCN-502"
	user.Location.Path = "~/.claude/settings.json"
	user.RelatedLocations = []schema.RelatedLocation{{Path: "~/.claude.json", StartLine: 2, Label: "Also here"}}
	user.Fingerprint = fp(9)

	out, err := Render(oneResult(project, user), Options{})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	if l := decodeLog(t, out); len(l.Runs) != 1 || len(l.Runs[0].Results) != 1 || bytes.Contains(out, []byte("f_000000000009")) {
		t.Fatalf("default: user-scope finding present or wrong runs:\n%s", out)
	}

	out, err = Render(oneResult(project, user), Options{IncludeUser: true})
	if err != nil {
		t.Fatalf("Render with IncludeUser: %v", err)
	}

	if err := validateOASIS(t, out); err != nil {
		t.Fatalf("validate: %v", err)
	}

	l := decodeLog(t, out)
	if len(l.Runs) != 2 || len(l.Runs[0].Results) != 1 || l.Runs[0].Results[0].Properties.Scope != "project" {
		t.Fatalf("runs = %d; want the project run then the user run", len(l.Runs))
	}

	ur := l.Runs[1]
	if ur.AutomationDetails.ID != "secruna-scan/user/" || len(ur.Results) != 1 {
		t.Fatalf("user run: id %q, results %d", ur.AutomationDetails.ID, len(ur.Results))
	}

	loc := ur.Results[0].Locations[0].PhysicalLocation.ArtifactLocation
	if loc.URI != "file://~/.claude/settings.json" || loc.URIBaseID != "" {
		t.Errorf("user location = %+v, want file://~/.claude/settings.json without a base", loc)
	}

	if rl := ur.Results[0].RelatedLocations; len(rl) != 1 || rl[0].PhysicalLocation.ArtifactLocation.URI != "file://~/.claude.json" {
		t.Errorf("user related locations = %+v", rl)
	}

	raw := decodeAny(t, out)["runs"].([]any)[1]

	rawRun, _ := json.Marshal(raw)
	if bytes.Contains(rawRun, []byte("%SRCROOT%")) || bytes.Contains(rawRun, []byte("originalUriBaseIds")) {
		t.Errorf("user run mentions %%SRCROOT%%:\n%s", rawRun)
	}

	for _, p := range []string{"", "../x.json", `~\x.json`, "https://example.com/x"} {
		bad := user
		bad.Location.Path = p

		if _, err := Render(oneResult(project, bad), Options{IncludeUser: true}); !errors.Is(err, ErrPath) {
			t.Errorf("user path %q: err = %v, want ErrPath", p, err)
		}
	}
}

// TestLabelledUserUnit: units named user:<label>, one or several, are user
// units: with IncludeUser every finding in them, whatever its scope, goes to
// the logical run of its own unit; without it they are left out.
func TestLabelledUserUnit(t *testing.T) {
	t.Parallel()

	fs := []schema.Finding{oneFinding()}

	for i, tc := range []struct{ unit, scope, path string }{
		{"user:laptop", "user", "~/.claude/settings.json"},
		{"user:laptop", "local", "~/.claude.json"},
		{"user:desktop", "managed", "/etc/claude-code/managed-mcp.json"},
	} {
		f := oneFinding()
		f.Unit, f.Scope, f.Location.Path, f.Fingerprint = tc.unit, tc.scope, tc.path, fp(i)
		fs = append(fs, f)
	}

	res := withUnits([]string{"github.com/acme/app", "user:desktop", "user:laptop"}, fs...)
	res.Diagnostics = []schema.Diagnostic{{Code: "parse_error", Class: "error", Unit: "user:laptop", Path: "~/.claude.json", Message: "m"}}

	for _, tc := range []struct {
		include bool
		want    map[string]int
	}{
		{false, map[string]int{"secruna-scan/github.com/acme/app/": 1, "secruna-scan/user:desktop/": 0, "secruna-scan/user:laptop/": 0}},
		{true, map[string]int{"secruna-scan/github.com/acme/app/": 1, "secruna-scan/user:desktop/": 1, "secruna-scan/user:laptop/": 2}},
	} {
		out, err := Render(res, Options{IncludeUser: tc.include})
		if err != nil {
			t.Fatalf("include %v: %v", tc.include, err)
		}

		if err := validateOASIS(t, out); err != nil {
			t.Fatalf("include %v: validate: %v", tc.include, err)
		}

		got := map[string]int{}

		for _, r := range decodeLog(t, out).Runs {
			id := r.AutomationDetails.ID
			got[id] = len(r.Results)

			if tc.include && strings.Contains(id, "/user:") && len(r.OriginalURIBaseIDs) != 0 {
				t.Errorf("run %s has a base URI", id)
			}

			if n := len(r.Invocations[0].Notifications); strings.HasSuffix(id, "user:laptop/") != (n == 1) {
				t.Errorf("include %v: run %s has %d notifications", tc.include, id, n)
			}
		}

		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("include %v: results per run = %v, want %v", tc.include, got, tc.want)
		}
	}

	// The ':' before the label is not a file-name character on every system.
	files, _, err := Files(res, Options{Split: true, IncludeUser: true})
	if err != nil {
		t.Fatalf("split: %v", err)
	}

	var names []string
	for _, f := range files {
		names = append(names, f.Name)
	}

	if want := []string{"github.com_acme_app.sarif", "user_desktop.sarif", "user_laptop.sarif"}; !reflect.DeepEqual(names, want) {
		t.Errorf("names = %q, want %q", names, want)
	}

	if _, _, err := Files(withUnits([]string{"user/laptop", "user:laptop"}), Options{Split: true}); !errors.Is(err, ErrSplitName) {
		t.Errorf("two units with one file name: err = %v, want ErrSplitName", err)
	}
}

// TestCategory: --sarif-category replaces the prefix of every
// automationDetails.id, the user run's included.
func TestCategory(t *testing.T) {
	t.Parallel()

	user := oneFinding()
	user.Scope, user.Location.Path = "user", "~/.claude/settings.json"

	out, err := Render(withUnits([]string{"github.com/acme/app", "local/tool"}, oneFinding(), user), Options{Category: "x", IncludeUser: true})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	runs := decodeLog(t, out).Runs
	if len(runs) != 3 {
		t.Fatalf("runs = %d, want 3", len(runs))
	}

	for _, r := range runs {
		if !strings.HasPrefix(r.AutomationDetails.ID, "x/") {
			t.Errorf("automationDetails.id = %q, want prefix x/", r.AutomationDetails.ID)
		}
	}
}
