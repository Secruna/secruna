// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

// TestMessageRedactionKeepsProbeFormsOnly proves that the whole-message
// redaction of scan-engine.md §5.4 step 3 writes the probe form
// <secret:pattern> of a known pattern as the log form [REDACTED:pattern],
// which keeps the pattern name and which the last-line scan of §5.4 step 5
// does not redact again, and still redacts a secret in the rest of the
// message, including one written next to a probe form.
func TestMessageRedactionKeepsProbeFormsOnly(t *testing.T) {
	t.Parallel()
	r := scn501Rule(t)
	r.Report.Message = "{{redacted}} " + token(3) + " {{redacted}}" + token(5)
	r.Report.Evidence = map[string]rules.Evidence{
		"redacted": {From: "path:/env/GITHUB_TOKEN", Fn: "redact"},
	}
	got, err := Build(r, mcpRaws(t, r, ".mcp.json", render(skeletonDoc(token(0)), "  ", "\n")))
	if err != nil || len(got) != 1 {
		t.Fatalf("Build() = %d findings, %v; want 1", len(got), err)
	}
	msg := got[0].Message
	if strings.Count(msg, "[REDACTED:github_token]") != 2 || strings.Contains(msg, "<secret:") {
		t.Errorf("message %q does not write both probe forms in the log form", msg)
	}
	if late := secrets.Detect(msg, "message"); len(late) != 0 {
		t.Errorf("message %q would be redacted late: %v", msg, late)
	}
	if windows(msg, token(3), 10) || windows(msg, token(5), 10) {
		t.Errorf("message %q holds part of a secret", msg)
	}
}

// TestRedactMessageUnknownProbeForm proves that only the probe form of a
// pattern of the table is kept: any other <secret:...> text is redacted as
// free text, so a scanned value cannot hide a secret behind the form.
func TestRedactMessageUnknownProbeForm(t *testing.T) {
	t.Parallel()
	hidden := "<secret:" + token(7) + ">"
	if got := redactMessage("x " + hidden + " y"); strings.Contains(got, token(7)[4:]) {
		t.Errorf("redactMessage kept a secret inside an unknown probe form: %q", got)
	}
}

// TestEvidenceListsAndMapsAreBounded proves that a list or map evidence value
// is cut to maxEvidenceItems items, also for fn: keys, and that map keys are
// redacted (scan-engine.md §5.4 step 3).
func TestEvidenceListsAndMapsAreBounded(t *testing.T) {
	t.Parallel()
	const n = 3 * maxEvidenceItems
	items := make([]model.Value, n)
	members := make([]model.Member, n)
	for i := range n {
		items[i] = model.NewString(fmt.Sprintf("item-%04d", i), "", model.Loc{})
		members[i] = model.Member{Key: fmt.Sprintf("key-%04d", i), Value: model.NewInt(int64(i), model.Loc{})}
	}
	list, _ := must(t, "", model.NewList(items, model.Loc{})).([]any)
	m, _ := must(t, "", model.NewMap(members, model.Loc{})).(map[string]any)
	keys, _ := must(t, "keys", model.NewMap(members, model.Loc{})).([]any)
	if len(list) != maxEvidenceItems || len(m) != maxEvidenceItems || len(keys) != maxEvidenceItems {
		t.Errorf("evidence sizes = %d, %d, %d; want %d each", len(list), len(m), len(keys), maxEvidenceItems)
	}
	if list[0] != "item-0000" || keys[0] != "key-0000" || m["key-0000"] != int64(0) {
		t.Errorf("evidence does not keep the first items in order: %v %v", list[0], keys[0])
	}

	secretKey := model.NewMap([]model.Member{{Key: "k " + token(9), Value: model.NewBool(true, model.Loc{})}}, model.Loc{})
	for _, fn := range []string{"", "keys"} {
		out, err := json.Marshal(must(t, fn, secretKey))
		if err != nil || windows(string(out), token(9), 10) {
			t.Errorf("fn %q: map key not redacted: %s (%v)", fn, out, err)
		}
	}
}

// TestSecretSummaryEvidenceIsSummarise ties the production path of
// evidence.secret (a probe's Summary) to secrets.Summarise for patterns with
// and without a public prefix: the engine shows no more than the unit-tested
// summary.
func TestSecretSummaryEvidenceIsSummarise(t *testing.T) {
	t.Parallel()
	cases := []struct{ value, key string }{
		{token(1), ""},
		{"correct-horse-battery-staple", "password"},
	}
	for _, c := range cases {
		v := model.NewString(c.value, c.key, model.Loc{})
		probe, ok := v.Secret()
		if !ok {
			t.Fatalf("%q under key %q is not detected", c.value[:4], c.key)
		}
		got := must(t, "secret_summary", v)
		if want := secrets.Summarise(probe.Pattern(), c.value); got != want {
			t.Errorf("pattern %s: evidence = %+v, want %+v", probe.Pattern(), got, want)
		}
	}
}

// must is apply for the tests above; apply never fails for these functions.
func must(t *testing.T, fn string, v model.Value) any {
	t.Helper()
	out, err := apply(fn, v, maxEvidence)
	if err != nil {
		t.Fatalf("apply(%q) = %v", fn, err)
	}
	return out
}

// fingerprintFor is the fingerprint of an SCN-501 finding with this path,
// anchor and discriminator, computed here from the canonical object.
func fingerprintFor(path, anchor, discriminator string) string {
	return "sha256:" + sha256Hex(fmt.Sprintf(`{"anchor":%q,"discriminator":%q,"path":%q,"rule_id":"SCN-501","v":1}`, anchor, discriminator, path))
}

// skeletonRaw is the single hit of the walking-skeleton file.
func skeletonRaw(t *testing.T, r *rules.Rule) Raw {
	t.Helper()
	raws := mcpRaws(t, r, ".mcp.json", render(skeletonDoc(token(0)), "  ", "\n"))
	if len(raws) != 1 {
		t.Fatalf("%d hits, want 1", len(raws))
	}
	return raws[0]
}

// TestBuildSubjectLocation: with report.location subject the finding is at
// the subject node, not at the value that matched: its key, its span and its
// anchor are those of the server entry (scan-engine §5.1, §5.5).
func TestBuildSubjectLocation(t *testing.T) {
	t.Parallel()
	r := scn501Rule(t)
	r.Report.Location = "subject"
	got, err := Build(r, []Raw{skeletonRaw(t, r)})
	if err != nil || len(got) != 1 {
		t.Fatalf("Build() = %d findings, %v; want 1", len(got), err)
	}
	// The entry opens on line 3 after `    "github-literal": ` and closes with
	// the brace at column 5 of line 9; the end is exclusive.
	want := Location{
		Path: ".mcp.json", StartLine: 3, StartColumn: 23, EndLine: 9, EndColumn: 6,
		Key: "/mcpServers/github-literal", KeyFormat: KeyJSONPointer,
	}
	if diff := cmp.Diff(want, got[0].Location); diff != "" {
		t.Errorf("location (-want +got):\n%s", diff)
	}
	if want := fingerprintFor(".mcp.json", "key:/mcpServers/github-literal", ""); got[0].Fingerprint != want {
		t.Errorf("fingerprint = %s, want %s", got[0].Fingerprint, want)
	}
}

// TestBuildManagedPath: a managed file keeps its fixed absolute path, with /
// separators also for a Windows path, and that path is the one hashed
// (scan-engine §5.3). A managed path that leaves its directory is refused.
func TestBuildManagedPath(t *testing.T) {
	t.Parallel()
	r := scn501Rule(t)
	for _, tc := range []struct{ file, want string }{
		{"/etc/claude-code/managed-mcp.json", "/etc/claude-code/managed-mcp.json"},
		{"C:/Program Files/ClaudeCode/managed-mcp.json", "C:/Program Files/ClaudeCode/managed-mcp.json"},
		{`C:\Program Files\ClaudeCode\managed-mcp.json`, "C:/Program Files/ClaudeCode/managed-mcp.json"},
		{`\\files.example.com\policy\managed-mcp.json`, "//files.example.com/policy/managed-mcp.json"},
		{"/etc/claude-code/../managed-mcp.json", ""},
		{`C:\Program Files\..\managed-mcp.json`, ""},
	} {
		raw := skeletonRaw(t, r)
		raw.Hit.Node.File, raw.Hit.Node.Scope = tc.file, model.ScopeManaged
		got, err := Build(r, []Raw{raw})
		if tc.want == "" {
			if !errors.Is(err, ErrLocation) || got != nil {
				t.Errorf("%s: Build() = %d findings, %v; want none and ErrLocation", tc.file, len(got), err)
			}
			continue
		}
		if err != nil || len(got) != 1 {
			t.Fatalf("%s: Build() = %d findings, %v; want 1", tc.file, len(got), err)
		}
		fp := fingerprintFor(tc.want, "key:/mcpServers/github-literal/env/GITHUB_TOKEN", "")
		if got[0].Location.Path != tc.want || got[0].Fingerprint != fp || got[0].Scope != "managed" {
			t.Errorf("%s: path, fingerprint, scope = %s, %s, %s; want %s, %s, managed", tc.file, got[0].Location.Path, got[0].Fingerprint, got[0].Scope, tc.want, fp)
		}
	}
}

// TestBuildAnchorsHomeAsTilde: a declarative hit below a project key of
// ~/.claude.json, which is an absolute path, has the same fingerprint for
// every home directory (scan-engine §5.5).
func TestBuildAnchorsHomeAsTilde(t *testing.T) {
	t.Parallel()
	r := scn501Rule(t)
	want := fingerprintFor("~/.claude.json", "key:/projects/~0~1dev~1app/mcpServers/github-literal/env/GITHUB_TOKEN", "")
	for _, home := range []string{"/home/alice", "/Users/bob"} {
		raw := skeletonRaw(t, r)
		raw.Hit.Node.File, raw.Hit.Node.Scope, raw.Hit.Node.Unit = "~/.claude.json", model.ScopeLocal, "user"
		raw.Origin.Home = home
		raw.Origin.Base = []Segment{{Name: "projects"}, {Name: home + "/dev/app"}, {Name: "mcpServers"}, {Name: "github-literal"}}
		got, err := Build(r, []Raw{raw})
		if err != nil || len(got) != 1 {
			t.Fatalf("home %s: Build() = %d findings, %v; want 1", home, len(got), err)
		}
		if got[0].Fingerprint != want || got[0].ID != findingID("user", want) {
			t.Errorf("home %s: fingerprint, id = %s, %s; want %s, %s", home, got[0].Fingerprint, got[0].ID, want, findingID("user", want))
		}
	}
}

// TestBuildKeepsBackslashInFileName: a backslash is a legal character of a
// POSIX file name. It is not turned into a separator, so the finding names
// the real file and never shares the identity of a file in a directory.
func TestBuildKeepsBackslashInFileName(t *testing.T) {
	t.Parallel()
	r := scn501Rule(t)
	var raws []Raw
	for _, file := range []string{`conf\mcp.json`, "conf/mcp.json", `..\mcp.json`} {
		raw := skeletonRaw(t, r)
		raw.Hit.Node.File = file
		raws = append(raws, raw)
	}
	got, err := Build(r, raws)
	if err != nil || len(got) != len(raws) {
		t.Fatalf("Build() = %d findings, %v; want %d", len(got), err, len(raws))
	}
	for i, f := range got {
		file := raws[i].Hit.Node.File
		want := fingerprintFor(file, "key:/mcpServers/github-literal/env/GITHUB_TOKEN", "")
		if f.Location.Path != file || f.Fingerprint != want {
			t.Errorf("%s: path, fingerprint = %s, %s; want the file name unchanged and %s", file, f.Location.Path, f.Fingerprint, want)
		}
	}
}

// TestBuildNumberingAvoidsRenderedDiscriminators: the #n of a duplicate never
// equals the discriminator that another finding renders by itself. The other
// finding keeps its own identity in every order of the hits, and the
// duplicate takes the next free number.
func TestBuildNumberingAvoidsRenderedDiscriminators(t *testing.T) {
	t.Parallel()
	const anchor = "key:/mcpServers/github-literal/env/GITHUB_TOKEN"
	r := scn501Rule(t)
	disc := "{{branch}}"
	r.Report.Fingerprint = &rules.Fingerprint{Discriminator: &disc}
	r.Report.Evidence = map[string]rules.Evidence{"branch": {From: "branch"}}
	r.Report.Message = "{{branch}}"
	base := skeletonRaw(t, r)
	for _, tc := range []struct{ hits, want []string }{
		{[]string{"x", "x", "x"}, []string{"x", "x#1", "x#2"}},
		{[]string{"x", "x#1", "x"}, []string{"x", "x#1", "x#2"}},
		{[]string{"x", "x", "x#1", "x"}, []string{"x", "x#2", "x#1", "x#3"}},
		{[]string{"x#1", "x", "x", "x#1"}, []string{"x#1", "x", "x#2", "x#1#1"}},
	} {
		raws := make([]Raw, len(tc.hits))
		for i, branch := range tc.hits {
			raws[i] = base
			raws[i].Branch = branch
		}
		got, err := Build(r, raws)
		if err != nil {
			t.Fatalf("%v: %v", tc.hits, err)
		}
		var fps, want []string
		for _, f := range got {
			fps = append(fps, f.Fingerprint)
		}
		for _, d := range tc.want {
			want = append(want, fingerprintFor(".mcp.json", anchor, d))
		}
		if diff := cmp.Diff(want, fps); diff != "" {
			t.Errorf("%v: fingerprints of %v (-want +got):\n%s", tc.hits, tc.want, diff)
		}
	}
}

// TestScanFingerprintIgnoresCheckout runs discovery, parsing and evaluation
// over the same repository checked out in two directories, once with CRLF
// line endings and another indentation: the fingerprints are the same fixed
// values, also for a file in a subdirectory. The values are constants, so a
// run on another operating system proves the same for its path separator.
func TestScanFingerprintIgnoresCheckout(t *testing.T) {
	const anchor = "key:/mcpServers/github-literal/env/GITHUB_TOKEN"
	want := []string{fingerprintFor(".cursor/mcp.json", anchor, ""), skeletonFingerprint}
	slices.Sort(want)
	for _, tc := range []struct{ name, indent, nl string }{{"LF", "  ", "\n"}, {"CRLF and tabs", "\t", "\r\n"}} {
		t.Run(tc.name, func(t *testing.T) {
			data := render(skeletonDoc(token(0)), tc.indent, tc.nl)
			root := writeRepo(t, map[string]string{".mcp.json": data, ".cursor/mcp.json": data})
			res, err := Scan(t.Context(), Options{Paths: []string{root}, Scope: "repo", Rules: []*rules.Rule{scn501Rule(t)}})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, f := range res.Findings {
				got = append(got, f.Fingerprint)
				if strings.Contains(f.Location.Path, filepath.Base(root)) {
					t.Errorf("path %s holds the checkout directory", f.Location.Path)
				}
			}
			slices.Sort(got)
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("fingerprints (-want +got):\n%s", diff)
			}
		})
	}
}

// TestBuildHomeSpellings: the home directory of a project key of
// ~/.claude.json is replaced by ~ in the anchor and in location.key however
// the home and the key are spelled, for declarative and detector locations
// (scan-engine §5.3, §5.5). A directory that only starts with the same
// characters is not below the home.
func TestBuildHomeSpellings(t *testing.T) {
	t.Parallel()
	r := scn501Rule(t)
	for _, tc := range []struct{ home, project, want string }{
		{"/home/alice", "/home/alice/dev/app", "~/dev/app"},
		{"/home/alice/", "/home/alice/dev/app", "~/dev/app"},
		{"/home/alice", "/home/alice", "~"},
		{"/home/alice/", "/home/alice", "~"},
		{`C:\Users\alice`, "C:/Users/alice/dev/app", "~/dev/app"},
		{`C:\Users\alice\`, `C:\Users\alice\dev\app`, "~/dev/app"},
		{"C:/Users/alice", `c:\users\Alice\dev\app`, "~/dev/app"},
		{`\\files.example.com\alice`, "//files.example.com/alice/dev", "~/dev"},
		{`C:\Users\alice`, `C:\Users\alicent\app`, `C:\Users\alicent\app`},
		{"/home/alice", "/home/alicent/app", "/home/alicent/app"},
		{"/home/alice", "/home/Alice/app", "/home/Alice/app"},
		{"/home/alice", `/home/alice\app`, `/home/alice\app`},
		{"/", "/work/app", "/work/app"},
	} {
		key := "/projects/" + escape(tc.want) + "/mcpServers/github-literal/env/GITHUB_TOKEN"
		raw := skeletonRaw(t, r)
		raw.Hit.Node.File, raw.Hit.Node.Scope, raw.Hit.Node.Unit = "~/.claude.json", model.ScopeLocal, "user"
		raw.Origin.Home = tc.home
		raw.Origin.Base = []Segment{{Name: "projects"}, {Name: tc.project}, {Name: "mcpServers"}, {Name: "github-literal"}}
		got, err := Build(r, []Raw{raw})
		if err != nil || len(got) != 1 {
			t.Fatalf("home %s, project %s: Build() = %d findings, %v; want 1", tc.home, tc.project, len(got), err)
		}
		if got[0].Location.Key != key {
			t.Errorf("home %s, project %s: location.key = %s, want %s", tc.home, tc.project, got[0].Location.Key, key)
		}
		if want := fingerprintFor("~/.claude.json", "key:"+key, ""); got[0].Fingerprint != want {
			t.Errorf("home %s, project %s: fingerprint = %s, want that of %s", tc.home, tc.project, got[0].Fingerprint, key)
		}

		at := rules.Location{Path: "~/.claude.json", Line: 1, Pointer: "/projects/" + escape(tc.project) + "/mcpServers/github-literal/env/GITHUB_TOKEN"}
		loc, anchor, err := detectorLocation(at, tc.home)
		if err != nil || loc.Key != key || anchor != "key:"+key {
			t.Errorf("home %s, project %s: detectorLocation() = %s, %s, %v; want key %s", tc.home, tc.project, loc.Key, anchor, err, key)
		}
	}
}

// TestBuildRefusesMissingBase: a node that states its pointer in the file
// needs an origin with that base. Without it the key would be relative to the
// node, and the finding would have the identity of another place.
func TestBuildRefusesMissingBase(t *testing.T) {
	t.Parallel()
	r := scn501Rule(t)
	for _, mode := range []string{"value", "subject"} {
		r.Report.Location = mode
		raw := skeletonRaw(t, r)
		raw.Hit.Node.Fields = append(slices.Clone(raw.Hit.Node.Fields),
			model.Member{Key: "key", Value: model.NewString("/mcpServers/github-literal", "", model.Loc{})})
		if got, err := Build(r, []Raw{raw}); err != nil || len(got) != 1 {
			t.Errorf("%s: with a base: Build() = %d findings, %v; want 1", mode, len(got), err)
		}
		raw.Origin.Base = nil
		if got, err := Build(r, []Raw{raw}); !errors.Is(err, ErrLocation) || got != nil {
			t.Errorf("%s: without a base: Build() = %d findings, %v; want none and ErrLocation", mode, len(got), err)
		}
	}
}

// TestRefusedHitLeavesRuleNotAssessed: a server whose name cannot be
// fingerprinted, beside a real finding of the same rule, never makes the unit
// look clean: the rule is reported as not assessed.
func TestRefusedHitLeavesRuleNotAssessed(t *testing.T) {
	t.Parallel()
	r := scn501Rule(t)
	node := func(name string) model.Node {
		n := skeletonRaw(t, r).Hit.Node
		n.Fields = append(slices.Clone(n.Fields), model.Member{Key: "key", Value: model.NewString("/mcpServers/"+name, "", model.Loc{})})
		return n
	}
	literal, decoy := node("github-literal"), node("\u0441\u0435\u0440\u0432\u0435\u0440")
	fs, na, err := runRule(t.Context(), r, acme, rules.Unit{Nodes: []model.Node{literal}})
	if err != nil || len(fs) != 1 || len(na) != 0 {
		t.Fatalf("without the decoy: %d findings, %v, %v; want 1 finding", len(fs), na, err)
	}
	fs, na, err = runRule(t.Context(), r, acme, rules.Unit{Nodes: []model.Node{literal, decoy}})
	want := []schema.NotAssessed{{RuleID: r.ID, Unit: acme, Reason: "rule_skipped", Detail: detailBuild}}
	if diff := cmp.Diff(want, na); err != nil || len(fs) != 0 || diff != "" {
		t.Errorf("with the decoy: %d findings, %v; not_assessed (-want +got):\n%s", len(fs), err, diff)
	}
}

// TestMessageTruncationKeepsMarkersWhole: a cut of a message or of a value in
// it never goes through a redaction marker (guard-classification §8.4); the
// text ends before the marker instead.
func TestMessageTruncationKeepsMarkersWhole(t *testing.T) {
	t.Parallel()
	const lead = "caf\u00e9 "
	marker := secrets.Redact(token(2))
	if !strings.HasPrefix(marker, "[REDACTED:github_token ") {
		t.Fatalf("the token is not detected: %q", marker)
	}
	whole := []rune(lead + marker + " end")
	start, stop := len([]rune(lead)), len([]rune(lead+marker))
	for limit := 1; limit <= len(whole); limit++ {
		want := string(whole[:limit])
		if limit > start && limit < stop {
			want = lead
		}
		if got := cutMessage(string(whole), limit); got != want {
			t.Errorf("limit %d: %q, want %q", limit, got, want)
		}
	}

	for _, m := range []string{marker, "[REDACTED:password_pair]", "<secret:github_token>"} {
		fill := strings.Repeat("- ", maxMessageValue/2-5)
		if got, err := expand("{{v}}|", map[string]any{"v": fill + m}, maxMessageValue, true); err != nil || got != fill+"|" {
			t.Errorf("message value = %q, %v; want %q", got, err, fill+"|")
		}
	}

	r := lineRule()
	fill := strings.Repeat("- ", maxMessage/2-5)
	r.Report.Message = fill + token(2)
	got, err := Build(r, []Raw{lineRaw("x")})
	if err != nil || len(got) != 1 || got[0].Message != fill {
		t.Errorf("Build() = %+v, %v; want one finding whose message ends before the marker", got, err)
	}

	// Text that only resembles a marker is cut like any other text.
	for _, s := range []string{"[REDACTED:no closing bracket", "[REDACTED:two words]", "<secret:>"} {
		if got := cutMessage(s, 5); got != s[:5] {
			t.Errorf("cutMessage(%q, 5) = %q, want %q", s, got, s[:5])
		}
	}
}

// TestMessageNamesPatternInsideList: the probe form in a list or map that a
// message renders as JSON keeps its pattern name, as it does on its own.
func TestMessageNamesPatternInsideList(t *testing.T) {
	t.Parallel()
	r := scn501Rule(t)
	r.Report.Message = "{{env}}"
	r.Report.Evidence = map[string]rules.Evidence{"env": {From: "path:/env", Fn: "redact"}}
	got, err := Build(r, []Raw{skeletonRaw(t, r)})
	if err != nil || len(got) != 1 {
		t.Fatalf("Build() = %d findings, %v; want 1", len(got), err)
	}
	if want := `{"GITHUB_TOKEN":"[REDACTED:github_token]"}`; got[0].Message != want {
		t.Errorf("message = %q, want %q", got[0].Message, want)
	}
}

// TestDiscriminatorRenderingIsFixed: a list or map in a discriminator keeps
// the JSON escapes that existing fingerprints were computed with.
func TestDiscriminatorRenderingIsFixed(t *testing.T) {
	t.Parallel()
	got, err := expand("{{v}}", map[string]any{"v": []any{"a<b>&c"}}, 0, false)
	if want := `["a\u003cb\u003e\u0026c"]`; err != nil || got != want {
		t.Errorf("expand() = %q, %v; want %q", got, err, want)
	}
}

// TestBuiltinMessagesAreNotRedactedAsProse: the redaction of a whole message
// (scan-engine §5.4 step 3) leaves the words of every built-in template
// alone, so that a sentence such as "token: ..." is found here and reworded
// instead of being shown with a hole.
func TestBuiltinMessagesAreNotRedactedAsProse(t *testing.T) {
	t.Parallel()
	all, err := new(rules.Catalogue).Rules()
	if err != nil || len(all) == 0 {
		t.Fatalf("Rules() = %d rules, %v", len(all), err)
	}
	for _, r := range all {
		for _, value := range []string{"acme", "example-value", "null"} {
			ev := map[string]any{}
			for name, def := range r.Report.Evidence {
				ev[name] = value
				if def.Fn == "secret_summary" {
					ev[name] = secrets.Summary{Pattern: "github_token", Prefix4: "ghp_", Length: 32, SHA256Prefix: "0123abcd"}
				}
			}
			msg, err := expand(r.Report.Message, ev, maxMessageValue, true)
			if err != nil {
				t.Errorf("%s: %v", r.ID, err)
				continue
			}
			if got := redactMessage(msg); got != msg {
				t.Errorf("%s: message %q is redacted to %q", r.ID, msg, got)
			}
		}
	}
}
