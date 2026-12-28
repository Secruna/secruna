// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"errors"
	"io/fs"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
)

// builtinListNames are the embedded data lists (scan-engine §4.11).
func builtinListNames() []string {
	return []string{
		"agent_credential_env", "bypass_flags", "claude_endpoint_env", "claude_helper_keys", "claude_telemetry_env", "credential_dirs",
		"downloader_programs", "gha_agent_actions", "gha_agent_clis",
		"gha_agent_credential_inputs", "gha_branch_like_refs", "gha_head_ref_contexts", "gha_trigger_classes",
		"gha_untrusted_contexts", "github_mcp_packages", "imperative_instruction_patterns", "interpreter_programs",
		"introspect_images", // pinned images of stdio introspection (scan-engine §8.6)
		"official_marketplaces", "package_runners", "pre_execution_events",
		"publish_command_prefixes",
		"redirect_env", // SCN-711
	}
}

// TestDataLists: the embedded lists are exactly builtinListNames (only
// official_marketplaces may be empty), each decodes into DataList without an
// unknown field and passes the shape checks, and each is printed with its
// entry count.
func TestDataLists(t *testing.T) {
	t.Parallel()
	lists, err := BuiltinDataLists()
	if err != nil {
		t.Fatalf("BuiltinDataLists: %v", err)
	}
	var names []string
	for name := range lists {
		names = append(names, name)
	}
	slices.Sort(names)
	if diff := cmp.Diff(builtinListNames(), names); diff != "" {
		t.Fatalf("embedded lists (-want +got):\n%s", diff)
	}
	for _, name := range names {
		l := lists[name]
		t.Run(name, func(t *testing.T) {
			if l.List != name || l.Version < 1 || (len(l.Entries) == 0 && name != "official_marketplaces") {
				t.Errorf("list %q version %d with %d entries", l.List, l.Version, len(l.Entries))
			}
			t.Logf("%s: kind %s, version %d, %d entries", name, l.Kind, l.Version, len(l.Entries))
		})
	}
	if got := BuiltinRegistry().Lists; !slices.Equal(got, builtinListNames()) {
		t.Errorf("BuiltinRegistry().Lists = %v, want the embedded lists", got)
	}
}

func TestEmptyOfficialMarketplaces(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"official_marketplaces", "other"} {
		t.Run(name, func(t *testing.T) {
			doc := "list: " + name + "\nversion: 1\nkind: literals\nsource: scan-engine.md §4.11\nentries: []\n"
			lists, err := LoadDataLists(fstest.MapFS{name + ".yaml": {Data: []byte(doc)}})
			if name != "official_marketplaces" {
				if !errors.Is(err, ErrDataList) || lists != nil {
					t.Fatalf("other empty list: got %v, %v; want no lists and ErrDataList", lists, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff([]string{}, lists[name].Values()); diff != "" {
				t.Fatal(diff)
			}
		})
	}
}

// TestDataListsSourceNotEmpty: every list has a
// non-empty source; every entry source that is present is non-empty; the
// catalogue-only entries of difference D-8 say source: catalogue.
func TestDataListsSourceNotEmpty(t *testing.T) {
	t.Parallel()
	lists, err := BuiltinDataLists()
	if err != nil {
		t.Fatalf("BuiltinDataLists: %v", err)
	}
	for name, l := range lists {
		if strings.TrimSpace(l.Source) == "" {
			t.Errorf("%s: empty list source", name)
		}
		for _, e := range l.Entries {
			if e.Source != nil && strings.TrimSpace(*e.Source) == "" {
				t.Errorf("%s: entry %q has an empty source", name, e.Value)
			}
		}
	}
	catalogueOnly := map[string][]string{
		"gha_agent_actions": {"anthropics/claude-code-security-review"},
		"gha_agent_clis":    {"q chat", "aider --message", "aider -m", "opencode run", "amp -x", "amp --execute"},
	}
	for name, values := range catalogueOnly {
		for _, v := range values {
			i := slices.IndexFunc(lists[name].Entries, func(e DataEntry) bool { return e.Value == v })
			if i < 0 || lists[name].Entries[i].Source == nil || *lists[name].Entries[i].Source != "catalogue" {
				t.Errorf("%s: entry %q is not marked source: catalogue", name, v)
			}
		}
	}
}

// TestDataListsShape: a list file that does not have the shape of
// scan-engine §4.11 fails to load, and no list is returned.
func TestDataListsShape(t *testing.T) {
	t.Parallel()
	const head = "list: x\nversion: 1\nkind: literals\nsource: scan-engine.md\n"
	for name, doc := range map[string]string{
		"unknown field":      head + "extra: 1\nentries: [{value: a}]\n",
		"unknown entry key":  head + "entries: [{value: a, class: b}]\n",
		"name not file name": "list: y\nversion: 1\nkind: literals\nsource: s\nentries: [{value: a}]\n",
		"version zero":       "list: x\nversion: 0\nkind: literals\nsource: s\nentries: [{value: a}]\n",
		"unknown kind":       "list: x\nversion: 1\nkind: globs\nsource: s\nentries: [{value: a}]\n",
		"no list source":     "list: x\nversion: 1\nkind: literals\nentries: [{value: a}]\n",
		"empty list source":  "list: x\nversion: 1\nkind: literals\nsource: \"\"\nentries: [{value: a}]\n",
		"empty entry source": head + "entries: [{value: a, source: \"\"}]\n",
		"empty value":        head + "entries: [{value: \"\"}]\n",
		"duplicate value":    head + "entries: [{value: a}, {value: a}]\n",
		"no entries":         head + "entries: []\n",
		"two documents":      head + "entries: [{value: a}]\n---\n" + head,
		"look-ahead pattern": "list: x\nversion: 1\nkind: patterns\nsource: s\nentries: [{value: \"(?=a)b\"}]\n",
		"not yaml":           "list: [x\n",
	} {
		lists, err := LoadDataLists(fstest.MapFS{"x.yaml": {Data: []byte(doc)}})
		if err == nil || lists != nil {
			t.Errorf("%s: loaded %v, error %v", name, lists, err)
		}
	}
	ok := head + "entries: [{value: a, note: n, source: catalogue}, {value: b}]\n"
	lists, err := LoadDataLists(fstest.MapFS{"x.yaml": {Data: []byte(ok)}})
	if err != nil || len(lists["x"].Entries) != 2 {
		t.Errorf("valid list: %v, %v", lists, err)
	}
}

// TestDataListsMembership: in_list on literal and pattern lists, with a
// value of the wrong type (no match) and an Unknown value (not assessed).
func TestDataListsMembership(t *testing.T) {
	t.Parallel()
	u := unknown("input_unparsed")
	for _, r := range []opRow{
		{"in_list: official_marketplaces", "acme", False},
		{"in_list: official_marketplaces", "", False},
		{"in_list: official_marketplaces", strings.Repeat("a", MaxMatchInput+1), False},
		{"in_list: official_marketplaces", u, Unknown},
		{"in_list: gha_agent_actions", "anthropics/claude-code-action", True},
		{"in_list: gha_agent_actions", "acme/claude-code-action", False},
		{"in_list: gha_agent_actions", "Anthropics/Claude-Code-Action", False},
		{"in_list: gha_agent_actions", 5, False},
		{"in_list: gha_agent_actions", u, Unknown},
		{"in_list: pre_execution_events", "PreToolUse", True},
		{"in_list: pre_execution_events", "PostToolUse", False},
		{"in_list: gha_head_ref_contexts", "github.event.pull_request.head.sha", True},
		{"in_list: gha_head_ref_contexts", "github.head_ref", True},
		{"in_list: gha_head_ref_contexts", "refs/pull/7/merge", True},
		{"in_list: gha_head_ref_contexts", "github.event.pull_request.base.sha", False},
		{"in_list: gha_head_ref_contexts", "xgithub.head_refx", False},
		{"in_list: gha_head_ref_contexts", 5, False},
		{"in_list: gha_head_ref_contexts", u, Unknown},
		{"in_list: no_such_list", "PreToolUse", Unknown},
		// The command lists of SCN-105: exact, multi-word, lower-case members.
		{"in_list: package_runners", "pnpm dlx", True},
		{"in_list: package_runners", "pnpm", False},
		{"in_list: package_runners", "NPX", False},
		{"in_list: publish_command_prefixes", "git push", True},
		{"in_list: publish_command_prefixes", "git push --force", False},
		{"in_list: publish_command_prefixes", "git", False},
	} {
		if got := opEval(t, r.op, val(r.v), Env{}); got != r.want {
			t.Errorf("%s on %v = %s, want %s", r.op, r.v, got, r.want)
		}
	}
	long := strings.Repeat("a", MaxMatchInput) + "refs/pull/1"
	if got := opEval(t, "in_list: gha_head_ref_contexts", val(long), Env{}); got != Unknown {
		t.Errorf("in_list on a string beyond the match cap = %s, want U", got)
	}
	if got := opEval(t, "in_list: gha_agent_actions", model.Value{}, Env{}); got != Unknown {
		t.Errorf("in_list on an Unknown value = %s, want U", got)
	}
}

// TestDataListsMembershipAllocations: in_list on a literals list does not
// copy the list for every value it tests. Not parallel: AllocsPerRun panics
// in a parallel test.
func TestDataListsMembershipAllocations(t *testing.T) {
	lists, err := BuiltinDataLists()
	if err != nil {
		t.Fatalf("BuiltinDataLists: %v", err)
	}
	l := lists["gha_untrusted_contexts"]
	if n := testing.AllocsPerRun(100, func() { l.test("github.event.no_such_property") }); n != 0 {
		t.Errorf("in_list allocates %v times per value, want 0", n)
	}
}

// TestDataListsUnknownList: a rule that names a
// list that does not exist is rejected at load by the built-in registry; a
// rule that names a built-in list is accepted.
func TestDataListsUnknownList(t *testing.T) {
	t.Parallel()
	load := func(list string) error {
		body := "match: {subject: {kind: mcp_server}, where: {path: /v, in_list: " + list + "}}"
		file := strings.Replace(string(ruleFile(body)), "SCN-999", "SCN-599", 1) // target mcp: block 5
		_, err := LoadPlans(fstest.MapFS{"r.yaml": {Data: []byte(file)}}, BuiltinRegistry())
		return err
	}
	var ve *ValidationError
	if err := load("no_such_list"); !errors.As(err, &ve) || ve.Check != CheckInList {
		t.Errorf("in_list: no_such_list: error %v, want check %s", err, CheckInList)
	}
	for _, name := range builtinListNames() {
		if err := load(name); err != nil {
			t.Errorf("in_list: %s: %v", name, err)
		}
	}
}

// TestDataListsNotHardCoded: no non-test Go file
// under internal/scan declares the tables that the data lists replace, or
// quotes a trigger event or a bypass flag of the lists.
func TestDataListsNotHardCoded(t *testing.T) {
	t.Parallel()
	forbidden := []string{
		"ghaAgentActions", "ghaAgentCLIs", "ghaBranchLikeRefs", "triggerClasses", "agentCredentialInputs",
		"ghaUntrustedContexts", "preExecutionEvents", "bypassFlags", "func interpreters", "func downloaders",
		`".gnupg"`,
	}
	lists, err := BuiltinDataLists()
	if err != nil {
		t.Fatalf("BuiltinDataLists: %v", err)
	}
	// Event names without "_" (push, issues, ...) are also permission scopes
	// and plain words; the identifier above covers their table.
	for _, e := range lists["gha_trigger_classes"].Entries {
		if event := strings.Fields(e.Value)[0]; strings.Contains(event, "_") {
			forbidden = append(forbidden, `"`+event+`"`)
		}
	}
	for _, e := range lists["bypass_flags"].Entries {
		for _, w := range strings.Fields(e.Value)[1:] {
			if strings.HasPrefix(w, "-") {
				forbidden = append(forbidden, `"`+w+`"`)
			}
		}
	}
	root, err := os.OpenRoot("..") // internal/scan
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	scan := root.FS()
	err = fs.WalkDir(scan, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		data, err := fs.ReadFile(scan, path)
		if err != nil {
			return err
		}
		for _, f := range forbidden {
			if strings.Contains(string(data), f) {
				t.Errorf("%s contains %s, which belongs in rules/data", path, f)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestDataListsVendorSources: every entry of a list whose values a vendor or
// research source defines names that source at entry level: one or more
// https URLs separated by a space, or "catalogue" where no vendor reference
// confirms it. gemini -p is the one entry without a recorded vendor page.
func TestDataListsVendorSources(t *testing.T) {
	t.Parallel()
	lists, err := BuiltinDataLists()
	if err != nil {
		t.Fatalf("BuiltinDataLists: %v", err)
	}
	for _, name := range []string{
		"bypass_flags", "gha_agent_actions", "gha_agent_clis", "gha_untrusted_contexts", "pre_execution_events",
	} {
		for _, e := range lists[name].Entries {
			if e.Source == nil {
				t.Errorf("%s: entry %q has no entry-level source", name, e.Value)
				continue
			}
			if *e.Source == "catalogue" || (name == "gha_agent_clis" && e.Value == "gemini -p") {
				continue
			}
			for _, w := range strings.Split(*e.Source, " ") {
				if u, err := url.Parse(w); err != nil || u.Scheme != "https" || u.Host == "" {
					t.Errorf("%s: entry %q: source %q is not a list of https URLs", name, e.Value, *e.Source)
					break
				}
			}
		}
	}
}

// TestDataListsValueGrammar: the lists that encode structure in
// value refuse a malformed value at load, so that a typo cannot silently
// turn a detection off; the extra bypass spellings follow the same grammar.
func TestDataListsValueGrammar(t *testing.T) {
	t.Parallel()
	doc := func(list, value string) []byte {
		return []byte("list: " + list + "\nversion: 1\nkind: literals\nsource: s\nentries: [{value: \"" + value + "\"}]\n")
	}
	for list, values := range map[string][]string{
		"gha_trigger_classes": {"push", "push trusted extra", "push Trusted", "push  trusted", "push unknown", " push trusted"},
		"gha_agent_clis":      {"claude", "claude -p extra", "claude  -p", "-p claude", "claude "},
		"bypass_flags":        {"claude", "claude chat", "claude --a b c", "claude  --a", "q chat sub --a", "--yolo"},
	} {
		for _, v := range values {
			if lists, err := LoadDataLists(fstest.MapFS{list + ".yaml": {Data: doc(list, v)}}); err == nil {
				t.Errorf("%s: malformed value %q loaded: %v", list, v, lists)
			}
		}
	}
	for _, valid := range [][2]string{
		{"gha_trigger_classes", "workflow_call reusable"},
		{"gha_agent_clis", "codex exec"},
		{"bypass_flags", "q chat --trust-all-tools"},
	} {
		list, v := valid[0], valid[1]
		if _, err := LoadDataLists(fstest.MapFS{list + ".yaml": {Data: doc(list, v)}}); err != nil {
			t.Errorf("%s: valid value %q refused: %v", list, v, err)
		}
	}
	for _, v := range bypassSpellings() {
		if !validValue("bypass_flags", v) {
			t.Errorf("bypass spelling %q does not follow the bypass_flags grammar", v)
		}
	}
}

// TestBuiltinListValuesFailsLoud: when the embedded lists do
// not load, or a caller names a list that does not exist, the read panics
// instead of returning an empty list that reads as "trusted / no agent".
func TestBuiltinListValuesFailsLoud(t *testing.T) {
	t.Parallel()
	lists := map[string]*DataList{"a": {List: "a", Entries: []DataEntry{{Value: "v"}}}}
	if got := listValues(lists, nil, "a"); !slices.Equal(got, []string{"v"}) {
		t.Errorf("listValues(a) = %v", got)
	}
	for name, call := range map[string]func(){
		"load error":   func() { listValues(nil, errors.New("injected"), "a") },
		"unknown list": func() { listValues(lists, nil, "no_such_list") },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: no panic", name)
				}
			}()
			call()
		}()
	}
}
