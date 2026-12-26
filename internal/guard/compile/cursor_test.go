// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/apply"
	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/pkg/mcpid"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/policies"
)

const cursorHome = "/Volumes/Work/Dev"

func cursorEvents() []string {
	return []string{"preToolUse", "beforeShellExecution", "beforeMCPExecution", "beforeReadFile", "postToolUse", "postToolUseFailure", "sessionStart"}
}

func cursorFixture(t *testing.T, mode policy.Mode, scope string) (*policy.Compiled, compile.CursorOptions) {
	t.Helper()
	data, err := policies.Files.ReadFile("baseline.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := policy.Parse(data, policy.Options{File: "baseline", Layer: policy.LayerUser})
	if err != nil {
		t.Fatal(err)
	}
	doc.Mode = policy.ModeEnforce
	c, err := policy.Compile(policy.Merge([]policy.Source{{Doc: doc}}, policy.MergeOptions{}), policy.CompileOptions{Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Downgrades: policy.BuiltinDowngrades, Digests: map[string]string{"baseline": policy.Digest(data)}})
	if err != nil {
		t.Fatal(err)
	}
	c.PolicyMode = mode
	o := compile.CursorOptions{OS: "darwin", Scope: scope, UserHome: cursorHome, StateHome: cursorHome, BinaryPath: "/opt/homebrew/bin/secruna", ProjectRoot: "/Volumes/Work/Repo"}
	if scope == "system" {
		o.StateHome = "/var/db/secruna"
	}
	b, err := os.ReadFile("testdata/claude-code/scopes.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &o.BuiltinScopes); err != nil {
		t.Fatal(err)
	}
	return c, o
}

func mustCursor(t *testing.T, c *policy.Compiled, o compile.CursorOptions) compile.CursorPlan {
	t.Helper()
	p, err := compile.Cursor(c, o)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// renderCursor applies a planned file with the production JSON merge (G1B-merge-json).
func renderCursor(t *testing.T, before []byte, f compile.CursorFile) []byte {
	t.Helper()
	elems := []apply.Element{}
	for _, e := range f.Elements {
		elems = append(elems, apply.Element{Path: e.Path, Value: e.Value, Append: e.Append})
	}
	m, err := apply.MergeJSON(t.Context(), f.Path, before, elems, nil)
	if err != nil {
		t.Fatal(err)
	}
	return m.Data
}

// cursorHomeGlobs returns the home globs, in order and relative to the home,
// that the Cursor CLI examples write as absolute paths and that the published
// examples show collapsed to "Read(~)" or "Write(~)". The user and project CLI
// examples share the sequence.
func cursorHomeGlobs() []string {
	return []string{
		"Read(.ssh/**)", "Write(.ssh/**)", "Read(.aws/**)", "Write(.aws/**)", "Read(.azure/**)", "Write(.azure/**)",
		"Read(.config/gcloud/**)", "Write(.config/gcloud/**)", "Read(.kube/config)", "Write(.kube/config)",
		"Read(.gnupg/**)", "Write(.gnupg/**)", "Read(.netrc)", "Write(.netrc)", "Read(.npmrc)", "Write(.npmrc)",
		"Read(.pypirc)", "Write(.pypirc)", "Read(.docker/config.json)", "Write(.docker/config.json)",
		"Read(.git-credentials)", "Write(.git-credentials)", "Read(.config/gh/hosts.yml)", "Write(.config/gh/hosts.yml)",
		"Read(.claude.json)", "Write(.claude.json)", "Read(.claude/.credentials.json)", "Write(.claude/.credentials.json)",
		"Read(.codex/auth.json)", "Write(.codex/auth.json)", "Read(Library/Keychains/**)", "Write(Library/Keychains/**)",
		"Read(.secruna/control/**)", "Read(.secruna/state/grants/**)", "Write(.secruna/**)",
		"Write(.claude/settings.json)", "Write(.cursor/hooks.json)", "Write(.cursor/cli-config.json)",
		"Write(.codex/config.toml)", "Write(.codex/hooks.json)", "Write(.codex/rules/**)",
	}
}

// cursorPlaceholder reports whether a documentation line is a collapsed
// "Read(~)" or "Write(~)" home glob.
func cursorPlaceholder(source string) bool {
	line := strings.TrimSuffix(strings.TrimSpace(source), ",")
	return line == `"Read(~)"` || line == `"Write(~)"`
}

// correctedCursorLine allows only the two placeholder corrections of the
// documentation examples: "--home ~" becomes the absolute test home, and a
// collapsed home glob becomes homeGlob, the next stored home glob, on an
// absolute path under that home.
func correctedCursorLine(source, copied, homeGlob string) bool {
	if cursorPlaceholder(source) {
		verb, tail, _ := strings.Cut(homeGlob, "(")
		want := strings.Replace(source, `"`+verb+`(~)`, `"`+verb+`(`+cursorHome+`/`+tail, 1)
		return tail != "" && want != source && copied == want
	}
	return strings.ReplaceAll(source, `--home ~"`, `--home `+cursorHome+`"`) == copied
}

func readCursor(t *testing.T, name string) []byte {
	t.Helper()
	copied, err := os.ReadFile(filepath.Join("testdata/cursor", name))
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile(filepath.Join("../../../docs/examples/compile/cursor", name))
	if err != nil {
		t.Fatal(err)
	}
	s, c := strings.Split(string(source), "\n"), strings.Split(string(copied), "\n")
	if len(s) != len(c) {
		t.Fatalf("%s: documentation example and fixture differ in length", name)
	}
	stored, globs := cursorHomeGlobs(), 0
	for i := range s {
		homeGlob := ""
		if cursorPlaceholder(s[i]) {
			if globs == len(stored) {
				t.Fatalf("%s line %d: more home globs than stored", name, i+1)
			}
			homeGlob = stored[globs]
			globs++
		}
		if !correctedCursorLine(s[i], c[i], homeGlob) {
			t.Fatalf("%s line %d differs beyond the placeholder corrections:\n%s\n%s", name, i+1, s[i], c[i])
		}
	}
	if globs != 0 && globs != len(stored) {
		t.Fatalf("%s: %d home globs, %d stored", name, globs, len(stored))
	}
	return copied
}

func TestCursorGoldenProvenanceAllowances(t *testing.T) {
	for _, tc := range []struct {
		source, copied, homeGlob string
		valid                    bool
	}{
		{`  "command": "x --home ~",`, `  "command": "x --home ` + cursorHome + `",`, "", true},
		{`  "command": "x --home ~",`, `  "command": "x --home /elsewhere",`, "", false},
		{`      "Read(~)",`, `      "Read(` + cursorHome + `/.ssh/**)",`, "Read(.ssh/**)", true},
		{`      "Write(~)"`, `      "Write(` + cursorHome + `/.codex/rules/**)"`, "Write(.codex/rules/**)", true},
		{`      "Read(~)",`, `      "Read(` + cursorHome + `/.aws/**)",`, "Read(.ssh/**)", false},
		{`      "Read(~)",`, `      "Read(` + cursorHome + `/.ssh/*)",`, "Read(.ssh/**)", false},
		{`      "Read(~)",`, `      "Write(` + cursorHome + `/.ssh/**)",`, "Read(.ssh/**)", false},
		{`      "Read(~)",`, `      "Read(` + cursorHome + `/.ssh/**)",`, "Write(.ssh/**)", false},
		{`      "Read(~)",`, `      "Read(/elsewhere/.ssh/**)",`, "Read(.ssh/**)", false},
		{`      "Read(~)",`, `      "Read(~)",`, "Read(.ssh/**)", false},
		{`      "Read(~)",`, `      "Read(` + cursorHome + `/a)", "Shell(rm)",`, "Read(a)", false},
		{`      "Read(**/.env)",`, `      "Read(` + cursorHome + `/.env)",`, "", false},
	} {
		if correctedCursorLine(tc.source, tc.copied, tc.homeGlob) != tc.valid {
			t.Errorf("incorrect allowance for %q -> %q (%s)", tc.source, tc.copied, tc.homeGlob)
		}
	}
}

func TestCursorGolden(t *testing.T) {
	for _, tc := range []struct {
		scope                                 string
		mode                                  policy.Mode
		hooksBefore, hooks, cliBefore, cliOut string
	}{
		{"user", policy.ModeEnforce, "", "user/hooks.json", "user/cli-config.before.json", "user/cli-config.after-enforce.json"},
		{"user", policy.ModeObserve, "", "user/hooks.observe.json", "", ""},
		{"project", policy.ModeEnforce, "", "project/hooks.json", "", "project/cli.json"},
		{"system", policy.ModeEnforce, "system/hooks.before.json", "system/hooks.after-enforce.json", "", ""},
	} {
		t.Run(tc.scope+"-"+string(tc.mode), func(t *testing.T) {
			c, o := cursorFixture(t, tc.mode, tc.scope)
			p := mustCursor(t, c, o)
			before := []byte("{}\n")
			if tc.hooksBefore != "" {
				before = readCursor(t, tc.hooksBefore)
			}
			if diff := cmp.Diff(string(readCursor(t, tc.hooks)), string(renderCursor(t, before, p.Hooks))); diff != "" {
				t.Fatalf("hooks golden mismatch (-want +got):\n%s", diff)
			}
			if tc.cliOut == "" {
				if p.CLI != nil {
					t.Fatalf("unexpected Cursor CLI native file %s", p.CLI.Path)
				}
				return
			}
			if p.CLI == nil {
				t.Fatal("Cursor CLI native file absent")
			}
			before = []byte("{}\n")
			if tc.cliBefore != "" {
				before = readCursor(t, tc.cliBefore)
			}
			if diff := cmp.Diff(string(readCursor(t, tc.cliOut)), string(renderCursor(t, before, *p.CLI))); diff != "" {
				t.Fatalf("CLI golden mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

// TestCursorGoldenSeparateStateHome renders the golden files with the state home
// below the user home, as in production. Only the --home argument may change: a
// path or glob built from the wrong one of the two differs from the golden file.
func TestCursorGoldenSeparateStateHome(t *testing.T) {
	const state = cursorHome + "/.secruna"
	for _, tc := range []struct {
		scope, hooks, cliBefore, cliOut string
		mode                            policy.Mode
	}{
		{"user", "user/hooks.json", "user/cli-config.before.json", "user/cli-config.after-enforce.json", policy.ModeEnforce},
		{"user", "user/hooks.observe.json", "", "", policy.ModeObserve},
		{"project", "project/hooks.json", "", "project/cli.json", policy.ModeEnforce},
	} {
		t.Run(tc.scope+"-"+string(tc.mode), func(t *testing.T) {
			c, o := cursorFixture(t, tc.mode, tc.scope)
			o.StateHome = state
			p := mustCursor(t, c, o)
			want := strings.ReplaceAll(string(readCursor(t, tc.hooks)), "--home "+cursorHome+`"`, "--home "+state+`"`)
			if n := strings.Count(want, "--home "+state+`"`); n != len(cursorEvents()) {
				t.Fatalf("%d commands with the state home, want %d", n, len(cursorEvents()))
			}
			if diff := cmp.Diff(want, string(renderCursor(t, []byte("{}\n"), p.Hooks))); diff != "" {
				t.Errorf("hooks (-want +got):\n%s", diff)
			}
			if tc.cliOut == "" {
				return
			}
			if p.CLI == nil {
				t.Fatal("Cursor CLI native file absent")
			}
			before := []byte("{}\n")
			if tc.cliBefore != "" {
				before = readCursor(t, tc.cliBefore)
			}
			if diff := cmp.Diff(string(readCursor(t, tc.cliOut)), string(renderCursor(t, before, *p.CLI))); diff != "" {
				t.Errorf("CLI (-want +got):\n%s", diff)
			}
		})
	}
}

func cursorNotes(p compile.CursorPlan, id string) []string {
	var out []string
	for _, n := range p.Notes {
		if n.Client == "cursor-cli" && n.RuleID == id {
			out = append(out, n.Note)
		}
	}
	return out
}

// TestCursorBlockedServerNotes: a registry block that has no Cursor CLI entry is
// named in the compile notes, never dropped silently.
func TestCursorBlockedServerNotes(t *testing.T) {
	entry := mcpid.Entry{Command: "npx", Args: []string{"-y", "@acme/mcp-server@1.0.0"}}
	id, err := mcpid.LaunchID(entry, mcpid.Context{})
	if err != nil {
		t.Fatal(err)
	}
	const (
		noForm     = "a blocked MCP server has no Cursor CLI native form; the hook alone enforces it"
		noIdentity = "server acme has no identity; native tool deny not written"
		unmatched  = "server acme matches no Cursor MCP server known to the compiler; native tool deny not written"
	)
	auto, blocked := policy.DecisionAuto, policy.DecisionBlocked
	for _, tc := range []struct {
		name, identity string
		values         map[string]policy.Decision
		configured     bool
		notes, deny    []string
	}{
		{"whole server", id.ID, map[string]policy.Decision{"default": blocked}, true, []string{noForm}, nil},
		{"whole server, not configured", id.ID, map[string]policy.Decision{"default": blocked}, false, []string{noForm}, nil},
		{"whole server, no identity", "", map[string]policy.Decision{"default": blocked}, true, []string{noForm}, nil},
		{"whole server and one tool", id.ID, map[string]policy.Decision{"default": blocked, "tools.drop": blocked}, true, []string{noForm}, []string{"Mcp(acme-tools:drop)"}},
		{"whole server and one tool, not configured", id.ID, map[string]policy.Decision{"default": blocked, "tools.drop": blocked}, false, []string{noForm, unmatched}, nil},
		{"tool, no identity", "", map[string]policy.Decision{"default": auto, "tools.drop": blocked}, true, []string{noIdentity}, nil},
		{"tool, not configured", id.ID, map[string]policy.Decision{"default": auto, "tools.drop": blocked}, false, []string{unmatched}, nil},
		{"tool, configured", id.ID, map[string]policy.Decision{"default": auto, "tools.drop": blocked}, true, nil, []string{"Mcp(acme-tools:drop)"}},
		{"nothing blocked", id.ID, map[string]policy.Decision{"default": auto}, false, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, o := cursorFixture(t, policy.ModeEnforce, "user")
			values := map[string]policy.CompiledEntry{}
			for key, d := range tc.values {
				values[key] = policy.CompiledEntry{Then: policy.CompiledThen{Decision: d}}
			}
			c.MCP[len(c.MCP)-1] = map[string]policy.CompiledServer{"acme": {Identity: tc.identity, Values: values}}
			if tc.configured {
				o.Servers = []compile.ClaudeMCPServer{{Name: "acme-tools", Entry: entry}}
			}
			p := mustCursor(t, c, o)
			if diff := cmp.Diff(tc.notes, cursorNotes(p, "registry.acme")); diff != "" {
				t.Errorf("notes (-want +got):\n%s", diff)
			}
			var got []string
			for _, d := range cliDeny(t, p) {
				if strings.HasPrefix(d, "Mcp(") {
					got = append(got, d)
				}
			}
			if diff := cmp.Diff(tc.deny, got); diff != "" {
				t.Errorf("MCP denies (-want +got):\n%s", diff)
			}
		})
	}
}

// TestCursorRelaxableNote: a block that a relaxation or a higher rule may lift
// stays in the hook, and the plan names it instead of dropping it silently.
func TestCursorRelaxableNote(t *testing.T) {
	const note = "block may be relaxed or overridden; native deny omitted"
	blockedRule := func(when string) policy.CompiledRule {
		return policy.CompiledRule{ID: "user/deny", When: json.RawMessage(when), Then: policy.CompiledThen{Decision: policy.DecisionBlocked}, Mode: policy.ModeEnforce}
	}
	for _, when := range []string{`{"kind":"shell","program":"acme"}`, `{"kind":"file_write","path_in":"acme"}`} {
		for name, relax := range map[string]func(*policy.Compiled){
			"none":         func(*policy.Compiled) {},
			"relaxable_by": func(c *policy.Compiled) { c.Layers[0].Rules[0].RelaxableBy = []policy.Layer{policy.LayerUser} },
			"exception": func(c *policy.Compiled) {
				c.Exceptions = []policy.CompiledException{{CompiledRule: policy.CompiledRule{Relaxes: "user/deny"}}}
			},
			"higher final": func(c *policy.Compiled) {
				permit := blockedRule(when)
				permit.ID, permit.Then.Decision, permit.Final = "org/permit", policy.DecisionAuto, true
				c.Layers = append([]policy.CompiledLayer{{Layer: policy.LayerOrg, Rules: []policy.CompiledRule{permit}}}, c.Layers...)
			},
		} {
			t.Run(name+"/"+when, func(t *testing.T) {
				c, o := cursorFixture(t, policy.ModeEnforce, "user")
				c.Scopes = map[string][]string{"acme": {"/etc/acme/**"}}
				c.Layers = []policy.CompiledLayer{{Layer: policy.LayerUser, Rules: []policy.CompiledRule{blockedRule(when)}}}
				relax(c)
				p := mustCursor(t, c, o)
				if got := strings.Contains(strings.Join(cliDeny(t, p), "\n"), "acme"); got != (name == "none") {
					t.Error("native deny written:", got)
				}
				if got := slices.Contains(cursorNotes(p, "user/deny"), note); got != (name != "none") {
					t.Error("compile note present:", got, p.Notes)
				}
			})
		}
	}
	t.Run("unparsable matcher refuses", func(t *testing.T) {
		c, o := cursorFixture(t, policy.ModeEnforce, "user")
		r := blockedRule(`{"unexpected":true}`)
		r.RelaxableBy = []policy.Layer{policy.LayerUser}
		c.Layers = []policy.CompiledLayer{{Layer: policy.LayerUser, Rules: []policy.CompiledRule{r}}}
		if _, err := compile.Cursor(c, o); !errors.Is(err, compile.ErrInput) {
			t.Fatal("unparsable matcher not refused:", err)
		}
	})
}

// TestCursorObserveNote: an observe plan holds no CLI file, so it cannot remove
// the denies of an earlier enforce install; where a CLI file exists, it says so.
func TestCursorObserveNote(t *testing.T) {
	for _, mode := range []policy.Mode{policy.ModeEnforce, policy.ModeObserve} {
		for _, scope := range []string{"user", "project", "system"} {
			t.Run(string(mode)+"/"+scope, func(t *testing.T) {
				c, o := cursorFixture(t, mode, scope)
				found := slices.ContainsFunc(cursorNotes(mustCursor(t, c, o), "native"), func(n string) bool {
					return strings.Contains(n, "earlier enforce install") && strings.Contains(n, "secruna guard remove")
				})
				if want := mode == policy.ModeObserve && scope != "system"; found != want {
					t.Errorf("note on earlier denies present=%t, want %t", found, want)
				}
			})
		}
	}
}

type cursorEntry struct {
	Command    string `json:"command"`
	Timeout    int    `json:"timeout"`
	Matcher    string `json:"matcher"`
	FailClosed *bool  `json:"failClosed"`
}

func cursorEntries(t *testing.T, p compile.CursorPlan) map[string]cursorEntry {
	t.Helper()
	got := map[string]cursorEntry{}
	order := []string{}
	for _, e := range p.Hooks.Elements {
		if len(e.Path) != 2 || e.Path[0] != "hooks" {
			continue
		}
		var entries []cursorEntry
		dec := json.NewDecoder(bytes.NewReader(e.Value))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&entries); err != nil || len(entries) != 1 || !e.Append {
			t.Fatalf("event %s: want one appended entry, got %s (%v)", e.Path[1], e.Value, err)
		}
		got[e.Path[1]] = entries[0]
		order = append(order, e.Path[1])
	}
	if diff := cmp.Diff(cursorEvents(), order); diff != "" {
		t.Fatalf("registered events (-want +got):\n%s", diff)
	}
	return got
}

func TestCursorEventsPerMode(t *testing.T) {
	for _, mode := range []policy.Mode{policy.ModeEnforce, policy.ModeObserve} {
		for _, scope := range []string{"user", "project", "system"} {
			t.Run(string(mode)+"/"+scope, func(t *testing.T) {
				c, o := cursorFixture(t, mode, scope)
				for event, h := range cursorEntries(t, mustCursor(t, c, o)) {
					permission := slices.Contains(cursorEvents()[:4], event)
					want := cursorEntry{Command: "/opt/homebrew/bin/secruna guard hook --client cursor --event " + event + " --home " + o.StateHome, Timeout: 10}
					if permission {
						want.Timeout = 120
						if mode == policy.ModeEnforce {
							want.FailClosed = new(bool)
							*want.FailClosed = true
						}
					}
					if event == "preToolUse" || event == "postToolUse" || event == "postToolUseFailure" {
						want.Matcher = "*"
					}
					if diff := cmp.Diff(want, h); diff != "" {
						t.Errorf("%s (-want +got):\n%s", event, diff)
					}
				}
			})
		}
	}
}

func TestCursorQuoting(t *testing.T) {
	for _, tc := range []struct{ bin, home, wantPrefix, wantHome string }{
		{"/opt/homebrew/bin/secruna", cursorHome, "/opt/homebrew/bin/secruna guard hook", " --home " + cursorHome},
		{"/Applications/Secruna Tools/secruna", cursorHome, "'/Applications/Secruna Tools/secruna' guard hook", " --home " + cursorHome},
		{"/opt/homebrew/bin/secruna", "/Volumes/Work Disk/Dev", "/opt/homebrew/bin/secruna guard hook", " --home '/Volumes/Work Disk/Dev'"},
		{"/Volumes/My Tools/bin/secruna", "/Volumes/A B/Dev", "'/Volumes/My Tools/bin/secruna' guard hook", " --home '/Volumes/A B/Dev'"},
	} {
		t.Run(tc.bin+tc.home, func(t *testing.T) {
			c, o := cursorFixture(t, policy.ModeEnforce, "user")
			o.BinaryPath, o.StateHome = tc.bin, tc.home
			p := mustCursor(t, c, o)
			for event, h := range cursorEntries(t, p) {
				want := tc.wantPrefix + " --client cursor --event " + event + tc.wantHome
				if h.Command != want {
					t.Errorf("command\n got %s\nwant %s", h.Command, want)
				}
				if !apply.MatchesMarker(h.Command) {
					t.Errorf("command does not match the ownership marker: %s", h.Command)
				}
			}
			// The bytes Guard writes, not a re-encoding, must be recognised as Guard's.
			owned := 0
			for _, e := range p.Hooks.Elements {
				if e.Path[0] != "hooks" {
					continue
				}
				var raw []json.RawMessage
				if err := json.Unmarshal(e.Value, &raw); err != nil || len(raw) != 1 {
					t.Fatalf("%v: %s", e.Path, e.Value)
				}
				if !apply.OwnedCursorEntry(raw[0]) {
					t.Errorf("entry not recognised as Guard-owned: %s", raw[0])
				}
				owned++
			}
			if owned != len(cursorEvents()) {
				t.Errorf("checked %d entries, want %d", owned, len(cursorEvents()))
			}
		})
	}
	// A path the single-quote form cannot carry, or a launcher the marker cannot
	// recognise, refuses the plan instead of writing an entry Guard cannot own.
	for _, bad := range []struct{ bin, home string }{
		{"/opt/it's/secruna", cursorHome},
		{"/opt/homebrew/bin/secruna", "/Volumes/Alice's/Dev"},
		{"/opt/homebrew/bin/agent-tool", cursorHome},
		{"/opt/homebrew/bin/secruna-old", cursorHome},
	} {
		c, o := cursorFixture(t, policy.ModeEnforce, "user")
		o.BinaryPath, o.StateHome = bad.bin, bad.home
		if _, err := compile.Cursor(c, o); err == nil {
			t.Errorf("accepted %q %q", bad.bin, bad.home)
		}
	}
}

func TestCursorNoIDENativeSettings(t *testing.T) {
	for _, mode := range []policy.Mode{policy.ModeEnforce, policy.ModeObserve} {
		for _, scope := range []string{"user", "project", "system"} {
			t.Run(string(mode)+"/"+scope, func(t *testing.T) {
				c, o := cursorFixture(t, mode, scope)
				p := mustCursor(t, c, o)
				if !strings.HasSuffix(p.Hooks.Path, "hooks.json") {
					t.Fatalf("hooks path %s", p.Hooks.Path)
				}
				for _, e := range p.Hooks.Elements {
					if e.Path[0] != "version" && e.Path[0] != "hooks" {
						t.Errorf("native setting in the shared hooks file: %v", e.Path)
					}
				}
				wantCLI := mode == policy.ModeEnforce && scope != "system"
				if (p.CLI != nil) != wantCLI {
					t.Fatalf("CLI native file present=%t, want %t", p.CLI != nil, wantCLI)
				}
				if p.CLI != nil {
					if base := filepath.Base(p.CLI.Path); base != "cli-config.json" && base != "cli.json" {
						t.Fatalf("native file %s is not a Cursor CLI file", p.CLI.Path)
					}
					for _, e := range p.CLI.Elements {
						if strings.Join(e.Path, ".") != "permissions.deny" {
							t.Errorf("unexpected CLI native key %v", e.Path)
						}
					}
				}
				ide := 0
				for _, n := range p.Notes {
					if n.Client == "cursor-ide" && strings.Contains(n.Note, "no native") && strings.Contains(n.Note, "deny list") {
						ide++
					}
				}
				if ide != 1 {
					t.Errorf("want one cursor-ide compile note saying why, got %+v", p.Notes)
				}
			})
		}
	}
}

func TestCursorPaths(t *testing.T) {
	for _, tc := range []struct{ os, scope, home, repo, config, xdg, state, hooks, cli string }{
		{"darwin", "user", cursorHome, "", "", "", cursorHome + "/.secruna", cursorHome + "/.cursor/hooks.json", cursorHome + "/.cursor/cli-config.json"},
		{"linux", "user", "/home/alice", "", "", "/home/alice/.xdg", "/home/alice/.secruna", "/home/alice/.cursor/hooks.json", "/home/alice/.xdg/cursor/cli-config.json"},
		{"linux", "user", "/home/alice", "", "/home/alice/.cursor/", "", "/home/alice/.secruna", "/home/alice/.cursor/hooks.json", "/home/alice/.cursor/cli-config.json"},
		{"windows", "user", `C:\Users\Alice`, "", "", "", `C:\Users\Alice\.secruna`, `C:\Users\Alice\.cursor\hooks.json`, `C:\Users\Alice\.cursor\cli-config.json`},
		{"darwin", "project", cursorHome, "/Volumes/Work/Repo", "", "", cursorHome + "/.secruna", "/Volumes/Work/Repo/.cursor/hooks.json", "/Volumes/Work/Repo/.cursor/cli.json"},
		{"windows", "project", `C:\Users\Alice`, `C:\Work\Repo`, "", "", `C:\Users\Alice\.secruna`, `C:\Work\Repo\.cursor\hooks.json`, `C:\Work\Repo\.cursor\cli.json`},
		{"darwin", "system", cursorHome, "", "", "", "/var/db/secruna", "/Library/Application Support/Cursor/hooks.json", ""},
		{"linux", "system", "/home/alice", "", "", "", "/var/lib/secruna", "/etc/cursor/hooks.json", ""},
		{"windows", "system", `C:\Users\Alice`, "", "", "", `C:\ProgramData\Secruna`, `C:\ProgramData\Cursor\hooks.json`, ""},
	} {
		t.Run(tc.os+"/"+tc.scope+tc.config+tc.xdg, func(t *testing.T) {
			c, o := cursorFixture(t, policy.ModeEnforce, tc.scope)
			o.OS, o.UserHome, o.ProjectRoot, o.ConfigDir, o.XDGConfigHome, o.StateHome = tc.os, tc.home, tc.repo, tc.config, tc.xdg, tc.state
			if tc.os == "windows" {
				o.BinaryPath = `C:\Tools\secruna.exe`
			}
			p := mustCursor(t, c, o)
			cli := ""
			if p.CLI != nil {
				cli = p.CLI.Path
				if p.CLI.Strategy != "merge_json" {
					t.Error("CLI strategy", p.CLI.Strategy)
				}
			}
			if p.Hooks.Path != tc.hooks || cli != tc.cli || p.Hooks.Strategy != "merge_json" {
				t.Fatalf("paths: %s %s %s", p.Hooks.Path, cli, p.Hooks.Strategy)
			}
		})
	}
}

func TestCursorInvalidInputs(t *testing.T) {
	if _, err := compile.Cursor(nil, compile.CursorOptions{}); err == nil {
		t.Fatal("nil policy accepted")
	}
	for name, change := range map[string]func(*policy.Compiled, *compile.CursorOptions){
		"mode":         func(c *policy.Compiled, _ *compile.CursorOptions) { c.PolicyMode = "unknown" },
		"scope":        func(_ *policy.Compiled, o *compile.CursorOptions) { o.Scope = "unknown" },
		"os":           func(_ *policy.Compiled, o *compile.CursorOptions) { o.OS = "plan9" },
		"scopes":       func(_ *policy.Compiled, o *compile.CursorOptions) { o.BuiltinScopes = nil },
		"tilde home":   func(_ *policy.Compiled, o *compile.CursorOptions) { o.StateHome = "~" },
		"relative bin": func(_ *policy.Compiled, o *compile.CursorOptions) { o.BinaryPath = "secruna" },
		"env bin":      func(_ *policy.Compiled, o *compile.CursorOptions) { o.BinaryPath = "$HOME/secruna" },
		"user home":    func(_ *policy.Compiled, o *compile.CursorOptions) { o.UserHome = "" },
		"system state": func(_ *policy.Compiled, o *compile.CursorOptions) { o.Scope = "system" },
		// Where the IDE reads hooks.json under a relocated CURSOR_CONFIG_DIR, and
		// whether it or XDG_CONFIG_HOME wins for the CLI file, is undocumented:
		// refuse rather than write where no client reads.
		"relocated config dir": func(_ *policy.Compiled, o *compile.CursorOptions) { o.ConfigDir = "/srv/cursor" },
		"relative config dir":  func(_ *policy.Compiled, o *compile.CursorOptions) { o.ConfigDir = ".cursor" },
		"config dir and xdg": func(_ *policy.Compiled, o *compile.CursorOptions) {
			o.ConfigDir, o.XDGConfigHome = o.UserHome+"/.cursor", o.UserHome+"/.xdg"
		},
		"bad scope glob": func(_ *policy.Compiled, o *compile.CursorOptions) {
			o.BuiltinScopes["secrets"] = append(slices.Clone(o.BuiltinScopes["secrets"]), "relative(x)")
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, o := cursorFixture(t, policy.ModeEnforce, "user")
			change(c, &o)
			if _, err := compile.Cursor(c, o); err == nil {
				t.Fatal("unknown input accepted")
			}
		})
	}
	// Observe writes no native settings, so it needs no built-in scopes.
	c, o := cursorFixture(t, policy.ModeObserve, "user")
	o.BuiltinScopes = nil
	if _, err := compile.Cursor(c, o); err != nil {
		t.Fatal(err)
	}
}

func cliDeny(t *testing.T, p compile.CursorPlan) []string {
	t.Helper()
	if p.CLI == nil {
		t.Fatal("no CLI file")
	}
	var all []string
	for _, e := range p.CLI.Elements {
		var d []string
		if err := json.Unmarshal(e.Value, &d); err != nil {
			t.Fatal(err)
		}
		all = append(all, d...)
	}
	return all
}

// TestCursorNativeGlobsUseUserHome separates the user home from the state home
// (as in production, ~/.secruna): home globs resolve under the user home, and
// the hook commands carry the state home.
func TestCursorNativeGlobsUseUserHome(t *testing.T) {
	for _, scope := range []string{"user", "project"} {
		t.Run(scope, func(t *testing.T) {
			c, o := cursorFixture(t, policy.ModeEnforce, scope)
			o.StateHome = cursorHome + "/.secruna"
			p := mustCursor(t, c, o)
			deny := cliDeny(t, p)
			for _, w := range []string{"Read(" + cursorHome + "/.ssh/**)", "Write(" + cursorHome + "/.ssh/**)", "Read(" + cursorHome + "/.secruna/control/**)", "Write(" + cursorHome + "/.secruna/**)"} {
				if !slices.Contains(deny, w) {
					t.Errorf("missing %s in %v", w, deny)
				}
			}
			for _, d := range deny {
				if strings.Contains(d, o.StateHome+"/.") {
					t.Errorf("home glob resolved under the state home: %s", d)
				}
			}
			for event, h := range cursorEntries(t, p) {
				if !strings.HasSuffix(h.Command, " --home "+o.StateHome) {
					t.Errorf("%s: command %s does not carry the state home", event, h.Command)
				}
			}
		})
	}
}

func TestCursorNativeRules(t *testing.T) {
	entry := mcpid.Entry{Command: "npx", Args: []string{"-y", "@acme/mcp-server@1.0.0"}}
	id, err := mcpid.LaunchID(entry, mcpid.Context{})
	if err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{"user", "project"} {
		t.Run(scope, func(t *testing.T) {
			c, o := cursorFixture(t, policy.ModeEnforce, scope)
			c.Scopes = map[string][]string{"migrations": {"${workspace}/db/migrations/**", "~/acme/**"}}
			c.Layers[len(c.Layers)-1].Rules = append(c.Layers[len(c.Layers)-1].Rules,
				policy.CompiledRule{ID: "user/no-push", When: json.RawMessage(`{"kind":["shell"],"program":["git"],"subcommand":["push"]}`), Then: policy.CompiledThen{Decision: policy.DecisionBlocked}, Mode: policy.ModeEnforce},
				policy.CompiledRule{ID: "user/no-curl", When: json.RawMessage(`{"kind":["shell"],"program":["curl"]}`), Then: policy.CompiledThen{Decision: policy.DecisionBlocked}, Mode: policy.ModeEnforce},
				policy.CompiledRule{ID: "user/odd", When: json.RawMessage(`{"kind":["shell"],"program":["a;b"]}`), Then: policy.CompiledThen{Decision: policy.DecisionBlocked}, Mode: policy.ModeEnforce},
				policy.CompiledRule{ID: "user/migrations", When: json.RawMessage(`{"kind":["file_write"],"path_in":["migrations"]}`), Then: policy.CompiledThen{Decision: policy.DecisionBlocked}, Mode: policy.ModeEnforce},
			)
			c.MCP[len(c.MCP)-1] = map[string]policy.CompiledServer{"acme": {Identity: id.ID, Values: map[string]policy.CompiledEntry{"default": {Then: policy.CompiledThen{Decision: policy.DecisionAuto}}, "tools.delete_*": {Then: policy.CompiledThen{Decision: policy.DecisionBlocked}}}}}
			o.Servers = []compile.ClaudeMCPServer{{Name: "acme-tools", Entry: entry}}
			p := mustCursor(t, c, o)
			deny := cliDeny(t, p)
			want := []string{"Shell(git:push*)", "Shell(curl)", "Write(" + cursorHome + "/acme/**)", "Mcp(acme-tools:delete_*)"}
			if scope == "project" {
				want = append(want, "Write(db/migrations/**)")
			}
			for _, w := range want {
				if !slices.Contains(deny, w) {
					t.Errorf("missing %s in %v", w, deny)
				}
			}
			for _, d := range deny {
				if strings.Contains(d, "a;b") || strings.Contains(d, "${") || strings.Contains(d, "~") {
					t.Errorf("unrepresentable entry written: %s", d)
				}
			}
			notes := map[string]bool{}
			for _, n := range p.Notes {
				notes[n.RuleID] = true
			}
			if !notes["user/odd"] || scope == "user" && !notes["user/migrations"] {
				t.Errorf("missing compile notes: %+v", p.Notes)
			}
		})
	}
}
