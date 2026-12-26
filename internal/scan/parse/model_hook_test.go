// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
)

// hookGoldenDir holds one directory per client case: input files with flat
// names (hookFile maps each to its discovered path) and expected-model.json.
const hookGoldenDir = "testdata/model_hook"

// hookFile is one input of a hook case: src is the fixture file name.
type hookFile struct {
	src, path, client, format string
	scope                     model.Scope
	settings                  bool
	alsoReadBy                []string
}

type hookCase struct {
	name, unit, kind string
	files            []hookFile
}

const acmeRepo = "github.com/acme/app"

// hookCases are the four client fixtures (acceptance criterion 1). The Claude
// Code case has a .github/copilot/ file, so its settings hooks are also read
// by the Copilot runtime (criterion 4); also_read_by ["cursor"] is what
// discovery sets on .claude/settings.json (§2.2.2).
func hookCases() []hookCase {
	return []hookCase{
		{"claude-code", acmeRepo, "repository", []hookFile{
			{"claude-settings.json", ".claude/settings.json", "claude-code", "json", model.ScopeProject, true, []string{"cursor"}},
			{"reviewer.md", ".claude/agents/reviewer.md", "claude-code", "markdown", model.ScopeProject, false, nil},
			{"copilot-settings.json", ".github/copilot/settings.json", "copilot", "json", model.ScopeProject, true, nil},
		}},
		{"cursor", acmeRepo, "repository", []hookFile{
			{"cursor-hooks.json", ".cursor/hooks.json", "cursor", "json", model.ScopeProject, false, nil},
		}},
		{"codex", "user", "user", []hookFile{
			{"codex-hooks.json", "~/.codex/hooks.json", "codex", "json", model.ScopeUser, false, nil},
			{"codex-config.toml", "~/.codex/config.toml", "codex", "toml", model.ScopeUser, true, nil},
			{"codex-requirements.toml", "/etc/codex/requirements.toml", "codex", "toml", model.ScopeManaged, true, nil},
		}},
		{"copilot", acmeRepo, "repository", []hookFile{
			{"copilot-hooks.json", ".github/hooks/guard.json", "copilot", "json", model.ScopeProject, true, nil},
			{"copilot-settings.json", ".github/copilot/settings.json", "copilot", "json", model.ScopeProject, true, nil},
		}},
	}
}

func hookUnit(t *testing.T, c hookCase) UnitInput {
	t.Helper()
	u := UnitInput{ID: c.unit, Kind: c.kind, OS: "linux", Mode: "local", Environment: "workstation"}
	for _, f := range c.files {
		data, err := os.ReadFile(filepath.Join(hookGoldenDir, c.name, f.src))
		if err != nil {
			t.Fatalf("read fixture: %v", err)
		}
		u.Files = append(u.Files, FileInput{
			Path: f.path, Client: f.client, Scope: f.scope, Format: f.format, Size: int64(len(data)),
			Settings: f.settings, AlsoReadBy: f.alsoReadBy, Data: data,
		})
	}
	return u
}

// claudeCase is the Claude Code case, the first of hookCases.
func claudeCase() hookCase { return hookCases()[0] }

// TestModelHookGolden: the four client fixtures yield hook nodes whose fields
// match expected-model.json, including one front-matter hook (criterion 1).
func TestModelHookGolden(t *testing.T) {
	t.Parallel()
	for _, c := range hookCases() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got := renderProduced(t, ModelHooks(context.Background(), hookUnit(t, c)))
			want, err := os.ReadFile(filepath.Join(hookGoldenDir, c.name, "expected-model.json"))
			if err != nil {
				t.Fatalf("read expected: %v", err)
			}
			if !reflect.DeepEqual(decodeAny(t, got), decodeAny(t, want)) {
				t.Errorf("model differs from %s/expected-model.json\n got: %s", c.name, got)
			}
		})
	}
}

// hookOf returns the only hook node of file with the given event and
// handler type.
func hookOf(t *testing.T, p Produced, file, event, handler string) model.Node {
	t.Helper()
	var found []model.Node
	for _, n := range nodesOfKind(p, KindHook) {
		e, _ := field(t, n, "event").Str()
		h, _ := field(t, n, "handler_type").Str()
		if n.File == file && e == event && h == handler {
			found = append(found, n)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d %s %s hooks in %s, want 1", len(found), event, handler, file)
	}
	return found[0]
}

// TestHookPreExecution: a Claude Code PreToolUse hook is pre-execution, a
// Stop hook is not (criterion 2).
func TestHookPreExecution(t *testing.T) {
	t.Parallel()
	p := ModelHooks(context.Background(), hookUnit(t, claudeCase()))
	for _, tc := range []struct {
		event string
		want  bool
	}{{"PreToolUse", true}, {"Stop", false}} {
		n := hookOf(t, p, ".claude/settings.json", tc.event, "command")
		if got, ok := field(t, n, "pre_execution").Bool(); !ok || got != tc.want {
			t.Errorf("%s pre_execution = %v (bool %v), want %v", tc.event, got, ok, tc.want)
		}
	}
}

// TestHookHTTPHasNoCommandLine: an http handler has a null command_line and
// records the URL host (criterion 3).
func TestHookHTTPHasNoCommandLine(t *testing.T) {
	t.Parallel()
	p := ModelHooks(context.Background(), hookUnit(t, claudeCase()))
	n := hookOf(t, p, ".claude/settings.json", "PreToolUse", "http")
	if cl := field(t, n, "command_line"); cl.Kind() != model.KindNull {
		t.Errorf("command_line = %v, want null", cl)
	}
	if h, _ := field(t, n, "url_host").Str(); h != "hooks.example.com" {
		t.Errorf("url_host = %q, want hooks.example.com", h)
	}
}

// TestHookAlsoReadByCopilot: hooks of .claude/settings.json carry copilot in
// also_read_by when the repository has .github/copilot/, and not otherwise
// (criterion 4, difference D-2).
func TestHookAlsoReadByCopilot(t *testing.T) {
	t.Parallel()
	with := claudeCase()
	without := with
	without.files = slices.DeleteFunc(slices.Clone(with.files), func(f hookFile) bool { return f.client == "copilot" })
	for _, tc := range []struct {
		name string
		c    hookCase
		want []string
	}{
		{"with .github/copilot", with, []string{"copilot", "cursor"}},
		{"without .github/copilot", without, []string{"cursor"}},
	} {
		p := ModelHooks(context.Background(), hookUnit(t, tc.c))
		settings := 0
		for _, n := range nodesOfKind(p, KindHook) {
			if n.File != ".claude/settings.json" {
				continue
			}
			settings++
			if !reflect.DeepEqual(n.AlsoReadBy, tc.want) {
				t.Errorf("%s: also_read_by = %v, want %v", tc.name, n.AlsoReadBy, tc.want)
			}
		}
		if settings == 0 {
			t.Errorf("%s: no hook nodes from .claude/settings.json", tc.name)
		}
	}
}

// TestHookFailsClosed: a hook file that does not parse, or whose hooks have
// the wrong shape, yields no node and an Unparsed record naming hook; a
// malformed failClosed is Unknown, never false.
func TestHookFailsClosed(t *testing.T) {
	t.Parallel()
	unit := func(data string) UnitInput {
		return UnitInput{ID: acmeRepo, Kind: "repository", Files: []FileInput{{
			Path: ".cursor/hooks.json", Client: "cursor", Scope: model.ScopeProject, Format: "json", Data: []byte(data),
		}}}
	}
	for _, tc := range []struct{ name, data string }{
		{"syntax error", `{"hooks": {"stop": [`},
		{"hooks not an object", `{"hooks": []}`},
		{"event not a list", `{"hooks": {"stop": {"command": "x"}}}`},
		{"handler not an object", `{"hooks": {"stop": ["x"]}}`},
	} {
		p := ModelHooks(context.Background(), unit(tc.data))
		want := []Unparsed{{Unit: acmeRepo, Path: ".cursor/hooks.json", Kinds: []string{KindHook}}}
		if len(p.Nodes) != 0 || !reflect.DeepEqual(p.Unparsed, want) || len(p.Diagnostics) == 0 {
			t.Errorf("%s: nodes %d, unparsed %v, diagnostics %d", tc.name, len(p.Nodes), p.Unparsed, len(p.Diagnostics))
		}
	}
	p := ModelHooks(context.Background(), unit(`{"hooks": {"preToolUse": [{"command": "x", "failClosed": "yes"}]}}`))
	if n := nodesOfKind(p, KindHook); len(n) != 1 || !field(t, n[0], "fail_closed").IsUnknown() {
		t.Errorf("malformed failClosed: nodes %v, want one with Unknown fail_closed", n)
	}
}

// TestHookBooleanEventFailsClosed: a boolean where a hook event's list
// belongs is a malformed file, not "no hooks", for every client; only Codex
// requirements' allow_managed_hooks_only is a boolean setting.
func TestHookBooleanEventFailsClosed(t *testing.T) {
	t.Parallel()
	for _, f := range []FileInput{
		{Path: ".cursor/hooks.json", Client: "cursor", Format: "json", Data: []byte(`{"hooks":{"preToolUse":true}}`)},
		{Path: ".claude/settings.json", Client: "claude-code", Format: "json", Settings: true, Data: []byte(`{"hooks":{"Stop":false}}`)},
		{Path: ".github/hooks/guard.json", Client: "copilot", Format: "json", Settings: true, Data: []byte(`{"hooks":{"sessionStart":true}}`)},
		{Path: "~/.codex/config.toml", Client: "codex", Format: "toml", Settings: true, Data: []byte("[hooks]\nStop = true\n")},
		{Path: "/etc/codex/requirements.toml", Client: "codex", Format: "toml", Settings: true, Data: []byte("[hooks]\nStop = true\n")},
	} {
		p := ModelHooks(context.Background(), UnitInput{ID: acmeRepo, Kind: "repository", Files: []FileInput{f}})
		want := []Unparsed{{Unit: acmeRepo, Path: f.Path, Kinds: []string{KindHook}}}
		if diff := cmp.Diff(want, p.Unparsed); diff != "" || len(p.Diagnostics) == 0 {
			t.Errorf("%s: diagnostics %d, unparsed (-want +got):\n%s", f.Path, len(p.Diagnostics), diff)
		}
	}
}

// TestHookCodexTrustState: the [hooks.state."<key>"] trust tables Codex
// writes into config.toml beside the hook definitions are not events; the
// file still yields its hooks. A state that is not a table, or a state table
// in requirements.toml or hooks.json, stays malformed.
func TestHookCodexTrustState(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(filepath.Join(hookGoldenDir, "codex-state", "config.toml"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	const file = "~/.codex/config.toml"
	p := ModelHooks(context.Background(), UnitInput{ID: "user", Kind: "user", Files: []FileInput{{
		Path: file, Client: "codex", Scope: model.ScopeUser, Format: "toml", Settings: true, Data: data,
	}}})
	if len(p.Nodes) != 1 || len(p.Unparsed) != 0 || len(p.Diagnostics) != 0 {
		t.Fatalf("nodes %d, unparsed %v, diagnostics %v; want one hook without errors", len(p.Nodes), p.Unparsed, p.Diagnostics)
	}
	n := hookOf(t, p, file, "PreToolUse", "command")
	if got, _ := field(t, n, "command").Str(); got != "./scripts/check.sh" {
		t.Errorf("command %q, want ./scripts/check.sh", got)
	}
	for _, f := range []FileInput{
		{Path: file, Client: "codex", Format: "toml", Settings: true, Data: []byte("[hooks]\nstate = 1\n")},
		{Path: file, Client: "codex", Format: "toml", Settings: true, Data: []byte("[hooks]\nstate = [1]\n")},
		{Path: file, Client: "codex", Format: "toml", Settings: true, Data: []byte("[hooks]\nstate = []\n")},
		{Path: file, Client: "codex", Format: "toml", Settings: true, Data: []byte("[[hooks.state]]\ncommand = './scripts/check.sh'\n")},
		{Path: "/etc/codex/requirements.toml", Client: "codex", Format: "toml", Settings: true, Data: []byte("[hooks.state.x]\nenabled = true\n")},
		{Path: "~/.codex/hooks.json", Client: "codex", Format: "json", Data: []byte(`{"hooks":{"state":{"x":{}}}}`)},
	} {
		p := ModelHooks(context.Background(), UnitInput{ID: "user", Kind: "user", Files: []FileInput{f}})
		want := []Unparsed{{Unit: "user", Path: f.Path, Kinds: []string{KindHook}}}
		if diff := cmp.Diff(want, p.Unparsed); diff != "" || len(p.Nodes) != 0 || len(p.Diagnostics) == 0 {
			t.Errorf("%s %q: nodes %d, diagnostics %d, unparsed (-want +got):\n%s", f.Path, f.Data, len(p.Nodes), len(p.Diagnostics), diff)
		}
	}
}

// TestHookURLHostWithSecret: the host of a URL that holds a secret in its
// query or user information is recorded, while the URL stays redacted, in
// JSON, TOML and front matter.
func TestHookURLHostWithSecret(t *testing.T) {
	t.Parallel()
	for _, u := range []string{
		"https://H.example.com/check?token={{secret:github_token:1}}",
		"https://{{secret:github_token:1}}@h.example.com/check",
	} {
		for _, f := range []FileInput{
			{
				Path: ".claude/settings.json", Client: "claude-code", Format: "json", Settings: true,
				Data: []byte(`{"hooks":{"PreToolUse":[{"hooks":[{"type":"http","url":"` + u + `"}]}]}}`),
			},
			{
				Path: "~/.codex/config.toml", Client: "codex", Format: "toml", Settings: true,
				Data: []byte("[[hooks.PreToolUse]]\n[[hooks.PreToolUse.hooks]]\ntype = \"http\"\nurl = \"" + u + "\"\n"),
			},
			{
				Path: ".claude/agents/a.md", Client: "claude-code", Format: "markdown",
				Data: []byte("---\nhooks:\n  PreToolUse:\n    - hooks:\n        - type: http\n          url: \"" + u + "\"\n---\nbody\n"),
			},
		} {
			f.Data = expandSecretTemplates(t, f.Data)
			p := ModelHooks(context.Background(), UnitInput{ID: acmeRepo, Kind: "repository", Files: []FileInput{f}})
			n := hookOf(t, p, f.Path, "PreToolUse", "http")
			if _, secret := field(t, n, "url").Secret(); !secret {
				t.Errorf("%s %s: url is not redacted", f.Path, u)
			}
			if h, _ := field(t, n, "url_host").Str(); h != "h.example.com" {
				t.Errorf("%s %s: url_host = %v, want h.example.com", f.Path, u, field(t, n, "url_host"))
			}
		}
	}
}

// TestHookExecFormQuoted: with args present, even an empty list, or with
// Copilot's exec key, the command is exec form and command_line quotes the
// program; without them it is a shell line kept as written.
func TestHookExecFormQuoted(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, client, path, handler, want string
	}{
		{"empty args", "claude-code", ".claude/settings.json", `{"type":"command","command":"/a b/x","args":[]}`, `'/a b/x'`},
		{"shell form", "claude-code", ".claude/settings.json", `{"type":"command","command":"/a b/x"}`, `/a b/x`},
		{"copilot exec", "copilot", ".github/hooks/guard.json", `{"type":"command","exec":"/a b/x"}`, `'/a b/x'`},
		{"copilot bash", "copilot", ".github/hooks/guard.json", `{"type":"command","bash":"/a b/x"}`, `/a b/x`},
	} {
		f := FileInput{
			Path: tc.path, Client: tc.client, Format: "json", Settings: true,
			Data: []byte(`{"hooks":{"PreToolUse":[{"hooks":[` + tc.handler + `]}]}}`),
		}
		p := ModelHooks(context.Background(), UnitInput{ID: acmeRepo, Kind: "repository", Files: []FileInput{f}})
		n := hookOf(t, p, tc.path, "PreToolUse", "command")
		if got, _ := field(t, n, "command_line").Str(); got != tc.want {
			t.Errorf("%s: command_line = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestHookManagedDirectories covers Codex requirements settings beside hook
// events (codex notes §§1.4, 3.6), without accepting malformed event values.
func TestHookManagedDirectories(t *testing.T) {
	t.Parallel()
	const handler = `
[[hooks.PreToolUse]]
matcher = "^Bash$"
[[hooks.PreToolUse.hooks]]
type = "command"
command = "/enterprise/hooks/check"
`
	for _, tc := range []struct {
		name, settings string
		unparsed       bool
	}{
		{"managed", `managed_dir = "/enterprise/hooks"`, false},
		{"windows", `windows_managed_dir = 'C:\enterprise\hooks'`, false},
		{"both", "managed_dir = \"/enterprise/hooks\"\nwindows_managed_dir = 'C:\\enterprise\\hooks'\nallow_managed_hooks_only = true", false},
		{"malformed event", `Stop = "invalid"`, true},
		{"unknown scalar", `unknown_setting = "invalid"`, true},
		{"managed wrong type", `managed_dir = 123`, true},
		{"windows wrong type", `windows_managed_dir = { path = "invalid" }`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const file = "/etc/codex/requirements.toml"
			p := ModelHooks(context.Background(), UnitInput{ID: "user", Kind: "user", Files: []FileInput{{
				Path: file, Client: "codex", Scope: model.ScopeManaged, Format: "toml", Settings: true,
				Data: []byte("[hooks]\n" + tc.settings + "\n" + handler),
			}}})
			if tc.unparsed {
				want := []Unparsed{{Unit: "user", Path: file, Kinds: []string{KindHook}}}
				if diff := cmp.Diff(want, p.Unparsed); diff != "" {
					t.Errorf("unparsed (-want +got):\n%s", diff)
				}
				if len(p.Nodes) != 0 || len(p.Diagnostics) == 0 {
					t.Errorf("nodes %d, diagnostics %d; want no nodes and a diagnostic", len(p.Nodes), len(p.Diagnostics))
				}
				return
			}
			if len(p.Nodes) != 1 || len(p.Unparsed) != 0 || len(p.Diagnostics) != 0 {
				t.Fatalf("nodes %d, unparsed %v, diagnostics %v; want one hook without errors", len(p.Nodes), p.Unparsed, p.Diagnostics)
			}
			n := hookOf(t, p, file, "PreToolUse", "command")
			for _, fieldCase := range []struct{ key, want string }{
				{"matcher", "^Bash$"},
				{"command", "/enterprise/hooks/check"},
				{"command_line", "/enterprise/hooks/check"},
				{"source_kind", "requirements"},
			} {
				got, _ := field(t, n, fieldCase.key).Str()
				if diff := cmp.Diff(fieldCase.want, got); diff != "" {
					t.Errorf("%s (-want +got):\n%s", fieldCase.key, diff)
				}
			}
			if pre, ok := field(t, n, "pre_execution").Bool(); !ok || !pre || n.Scope != model.ScopeManaged {
				t.Errorf("pre_execution %v (bool %v), scope %v; want true and managed", pre, ok, n.Scope)
			}
		})
	}
}

// FuzzModelHooks: any content, read as a JSON, TOML and Markdown hooks file,
// yields nodes or an Unparsed record, never both, and never panics. The same
// content, read as an MCP server file, holds the properties of checkMCPContent
// and, read as an MCP file of each client, those of checkMCPProducers.
func FuzzModelHooks(f *testing.F) {
	addMCPSeeds(f)
	for _, c := range hookCases() {
		for _, hf := range c.files {
			if data, err := os.ReadFile(filepath.Join(hookGoldenDir, c.name, hf.src)); err == nil {
				f.Add(data)
			}
		}
	}
	addMCPClientSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, fi := range []FileInput{
			{Path: ".cursor/hooks.json", Client: "cursor", Format: "json", Data: data},
			{Path: "~/.codex/config.toml", Client: "codex", Format: "toml", Data: data},
			{Path: ".claude/agents/a.md", Client: "claude-code", Format: "markdown", Data: data},
		} {
			if p := ModelHooks(context.Background(), UnitInput{ID: acmeRepo, Files: []FileInput{fi}}); len(p.Nodes) > 0 && len(p.Unparsed) > 0 {
				t.Fatalf("%s yielded nodes and an Unparsed record", fi.Format)
			}
		}
		checkMCPContent(t, data)
		checkMCPProducers(t, data)
	})
}
