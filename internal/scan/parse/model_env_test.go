// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
)

// envView is an env_entry node reduced to its kind fields.
type envView struct {
	File, Key, Value, Line string
}

func viewEnv(t *testing.T, nodes []model.Node) []envView {
	t.Helper()
	out := []envView{}
	for _, n := range nodes {
		if n.Kind != KindEnvEntry || len(n.Fields) != 3 {
			t.Fatalf("node %q with %d fields, want an env_entry with 3", n.Kind, len(n.Fields))
		}
		f := map[string]string{}
		for _, m := range n.Fields {
			f[m.Key] = showReason(m.Value)
		}
		out = append(out, envView{File: n.File, Key: f["key"], Value: f["value"], Line: f["line"]})
	}
	return out
}

// envData is the content of the fixture file; the token is the fixture
// template of scan-engine §13.1, expanded to a synthetic value.
func envData(t *testing.T) []byte {
	t.Helper()
	return expandSecretTemplates(t, []byte("# local settings\n"+
		"APP_ENV=development\r\n"+
		"\n"+
		"export GITHUB_TOKEN={{secret:github_token:1}}\n"+
		"QUOTED = \"two words\"\n"+
		"EMPTY=\n"+
		"not a pair\n"+
		"=no key\n"+
		"1BAD=x\n"+
		"SINGLE='a=b'\n"))
}

// envUnit is a repository unit holding the fixture content at each path.
// tracked lists the paths in the index; a nil index is one that was not read.
func envUnit(t *testing.T, indexRead bool, tracked []string, paths ...string) UnitInput {
	t.Helper()
	u := UnitInput{ID: "local/acme", Kind: "repository"}
	for _, p := range paths {
		u.Files = append(u.Files, FileInput{Path: p, Client: "cross-tool", Scope: model.ScopeProject, Format: "line", Data: envData(t)})
	}
	if indexRead {
		u.Tracked = synthesisedIndex(t, append([]string{"README.md"}, tracked...)...)
	}
	return u
}

// TestEnvEntries: a tracked .env file gives one env_entry per KEY=VALUE
// line, with the line number, and a value that pkg/secrets flags is a secret
// probe; an untracked one gives none.
func TestEnvEntries(t *testing.T) {
	t.Parallel()
	u := envUnit(t, true, []string{".env", "services/api/.env.production"},
		".env", ".env.local", "services/api/.env.production", "docs/.envrc-notes")
	got := ModelEnv(context.Background(), u)
	entries := func(file string) []envView {
		return []envView{
			{file, `"APP_ENV"`, `"development"`, "2"},
			{file, `"GITHUB_TOKEN"`, `"<secret:github_token>"`, "4"},
			{file, `"QUOTED"`, `"two words"`, "5"},
			{file, `"EMPTY"`, `""`, "6"},
			{file, `"SINGLE"`, `"a=b"`, "10"},
		}
	}
	want := append(entries(".env"), entries("services/api/.env.production")...)
	if d := cmp.Diff(want, viewEnv(t, got.Nodes)); d != "" {
		t.Fatalf("env entries (-want +got): the untracked .env.local must give none\n%s", d)
	}
	var wantDiags []Diagnostic
	var wantUnparsed []Unparsed
	for _, file := range []string{".env", "services/api/.env.production"} {
		for _, line := range []int{7, 8, 9} {
			wantDiags = append(wantDiags, shapeDiagnostic(u, FileInput{Path: file}, line, 1, "invalid environment assignment"))
		}
		wantUnparsed = append(wantUnparsed, Unparsed{Unit: u.ID, Path: file, Kinds: []string{KindEnvEntry}})
	}
	if d := cmp.Diff(wantDiags, got.Diagnostics); d != "" {
		t.Errorf("diagnostics (-want +got):\n%s", d)
	}
	if d := cmp.Diff(wantUnparsed, got.Unparsed); d != "" {
		t.Errorf("unparsed (-want +got):\n%s", d)
	}
	for _, n := range got.Nodes {
		value := n.Fields[1].Value
		probe, isProbe := value.Secret()
		if key, _ := n.Fields[0].Value.Str(); (key == "GITHUB_TOKEN") != isProbe {
			t.Errorf("%s: probe = %v", key, isProbe)
		} else if isProbe && (probe.Pattern() != "github_token" || probe.Summary().Length != len(syntheticSecret)) {
			t.Errorf("probe %v, summary %+v", probe, probe.Summary())
		}
		if tracked, ok := n.GitTracked.Bool(); !ok || !tracked || n.Unit != "local/acme" || n.Scope != model.ScopeProject {
			t.Errorf("common fields %+v", n)
		}
		if value.Loc().Line == 0 {
			t.Errorf("value of %v has no source line", n.Fields)
		}
	}
	root, err := got.Nodes[1].Root().MarshalJSON()
	if err != nil || strings.Contains(string(root), syntheticSecret) {
		t.Errorf("the model of the token entry holds the token (%v)", err)
	}
}

// TestEnvMalformedLines preserves valid entries but records unsupported
// assignments as unparsed, without copying their contents into diagnostics.
func TestEnvMalformedLines(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{
		"MY KEY={{secret:github_token:1}}",
		"TOKEN: {{secret:github_token:1}}",
		"exportTOKEN={{secret:github_token:1}} invalid",
	} {
		// The last case has a valid key; its value must still be secret-probed.
		valid := strings.HasPrefix(bad, "exportTOKEN=")
		u := envUnit(t, true, []string{".env"}, ".env")
		u.Files[0].Data = expandSecretTemplates(t, []byte("# comment\n \t\n"+bad+"\nNEXT=ok\n"))
		got := ModelEnv(context.Background(), u)
		if valid {
			if len(got.Nodes) != 2 || len(got.Diagnostics) != 0 || len(got.Unparsed) != 0 {
				t.Fatal("valid assignment lost or marked unparsed")
			}
			if _, ok := got.Nodes[0].Fields[1].Value.Secret(); !ok {
				t.Error("valid value containing a token was not probed")
			}
			continue
		}
		want := []envView{{".env", `"NEXT"`, `"ok"`, "4"}}
		if d := cmp.Diff(want, viewEnv(t, got.Nodes)); d != "" {
			t.Errorf("valid entries (-want +got):\n%s", d)
		}
		wantDiags := []Diagnostic{{Code: CodeParseError, Class: ClassError, Unit: u.ID, Path: ".env", Line: 3, Column: 1, Message: "invalid environment assignment"}}
		if d := cmp.Diff(wantDiags, got.Diagnostics); d != "" {
			t.Errorf("diagnostics (-want +got):\n%s", d)
		}
		wantUnparsed := []Unparsed{{Unit: u.ID, Path: ".env", Kinds: []string{KindEnvEntry}}}
		if d := cmp.Diff(wantUnparsed, got.Unparsed); d != "" {
			t.Errorf("unparsed (-want +got):\n%s", d)
		}
	}
}

func TestEnvExportWhitespace(t *testing.T) {
	t.Parallel()
	for _, prefix := range []string{"export ", "export\t", "export \t "} {
		u := envUnit(t, true, []string{".env"}, ".env")
		u.Files[0].Data = expandSecretTemplates(t, []byte(prefix+"TOKEN={{secret:github_token:1}}\n"))
		got := ModelEnv(context.Background(), u)
		want := []envView{{".env", `"TOKEN"`, `"<secret:github_token>"`, "1"}}
		if d := cmp.Diff(want, viewEnv(t, got.Nodes)); d != "" {
			t.Errorf("prefix %q (-want +got):\n%s", prefix, d)
		}
		if len(got.Diagnostics) != 0 || len(got.Unparsed) != 0 {
			t.Error("valid export marked unparsed")
		}
	}
}

// TestEnvUntrackedOrUnknown: an untracked .env yields nothing at all; when
// the index could not be read the file is recorded as unparsed for env_entry,
// so that SCN-706 is not assessed instead of clean (fail closed).
func TestEnvUntrackedOrUnknown(t *testing.T) {
	t.Parallel()
	untracked := ModelEnv(context.Background(), envUnit(t, true, nil, ".env"))
	if len(untracked.Nodes) != 0 || len(untracked.Diagnostics) != 0 || len(untracked.Unparsed) != 0 {
		t.Errorf("untracked .env: %+v, want nothing", untracked)
	}
	unknown := ModelEnv(context.Background(), envUnit(t, false, nil, ".env"))
	want := []Unparsed{{Unit: "local/acme", Path: ".env", Kinds: []string{KindEnvEntry}}}
	if len(unknown.Nodes) != 0 || !cmp.Equal(want, unknown.Unparsed) {
		t.Errorf("index unknown: nodes %v, unparsed %v", unknown.Nodes, unknown.Unparsed)
	}
	user := envUnit(t, true, []string{".env"}, ".env")
	user.Files[0].Scope = model.ScopeUser
	if got := ModelEnv(context.Background(), user); len(got.Nodes) != 0 {
		t.Errorf("a user-scope file gave %d entries", len(got.Nodes))
	}
}

// TestEnvLimits: a file over the size limit yields its diagnostic and an
// Unparsed record; an overlong line keeps its key with an Unknown value.
func TestEnvLimits(t *testing.T) {
	t.Parallel()
	big := envUnit(t, true, []string{".env"}, ".env")
	big.Files[0].Data = []byte("A=" + strings.Repeat("x", MaxFileBytes))
	got := ModelEnv(context.Background(), big)
	if len(got.Nodes) != 0 || len(got.Diagnostics) != 1 || got.Diagnostics[0].Code != CodeFileTooLarge || len(got.Unparsed) != 1 {
		t.Errorf("oversized file: %d nodes, diagnostics %v, unparsed %v", len(got.Nodes), got.Diagnostics, got.Unparsed)
	}
	long := envUnit(t, true, []string{".env"}, ".env")
	long.Files[0].Data = []byte("A=1\nLONG=" + strings.Repeat("x", MaxLineBytes) + "\nB=2\n")
	got = ModelEnv(context.Background(), long)
	want := []envView{{".env", `"A"`, `"1"`, "1"}, {".env", `"LONG"`, trustUnparsed, "2"}, {".env", `"B"`, `"2"`, "3"}}
	if d := cmp.Diff(want, viewEnv(t, got.Nodes)); d != "" {
		t.Errorf("overlong line (-want +got):\n%s", d)
	}
	if len(got.Diagnostics) != 1 || got.Diagnostics[0].Code != CodeLineTooLong {
		t.Errorf("diagnostics %v, want one line_too_long", got.Diagnostics)
	}
}
