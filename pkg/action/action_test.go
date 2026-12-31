// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/schema"
)

const examplesDir = "../../docs/examples/classification/actions"

// exampleCWD stands in for the working directory of the design examples. They print every
// path as "~", which the abs_path pattern of action-v1 refuses; with an absolute path in its
// place each example validates (TestExamples).
const exampleCWD = "/home/alice/src/app"

// TestPackageSitsAtItsDocumentedPath retains the import-path check after replacing
// the placeholder with the fingerprint member type owned by this package.
func TestPackageSitsAtItsDocumentedPath(t *testing.T) {
	t.Parallel()

	const want = "github.com/secruna/secruna/pkg/action"
	if got := reflect.TypeFor[members]().PkgPath(); got != want {
		t.Errorf("package path = %q, want %q", got, want)
	}
}

// generic decodes a JSON document into the JSON data model, numbers kept as written, so that
// two documents compare by value and not by bytes.
func generic(t *testing.T, doc []byte) any {
	t.Helper()

	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()

	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("decode: %v", err)
	}

	return v
}

// hasNull reports whether a decoded JSON value holds null anywhere.
func hasNull(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case map[string]any:
		for _, m := range x {
			if hasNull(m) {
				return true
			}
		}
	case []any:
		for _, m := range x {
			if hasNull(m) {
				return true
			}
		}
	}

	return false
}

// TestExamples checks rejection of the published examples and round-trips derived documents
// with absolute paths. It does not round-trip the published documents themselves: they fail
// validation, and the directory holds 9 examples where the design specifies 8. Repairing the
// design examples or accepting the substitution requires a separate authorised change.
// Published fingerprints are not compared because the original working directory is absent.
// input_sha256 is compared where the example publishes the tool input (mcp.args).
func TestExamples(t *testing.T) {
	t.Parallel()

	files, err := filepath.Glob(examplesDir + "/*.json")
	if err != nil || len(files) != 9 {
		t.Fatalf("found %d action examples (%v), want 9", len(files), err)
	}

	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			t.Parallel()

			published, err := os.ReadFile(file)
			if err != nil {
				t.Fatalf("read: %v", err)
			}

			// As published the example is refused, and only for its home-relative paths.
			// When the design examples carry absolute paths this check fails and the
			// substitution below goes.
			if _, err := Decode(published); !onlyPathProblems(err) {
				t.Fatalf("Decode(published) = %v, want only abs_path problems", err)
			}

			doc := bytes.ReplaceAll(published, []byte(`"~"`), []byte(`"`+exampleCWD+`"`))

			a, err := Decode(doc)
			if err != nil {
				t.Fatalf("Decode = %v, want nil", err)
			}

			if err := Validate(a); err != nil {
				t.Errorf("Validate = %v, want nil", err)
			}

			out, err := Encode(a)
			if err != nil {
				t.Fatalf("Encode = %v, want nil", err)
			}

			if !reflect.DeepEqual(generic(t, out), generic(t, doc)) {
				t.Errorf("the round trip changed the action:\n got %s\nwant %s", out, doc)
			}

			if a.MCP != nil {
				if digest, err := InputSHA256(a.MCP.Args); err != nil || digest != a.InputSHA256 {
					t.Errorf("InputSHA256(mcp.args) = %q, %v; the example has %q", digest, err, a.InputSHA256)
				}
			}
		})
	}
}

// onlyPathProblems reports whether err is a schema refusal whose problems are all pattern
// mismatches of path members.
func onlyPathProblems(err error) bool {
	var verr *schema.ValidationError
	if !errors.As(err, &verr) || len(verr.Problems) == 0 || verr.Omitted != 0 {
		return false
	}

	for _, p := range verr.Problems {
		last := p.Pointer[strings.LastIndex(p.Pointer, "/")+1:]
		isPath := last == "cwd" || last == "root" || last == "path" || strings.Contains(p.Pointer, "/workspace_roots/")

		if p.Keyword != "pattern" || !isPath {
			return false
		}
	}

	return true
}

// minimal returns the smallest action of kind "other": every optional member is absent and
// every slice is nil.
func minimal() Action {
	return Action{
		Schema:      "secruna.action/v1",
		Client:      "claude-code",
		NativeEvent: "PreToolUse",
		NativeTool:  "SomeNewTool",
		Kind:        "other",
		Session:     schema.Session{Mode: "interactive", ModeSource: "default"},
		CWD:         "/work/app",
		Repo:        schema.Repo{Remote: "<none>"},
		Time:        &schema.ActionTime{Local: "2026-11-22T14:31:05", Weekday: "sun"},
		InputSHA256: "sha256:" + strings.Repeat("0", 64),
		Fingerprint: "sha256:" + strings.Repeat("1", 64),
	}
}

func shellAction() Action {
	a := minimal()
	a.Kind = "shell"
	a.Shell = &schema.ActionShell{
		Command:  "ls",
		Dialect:  "posix",
		Class:    "read",
		Segments: []schema.Segment{{Program: "ls", Class: "read", CWD: "/work/app"}},
	}

	return a
}

func mcpAction() Action {
	a := minimal()
	a.Kind = "mcp_call"
	a.MCP = &schema.ActionMCP{Server: "linear", Tool: "create_issue"}

	return a
}

// TestAbsentMembersAreOmitted: an absent member is omitted and never null, and a member that
// is always present is written even when it is empty (guard-classification §2.1,
// conventions §4).
func TestAbsentMembersAreOmitted(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		action Action
		want   string
	}{
		{"kind other", minimal(), `{
			"schema": "secruna.action/v1", "client": "claude-code", "native_event": "PreToolUse",
			"native_tool": "SomeNewTool", "kind": "other",
			"session": {"mode": "interactive", "mode_source": "default"},
			"cwd": "/work/app", "repo": {"remote": "<none>"}, "workspace_roots": [],
			"paths": [], "paths_unresolved": false, "hosts": [], "secrets": [],
			"time": {"local": "2026-11-22T14:31:05", "weekday": "sun", "utc_offset_min": 0},
			"input_sha256": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
			"fingerprint": "sha256:1111111111111111111111111111111111111111111111111111111111111111"}`},
		{"kind shell", shellAction(), `{
			"schema": "secruna.action/v1", "client": "claude-code", "native_event": "PreToolUse",
			"native_tool": "SomeNewTool", "kind": "shell",
			"session": {"mode": "interactive", "mode_source": "default"},
			"cwd": "/work/app", "repo": {"remote": "<none>"}, "workspace_roots": [],
			"shell": {"command": "ls", "dialect": "posix", "class": "read", "tags": [],
				"segments": [{"program": "ls", "class": "read", "tags": [], "cwd": "/work/app"}]},
			"paths": [], "paths_unresolved": false, "hosts": [], "secrets": [],
			"time": {"local": "2026-11-22T14:31:05", "weekday": "sun", "utc_offset_min": 0},
			"input_sha256": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
			"fingerprint": "sha256:1111111111111111111111111111111111111111111111111111111111111111"}`},
		{"kind mcp_call", mcpAction(), `{
			"schema": "secruna.action/v1", "client": "claude-code", "native_event": "PreToolUse",
			"native_tool": "SomeNewTool", "kind": "mcp_call",
			"session": {"mode": "interactive", "mode_source": "default"},
			"cwd": "/work/app", "repo": {"remote": "<none>"}, "workspace_roots": [],
			"mcp": {"server": "linear", "tool": "create_issue", "arg_keys": []},
			"paths": [], "paths_unresolved": false, "hosts": [], "secrets": [],
			"time": {"local": "2026-11-22T14:31:05", "weekday": "sun", "utc_offset_min": 0},
			"input_sha256": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
			"fingerprint": "sha256:1111111111111111111111111111111111111111111111111111111111111111"}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			out, err := Encode(tt.action)
			if err != nil {
				t.Fatalf("Encode = %v, want nil", err)
			}

			got := generic(t, out)
			if hasNull(got) {
				t.Errorf("the encoding holds null: %s", out)
			}

			if !reflect.DeepEqual(got, generic(t, []byte(tt.want))) {
				t.Errorf("Encode:\n got %s\nwant %s", out, tt.want)
			}

			if tt.action.Paths != nil || (tt.action.Shell != nil && tt.action.Shell.Segments[0].Tags != nil) {
				t.Error("Encode changed the action it was given")
			}
		})
	}
}

// TestValidateRefuses: an action that breaks a presence or absence rule of
// guard-classification §2.1, or the schema, is refused and has no encoding.
func TestValidateRefuses(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		base   func() Action
		change func(*Action)
	}{
		{"zero action", func() Action { return Action{} }, func(*Action) {}},
		{"kind shell without shell", shellAction, func(a *Action) { a.Shell = nil }},
		{"kind mcp_call without mcp", mcpAction, func(a *Action) { a.MCP = nil }},
		{"kind net_fetch without fetch", minimal, func(a *Action) { a.Kind = "net_fetch" }},
		{"shell on another kind", shellAction, func(a *Action) { a.Kind = "other" }},
		{"mcp on another kind", mcpAction, func(a *Action) { a.Kind = "other" }},
		{"fetch on another kind", minimal, func(a *Action) { a.Fetch = &schema.Fetch{URL: "https://example.com/"} }},
		{"subagent on another kind", minimal, func(a *Action) { a.Subagent = &schema.Subagent{Type: "Explore"} }},
		{"time absent", minimal, func(a *Action) { a.Time = nil }},
		{"bindings without fingerprint_v2", minimal, func(a *Action) { a.Bindings = &schema.Bindings{} }},
		{"fingerprint_v2 without bindings", minimal, func(a *Action) { a.FingerprintV2 = a.Fingerprint }},
		{"schema absent", minimal, func(a *Action) { a.Schema = "" }},
		{"unknown client", minimal, func(a *Action) { a.Client = "other-client" }},
		{"unknown kind", minimal, func(a *Action) { a.Kind = "exec" }},
		{"unknown session mode", minimal, func(a *Action) { a.Session.Mode = "" }},
		{"native_tool absent", minimal, func(a *Action) { a.NativeTool = "" }},
		{"cwd absent", minimal, func(a *Action) { a.CWD = "" }},
		{"cwd relative", minimal, func(a *Action) { a.CWD = "work/app" }},
		{"cwd home-relative", minimal, func(a *Action) { a.CWD = "~" }},
		{"repo.remote absent", minimal, func(a *Action) { a.Repo.Remote = "" }},
		{"input_sha256 absent", minimal, func(a *Action) { a.InputSHA256 = "" }},
		{"fingerprint absent", minimal, func(a *Action) { a.Fingerprint = "" }},
		{"fingerprint not a digest", minimal, func(a *Action) { a.Fingerprint = "sha256:1" }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			a := tt.base()
			tt.change(&a)

			if err := Validate(a); err == nil {
				t.Error("Validate = nil, want an error")
			}

			if out, err := Encode(a); err == nil || out != nil {
				t.Errorf("Encode = %s, %v; want no bytes and an error", out, err)
			}
		})
	}

	// The bases themselves are valid, so that each case above fails for its change only.
	for _, base := range []func() Action{minimal, shellAction, mcpAction} {
		if err := Validate(base()); err != nil {
			t.Errorf("Validate(base) = %v, want nil", err)
		}
	}
}

// TestDecodeFailsClosed: a document that is not a valid action decodes to nothing; null is
// not a way to write an absent member.
func TestDecodeFailsClosed(t *testing.T) {
	t.Parallel()

	valid, err := Encode(minimal())
	if err != nil {
		t.Fatalf("Encode = %v, want nil", err)
	}

	a, err := Decode(valid)
	if err != nil {
		t.Fatalf("Decode(valid) = %v, want nil", err)
	}

	if got := mustJSON(t, a); !reflect.DeepEqual(generic(t, got), generic(t, valid)) {
		t.Fatalf("Decode(valid) changed the action:\n got %s\nwant %s", got, valid)
	}

	// The schema does not require time; guard-classification §2.1 does.
	withoutTime := present(minimal())
	withoutTime.Time = nil

	if err := schema.Validate(schema.ActionV1, mustJSON(t, withoutTime)); err != nil {
		t.Fatalf("the schema refuses an action without time (%v); the case below no longer tests §2.1", err)
	}

	withMember := func(member string) []byte {
		return append([]byte(`{`+member+`,`), valid[1:]...)
	}

	tests := []struct {
		name string
		doc  []byte
	}{
		{"empty", nil},
		{"not JSON", valid[:len(valid)-1]},
		{"null", []byte(`null`)},
		{"array", append(append([]byte(`[`), valid...), ']')},
		{"null optional member", withMember(`"tool_use_id":null`)},
		{"null optional object", withMember(`"identity":null`)},
		{"unknown member", withMember(`"command":"ls"`)},
		{"unknown nested member", bytes.Replace(valid, []byte(`"mode":"interactive"`), []byte(`"mode":"interactive","note":"x"`), 1)},
		{"duplicate kind invalid first", withMember(`"kind":"exec"`)},
		{"duplicate kind invalid last", bytes.Replace(valid, []byte(`"kind":"other"`), []byte(`"kind":"other","kind":"exec"`), 1)},
		{"duplicate kind identical", withMember(`"kind":"other"`)},
		{"duplicate escaped kind", withMember(`"\u006bind":"other"`)},
		{"duplicate cwd", withMember(`"cwd":"/work/other"`)},
		{"duplicate session", withMember(`"session":{"mode":"unattended","mode_source":"default"}`)},
		{"duplicate session mode", bytes.Replace(valid, []byte(`"mode":"interactive"`), []byte(`"mode":"unattended","mode":"interactive"`), 1)},
		{"duplicate session mode invalid first", bytes.Replace(valid, []byte(`"mode":"interactive"`), []byte(`"mode":"unknown","mode":"interactive"`), 1)},
		{"larger than MaxDocumentSize", bytes.Repeat([]byte(" "), schema.MaxDocumentSize+1)},
		{"null required array", bytes.Replace(valid, []byte(`"paths":[]`), []byte(`"paths":null`), 1)},
		{"time absent", mustJSON(t, withoutTime)},
		{"shell on another kind", withMember(`"shell":{"command":"ls","dialect":"posix","class":"read","tags":[],"segments":[]}`)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			a, err := Decode(tt.doc)
			if err == nil {
				t.Error("Decode = nil error, want an error")
			}

			if !reflect.DeepEqual(a, Action{}) {
				t.Errorf("Decode returned an action with its error: %+v", a)
			}
		})
	}
}

// TestDecodeContentFailsClosed also checks members inside raw MCP arguments, including
// objects nested in arrays. A canonical-form check must inspect the whole document.
func TestDecodeContentFailsClosed(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		args string
	}{
		{"duplicate argument", `{"title":"first","title":"second"}`},
		{"duplicate in array", `{"items":[{"title":"first","title":"second"}]}`},
		{"depth bomb", strings.Repeat(`[`, 600) + `0` + strings.Repeat(`]`, 600)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := present(mcpAction())
			a.MCP.Args = json.RawMessage(`{"payload":` + tt.args + `}`)
			doc := mustJSON(t, a)
			got, err := Decode(doc)
			if err == nil || !reflect.DeepEqual(got, Action{}) {
				t.Fatal("Decode must return the zero action and an error")
			}
			if strings.Contains(err.Error(), "first") || strings.Contains(err.Error(), "second") {
				t.Fatal("Decode error contains input content")
			}
		})
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()

	out, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	return out
}

// TestContentMembers: mcp.args, shell.command and secrets[].fingerprint are the members
// marked as content, and WithoutContent drops exactly them (guard-classification §2.2).
func TestContentMembers(t *testing.T) {
	t.Parallel()

	if got, want := ContentMembers(), []string{"mcp.args", "shell.command", "secrets[].fingerprint"}; !reflect.DeepEqual(got, want) {
		t.Errorf("ContentMembers = %q, want %q", got, want)
	}

	const marker = "CONTENT-MARKER"

	a := shellAction()
	a.Shell.Command = "echo " + marker
	a.MCP = &schema.ActionMCP{Server: "linear", Tool: "create_issue", ArgKeys: []string{"title"}, Args: json.RawMessage(`{"title":"` + marker + `"}`)}
	a.Secrets = []schema.Secret{
		{Pattern: "bearer_literal", Where: "command", Fingerprint: "sha256:" + marker},
		{Pattern: "aws_access_key", Where: "tool_input.env"},
	}

	before := mustJSON(t, a)
	got := WithoutContent(a)

	if after := mustJSON(t, a); !bytes.Equal(after, before) {
		t.Errorf("WithoutContent changed the action it was given:\n got %s\nwant %s", after, before)
	}

	out := mustJSON(t, got)
	if bytes.Contains(out, []byte(marker)) {
		t.Errorf("content is left in %s", out)
	}

	// Everything else is kept: with the three members put back the action is the original.
	got.Shell.Command = a.Shell.Command
	got.MCP.Args = a.MCP.Args
	got.Secrets[0].Fingerprint = a.Secrets[0].Fingerprint

	if restored := mustJSON(t, got); !bytes.Equal(restored, before) {
		t.Errorf("WithoutContent dropped more than the content members:\n got %s\nwant %s", restored, before)
	}

	if got := WithoutContent(minimal()); !reflect.DeepEqual(got, minimal()) {
		t.Errorf("WithoutContent changed an action without content: %+v", got)
	}

	// A stripped action still validates, and the stripped mcp.args is omitted, never null.
	m := mcpAction()
	m.MCP.ArgKeys = []string{"title"}
	m.MCP.Args = json.RawMessage(`{"title":"` + marker + `"}`)

	enc, err := Encode(WithoutContent(m))
	if err != nil {
		t.Fatalf("Encode(WithoutContent) = %v, want nil", err)
	}

	mcp, _ := generic(t, enc).(map[string]any)["mcp"].(map[string]any)
	if _, ok := mcp["args"]; ok || hasNull(generic(t, enc)) {
		t.Errorf("the stripped mcp.args is still a member: %s", enc)
	}

	// The schema requires shell.command, so a stripped command stays as the empty string.
	enc, err = Encode(WithoutContent(shellAction()))
	if err != nil {
		t.Fatalf("Encode(WithoutContent) = %v, want nil", err)
	}

	shell, _ := generic(t, enc).(map[string]any)["shell"].(map[string]any)
	if command, ok := shell["command"]; !ok || command != "" {
		t.Errorf("the stripped shell.command is %v (present: %t), want the empty string", command, ok)
	}
}

// safeMembers lists every member of an Action that is not content, that is, every member a
// projection may read. A new member belongs here or in ContentMembers and WithoutContent.
const safeMembers = `
schema client client_version native_event native_tool tool_use_id kind
session.id session.mode session.mode_source session.client_permission_mode session.agent_type
cwd repo.root repo.remote repo.branch workspace_roots[]
shell.truncated shell.dialect shell.parse_error shell.class shell.tags[] shell.programs[]
shell.segments[].program shell.segments[].subcommand shell.segments[].class shell.segments[].tags[]
shell.segments[].rule shell.segments[].cwd shell.segments[].wrappers[] shell.segments[].depth
shell.segments[].paths[].path shell.segments[].paths[].op shell.segments[].paths[].source
shell.segments[].paths[].exists shell.segments[].paths[].symlink_resolved
shell.segments[].paths[].arg_pointer shell.segments[].paths[].operand_role
shell.segments[].hosts[].host shell.segments[].hosts[].scheme shell.segments[].hosts[].port
shell.segments[].hosts[].source
paths[].path paths[].op paths[].source paths[].exists paths[].symlink_resolved
paths[].arg_pointer paths[].operand_role paths_unresolved
hosts[].host hosts[].scheme hosts[].port hosts[].source
mcp.server mcp.server_identity mcp.identity_source mcp.server_source mcp.tool mcp.arg_keys[]
fetch.url fetch.method fetch.query subagent.type
secrets[].pattern secrets[].where
time.local time.weekday time.utc_offset_min
identity.user_id identity.device_id identity.teams[]
input_sha256 fingerprint fingerprint_v2
bindings.git.head bindings.git.remote_url bindings.file.sha256[].path bindings.file.sha256[].sha256
bindings.file.unbound bindings.env.sha256 bindings.mcp.launch_id bindings.mcp.tool_hash`

// fill sets every member below v to a value that is not zero, with one element per slice.
func fill(t *testing.T, v reflect.Value) {
	t.Helper()

	if v.Type() == reflect.TypeFor[json.RawMessage]() {
		v.SetBytes([]byte(`{"x":1}`))
		return
	}

	switch v.Kind() { //nolint:exhaustive // default stops the test for every other kind
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(t, v.Elem())
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(t, v.Index(0))
	case reflect.Struct:
		for i := range v.NumField() {
			fill(t, v.Field(i))
		}
	case reflect.String:
		v.SetString("x")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int:
		v.SetInt(1)
	default:
		t.Fatalf("fill: no value for the kind %s", v.Kind())
	}
}

// leaves calls visit with the name and the value of every member below v that holds no other
// member, named as in ContentMembers.
func leaves(name string, v reflect.Value, visit func(string, reflect.Value)) {
	if v.Type() == reflect.TypeFor[json.RawMessage]() {
		visit(name, v)
		return
	}

	switch v.Kind() { //nolint:exhaustive // default visits every other kind
	case reflect.Pointer:
		leaves(name, v.Elem(), visit)
	case reflect.Slice:
		leaves(name+"[]", v.Index(0), visit)
	case reflect.Struct:
		for i := range v.NumField() {
			member, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("json"), ",")
			leaves(strings.TrimPrefix(name+"."+member, "."), v.Field(i), visit)
		}
	default:
		visit(name, v)
	}
}

// TestEveryMemberIsClassified: every member of an Action is either content or listed in
// safeMembers, so that a member added to the record type fails here until someone decides, and
// WithoutContent empties the content members and no other (guard-classification §2.2).
func TestEveryMemberIsClassified(t *testing.T) {
	t.Parallel()

	var full Action

	fill(t, reflect.ValueOf(&full).Elem())

	var all, emptied []string

	leaves("", reflect.ValueOf(full), func(name string, _ reflect.Value) { all = append(all, name) })
	leaves("", reflect.ValueOf(WithoutContent(full)), func(name string, v reflect.Value) {
		if v.IsZero() {
			emptied = append(emptied, name)
		}
	})

	content := slices.Sorted(slices.Values(ContentMembers()))
	classified := slices.Sorted(slices.Values(append(strings.Fields(safeMembers), content...)))

	slices.Sort(all)
	slices.Sort(emptied)

	for _, name := range all {
		if !slices.Contains(classified, name) {
			t.Errorf("%s is a member of Action that is classified neither as content nor as safe", name)
		}
	}

	if !slices.Equal(all, classified) {
		t.Errorf("the members of an Action and their classification differ:\n   members %q\nclassified %q", all, classified)
	}

	if !slices.Equal(emptied, content) {
		t.Errorf("WithoutContent empties %q, want the content members %q", emptied, content)
	}
}

// TestSizeLimit: Encode and Decode refuse a document larger than schema.MaxDocumentSize for
// its size, and Decode accepts one of exactly that size.
func TestSizeLimit(t *testing.T) {
	t.Parallel()

	a := mcpAction()
	a.MCP.Args = json.RawMessage(`{"body":"` + strings.Repeat("a", schema.MaxDocumentSize) + `"}`)

	if out, err := Encode(a); !errors.Is(err, schema.ErrTooLarge) || out != nil {
		t.Errorf("Encode = %d bytes, %v; want no bytes and ErrTooLarge", len(out), err)
	}

	if err := Validate(a); !errors.Is(err, schema.ErrTooLarge) {
		t.Errorf("Validate = %v, want ErrTooLarge", err)
	}

	valid, err := Encode(minimal())
	if err != nil {
		t.Fatalf("Encode = %v, want nil", err)
	}

	largest := append(valid, bytes.Repeat([]byte(" "), schema.MaxDocumentSize-len(valid))...)
	if _, err := Decode(largest); err != nil {
		t.Errorf("Decode(%d bytes) = %v, want nil", len(largest), err)
	}

	got, err := Decode(append(largest, ' '))
	if !errors.Is(err, schema.ErrTooLarge) || !reflect.DeepEqual(got, Action{}) {
		t.Errorf("Decode(%d bytes) = %v; want the zero action and ErrTooLarge", len(largest)+1, err)
	}
}

// TestEncodeRefusesInvalidUTF8: a string member without a canonical form is refused, not
// rewritten to U+FFFD, so the encoding never differs from the action in memory.
func TestEncodeRefusesInvalidUTF8(t *testing.T) {
	t.Parallel()

	for _, change := range []func(*Action){
		func(a *Action) { a.CWD = "/work/\xff" },
		func(a *Action) { a.NativeTool = "Bash\xff" },
		func(a *Action) { a.Repo.Branch = "main\xff" },
	} {
		a := minimal()
		change(&a)

		if out, err := Encode(a); err == nil || out != nil {
			t.Errorf("Encode = %s, %v; want no bytes and an error", out, err)
		}

		if err := Validate(a); err == nil {
			t.Error("Validate = nil, want an error")
		}
	}
}

// TestErrorsCarryNoContent: the errors of Decode, Encode and InputSHA256 name what is wrong
// and never a member name or a value of the input (S11; SEC-4).
func TestErrorsCarryNoContent(t *testing.T) {
	t.Parallel()

	const marker = "CONTENTMARKER"

	valid, err := Encode(minimal())
	if err != nil {
		t.Fatalf("Encode = %v, want nil", err)
	}

	unknownMember := append([]byte(`{"`+marker+`":"`+marker+`",`), valid[1:]...)
	badValue := bytes.Replace(valid, []byte(`"kind":"other"`), []byte(`"kind":"`+marker+`"`), 1)

	for name, doc := range map[string][]byte{"unknown member": unknownMember, "bad value": badValue} {
		if _, err := Decode(doc); err == nil || strings.Contains(err.Error(), marker) {
			t.Errorf("Decode(%s) = %v; want an error without the input", name, err)
		}
	}

	// The schema accepts an integer written with an exponent; the Go member does not.
	const number = "12e1"

	badNumber := bytes.Replace(valid, []byte(`"utc_offset_min":0`), []byte(`"utc_offset_min":`+number), 1)
	if _, err := Decode(badNumber); err == nil || strings.Contains(err.Error(), number) {
		t.Errorf("Decode(number) = %v; want an error without the input", err)
	}

	a := minimal()
	a.Kind = marker

	if _, err := Encode(a); err == nil || strings.Contains(err.Error(), marker) {
		t.Errorf("Encode = %v; want an error without the input", err)
	}

	for _, input := range []string{
		`{"` + marker + `":"` + marker + `"`,
		`{"` + marker + `":1,"` + marker + `":2}`,
		`{"a":"` + marker + "\x01" + `"}`,
		`{"a":"` + marker + "\xff" + `"}`,
		`["` + marker + `"]`,
	} {
		if _, err := InputSHA256([]byte(input)); err == nil || strings.Contains(err.Error(), marker) {
			t.Errorf("InputSHA256 = %v; want an error without the input", err)
		}
	}
}
