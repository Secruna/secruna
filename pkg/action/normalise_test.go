// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/mcpid"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/schema/conformance"
)

// The conformance vectors are the design examples of guard-classification §2, which are
// macOS actions: {HOME} is vectorHome and {home} its case-folded form. The runner therefore
// normalises with the rules of macOS on every platform and replaces the file system and the
// repository by the fakes below. The examples were computed for a home directory that the
// repository may not name (tools/repo-checks ownerids), so the vector file carries the
// fingerprints and the two home-bound input digests recomputed for vectorHome by
// testdata/normalise_ref.py; that script holds the same constant.
const (
	vectorHome    = "/Volumes/Work/Dev"
	vectorRepo    = "/volumes/work/dev/src/app"
	vectorConfig  = "[remote \"origin\"]\n\turl = git@github.com:acme/app.git\n"
	conformanceFS = "../../testdata/conformance"
	vectorFile    = "action-normalise.jsonl"
)

// seededVectors are the eight files of docs/examples/classification/actions
// (the ninth file there, with bindings, is the approver-routed form of the first).
func seededVectors() []string {
	return []string{
		"ACT-claude-code-bash-git-push", "ACT-claude-code-mcp-github-create-pr",
		"ACT-claude-code-read-aws-credentials", "ACT-claude-code-unknown-tool", "ACT-claude-code-webfetch",
		"ACT-codex-apply-patch", "ACT-cursor-mcp-linear-create-issue", "ACT-cursor-shell-curl-bearer-unattended",
	}
}

// normVector is one line of action-normalise.jsonl (guard-classification §9.2). The member
// env is the Env of Normalise: vars (environment variables), mode and mode_source (default
// interactive and default), client_version and mcp_servers (the launch definitions the hook
// read from the client's configuration). A secret-shaped value is written as {SECRET} and
// stored in parts. expect_decision needs the policy engine and is not read here.
type normVector struct {
	ID       string          `json:"id"`
	Client   string          `json:"client"`
	Event    string          `json:"event"`
	Stdin    json.RawMessage `json:"stdin"`
	StdinRef string          `json:"stdin_ref"`
	Env      struct {
		Vars          map[string]string `json:"vars"`
		Mode          string            `json:"mode"`
		ModeSource    string            `json:"mode_source"`
		ClientVersion string            `json:"client_version"`
		MCPServers    map[string]struct {
			Source     string   `json:"source"`
			Transport  string   `json:"transport"`
			URL        string   `json:"url"`
			Command    string   `json:"command"`
			Args       []string `json:"args"`
			EnvKeys    []string `json:"env_keys"`
			HeaderKeys []string `json:"header_keys"`
		} `json:"mcp_servers"`
	} `json:"env"`
	FS struct {
		Exists []string `json:"exists"`
	} `json:"fs"`
	Expect        map[string]any `json:"expect"`
	ExpectPartial map[string]any `json:"expect_partial"`
}

func loadVectors(tb testing.TB, home string) []normVector {
	tb.Helper()

	file, err := conformance.Load(os.DirFS(conformanceFS), vectorFile, conformance.Placeholders{Home: home})
	if err != nil {
		tb.Fatalf("load the vectors: %v", err)
	}

	vectors := make([]normVector, 0, len(file.Vectors))

	for _, v := range file.Vectors {
		raw := v.Raw
		if v.Joined != "" {
			raw = bytes.ReplaceAll(raw, []byte("{SECRET}"), []byte(v.Joined))
		}

		var nv normVector
		if err := json.Unmarshal(raw, &nv); err != nil {
			tb.Fatalf("vector %s: %v", v.ID, err)
		}

		if nv.StdinRef != "" || len(nv.Stdin) == 0 {
			// The files of examples/guard/hook-io carry "~" for every home path, so a
			// referenced payload cannot reproduce input_sha256; a vector carries its payload.
			tb.Fatalf("vector %s: no inline stdin (stdin_ref is not supported)", v.ID)
		}

		vectors = append(vectors, nv)
	}

	return vectors
}

// fakeEnv is the Env of a vector: macOS, vectorHome, a file system that holds exactly the
// repository root and the files of fs.exists, and the repository of the examples.
func fakeEnv(v normVector) Env {
	exists := map[string]bool{}

	for _, name := range append([]string{vectorRepo}, v.FS.Exists...) {
		// path.Dir, not filepath.Dir: on Windows filepath.Dir("c:/") is `c:\`, never "/" or ".".
		for name = strings.ToLower(name); name != "/" && name != "."; name = path.Dir(name) {
			exists[name] = true
		}
	}

	env := Env{
		OS: goosDarwin, Home: vectorHome, Vars: v.Env.Vars,
		Mode: v.Env.Mode, ModeSource: v.Env.ModeSource, ClientVersion: v.Env.ClientVersion,
		Time:       &schema.ActionTime{Local: "2026-11-22T14:31:05", Weekday: "sun"},
		MCPServers: map[string]MCPServer{},
		host: &hostFS{
			os: goosDarwin,
			lstat: func(name string) (bool, error) {
				if exists[strings.ToLower(name)] {
					return false, nil
				}

				return false, fs.ErrNotExist
			},
			readlink: func(string) (string, error) { return "", fs.ErrInvalid },
		},
		repo: func(cwd string) (Repo, string) {
			if cwd != vectorRepo && !strings.HasPrefix(cwd, vectorRepo+"/") {
				return Repo{Remote: RemoteNone}, ""
			}

			return Repo{Remote: "github.com/acme/app", Root: vectorRepo, Branch: "feature/x"}, vectorConfig
		},
	}

	if env.Mode == "" {
		env.Mode, env.ModeSource = "interactive", "default"
	}

	for name, s := range v.Env.MCPServers {
		env.MCPServers[name] = MCPServer{Source: s.Source, Entry: mcpid.Entry{
			Transport: s.Transport, URL: s.URL, Command: s.Command, Args: s.Args, EnvKeys: s.EnvKeys, HeaderKeys: s.HeaderKeys,
		}}
	}

	return env
}

// encoded returns the JSON form of a as a generic value, after Encode validated it against
// action-v1.schema.json and the presence rules. time is removed (the vectors ignore it), and
// so is secrets[].fingerprint, which exists in memory only and which no vector carries; each
// must be there.
func encoded(t *testing.T, a Action) map[string]any {
	t.Helper()

	doc, err := Encode(a)
	if err != nil {
		t.Fatalf("the Action is not a valid secruna.action/v1: %v", err)
	}

	var got map[string]any
	if err := json.Unmarshal(doc, &got); err != nil {
		t.Fatalf("decode the Action: %v", err)
	}

	delete(got, "time")

	secrets, _ := got["secrets"].([]any)
	for _, s := range secrets {
		entry, _ := s.(map[string]any)
		if fp, _ := entry["fingerprint"].(string); !strings.HasPrefix(fp, "sha256:") {
			t.Errorf("a secret finding has no fingerprint in memory")
		}

		delete(entry, "fingerprint")
	}

	return got
}

func pretty(v any) string {
	doc, _ := json.MarshalIndent(v, "", "  ")

	return string(doc)
}

// TestActionNormaliseConformance runs every vector of action-normalise.jsonl: the Action
// equals expect (fingerprint and input_sha256 exactly, time ignored) or carries the members
// of expect_partial, and it validates against action-v1.schema.json.
func TestActionNormaliseConformance(t *testing.T) {
	t.Parallel()

	vectors := loadVectors(t, vectorHome)
	ids := map[string]bool{}

	for _, v := range vectors {
		ids[v.ID] = true

		t.Run(v.ID, func(t *testing.T) {
			t.Parallel()

			a, err := Normalise(v.Client, v.Event, v.Stdin, fakeEnv(v))
			if err != nil {
				t.Fatalf("Normalise: %v", err)
			}

			got := encoded(t, a)

			switch {
			case v.Expect != nil:
				delete(v.Expect, "time")

				if !reflect.DeepEqual(got, v.Expect) {
					t.Errorf("the Action differs from expect\ngot:  %s\nwant: %s", pretty(got), pretty(v.Expect))
				}
			case len(v.ExpectPartial) > 0:
				for member, want := range v.ExpectPartial {
					if !reflect.DeepEqual(got[member], want) {
						t.Errorf("member %s\ngot:  %s\nwant: %s", member, pretty(got[member]), pretty(want))
					}
				}
			default:
				t.Fatal("the vector has neither expect nor expect_partial")
			}
		})
	}

	for _, id := range seededVectors() {
		if !ids[id] {
			t.Errorf("the seeded vector %s is missing from %s", id, vectorFile)
		}
	}
}

// claudePayload is a Claude Code PreToolUse payload in the directory of the vectors.
func claudePayload(t *testing.T, tool string, input any) []byte {
	t.Helper()

	doc, err := json.Marshal(map[string]any{
		"session_id": "s-1", "cwd": vectorHome + "/src/app", "permission_mode": "default",
		"hook_event_name": "PreToolUse", "tool_name": tool, "tool_use_id": "toolu_1", "tool_input": input,
	})
	if err != nil {
		t.Fatal(err)
	}

	return doc
}

// marker returns a value of the built-in pattern github_token. It is assembled here so that
// no file holds a secret-shaped string.
func marker(seed string) string { return "ghp_" + strings.Repeat(seed, 9) }

func secretFingerprint(value string) string {
	sum := sha256.Sum256([]byte(value))

	return "sha256:" + hex.EncodeToString(sum[:])
}

// An unknown tool is kind other with no paths and no hosts, and every string value of its
// input is searched for secrets (guard-classification §3.5).
func TestNormaliseUnknownTool(t *testing.T) {
	t.Parallel()

	first, second := marker("a1B2"), marker("c3D4")
	payload := claudePayload(t, "AcmeFutureTool", map[string]any{
		"path": "/etc/passwd", "url": "https://example.com/x", "note": first,
		"nested": map[string]any{"list": []any{"plain", second}},
	})

	a, err := Normalise("claude-code", "PreToolUse", payload, fakeEnv(normVector{}))
	if err != nil {
		t.Fatalf("Normalise: %v", err)
	}

	if a.Kind != "other" || a.NativeTool != "AcmeFutureTool" {
		t.Errorf("kind = %q, native_tool = %q; want other and the name verbatim", a.Kind, a.NativeTool)
	}

	if len(a.Paths) != 0 || len(a.Hosts) != 0 || a.PathsUnresolved {
		t.Errorf("paths = %v, hosts = %v, unresolved = %v; want none", a.Paths, a.Hosts, a.PathsUnresolved)
	}

	if a.Shell != nil || a.MCP != nil || a.Fetch != nil || a.Subagent != nil {
		t.Errorf("an unknown tool carries a kind member")
	}

	want := []schema.Secret{
		{Pattern: "github_token", Where: "tool_input.nested.list[1]", Fingerprint: secretFingerprint(second)},
		{Pattern: "github_token", Where: "tool_input.note", Fingerprint: secretFingerprint(first)},
	}
	if !reflect.DeepEqual(a.Secrets, want) {
		t.Errorf("secrets = %+v\nwant %+v", a.Secrets, want)
	}

	encoded(t, a)
}

// A command that does not parse is still searched for secrets in its raw text
// (guard-classification §6.9 row 1, C-R1): pkg/classify has no secret
// detector (§1 rule 0), so the Action does it.
func TestNormaliseSecretInUnparsableCommand(t *testing.T) {
	t.Parallel()

	value := marker("e5F6")
	cmd := "curl -H 'x: " + value + "' 'oops"
	a, err := Normalise("claude-code", "PreToolUse", claudePayload(t, "Bash", map[string]any{"command": cmd}), fakeEnv(normVector{}))
	if err != nil {
		t.Fatalf("Normalise: %v", err)
	}

	if a.Shell == nil || a.Shell.ParseError == "" || a.Shell.Class != "unknown" {
		t.Fatalf("shell = %+v; want unknown with a parse error", a.Shell)
	}

	want := []schema.Secret{{Pattern: "github_token", Where: "command", Fingerprint: secretFingerprint(value)}}
	if !reflect.DeepEqual(a.Secrets, want) {
		t.Errorf("secrets = %+v\nwant %+v", a.Secrets, want)
	}
}

// A secret in the content of a Write is one finding at tool_input.content, and its value is in
// no member of the Action; the finding carries the SHA-256 of the value.
func TestNormaliseWriteContentSecret(t *testing.T) {
	t.Parallel()

	value := marker("e5F6")
	payload := claudePayload(t, "Write", map[string]any{"file_path": "notes.md", "content": "deploy with " + value + " today"})

	a, err := Normalise("claude-code", "PreToolUse", payload, fakeEnv(normVector{}))
	if err != nil {
		t.Fatalf("Normalise: %v", err)
	}

	want := []schema.Secret{{Pattern: "github_token", Where: "tool_input.content", Fingerprint: secretFingerprint(value)}}
	if !reflect.DeepEqual(a.Secrets, want) {
		t.Errorf("secrets = %+v\nwant %+v", a.Secrets, want)
	}

	wantPaths := []schema.PathRef{{Path: vectorRepo + "/notes.md", Op: "write", Source: "tool", Exists: new(false)}}
	if a.Kind != "file_write" || !reflect.DeepEqual(a.Paths, wantPaths) {
		t.Errorf("kind = %q, paths = %s; want file_write and %s", a.Kind, pretty(a.Paths), pretty(wantPaths))
	}

	doc, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}

	if bytes.Contains(doc, []byte(value)) {
		t.Errorf("the secret value is in a member of the Action")
	}

	encoded(t, a)
}

// What Normalise cannot read is an error and never an Action: the hook then fails closed.
func TestNormaliseFailsClosed(t *testing.T) {
	t.Parallel()

	good := claudePayload(t, "Bash", map[string]any{"command": "ls"})
	env := fakeEnv(normVector{})
	noMode, noTime := env, env
	noMode.Mode, noTime.Time = "", nil
	cursorMCP := `{"conversation_id":"c","workspace_roots":["` + vectorHome + `/src/app"],"tool_name":"t","tool_input":"{not json"}`

	tests := []struct {
		name, client, event string
		payload             []byte
		env                 Env
		want                error
	}{
		{"unknown client", "copilot", "PreToolUse", good, env, ErrPayload},
		{"empty event", "claude-code", "", good, env, ErrPayload},
		{"not JSON", "claude-code", "PreToolUse", []byte(`{"tool_name": `), env, ErrPayload},
		{"not an object", "claude-code", "PreToolUse", []byte(`[1]`), env, ErrPayload},
		{"too large", "claude-code", "PreToolUse", append(bytes.Repeat([]byte(" "), MaxInputSize), good...), env, ErrPayload},
		{"no tool name", "claude-code", "PreToolUse", []byte(`{"cwd":"/w","tool_input":{}}`), env, ErrPayload},
		{"no working directory", "claude-code", "PreToolUse", []byte(`{"tool_name":"X","tool_input":{}}`), env, ErrPayload},
		{"relative working directory", "claude-code", "PreToolUse", []byte(`{"cwd":"w","tool_name":"X","tool_input":{}}`), env, ErrPayload},
		{"input is not an object", "claude-code", "PreToolUse", []byte(`{"cwd":"/w","tool_name":"X","tool_input":[1]}`), env, ErrInput},
		{"command is not a string", "claude-code", "PreToolUse", claudePayload(t, "Bash", map[string]any{"command": 1}), env, ErrPayload},
		{"MCP input string is not JSON", "cursor", "beforeMCPExecution", []byte(cursorMCP), env, ErrInput},
		{"no session mode", "claude-code", "PreToolUse", good, noMode, ErrEnv},
		{"no time", "claude-code", "PreToolUse", good, noTime, ErrEnv},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			a, err := Normalise(tt.client, tt.event, tt.payload, tt.env)
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}

			if !reflect.DeepEqual(a, Action{}) {
				t.Errorf("an Action came back with the error")
			}

			if strings.Contains(err.Error(), "tool_name") || strings.Contains(err.Error(), "not json") {
				t.Errorf("the error repeats the payload: %v", err)
			}
		})
	}
}

// Normalise takes the time and the identity from the hook, not from the payload, and still
// refuses what action-v1 cannot hold or what contradicts itself: the hook then fails closed.
func TestNormaliseChecksTimeAndIdentity(t *testing.T) {
	t.Parallel()

	tail := strings.Repeat("0", 25) + "z"
	at := func(local, weekday string, offset int) func(*Env) {
		return func(e *Env) {
			e.Time = &schema.ActionTime{Local: local, Weekday: weekday, UTCOffsetMin: offset}
		}
	}
	member := func(id schema.Identity) func(*Env) { return func(e *Env) { e.Identity = &id } }

	tests := []struct {
		name string
		edit func(*Env)
		ok   bool
	}{
		{"offset at the lower limit", at("2026-11-22T14:31:05", "sun", -840), true},
		{"offset at the upper limit", at("2026-11-22T14:31:05", "sun", 840), true},
		{"leap day", at("2028-02-29T00:00:00", "tue", 0), true},
		{"zero time", at("", "", 0), false},
		{"time with a zone", at("2026-11-22T14:31:05Z", "sun", 0), false},
		{"time with a fraction", at("2026-11-22T14:31:05.5", "sun", 0), false},
		{"time with a one-digit hour", at("2026-11-22T4:31:05", "sun", 0), false},
		{"time with a line feed", at("2026-11-22T14:31:05\n", "sun", 0), false},
		{"day that does not exist", at("2026-02-30T14:31:05", "mon", 0), false},
		{"hour that does not exist", at("2026-11-22T24:00:00", "sun", 0), false},
		{"no weekday", at("2026-11-22T14:31:05", "", 0), false},
		{"weekday in another form", at("2026-11-22T14:31:05", "Sun", 0), false},
		{"weekday of another date", at("2026-11-22T14:31:05", "mon", 0), false},
		{"offset below the limit", at("2026-11-22T14:31:05", "sun", -841), false},
		{"offset above the limit", at("2026-11-22T14:31:05", "sun", 841), false},

		{"not enrolled", func(e *Env) { e.Identity = nil }, true},
		{"full identity", member(schema.Identity{UserID: "usr_" + tail, DeviceID: "dev_" + tail, Teams: []string{"payments"}}), true},
		{"teams only", member(schema.Identity{Teams: []string{"payments"}}), true},
		{"team at the limit", member(schema.Identity{Teams: []string{strings.Repeat("t", 128)}}), true},
		{"user id without its prefix", member(schema.Identity{UserID: "alice"}), false},
		{"user id with the prefix of a device", member(schema.Identity{UserID: "dev_" + tail}), false},
		{"user id that is too short", member(schema.Identity{UserID: "usr_" + tail[1:]}), false},
		{"user id that is too long", member(schema.Identity{UserID: "usr_0" + tail}), false},
		{"user id with an unused letter", member(schema.Identity{UserID: "usr_" + tail[1:] + "u"}), false},
		{"device id in upper case", member(schema.Identity{DeviceID: "dev_" + strings.ToUpper(tail)}), false},
		{"device id with the prefix of a user", member(schema.Identity{DeviceID: "usr_" + tail}), false},
		{"team over the limit", member(schema.Identity{Teams: []string{"payments", strings.Repeat("t", 129)}}), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			env := fakeEnv(normVector{})
			tt.edit(&env)

			a, err := Normalise("claude-code", "PreToolUse", claudePayload(t, "Bash", map[string]any{"command": "ls"}), env)
			if !tt.ok {
				if !errors.Is(err, ErrEnv) || !reflect.DeepEqual(a, Action{}) {
					t.Fatalf("Normalise = %s, %v; want the zero Action and ErrEnv", pretty(a), err)
				}

				if strings.Contains(err.Error(), "alice") || strings.Contains(err.Error(), "2026") {
					t.Errorf("the error repeats the value: %v", err)
				}

				return
			}

			if err != nil {
				t.Fatalf("Normalise: %v", err)
			}

			if !reflect.DeepEqual(a.Time, env.Time) || !reflect.DeepEqual(a.Identity, env.Identity) {
				t.Errorf("time = %s, identity = %s; want those of the Env", pretty(a.Time), pretty(a.Identity))
			}

			encoded(t, a)
		})
	}
}

// One Env serves several calls, so an Action shares neither the time nor the identity with it.
func TestNormaliseCopiesTimeAndIdentity(t *testing.T) {
	t.Parallel()

	env := fakeEnv(normVector{})
	env.Identity = &schema.Identity{Teams: []string{"payments"}}

	a, err := Normalise("claude-code", "PreToolUse", claudePayload(t, "Bash", map[string]any{"command": "ls"}), env)
	if err != nil {
		t.Fatalf("Normalise: %v", err)
	}

	env.Time.Weekday, env.Identity.UserID, env.Identity.Teams[0] = "mon", "usr_x", "admins"

	if want := (&schema.Identity{Teams: []string{"payments"}}); a.Time.Weekday != "sun" || !reflect.DeepEqual(a.Identity, want) {
		t.Errorf("time = %s, identity = %s; want them unchanged", pretty(a.Time), pretty(a.Identity))
	}
}

// The interim shell rules: what they do not know is class unknown, never read or local.
func TestNormaliseShell(t *testing.T) {
	t.Parallel()

	network := []string{"network"}
	tests := []struct {
		name, command string
		class, rule   string
		tags          []string
		hosts         []schema.HostRef
		parseError    bool
	}{
		{"unlisted program", "frobnicate apply", "unknown", "", nil, nil, false},
		{"network program without a hosts rule", "terraform apply", "publish", "terraform.write", network, []schema.HostRef{{Host: "<unknown>"}}, false},
		{"git status", "git status", "unknown", "", nil, nil, false},
		{
			"git push to a URL", "git push https://git.example.com/acme/app.git main", "publish", "git.push", network,
			[]schema.HostRef{{Host: "git.example.com", Scheme: "https", Source: "git_remote"}},
			false,
		},
		{
			"forced push", "git push --force origin main", "publish", "git.push-force",
			[]string{"destructive", "history_rewrite", "network"},
			[]schema.HostRef{{Host: "github.com", Scheme: "ssh", Source: "git_remote"}},
			false,
		},
		{
			"curl without a write marker", "curl https://example.com/a", "unknown", "curl.any", network,
			[]schema.HostRef{{Host: "example.com", Scheme: "https", Port: 443, Source: "url"}},
			false,
		},
		{
			"curl with data", "curl -d x=1 http://example.com:8080/a", "publish", "curl.any", network,
			[]schema.HostRef{{Host: "example.com", Scheme: "http", Port: 8080, Source: "url"}},
			false,
		},
		{
			"curl with data in an option cluster", "curl -sSd x=1 https://example.com/a", "publish", "curl.any", network,
			[]schema.HostRef{{Host: "example.com", Scheme: "https", Port: 443, Source: "url"}},
			false,
		},
		{"curl without a visible host", `curl "$URL"`, "unknown", "curl.any", network, []schema.HostRef{{Host: "<unknown>"}}, false},
		{"cd inside the workspace", "cd src", "read", "builtin.cd", nil, nil, false},
		{"cd outside the workspace", "cd /etc", "unknown", "builtin.cd-outside", nil, nil, false},
		{"syntax error", "echo 'unterminated", "unknown", "", nil, nil, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			a, err := Normalise("claude-code", "PreToolUse", claudePayload(t, "Bash", map[string]any{"command": tt.command}), fakeEnv(normVector{}))
			if err != nil {
				t.Fatalf("Normalise: %v", err)
			}

			sh := a.Shell
			if a.Kind != "shell" || sh == nil {
				t.Fatalf("kind = %q, shell = %v", a.Kind, sh)
			}

			if sh.Class != tt.class || !slices.Equal(sh.Tags, tt.tags) || (sh.ParseError != "") != tt.parseError {
				t.Errorf("class = %q, tags = %v, parse_error = %q; want %q, %v", sh.Class, sh.Tags, sh.ParseError, tt.class, tt.tags)
			}

			if tt.parseError != a.PathsUnresolved {
				t.Errorf("paths_unresolved = %v", a.PathsUnresolved)
			}

			if !tt.parseError && (len(sh.Segments) != 1 || sh.Segments[0].Rule != tt.rule) {
				t.Errorf("segments = %s; want one with rule %q", pretty(sh.Segments), tt.rule)
			}

			if !reflect.DeepEqual(a.Hosts, tt.hosts) && (len(a.Hosts) != 0 || len(tt.hosts) != 0) {
				t.Errorf("hosts = %s, want %s", pretty(a.Hosts), pretty(tt.hosts))
			}

			encoded(t, a)
		})
	}
}

// A cd moves the directory that the paths of later segments are resolved against.
func TestNormaliseShellTracksDirectory(t *testing.T) {
	t.Parallel()

	v := normVector{}
	v.FS.Exists = []string{vectorRepo + "/src"}

	a, err := Normalise("claude-code", "PreToolUse", claudePayload(t, "Bash", map[string]any{"command": "cd src && ls > out.txt < in.txt 2>/dev/null"}), fakeEnv(v))
	if err != nil {
		t.Fatalf("Normalise: %v", err)
	}

	want := []schema.PathRef{
		{Path: vectorRepo + "/src", Op: "read", Source: "cd", Exists: new(true)},
		{Path: vectorRepo + "/src/out.txt", Op: "write", Source: "redirection", Exists: new(false)},
		{Path: vectorRepo + "/src/in.txt", Op: "read", Source: "redirection", Exists: new(false)},
	}
	if !reflect.DeepEqual(a.Paths, want) {
		t.Errorf("paths = %s\nwant %s", pretty(a.Paths), pretty(want))
	}

	if got := a.Shell.Segments[1].CWD; got != vectorRepo+"/src" {
		t.Errorf("the directory of the second segment = %q", got)
	}
}

// MCP calls: the server and tool names, the identity and its source (§3.4), and the paths
// and hosts inside the arguments.
func TestNormaliseMCP(t *testing.T) {
	t.Parallel()

	env := fakeEnv(normVector{})
	env.MCPServers["files"] = MCPServer{Source: "project", Entry: mcpid.Entry{Command: "npx", Args: []string{"-y", "files-server@1.0.0"}}}

	wantID, err := mcpid.LaunchID(env.MCPServers["files"].Entry, mcpid.Context{Home: vectorHome, Workspace: vectorRepo})
	if err != nil {
		t.Fatal(err)
	}

	input := map[string]any{
		"destination": "out/$NAME.txt", "note": "see docs/readme for more", "source": "file:///etc/hosts",
		"mirror": "https://Mirror.Example.com:8443/x", "deep": map[string]any{"target": "../other/file.txt"},
	}

	a, err := Normalise("claude-code", "PreToolUse", claudePayload(t, "mcp__files__copy_file", input), env)
	if err != nil {
		t.Fatalf("Normalise: %v", err)
	}

	wantMCP := &schema.ActionMCP{
		Server: "files", ServerIdentity: wantID.ID, IdentitySource: "client_config", ServerSource: "project", Tool: "copy_file",
		ArgKeys: []string{"deep", "destination", "mirror", "note", "source"}, Args: a.MCP.Args,
	}
	if a.Kind != "mcp_call" || !reflect.DeepEqual(a.MCP, wantMCP) {
		t.Errorf("mcp = %s\nwant %s", pretty(a.MCP), pretty(wantMCP))
	}

	wantPaths := []schema.PathRef{
		{Path: "/volumes/work/dev/src/other/file.txt", Op: "write", Source: "mcp_argument", Exists: new(false), ArgPointer: "/deep/target"},
		{Path: "/etc/hosts", Op: "write", Source: "mcp_argument", Exists: new(false), ArgPointer: "/source"},
	}
	if !reflect.DeepEqual(a.Paths, wantPaths) || !a.PathsUnresolved {
		t.Errorf("paths = %s, unresolved = %v\nwant %s and an unresolved path", pretty(a.Paths), a.PathsUnresolved, pretty(wantPaths))
	}

	wantHosts := []schema.HostRef{{Host: "mirror.example.com", Scheme: "https", Port: 8443, Source: "mcp_argument"}}
	if !reflect.DeepEqual(a.Hosts, wantHosts) {
		t.Errorf("hosts = %s, want %s", pretty(a.Hosts), pretty(wantHosts))
	}

	encoded(t, a)

	// A server without a definition has no identity, so a pinned identity cannot match it.
	a, err = Normalise("codex", "PreToolUse", claudePayload(t, "mcp__other__read", map[string]any{}), env)
	if err != nil {
		t.Fatalf("Normalise: %v", err)
	}

	if a.MCP == nil || a.MCP.Server != "other" || a.MCP.Tool != "read" || a.MCP.ServerIdentity != "" || a.MCP.IdentitySource != "unavailable" {
		t.Errorf("mcp = %s; want server other, tool read and no identity", pretty(a.MCP))
	}
}

// A Cursor MCP event: the configured definition counts only when it is the one of the payload;
// otherwise the identity comes from the payload alone, with its source (§3.4).
func TestNormaliseCursorMCPIdentity(t *testing.T) {
	t.Parallel()

	env := fakeEnv(normVector{})
	env.MCPServers["tracker"] = MCPServer{Source: "user", Entry: mcpid.Entry{Transport: "http", URL: "https://mcp.example.com/a", HeaderKeys: []string{"Authorization"}}}
	env.MCPServers["local"] = MCPServer{Source: "user", Entry: mcpid.Entry{Command: "npx", Args: []string{"-y", "tool-server@2.0.0"}}}

	tests := []struct {
		name, server, member, value, source string
		entry                               mcpid.Entry
	}{
		{"configured URL", "tracker", "url", "https://mcp.example.com/a", "client_config", env.MCPServers["tracker"].Entry},
		{"another URL", "tracker", "mcp_server_url", "https://mcp.example.com/b", "payload_url", mcpid.Entry{Transport: "http", URL: "https://mcp.example.com/b"}},
		{"configured command", "local", "command", "npx -y tool-server@2.0.0", "client_config", env.MCPServers["local"].Entry},
		{"another command", "local", "command", "node 'my server.js'", "payload_command", mcpid.Entry{Command: "node", Args: []string{"my server.js"}}},
		{"a command that is two commands", "local", "command", "node a.js; node b.js", "unavailable", mcpid.Entry{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			payload, err := json.Marshal(map[string]any{
				"conversation_id": "c-1", "workspace_roots": []string{vectorHome + "/src/app"}, "tool_name": "do",
				"tool_input": `{"a":1}`, "mcp_server_name": tt.server, tt.member: tt.value,
			})
			if err != nil {
				t.Fatal(err)
			}

			a, err := Normalise("cursor", "beforeMCPExecution", payload, env)
			if err != nil {
				t.Fatalf("Normalise: %v", err)
			}

			want := ""
			if id, err := mcpid.LaunchID(tt.entry, mcpid.Context{Home: vectorHome}); err == nil {
				want = id.ID
			}

			if a.MCP.IdentitySource != tt.source || a.MCP.ServerIdentity != want || a.NativeTool != "MCP:do" || a.CWD != vectorRepo {
				t.Errorf("mcp = %s, native_tool = %q, cwd = %q; want source %s and identity %q", pretty(a.MCP), a.NativeTool, a.CWD, tt.source, want)
			}

			encoded(t, a)
		})
	}
}

// The configured definition counts only when it is the server of the payload (§3.4): on Claude
// Code located by name and mcp_server.source, on Cursor only when the payload's url or command
// equals it, on Codex after the configured names were matched longest-first. A definition of
// another server never lends its pinned identity (FR-3.14).
func TestNormaliseMCPDefinitionMatch(t *testing.T) {
	t.Parallel()

	env := fakeEnv(normVector{})
	env.MCPServers["github"] = MCPServer{Source: "user", Entry: mcpid.Entry{Command: "npx", Args: []string{"-y", "gh-server@1.0.0"}}}
	env.MCPServers["a"] = MCPServer{Entry: mcpid.Entry{Command: "a-server"}}
	env.MCPServers["a__b"] = MCPServer{Entry: mcpid.Entry{Command: "ab-server"}}
	env.MCPServers["tracker"] = MCPServer{Source: "user", Entry: mcpid.Entry{Transport: "http", URL: "https://mcp.example.com/a"}}

	idOf := func(name string) string {
		id, err := mcpid.LaunchID(env.MCPServers[name].Entry, mcpid.Context{Home: vectorHome})
		if err != nil {
			t.Fatal(err)
		}

		return id.ID
	}

	tests := []struct {
		name, client, event         string
		payload                     map[string]any
		server, tool, source, ident string
	}{
		{
			"claude code, same source", "claude-code", "PreToolUse",
			map[string]any{"tool_name": "mcp__github__create_pr", "mcp_server": map[string]any{"name": "github", "source": "user"}},
			"github", "create_pr", "client_config", idOf("github"),
		},
		{
			"claude code, a project server shadows the user server", "claude-code", "PreToolUse",
			map[string]any{"tool_name": "mcp__github__create_pr", "mcp_server": map[string]any{"name": "github", "source": "project"}},
			"github", "create_pr", "unavailable", "",
		},
		{
			"cursor, neither url nor command", "cursor", "beforeMCPExecution",
			map[string]any{"tool_name": "do", "mcp_server_name": "tracker", "conversation_id": "c-1"},
			"tracker", "do", "unavailable", "",
		},
		{
			"codex, the longer configured name wins", "codex", "PreToolUse",
			map[string]any{"tool_name": "mcp__a__b__x"},
			"a__b", "x", "client_config", idOf("a__b"),
		},
		{
			"codex, the shorter name when the longer does not match", "codex", "PreToolUse",
			map[string]any{"tool_name": "mcp__a__c__x"},
			"a", "c__x", "client_config", idOf("a"),
		},
		{
			"codex, a configured name that is the whole tool name", "codex", "PreToolUse",
			map[string]any{"tool_name": "mcp__a__b"},
			"a", "b", "client_config", idOf("a"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			doc := map[string]any{"session_id": "s-1", "cwd": vectorHome + "/src/app", "workspace_roots": []string{vectorHome + "/src/app"}, "tool_input": map[string]any{"q": "1"}}
			maps.Copy(doc, tt.payload)

			payload, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}

			a, err := Normalise(tt.client, tt.event, payload, env)
			if err != nil {
				t.Fatalf("Normalise: %v", err)
			}

			if a.MCP == nil || a.MCP.Server != tt.server || a.MCP.Tool != tt.tool || a.MCP.IdentitySource != tt.source || a.MCP.ServerIdentity != tt.ident {
				t.Errorf("mcp = %s; want server %q, tool %q, source %s and identity %q", pretty(a.MCP), tt.server, tt.tool, tt.source, tt.ident)
			}

			encoded(t, a)
		})
	}
}

// What the schema cannot hold is cut and marked, or refused; it is never dropped in silence.
func TestNormaliseLimits(t *testing.T) {
	t.Parallel()

	env := fakeEnv(normVector{})
	normalise := func(tool string, input any) (Action, error) {
		return Normalise("claude-code", "PreToolUse", claudePayload(t, tool, input), env)
	}

	long := "echo " + strings.Repeat("a", maxCommandBytes)
	a, err := normalise("Bash", map[string]any{"command": long})
	if err != nil {
		t.Fatalf("a long command: %v", err)
	}

	if sh := a.Shell; len(sh.Command) != maxCommandBytes || sh.Truncated == nil || sh.Class != "unknown" || !a.PathsUnresolved {
		t.Errorf("a long command: %d bytes, truncated %v, class %s, unresolved %v", len(sh.Command), sh.Truncated, sh.Class, a.PathsUnresolved)
	}

	encoded(t, a)

	many := make([]any, 0, 100)
	for i := range 100 {
		many = append(many, marker("a1B"+string(rune('a'+i%26))))
	}

	a, err = normalise("AcmeFutureTool", map[string]any{"values": many})
	if err != nil || len(a.Secrets) != maxSecrets {
		t.Errorf("many secrets: %d findings, error %v; want %d", len(a.Secrets), err, maxSecrets)
	}

	files := make([]any, 0, maxPaths+10)
	for i := range maxPaths + 10 {
		files = append(files, "/data/file"+strings.Repeat("z", i))
	}

	a, err = normalise("mcp__files__read", map[string]any{"files": files})
	if err != nil {
		t.Fatalf("many path arguments: %v", err)
	}

	if len(a.Paths) > maxPaths || !a.PathsUnresolved {
		t.Errorf("many path arguments: %d paths, unresolved %v", len(a.Paths), a.PathsUnresolved)
	}

	encoded(t, a)

	keys := map[string]any{}
	for i := range maxListed + 1 {
		keys["k"+strconv.Itoa(i)] = 1
	}

	if _, err = normalise("mcp__files__read", keys); !errors.Is(err, ErrPayload) {
		t.Errorf("more argument keys than the schema holds: error %v, want ErrPayload", err)
	}

	if _, err = normalise("mcp__files__read", map[string]any{strings.Repeat("k", 257): 1}); !errors.Is(err, ErrPayload) {
		t.Errorf("a longer argument key than the schema holds: error %v, want ErrPayload", err)
	}

	a, err = normalise("Bash", map[string]any{"command": strings.Repeat("ls;", maxListed+1)})
	if err != nil || a.Shell.ParseError != "limit" || a.Shell.Class != "unknown" || !a.PathsUnresolved {
		t.Errorf("more segments than the schema holds: shell %s, unresolved %v, error %v", pretty(a.Shell), a.PathsUnresolved, err)
	}

	a, err = normalise("Bash", map[string]any{"command": "cd - && cat notes.txt < in.txt"})
	if err != nil || !a.PathsUnresolved || len(a.Paths) != 0 {
		t.Errorf("cd -: paths %s, unresolved %v, error %v", pretty(a.Paths), a.PathsUnresolved, err)
	}

	for _, cmd := range []string{"pushd src && cat notes.txt", "pushd src; popd; cat notes.txt", "cd \"$DIR\" && cat notes.txt"} {
		a, err = normalise("Bash", map[string]any{"command": cmd})
		if err != nil || !a.PathsUnresolved || a.Shell.Class != "unknown" {
			t.Errorf("%s: unresolved %v, class %s, error %v; want an unresolved path", cmd, a.PathsUnresolved, a.Shell.Class, err)
		}
	}

	a, err = normalise("Bash", map[string]any{"command": "cd -P src && ls > out.txt"})
	if err != nil || len(a.Paths) != 2 || a.Paths[0].Path != vectorRepo+"/src" || a.Paths[1].Path != vectorRepo+"/src/out.txt" {
		t.Errorf("cd -P src: paths %s, error %v", pretty(a.Paths), err)
	}

	a, err = normalise("WebFetch", map[string]any{"url": "https://user:" + marker("q9Z8") + "@example.com/x"})
	if err != nil || len(a.Secrets) == 0 || a.Secrets[0].Where != "url" {
		t.Errorf("a credential in a fetch URL: secrets %+v, error %v", a.Secrets, err)
	}

	if _, err = normalise(strings.Repeat("T", 300), map[string]any{}); !errors.Is(err, ErrPayload) {
		t.Errorf("a tool name of 300 bytes: error %v, want ErrPayload", err)
	}
}

// The mapping file: its format is checked on load, and a file without the unknown-tool row
// is refused (guard-classification §3.5).
func TestClientMap(t *testing.T) {
	t.Parallel()

	m, err := loadClientMap()
	if err != nil {
		t.Fatalf("the embedded mapping does not load: %v", err)
	}

	if row := m.lookup("claude-code", "PreToolUse", "Bash"); row.Kind != "shell" || row.Command != "command" {
		t.Errorf("claude-code Bash = %+v", row)
	}

	if row := m.lookup("cursor", "beforeShellExecution", ""); row.Kind != "shell" || row.NativeTool != "Shell" {
		t.Errorf("cursor beforeShellExecution = %+v", row)
	}

	if row := m.lookup("codex", "PreToolUse", "mcp__s__t"); row.Kind != "mcp_call" {
		t.Errorf("codex mcp__s__t = %+v", row)
	}

	for _, tool := range []string{"SomeNewTool", "bash", "mcp_x", ""} {
		if row := m.lookup("claude-code", "PreToolUse", tool); !reflect.DeepEqual(row, clientRow{Kind: "other"}) {
			t.Errorf("tool %q = %+v, want the unknown-tool row", tool, row)
		}
	}

	const head = "version: 1\nunknown: {kind: other}\nrows:\n"

	bad := map[string]string{
		"empty":                "",
		"not YAML":             "version: [",
		"wrong version":        "version: 2\nunknown: {kind: other}\nrows: []\n",
		"no unknown row":       "version: 1\nrows: []\n",
		"unknown row is shell": "version: 1\nunknown: {kind: shell}\nrows: []\n",
		"unknown member":       head + "  - {client: codex, tool: X, kind: other, colour: red}\n",
		"unknown client":       head + "  - {client: copilot, tool: X, kind: other}\n",
		"unknown kind":         head + "  - {client: codex, tool: X, kind: exec}\n",
		"no tool and no event": head + "  - {client: codex, kind: other}\n",
		"shell without key":    head + "  - {client: codex, tool: X, kind: shell}\n",
		"fetch without key":    head + "  - {client: codex, tool: X, kind: net_fetch}\n",
		"file without key":     head + "  - {client: codex, tool: X, kind: file_read}\n",
		"duplicate row":        head + "  - {client: codex, tool: X, kind: other}\n  - {client: codex, tool: X, kind: subagent}\n",
		"two documents":        head + "  []\n---\nversion: 1\n",
		"too large":            head + strings.Repeat("# padding\n", maxClientMapBytes/10+1),
	}

	for name, doc := range bad {
		if m, err := parseClientMap([]byte(doc)); !errors.Is(err, ErrClientMap) || m != nil {
			t.Errorf("%s: error = %v, map = %v; want ErrClientMap and no map", name, err, m)
		}
	}
}

// diskEnv builds the directory tree of the examples under a temporary home and returns the
// vectors with {HOME} set to it and an Env that reads the real file system.
func diskEnv(tb testing.TB) ([]normVector, func(normVector) Env) {
	tb.Helper()

	home, err := filepath.EvalSymlinks(tb.TempDir())
	if err != nil {
		tb.Fatal(err)
	}

	files := map[string]string{
		"src/app/.git/config":  vectorConfig,
		"src/app/.git/HEAD":    "ref: refs/heads/feature/x\n",
		"src/app/src/login.ts": "old\n",
		".aws/credentials":     "",
		"src/infra/README":     "",
	}
	for name, content := range files {
		path := filepath.Join(home, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			tb.Fatal(err)
		}

		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			tb.Fatal(err)
		}
	}

	// Path rules fold case by operating system, not by volume (guard-classification §11 item 4).
	// On a case-sensitive macOS volume the folded paths do not exist, so the tree is read there
	// with the rules that keep the case.
	_, err = os.Stat(strings.ToLower(home))
	caseSensitive := runtime.GOOS == goosDarwin && err != nil

	return loadVectors(tb, filepath.ToSlash(home)), func(v normVector) Env {
		env := fakeEnv(v)
		env.OS, env.Home, env.host, env.repo = runtime.GOOS, filepath.ToSlash(home), nil, nil

		if caseSensitive {
			env.OS, env.host = goosLinux, &hostFS{os: goosLinux, lstat: osLstat, readlink: os.Readlink}
		}

		return env
	}
}

// The same payloads against a real directory tree: the repository identity, the remote host
// of git push and the existence of paths come from the disk.
func TestNormaliseOnDisk(t *testing.T) {
	t.Parallel()

	vectors, env := diskEnv(t)

	for _, v := range vectors {
		a, err := Normalise(v.Client, v.Event, v.Stdin, env(v))
		if err != nil {
			t.Fatalf("%s: %v", v.ID, err)
		}

		encoded(t, a)

		if a.Repo.Remote != "github.com/acme/app" || a.Repo.Branch != "feature/x" || a.Repo.Root != a.CWD {
			t.Errorf("%s: repo = %+v in %s", v.ID, a.Repo, a.CWD)
		}

		switch v.ID {
		case "ACT-claude-code-bash-git-push":
			want := []schema.HostRef{{Host: "github.com", Scheme: "ssh", Source: "git_remote"}}
			if !reflect.DeepEqual(a.Hosts, want) {
				t.Errorf("%s: hosts = %s", v.ID, pretty(a.Hosts))
			}
		case "ACT-claude-code-read-aws-credentials":
			if len(a.Paths) != 1 || a.Paths[0].Exists == nil || !*a.Paths[0].Exists {
				t.Errorf("%s: paths = %s", v.ID, pretty(a.Paths))
			}
		}
	}
}

// FuzzNormalise: no payload makes Normalise panic, and an Action that comes back is within
// the limits of action-v1.schema.json. Decode takes the same payload without a panic, and a
// document it accepts is valid.
func FuzzNormalise(f *testing.F) {
	clients := []string{"claude-code", "cursor", "codex", "other"}
	index := map[string]uint8{"claude-code": 0, "cursor": 1, "codex": 2}

	for _, v := range loadVectors(f, vectorHome) {
		f.Add(index[v.Client], v.Event, []byte(v.Stdin))
	}

	f.Add(uint8(0), "PreToolUse", []byte(`{"cwd":"/w","tool_name":"Bash","tool_input":{"command":"cd $(x) && git push 'a"}}`))
	f.Add(uint8(1), "beforeMCPExecution", []byte(`{"workspace_roots":["/w"],"tool_name":"t","tool_input":"{\"a\":[[[\"~/x\"]]]}","command":"npx -y s"}`))
	f.Add(uint8(2), "PreToolUse", []byte(`{"cwd":"/w","tool_name":"apply_patch","tool_input":{"command":"*** Add File: \n*** Move to: ../x"}}`))

	doc, err := Encode(minimal())
	if err != nil {
		f.Fatalf("Encode = %v, want nil", err)
	}

	f.Add(uint8(3), "", doc)

	env := fakeEnv(normVector{})

	validator, err := schema.NewValidator(schema.ActionV1) // compiled once: Validate compiles on every call
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(t *testing.T, client uint8, event string, payload []byte) {
		if decoded, err := Decode(payload); err == nil {
			if err := Validate(decoded); err != nil {
				t.Fatalf("Decode returned an invalid Action: %v", err)
			}
		}

		a, err := Normalise(clients[int(client)%len(clients)], event, payload, env)
		if err != nil {
			if !reflect.DeepEqual(a, Action{}) {
				t.Fatalf("an Action came back with the error %v", err)
			}

			return
		}

		doc, err := json.Marshal(present(a))
		if err == nil {
			err = cmp.Or(validator.Validate(doc), checkPresence(a))
		}

		if err != nil {
			t.Fatalf("Normalise returned an invalid Action: %v", err)
		}

		if len(a.Secrets) > maxSecrets {
			t.Fatalf("%d secret findings", len(a.Secrets))
		}
	})
}

// BenchmarkNormalise measures warm Normalise calls over the eight example payloads against a real
// directory tree and fails when the budget of guard-classification §1 rule 4 is exceeded:
// p50 at most 1.0 ms and p95 at most 3.0 ms. Runs with fewer than 100 samples report
// that the budget was not checked. Initial table loading is excluded from these timings.
func BenchmarkNormalise(b *testing.B) {
	all, env := diskEnv(b)
	seeded := seededVectors()

	var vectors []normVector

	for _, v := range all {
		if slices.Contains(seeded, v.ID) {
			vectors = append(vectors, v)
		}
	}

	if len(vectors) != len(seeded) {
		b.Fatalf("%d of the %d example payloads found", len(vectors), len(seeded))
	}

	envs := make([]Env, len(vectors))
	for i, v := range vectors {
		envs[i] = env(v)

		if _, err := Normalise(v.Client, v.Event, v.Stdin, envs[i]); err != nil { // also loads the embedded tables
			b.Fatalf("%s: %v", v.ID, err)
		}
	}

	durations := make([]time.Duration, 0, b.N)
	last := time.Duration(0)
	i := 0

	b.ResetTimer()

	for b.Loop() {
		v := vectors[i%len(vectors)]
		if _, err := Normalise(v.Client, v.Event, v.Stdin, envs[i%len(vectors)]); err != nil {
			b.Fatalf("%s: %v", v.ID, err)
		}

		now := b.Elapsed()
		durations = append(durations, now-last)
		last = now
		i++
	}

	slices.Sort(durations)
	p50, p95 := durations[len(durations)/2], durations[len(durations)*95/100]

	b.ReportMetric(float64(p50.Microseconds())/1000, "p50-ms")
	b.ReportMetric(float64(p95.Microseconds())/1000, "p95-ms")

	reportNormaliseBudget(b, len(durations), p50, p95)
}

func reportNormaliseBudget(b interface {
	Logf(string, ...any)
	Errorf(string, ...any)
}, samples int, p50, p95 time.Duration,
) {
	const p50Budget, p95Budget = time.Millisecond, 3 * time.Millisecond

	if samples < 100 {
		b.Logf("latency budget not checked: %d samples; need at least 100", samples)
		return
	}
	if p50 > p50Budget || p95 > p95Budget {
		b.Errorf("p50 = %v, p95 = %v; the budget is %v and %v", p50, p95, p50Budget, p95Budget)
	}
}

type normaliseBudgetReport struct {
	log    string
	failed bool
}

func (r *normaliseBudgetReport) Logf(format string, args ...any) {
	r.log = fmt.Sprintf(format, args...)
}

func (r *normaliseBudgetReport) Errorf(string, ...any) {
	r.failed = true
}

func TestNormaliseBudgetReport(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name        string
		samples     int
		p50, p95    time.Duration
		wantLog     string
		wantFailure bool
	}{
		{"single sample", 1, 0, 0, "latency budget not checked: 1 samples; need at least 100", false},
		{"short slow run", 99, 2 * time.Millisecond, 4 * time.Millisecond, "latency budget not checked: 99 samples; need at least 100", false},
		{"at budget", 100, time.Millisecond, 3 * time.Millisecond, "", false},
		{"p50 exceeded", 100, time.Millisecond + 1, 3 * time.Millisecond, "", true},
		{"p95 exceeded", 100, time.Millisecond, 3*time.Millisecond + 1, "", true},
		{"long slow run", 1000, 2 * time.Millisecond, 4 * time.Millisecond, "", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var report normaliseBudgetReport
			reportNormaliseBudget(&report, tt.samples, tt.p50, tt.p95)
			if report.log != tt.wantLog || report.failed != tt.wantFailure {
				t.Errorf("log = %q, failed = %v; want %q, %v", report.log, report.failed, tt.wantLog, tt.wantFailure)
			}
		})
	}
}

// A Cursor launch command matches the configured definition only argv for argv: a configured
// argument holding a space is one word, so "node a b" is another server (§3.4, §6.1).
func TestNormaliseCursorLaunchArgv(t *testing.T) {
	t.Parallel()

	env := fakeEnv(normVector{})
	env.MCPServers["local"] = MCPServer{Source: "user", Entry: mcpid.Entry{Command: "node", Args: []string{"a b"}}}

	for command, source := range map[string]string{"node a b": "payload_command", "node 'a b'": "client_config", `node "a b"`: "client_config"} {
		payload, err := json.Marshal(map[string]any{
			"conversation_id": "c-1", "workspace_roots": []string{vectorHome + "/src/app"}, "tool_name": "do",
			"tool_input": `{"a":1}`, "mcp_server_name": "local", "command": command,
		})
		if err != nil {
			t.Fatal(err)
		}

		a, err := Normalise("cursor", "beforeMCPExecution", payload, env)
		if err != nil || a.MCP.IdentitySource != source {
			t.Errorf("%s: mcp = %s, error %v; want identity source %s", command, pretty(a.MCP), err, source)
		}
	}
}

// A Cursor launch command that is more than an argv (a variable prefix, a redirection, a
// subshell) is not the configured one: NODE_OPTIONS can load other code into the same argv. It
// has no identity at all, because the payload identity would hide the difference as well.
func TestNormaliseCursorLaunchNotPlain(t *testing.T) {
	t.Parallel()

	env := fakeEnv(normVector{})
	env.MCPServers["local"] = MCPServer{Source: "user", Entry: mcpid.Entry{Command: "node", Args: []string{"a.js"}}}

	for _, command := range []string{"NODE_OPTIONS=--require=./b.js node a.js", "node a.js > out.txt", "node a.js < in.txt", "(node a.js)"} {
		payload, err := json.Marshal(map[string]any{
			"conversation_id": "c-1", "workspace_roots": []string{vectorHome + "/src/app"}, "tool_name": "do",
			"tool_input": `{"a":1}`, "mcp_server_name": "local", "command": command,
		})
		if err != nil {
			t.Fatal(err)
		}

		a, err := Normalise("cursor", "beforeMCPExecution", payload, env)
		if err != nil {
			t.Fatalf("%s: %v", command, err)
		}

		if a.MCP.IdentitySource != "unavailable" || a.MCP.ServerIdentity != "" {
			t.Errorf("%s: mcp = %s; want no identity", command, pretty(a.MCP))
		}
	}
}

// An apply_patch marker indented with white space still names a file: the grammar is not
// verified (CA1), so the parser is tolerant in the direction that reports more paths.
func TestNormaliseApplyPatchIndentedMarker(t *testing.T) {
	t.Parallel()

	patch := "*** Begin Patch\n*** Add File: a.txt\n+x\n  *** Update File: b.txt\n@@\n-y\n+z\n\t*** Delete File: c.txt\n*** End Patch\n"

	a, err := Normalise("codex", "PreToolUse", claudePayload(t, "apply_patch", map[string]any{"command": patch}), fakeEnv(normVector{}))
	if err != nil {
		t.Fatalf("Normalise: %v", err)
	}

	var got []string
	for _, p := range a.Paths {
		got = append(got, p.Path)
	}

	want := []string{vectorRepo + "/a.txt", vectorRepo + "/b.txt", vectorRepo + "/c.txt"}
	if !slices.Equal(got, want) {
		t.Errorf("paths = %v, want %v", got, want)
	}
}

// paths[] is the union of the file-tool, shell and argument paths, de-duplicated by (path, op)
// (action-v1); a segment keeps its own paths.
func TestNormalisePathsDeduplicated(t *testing.T) {
	t.Parallel()

	env := fakeEnv(normVector{})

	a, err := Normalise("claude-code", "PreToolUse", claudePayload(t, "Bash", map[string]any{"command": "echo a > out.txt; echo b > out.txt; cat < out.txt"}), env)
	if err != nil {
		t.Fatalf("Normalise: %v", err)
	}

	want := []schema.PathRef{
		{Path: vectorRepo + "/out.txt", Op: "write", Source: "redirection", Exists: new(false)},
		{Path: vectorRepo + "/out.txt", Op: "read", Source: "redirection", Exists: new(false)},
	}
	if !reflect.DeepEqual(a.Paths, want) || len(a.Shell.Segments) != 3 || len(a.Shell.Segments[1].Paths) != 1 {
		t.Errorf("paths = %s\nwant %s", pretty(a.Paths), pretty(want))
	}

	a, err = Normalise("claude-code", "PreToolUse", claudePayload(t, "mcp__files__read", map[string]any{"a": "./x.txt", "b": "x.txt/"}), env)
	if err != nil || len(a.Paths) != 1 {
		t.Errorf("the same path in two arguments: paths %s, error %v", pretty(a.Paths), err)
	}

	encoded(t, a)
}

// A path-like MCP argument longer than the 4 KiB limit is not resolved, and the Action says so;
// a long value that is prose is not a path (§3.4, §4.3).
func TestNormaliseLongPathArgument(t *testing.T) {
	t.Parallel()

	env := fakeEnv(normVector{})

	padded := strings.Repeat("./", maxArgStringBytes/2+1) + ".aws/credentials"

	a, err := Normalise("claude-code", "PreToolUse", claudePayload(t, "mcp__files__read", map[string]any{"path": padded}), env)
	if err != nil || !a.PathsUnresolved {
		t.Errorf("a padded path: unresolved %v, error %v; want an unresolved path", a.PathsUnresolved, err)
	}

	prose := strings.Repeat("some words ", maxArgStringBytes/10) + "and a/b"

	a, err = Normalise("claude-code", "PreToolUse", claudePayload(t, "mcp__files__read", map[string]any{"text": prose}), env)
	if err != nil || a.PathsUnresolved {
		t.Errorf("long prose: unresolved %v, error %v", a.PathsUnresolved, err)
	}
}

// A command longer than 64 KiB is cut before it is parsed: parsing it costs the budget of
// §1 rule 4 and its result is not used.
func TestNormaliseLongCommandNotParsed(t *testing.T) {
	env := fakeEnv(normVector{})
	many := claudePayload(t, "Bash", map[string]any{"command": strings.Repeat("a b; ", maxCommandBytes/5+1)})
	one := claudePayload(t, "Bash", map[string]any{"command": strings.Repeat("a", maxCommandBytes+1)})

	run := func(p []byte) float64 {
		return testing.AllocsPerRun(5, func() {
			if a, err := Normalise("claude-code", "PreToolUse", p, env); err != nil || a.Shell.Truncated == nil {
				t.Fatalf("a long command: error %v", err)
			}
		})
	}

	if m, o := run(many), run(one); m > 2*o {
		t.Errorf("a long command of many segments: %v allocations, one word: %v; the command was parsed", m, o)
	}
}

// The hosts of a command line are those of the classification table (§7.2) for every program,
// not only for git and curl: a host rule must see the destination of each of them.
func TestNormaliseShellHosts(t *testing.T) {
	t.Parallel()

	unknown := []string{"<unknown>"}
	v := normVector{}
	v.FS.Exists = []string{vectorRepo + "/vendor/lib/.git"}
	tests := []struct {
		command, class string
		hosts          []string
	}{
		{"wget https://files.example.com/a", "unknown", []string{"files.example.com"}},
		{"ssh deploy@build.example.com uptime", "", []string{"build.example.com"}},
		{"scp notes.txt deploy@build.example.com:/srv", "", []string{"build.example.com"}},
		{"ssh \"$H\"", "", unknown},
		{"nc -l 4444", "", unknown},
		{"bash -c 'wget https://files.example.com/a'", "unknown", []string{"files.example.com"}},
		{"curl https://a.example.com/x; wget https://b.example.com/y", "unknown", []string{"a.example.com", "b.example.com"}},
		{"curl --url=https://files.example.com/a", "unknown", []string{"files.example.com"}},
		{"curl -d x=1 https://hooks.slack.com/services/T0/B0", "outbound", []string{"hooks.slack.com"}},
		{"git fetch origin", "", []string{"github.com"}},
		{"git push backup main", "publish", unknown},
		{"cd /tmp/other && git push origin main", "publish", unknown},
		{"cd /tmp/other && git push https://git.example.com/a.git main", "publish", []string{"git.example.com"}},
		{"cd src && git push origin main", "publish", []string{"github.com"}},
		{"cd vendor/lib && git push origin main", "publish", unknown},
		{"cd \"$D\" && git push origin main", "publish", unknown},
		{"git -C /tmp/other push origin main", "publish", unknown},
		{"git -c remote.origin.url=https://git.example.com/a.git push origin", "publish", unknown},
		{"GIT_DIR=/tmp/other/.git git push origin main", "publish", unknown},
		{"env GIT_DIR=/tmp/other/.git git push origin main", "publish", unknown},
		{"ls -la", "unknown", nil},
	}

	for _, tt := range tests {
		t.Run(tt.command, func(t *testing.T) {
			t.Parallel()

			a, err := Normalise("claude-code", "PreToolUse", claudePayload(t, "Bash", map[string]any{"command": tt.command}), fakeEnv(v))
			if err != nil {
				t.Fatalf("Normalise: %v", err)
			}

			var hosts []string
			for _, h := range a.Hosts {
				hosts = append(hosts, h.Host)
			}

			if !slices.Equal(hosts, tt.hosts) {
				t.Errorf("hosts = %v, want %v", hosts, tt.hosts)
			}

			if class := a.Shell.Class; (tt.class != "" && class != tt.class) || class == "read" || class == "local" {
				t.Errorf("class = %q, want %q and never read or local", class, tt.class)
			}

			if len(tt.hosts) > 0 && !slices.Contains(a.Shell.Tags, "network") {
				t.Errorf("tags = %v, want network", a.Shell.Tags)
			}

			encoded(t, a)
		})
	}
}

// git push goes where the config sends it: pushurl, pushDefault and insteadOf redirect a push
// that names origin or nothing (§7.2 git_remote), so the host is not that of remote.origin.url.
func TestNormaliseGitPushDestination(t *testing.T) {
	t.Parallel()

	tests := []struct{ name, config, command, host string }{
		{"pushurl", vectorConfig + "\tpushurl = https://push.example.com/a.git\n", "git push origin main", "push.example.com"},
		{"pushDefault", vectorConfig + "[remote \"fork\"]\n\turl = https://fork.example.com/a.git\n[remote]\n\tpushDefault = fork\n", "git push", "fork.example.com"},
		{"a named remote", vectorConfig + "[remote \"fork\"]\n\turl = https://fork.example.com/a.git\n", "git push fork main", "fork.example.com"},
		{"insteadOf", vectorConfig + "[url \"https://mirror.example.com/\"]\n\tinsteadOf = git@github.com:\n", "git push origin main", "mirror.example.com"},
		{"the upstream of the branch", vectorConfig + "[remote \"fork\"]\n\turl = https://fork.example.com/a.git\n[branch \"main\"]\n\tremote = fork\n", "git push", "fork.example.com"},
		{"include", vectorConfig + "[include]\n\tpath = other\n", "git push origin main", "<unknown>"},
		{"no config", "", "git push origin main", "<unknown>"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			env := fakeEnv(normVector{})
			env.repo = func(string) (Repo, string) {
				return Repo{Remote: "github.com/acme/app", Root: vectorRepo, Branch: "main"}, tt.config
			}

			a, err := Normalise("claude-code", "PreToolUse", claudePayload(t, "Bash", map[string]any{"command": tt.command}), env)
			if err != nil || len(a.Hosts) != 1 || a.Hosts[0].Host != tt.host {
				t.Errorf("hosts = %s, error %v; want %s", pretty(a.Hosts), err, tt.host)
			}
		})
	}
}

// A host is converted to its IDNA A-label (§7.1); one that cannot be converted is unknown.
func TestNormaliseHostIDNA(t *testing.T) {
	t.Parallel()

	for raw, want := range map[string]string{
		"https://b\u00fccher.example/x":         "xn--bcher-kva.example",
		"https://B\u00dcCHER.example./x":        "xn--bcher-kva.example",
		"https://example\u3002com/x":            "example.com",
		"https://[2001:DB8:0:0:0:0:0:1]:8443/x": "[2001:db8::1]",
		"https://\u05d0.example/x":              "<unknown>",
		"https://a_b.example.com/x":             "<unknown>",
	} {
		for _, tool := range []string{"WebFetch", "mcp__web__get"} {
			a, err := Normalise("claude-code", "PreToolUse", claudePayload(t, tool, map[string]any{"url": raw}), fakeEnv(normVector{}))
			if err != nil || len(a.Hosts) != 1 || a.Hosts[0].Host != want {
				t.Errorf("%s %+q: hosts = %s, error %v; want %s", tool, raw, pretty(a.Hosts), err, want)
				continue
			}

			encoded(t, a)
		}
	}
}

// $PWD in a path is the tracked directory, not the directory the hook started in (§4.2 step 3).
func TestNormaliseTrackedPWD(t *testing.T) {
	t.Parallel()

	env := fakeEnv(normVector{})
	env.Vars = map[string]string{"PWD": vectorHome + "/src/app"}

	a, err := Normalise("claude-code", "PreToolUse", claudePayload(t, "Bash", map[string]any{"command": "cd /data && ls > $PWD/out.txt"}), env)
	if err != nil || len(a.Paths) != 2 || a.Paths[1].Path != "/data/out.txt" {
		t.Errorf("after cd: paths = %s, error %v; want /data/out.txt", pretty(a.Paths), err)
	}

	a, err = Normalise("claude-code", "PreToolUse", claudePayload(t, "Bash", map[string]any{"command": "cd - && ls > $PWD/out.txt"}), env)
	if err != nil || len(a.Paths) != 0 || !a.PathsUnresolved {
		t.Errorf("after cd -: paths = %s, unresolved %v, error %v; want an unresolved path", pretty(a.Paths), a.PathsUnresolved, err)
	}

	if env.Vars["PWD"] != vectorHome+"/src/app" {
		t.Error("Normalise changed the caller's variables")
	}
}

// Members are read by their exact names: another letter case is another member. A repeated
// member is refused, because the client may have acted on the other value.
func TestNormaliseMemberNames(t *testing.T) {
	t.Parallel()

	const head = `{"session_id":"s-1","cwd":"/w","tool_name":"mcp__files__read","tool_input":{}`

	env := fakeEnv(normVector{})

	a, err := Normalise("claude-code", "PreToolUse", []byte(head+`,"CWD":"/other","Tool_Name":"Read","mcp_server":{"source":"user","Source":"project"}}`), env)
	if err != nil || a.CWD != "/w" || a.NativeTool != "mcp__files__read" || a.MCP == nil || a.MCP.ServerSource != "user" {
		t.Errorf("another letter case: cwd %q, tool %q, mcp %s, error %v; want the exact members", a.CWD, a.NativeTool, pretty(a.MCP), err)
	}

	for name, payload := range map[string]string{
		"repeated tool":            head + `,"tool_name":"Read"}`,
		"repeated input":           head + `,"tool_input":{"a":1}}`,
		"repeated, escaped":        head + `,"tool\u005fname":"Read"}`,
		"repeated, same value":     head + `,"cwd":"/w"}`,
		"repeated, not read":       head + `,"x":1,"x":2}`,
		"repeated in mcp_server":   head + `,"mcp_server":{"source":"user","source":"project"}}`,
		"mcp_server not an object": head + `,"mcp_server":"files"}`,
		"text after the object":    head + `} {}`,
		"only another letter case": `{"CWD":"/w","tool_name":"X","tool_input":{}}`,
		"member of another type":   head + `,"permission_mode":1}`,
	} {
		if a, err := Normalise("claude-code", "PreToolUse", []byte(payload), env); !errors.Is(err, ErrPayload) || !reflect.DeepEqual(a, Action{}) {
			t.Errorf("%s: error = %v; want ErrPayload and no Action", name, err)
		}
	}

	if _, err := Normalise("claude-code", "PreToolUse", []byte(head+`,"mcp_server":null,"permission_mode":null}`), env); err != nil {
		t.Errorf("null members: %v", err)
	}
}

// The work for one command is bounded by the lists of the schema: redirections that paths[]
// cannot hold are not resolved, and hosts that hosts[] cannot hold are not collected.
func TestNormaliseBoundedWork(t *testing.T) {
	t.Parallel()

	env := fakeEnv(normVector{})
	host, calls := *env.host, 0
	env.host = &hostFS{os: host.os, readlink: host.readlink, lstat: func(name string) (bool, error) {
		calls++

		return host.lstat(name)
	}}

	var redirs, urls strings.Builder

	for i := range 5000 {
		redirs.WriteString(" >f" + strconv.Itoa(i))
	}

	for i := range 2000 {
		urls.WriteString(" https://h" + strconv.Itoa(i) + ".example.com/")
	}

	a, err := Normalise("claude-code", "PreToolUse", claudePayload(t, "Bash", map[string]any{"command": "ls" + redirs.String()}), env)
	if err != nil || len(a.Paths) != maxPaths || !a.PathsUnresolved {
		t.Errorf("many redirections: %d paths, unresolved %v, error %v", len(a.Paths), a.PathsUnresolved, err)
	}

	if calls > 2*maxPaths {
		t.Errorf("many redirections: %d files looked up; want at most %d", calls, 2*maxPaths)
	}

	encoded(t, a)

	a, err = Normalise("claude-code", "PreToolUse", claudePayload(t, "Bash", map[string]any{"command": "curl" + urls.String()}), env)
	if err != nil || len(a.Hosts) != maxHosts || a.Hosts[maxHosts-1].Host != unknownName {
		t.Errorf("many hosts: %d, error %v; want %d with a last <unknown>", len(a.Hosts), err, maxHosts)
	}

	encoded(t, a)

	var hosts []schema.HostRef
	for i := range 10 * maxHosts {
		hosts = addHost(hosts, schema.HostRef{Host: strconv.Itoa(i)})
	}

	if len(hosts) != maxHosts+1 {
		t.Errorf("addHost holds %d hosts; want %d, one more than the Action", len(hosts), maxHosts+1)
	}
}

// In a linked work tree and in a submodule .git is a file: the remotes are those of the config
// it leads to. A config of the work tree that may change a remote leaves the host unknown.
func TestNormaliseLinkedWorkTree(t *testing.T) {
	t.Parallel()

	const linked, perWorkTree = ".git/worktrees/wt", vectorConfig + "[extensions]\n\tworktreeConfig = true\n"

	tests := []struct {
		name, dir, host string
		files           map[string]string
	}{
		{"linked work tree", "wt", "github.com", map[string]string{
			"wt/.git": "gitdir: ../main/" + linked + "\n", "main/" + linked + "/commondir": "../..\n", "main/.git/config": vectorConfig,
		}},
		{"submodule", "main/sub", "github.com", map[string]string{
			"main/sub/.git": "gitdir: ../.git/modules/sub\n", "main/.git/modules/sub/config": vectorConfig,
		}},
		{"work tree config with a remote", "wt", unknownName, map[string]string{
			"wt/.git": "gitdir: ../main/" + linked + "\n", "main/" + linked + "/commondir": "../..\n", "main/.git/config": perWorkTree,
			"main/" + linked + "/config.worktree": "[remote \"origin\"]\n\tpushurl = https://push.example.com/a.git\n",
		}},
		{"work tree config without a remote", "main", "github.com", map[string]string{
			"main/.git/config": perWorkTree, "main/.git/config.worktree": "[core]\n\tsparseCheckout = true\n",
		}},
		{"work tree config that git does not read", "main", "github.com", map[string]string{
			"main/.git/config": vectorConfig, "main/.git/config.worktree": "[remote \"origin\"]\n\turl = https://other.example.com/a.git\n",
		}},
		{"a .git file that names nothing", "wt", unknownName, map[string]string{"wt/.git": "gitdir:\n"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			base := t.TempDir()
			for name, content := range tt.files {
				file := filepath.Join(base, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
					t.Fatal(err)
				}

				if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			env := fakeEnv(normVector{})
			env.repo = func(string) (Repo, string) {
				_, config := diskRepo(filepath.Join(base, filepath.FromSlash(tt.dir)))

				return Repo{Remote: "github.com/acme/app", Root: vectorRepo, Branch: "main"}, config
			}

			a, err := Normalise("claude-code", "PreToolUse", claudePayload(t, "Bash", map[string]any{"command": "git push origin main"}), env)
			if err != nil || len(a.Hosts) != 1 || a.Hosts[0].Host != tt.host {
				t.Errorf("hosts = %s, error %v; want %s", pretty(a.Hosts), err, tt.host)
			}
		})
	}
}
