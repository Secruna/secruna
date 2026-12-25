// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package baseline_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/secruna/secruna/internal/scan/baseline"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/mcpid"
)

const (
	exampleLock = "../../../docs/examples/scan/secruna.lock"
	lockSchema  = "../../../docs/schemas/lock-v1.schema.json"
	launchA     = "sl1:3cjv6sjz56dem6j3wamgf1w3t3"
	launchB     = "sl1:a0h14dqm7ns58hh5bjd87a11zn"
	toolHashA   = "st1:776d5ffedcd476541a4c580515b9a07d7393302972c5d6e14d89a2124526a6d4"
	toolHashB   = "st1:cda4e9764a6dabc5cc2cdf472879ef3983e61bb9823ce90168595b9798e0ae48"
	toolHashC   = "st1:0000000000000000000000000000000000000000000000000000000000000000"
)

func ptr[T any](v T) *T { return &v }

// pinnedServer is a project server of claude-code with a pinned surface of
// the tools fetch and search.
func pinnedServer(name, launch string, pinned *bool) rules.LockServer {
	return rules.LockServer{
		Name: name, Client: "claude-code", Scope: "project", ConfigPath: ".mcp.json", Transport: "stdio",
		LaunchID: launch, Pinned: pinned,
		Surface: &rules.LockSurface{
			SurfaceHash: "ss1:" + strings.Repeat("a", 64), ObservedAt: "2026-11-20", ProtocolVersion: "2025-06-18",
			Tools: map[string]string{"fetch": toolHashA, "search": toolHashB},
		},
	}
}

// TestVerifyLock checks one case per drift kind of --verify-lock and its exit
// code: every failure is exit 1 whatever the code of the findings was (also
// with --fail-on none, code 0), removed_server only warns.
func TestVerifyLock(t *testing.T) {
	t.Parallel()

	lock := rules.Lock{Servers: []rules.LockServer{
		pinnedServer("docs", launchA, ptr(true)),
		pinnedServer("linear", launchB, ptr(true)),
	}}
	same := func() []rules.LockServer {
		return []rules.LockServer{pinnedServer("docs", launchA, ptr(true)), pinnedServer("linear", launchB, ptr(true))}
	}
	tests := []struct {
		name       string
		current    func() []rules.LockServer
		introspect bool
		want       []rules.LockDrift
		wantExit   int
	}{
		{"unchanged", same, true, nil, 0},
		{"new_server", func() []rules.LockServer {
			return append(same(), pinnedServer("mail", "sl1:"+strings.Repeat("0", 26), ptr(true)))
		}, false, []rules.LockDrift{{Kind: "new_server", Client: "claude-code", Scope: "project", Name: "mail"}}, 1},
		{"identity_changed", func() []rules.LockServer {
			c := same()
			c[0].LaunchID = "sl1:" + strings.Repeat("1", 26)
			return c
		}, false, []rules.LockDrift{{Kind: "identity_changed", Client: "claude-code", Scope: "project", Name: "docs"}}, 1},
		{"pin_removed", func() []rules.LockServer {
			c := same()
			c[1].Pinned = ptr(false)
			return c
		}, false, []rules.LockDrift{{Kind: "pin_removed", Client: "claude-code", Scope: "project", Name: "linear"}}, 1},
		{"pin_removed to unknown", func() []rules.LockServer {
			c := same()
			c[1].Pinned = nil
			return c
		}, false, []rules.LockDrift{{Kind: "pin_removed", Client: "claude-code", Scope: "project", Name: "linear"}}, 1},
		{"surface_changed", func() []rules.LockServer {
			c := same()
			c[0].Surface.Tools = map[string]string{"search": toolHashC, "write": toolHashA}
			return c
		}, true, []rules.LockDrift{{
			Kind: "surface_changed", Client: "claude-code", Scope: "project", Name: "docs",
			Tools: []string{"fetch", "search", "write"},
		}}, 1},
		{"surface_changed only in the surface hash", func() []rules.LockServer {
			c := same()
			c[0].Surface.SurfaceHash = "ss1:" + strings.Repeat("b", 64)
			return c
		}, true, []rules.LockDrift{{Kind: "surface_changed", Client: "claude-code", Scope: "project", Name: "docs"}}, 1},
		{"surface not compared without introspection", func() []rules.LockServer {
			c := same()
			c[0].Surface = nil
			return c
		}, false, nil, 0},
		{"surface lost under introspection fails closed", func() []rules.LockServer {
			c := same()
			c[0].Surface = nil
			return c
		}, true, []rules.LockDrift{{
			Kind: "surface_changed", Client: "claude-code", Scope: "project", Name: "docs",
			Tools: []string{"fetch", "search"},
		}}, 1},
		{
			"removed_server", func() []rules.LockServer { return same()[:1] }, false,
			[]rules.LockDrift{{Kind: "removed_server", Client: "claude-code", Scope: "project", Name: "linear"}},
			0,
		},
		{"user scope is not pinned", func() []rules.LockServer {
			u := pinnedServer("mail", launchA, ptr(true))
			u.Scope = "user"
			return append(same(), u)
		}, false, nil, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			l := lock
			l.SurfaceChecked = tc.introspect
			res := baseline.VerifyLock(l, tc.current())
			if diff := cmp.Diff(tc.want, res.Drifts); diff != "" {
				t.Errorf("drifts (-want +got):\n%s", diff)
			}
			if res.SurfaceChecked != tc.introspect {
				t.Errorf("SurfaceChecked = %v, want %v", res.SurfaceChecked, tc.introspect)
			}
			if got := res.Exit(0); got != tc.wantExit {
				t.Errorf("Exit(0) = %d, want %d", got, tc.wantExit)
			}
			if got := res.Exit(2); got != 2 {
				t.Errorf("Exit(2) = %d, want 2: a usage error stays a usage error", got)
			}
		})
	}
}

// TestVerifyLockNotForgeable: a lock entry matches only by exact launch_id
// and hash values; a case-changed or padded value is a drift, never a pass.
func TestVerifyLockNotForgeable(t *testing.T) {
	t.Parallel()

	cur := pinnedServer("docs", launchA, ptr(true))
	for name, mutate := range map[string]func(*rules.LockServer){
		"launch_id upper case": func(s *rules.LockServer) { s.LaunchID = strings.ToUpper(s.LaunchID) },
		"launch_id padded":     func(s *rules.LockServer) { s.LaunchID += " " },
		"tool hash upper case": func(s *rules.LockServer) { s.Surface.Tools["fetch"] = strings.ToUpper(toolHashA) },
	} {
		pinned := pinnedServer("docs", launchA, ptr(true))
		mutate(&pinned)
		res := baseline.VerifyLock(rules.Lock{Servers: []rules.LockServer{pinned}, SurfaceChecked: true}, []rules.LockServer{cur})
		if res.Exit(0) != 1 {
			t.Errorf("%s: exit %d, drifts %v; want a failure", name, res.Exit(0), res.Drifts)
		}
	}
}

// TestReadLockRejects: unknown keys at every level, a wrong schema or
// version, a missing required key, a malformed hash and trailing data are
// configuration errors (exit 2), never an empty lock.
func TestReadLockRejects(t *testing.T) {
	t.Parallel()

	good, err := os.ReadFile(exampleLock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := baseline.ReadLock(good); err != nil {
		t.Fatalf("the example lock is refused: %v", err)
	}
	for name, bad := range map[string]string{
		"unknown top-level key": strings.Replace(string(good), `"lock_version": 1,`, `"lock_version": 1, "trust": true,`, 1),
		"unknown server key":    strings.Replace(string(good), `"name": "github",`, `"name": "github", "allow": true,`, 1),
		"unknown surface key":   strings.Replace(string(good), `"observed_at"`, `"skip": true, "observed_at"`, 1),
		"wrong schema":          strings.Replace(string(good), `secruna.lock/v1`, `secruna.lock/v2`, 1),
		"wrong version":         strings.Replace(string(good), `"lock_version": 1`, `"lock_version": 2`, 1),
		"missing pinned":        strings.Replace(string(good), `"pinned": null,`, ``, 1),
		"bad launch_id":         strings.Replace(string(good), launchA, "sl1:XYZ", 1),
		"bad tool hash":         strings.Replace(string(good), toolHashA, "st1:abc", 1),
		"bad scope":             strings.Replace(string(good), `"scope": "project"`, `"scope": "global"`, 1),
		"duplicate server":      strings.Replace(string(good), `"name": "github"`, `"name": "docs"`, 1),
		"trailing data":         string(good) + "{}",
		"not JSON":              "servers: []",
		"empty":                 "",
	} {
		_, err := baseline.ReadLock([]byte(bad))
		if !errors.Is(err, baseline.ErrLock) {
			t.Errorf("%s: err = %v, want ErrLock", name, err)
		}
		if got := baseline.LockErrorExit(err); got != 2 {
			t.Errorf("%s: exit %d, want 2", name, got)
		}
		if err != nil && strings.Contains(err.Error(), "trust") {
			t.Errorf("%s: the error echoes the input: %v", name, err)
		}
	}
	if _, err := baseline.ReadLock(bytes.Repeat([]byte(" "), baseline.MaxLockBytes+1)); !errors.Is(err, baseline.ErrLock) {
		t.Errorf("an oversized lock: err = %v, want ErrLock", err)
	}

	// note: maxLength 300 counts characters, as the schema does, not bytes.
	reNote := regexp.MustCompile(`"note": "[^"]*"`)
	note := func(n int) []byte {
		return reNote.ReplaceAll(good, []byte(`"note": "`+strings.Repeat("é", n)+`"`))
	}
	if _, err := baseline.ReadLock(note(300)); err != nil {
		t.Errorf("a note of 300 two-byte characters is refused: %v", err)
	}
	if _, err := baseline.ReadLock(note(301)); !errors.Is(err, baseline.ErrLock) {
		t.Errorf("a note of 301 characters: err = %v, want ErrLock", err)
	}
}

// TestReadLockRejectsCaseAndDuplicateKeys checks that keys are matched as
// lock-v1.schema.json matches them, exactly and once: encoding/json alone
// folds case and keeps the last of two equal keys, so a lock could show a
// reviewer one pin and enforce another.
func TestReadLockRejectsCaseAndDuplicateKeys(t *testing.T) {
	t.Parallel()

	good, err := os.ReadFile(exampleLock)
	if err != nil {
		t.Fatal(err)
	}
	g := string(good)
	for name, bad := range map[string]string{
		"top-level keys in upper case":      `{"SCHEMA":"secruna.lock/v1","LOCK_VERSION":1,"SERVERS":[]}`,
		"top-level key twice by case":       `{"schema":"secruna.lock/v1","lock_version":1,"Lock_Version":1,"servers":[]}`,
		"top-level key twice":               `{"schema":"secruna.lock/v1","lock_version":1,"lock_version":1,"servers":[]}`,
		"top-level key in Kelvin-sign fold": `{"schema":"secruna.lock/v1","locK_version":1,"servers":[]}`,
		"server launch_id twice by case":    strings.Replace(g, `"launch_id": "`+launchA+`",`, `"launch_id": "`+launchA+`", "LAUNCH_ID": "`+launchB+`",`, 1),
		"server launch_id twice":            strings.Replace(g, `"launch_id": "`+launchA+`",`, `"launch_id": "`+launchA+`", "launch_id": "`+launchB+`",`, 1),
		"server pinned twice by case":       strings.Replace(g, `"pinned": null,`, `"pinned": null, "Pinned": true,`, 1),
		"optional server key in upper case": strings.Replace(g, `"note":`, `"NOTE":`, 1),
		"package key in mixed case":         strings.Replace(g, `"package": "npm:@acme/docs-mcp"`, `"Package": "npm:@acme/docs-mcp"`, 1),
		"artifact_digest in mixed case":     strings.Replace(g, `"artifact_digest":`, `"Artifact_Digest":`, 1),
		"surface in upper case, no tools":   strings.Replace(g, `"pinned": null,`, `"pinned": null, "SURFACE": {"surface_hash": "ss1:`+strings.Repeat("a", 64)+`", "observed_at": "2026-11-20", "protocol_version": "2025-06-18"},`, 1),
		"surface key in upper case":         strings.Replace(g, `"observed_at"`, `"OBSERVED_AT"`, 1),
		"surface key twice":                 strings.Replace(g, `"observed_at": "2026-11-20",`, `"observed_at": "2026-11-20", "observed_at": "2026-11-21",`, 1),
		"tool given twice":                  strings.Replace(g, `"fetch": "`+toolHashA+`",`, `"fetch": "`+toolHashA+`", "fetch": "`+toolHashC+`",`, 1),
		"surface null":                      strings.Replace(g, `"pinned": null,`, `"pinned": null, "surface": null,`, 1),
		"server null":                       `{"schema":"secruna.lock/v1","lock_version":1,"servers":[null]}`,
		"deeply nested value":               strings.Replace(g, `"pinned": null,`, `"pinned": null, "x": `+strings.Repeat("[", 64)+strings.Repeat("]", 64)+`,`, 1),
	} {
		if bad == g {
			t.Fatalf("%s: the replacement did not apply", name)
		}
		_, err := baseline.ReadLock([]byte(bad))
		if !errors.Is(err, baseline.ErrLock) {
			t.Errorf("%s: err = %v, want ErrLock", name, err)
		}
		if got := baseline.LockErrorExit(err); got != 2 {
			t.Errorf("%s: exit %d, want 2", name, got)
		}
		if err != nil && (strings.Contains(err.Error(), "LAUNCH") || strings.Contains(err.Error(), launchB)) {
			t.Errorf("%s: the error echoes the input: %v", name, err)
		}
	}
	// null is a value only pinned may have (lock-v1.schema.json): every other
	// key has a string, object or array type, and null must not decode into an
	// empty value that skips its check.
	for name, bad := range map[string]string{
		"tools null":           regexp.MustCompile(`"tools": \{[^}]*\}`).ReplaceAllString(g, `"tools": null`),
		"generated_by null":    strings.Replace(g, `"generated_by": "secruna 0.2.0"`, `"generated_by": null`, 1),
		"note null":            regexp.MustCompile(`"note": "[^"]*"`).ReplaceAllString(g, `"note": null`),
		"package null":         strings.Replace(g, `"package": "npm:@acme/docs-mcp"`, `"package": null`, 1),
		"artifact_digest null": regexp.MustCompile(`"artifact_digest": "[^"]*"`).ReplaceAllString(g, `"artifact_digest": null`),
		"server_name null":     strings.Replace(g, `"server_name": "docs"`, `"server_name": null`, 1),
		"tool hash null":       strings.Replace(g, `"fetch": "`+toolHashA+`"`, `"fetch": null`, 1),
		"servers null":         `{"schema":"secruna.lock/v1","lock_version":1,"servers":null}`,
	} {
		if bad == g {
			t.Fatalf("%s: the replacement did not apply", name)
		}
		if _, err := baseline.ReadLock([]byte(bad)); !errors.Is(err, baseline.ErrLock) {
			t.Errorf("%s: err = %v, want ErrLock", name, err)
		}
	}
	if !strings.Contains(g, `"pinned": null`) {
		t.Fatal("the example lock has no pinned null")
	}
	// Keys written with escapes are the same keys and stay accepted.
	if _, err := baseline.ReadLock([]byte(`{"\u0073chema":"secruna.lock/v1","lock_version":1,"servers":[]}`)); err != nil {
		t.Errorf("an escaped exact key is refused: %v", err)
	}
	// An escaped spelling does not hide a second copy or a folded key.
	for name, bad := range map[string]string{
		"key twice, once escaped": `{"schema":"secruna.lock/v1","lock_version":1,"\u006cock_version":1,"servers":[]}`,
		"escaped upper-case key":  `{"\u0053chema":"secruna.lock/v1","lock_version":1,"servers":[]}`,
	} {
		if _, err := baseline.ReadLock([]byte(bad)); !errors.Is(err, baseline.ErrLock) {
			t.Errorf("%s: err = %v, want ErrLock", name, err)
		}
	}
}

// addLockSeeds extends the scheduled FuzzRead target with pin-file seeds.
func addLockSeeds(f *testing.F) {
	f.Helper()
	good, err := os.ReadFile(exampleLock)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add([]byte(`{"schema":"secruna.lock/v1","lock_version":1,"servers":[]}`))
}

// checkLockInput keeps the lock-reader assertions in every FuzzRead iteration.
func checkLockInput(t *testing.T, data []byte) {
	t.Helper()
	l, err := baseline.ReadLock(data)
	if err != nil {
		if !errors.Is(err, baseline.ErrLock) {
			t.Fatalf("error is not ErrLock: %v", err)
		}
		return
	}
	if _, err := baseline.WriteLock(l.Servers, &l, ""); err != nil {
		t.Fatalf("an accepted lock does not write back: %v", err)
	}
}

// exampleServers returns the current servers of the fixture .mcp.json, which
// configures the servers of the example lock, with the surface of the docs
// server as introspection records it (the surface-basic vector).
func exampleServers(t *testing.T, withSurface bool) []rules.LockServer {
	t.Helper()

	data, err := os.ReadFile("testdata/lock/mcp.json")
	if err != nil {
		t.Fatal(err)
	}
	ui := parse.UnitInput{ID: "local/app", Kind: "repository", OS: "linux", Mode: "local"}
	fi := parse.FileInput{Path: ".mcp.json", Client: "claude-code", Scope: model.ScopeProject, Format: "json", Parsed: true, Data: data, Settings: true}
	p := parse.ModelMCPServers(t.Context(), ui, fi, mcpid.Context{Home: "/home/runner", Workspace: "/home/runner/work/app/app"})
	cur := rules.CurrentLockServers(p.Nodes)
	if len(cur) != 3 {
		t.Fatalf("%d current servers from the fixture, want 3", len(cur))
	}
	if !withSurface {
		return cur
	}

	raw, err := os.ReadFile("../../../docs/examples/mcpid/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		Surface []struct {
			ID         string `json:"id"`
			ServerInfo struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"server_info"`
			Instructions string            `json:"instructions"`
			Tools        []json.RawMessage `json:"tools"`
		} `json:"surface"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatal(err)
	}
	for _, v := range vec.Surface {
		if v.ID != "surface-basic" {
			continue
		}
		s, err := mcpid.SurfaceHash(mcpid.SurfaceInput{
			ServerName: &v.ServerInfo.Name, ServerVersion: &v.ServerInfo.Version, Instructions: &v.Instructions, Tools: v.Tools,
		})
		if err != nil {
			t.Fatal(err)
		}
		for i := range cur {
			if cur[i].Name == "docs" {
				cur[i].Surface = &rules.LockSurface{
					SurfaceHash: s.Hash, ObservedAt: "2026-11-20", ProtocolVersion: "2025-06-18",
					ServerName: v.ServerInfo.Name, ServerVersion: v.ServerInfo.Version, Tools: s.ToolHashes,
				}
			}
		}
	}
	return cur
}

// handEdited returns the example lock with only what a user adds by hand
// (the note and the npm integrity digest): no surface.
func handEdited(t *testing.T) rules.Lock {
	t.Helper()

	data, err := os.ReadFile(exampleLock)
	if err != nil {
		t.Fatal(err)
	}
	l, err := baseline.ReadLock(data)
	if err != nil {
		t.Fatal(err)
	}
	for i := range l.Servers {
		l.Servers[i].Surface = nil
	}
	return l
}

// TestWriteLockReproducesExample: --write-lock with introspection on the
// fixture reproduces the example lock byte for byte, keeping the
// hand-added note and artifact digest, and the result validates against
// lock-v1.schema.json.
func TestWriteLockReproducesExample(t *testing.T) {
	t.Parallel()

	want, err := os.ReadFile(exampleLock)
	if err != nil {
		t.Fatal(err)
	}
	prev := handEdited(t)
	got, err := baseline.WriteLock(exampleServers(t, true), &prev, "secruna 0.2.0")
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(want), string(got)); diff != "" {
		t.Errorf("written lock (-example +got):\n%s", diff)
	}
	validateLock(t, got)
}

// TestWriteLockKeepsSurface: without introspection an existing surface is
// kept when the launch_id is unchanged and dropped when it changed; user
// scope servers are not written.
func TestWriteLockKeepsSurface(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile(exampleLock)
	if err != nil {
		t.Fatal(err)
	}
	prev, err := baseline.ReadLock(data)
	if err != nil {
		t.Fatal(err)
	}
	cur := exampleServers(t, false)
	user := cur[0]
	user.Scope, user.Name = "user", "personal"
	got, err := baseline.WriteLock(append(cur, user), &prev, "secruna 0.2.0")
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(data), string(got)); diff != "" {
		t.Errorf("surface not kept (-example +got):\n%s", diff)
	}
	validateLock(t, got)

	for i := range prev.Servers {
		if prev.Servers[i].Name == "docs" {
			prev.Servers[i].LaunchID = "sl1:" + strings.Repeat("0", 26)
		}
	}
	got, err = baseline.WriteLock(cur, &prev, "secruna 0.2.0")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), "surface_hash") || strings.Contains(string(got), "Unpinned") {
		t.Errorf("a surface or note of another launch_id was kept:\n%s", got)
	}
	validateLock(t, got)

	again, err := baseline.ReadLock(got)
	if err != nil {
		t.Fatalf("the written lock does not read back: %v", err)
	}
	if res := baseline.VerifyLock(again, cur); len(res.Drifts) != 0 {
		t.Errorf("a freshly written lock does not verify: %v", res.Drifts)
	}
}

// TestWriteLockOCIDigest: the digest of a container image is known offline
// from its coordinate and is written as artifact_digest; an image without a
// valid digest and a package of another registry get none.
func TestWriteLockOCIDigest(t *testing.T) {
	t.Parallel()

	digest := "sha256:" + strings.Repeat("a", 64)
	for _, tc := range []struct{ name, command, args, want string }{
		{"digest", "docker", `["run", "-i", "--rm", "ghcr.io/acme/docs-mcp@` + digest + `"]`, digest},
		{"tag and digest", "docker", `["run", "-i", "--rm", "ghcr.io/acme/docs-mcp:1.2@` + digest + `"]`, digest},
		{"tag only", "docker", `["run", "-i", "--rm", "ghcr.io/acme/docs-mcp:1.2"]`, ""},
		{"short digest", "docker", `["run", "-i", "--rm", "ghcr.io/acme/docs-mcp@sha256:abc"]`, ""},
		{"npm version", "npx", `["-y", "@acme/docs-mcp@1.2.3"]`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			data := []byte(`{"mcpServers": {"docs": {"command": "` + tc.command + `", "args": ` + tc.args + `}}}`)
			ui := parse.UnitInput{ID: "local/app", Kind: "repository", OS: "linux", Mode: "local"}
			fi := parse.FileInput{Path: ".mcp.json", Client: "claude-code", Scope: model.ScopeProject, Format: "json", Parsed: true, Data: data, Settings: true}
			p := parse.ModelMCPServers(t.Context(), ui, fi, mcpid.Context{Home: "/home/runner", Workspace: "/home/runner/work/app/app"})
			raw, err := baseline.WriteLock(rules.CurrentLockServers(p.Nodes), nil, "secruna 0.2.0")
			if err != nil {
				t.Fatal(err)
			}
			validateLock(t, raw)
			lock, err := baseline.ReadLock(raw)
			if err != nil {
				t.Fatal(err)
			}
			if len(lock.Servers) != 1 {
				t.Fatalf("%d servers in the lock, want 1", len(lock.Servers))
			}
			if got := lock.Servers[0].ArtifactDigest; got != tc.want {
				t.Errorf("artifact_digest = %q, want %q", got, tc.want)
			}
		})
	}
}

// validateLock checks raw against the published lock-v1 schema.
func validateLock(t *testing.T, raw []byte) {
	t.Helper()

	src, err := os.ReadFile(lockSchema)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("file:///lock.json", doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("file:///lock.json")
	if err != nil {
		t.Fatal(err)
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(v); err != nil {
		t.Errorf("the lock does not validate against lock-v1.schema.json: %v", err)
	}
}
