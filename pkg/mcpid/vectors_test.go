// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpid

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/canon"
)

const (
	vectorPath = "../../testdata/conformance/mcpid/vectors.json"
	randomPath = "../../testdata/conformance/mcpid/random.json"
)

type vectorFile struct {
	AlgorithmVersions map[string]string `json:"algorithm_versions"`
	LaunchID          []launchVector    `json:"launch_id"`
	Surface           []surfaceVector   `json:"surface"`
}

type surfaceVector struct {
	ID         string `json:"id"`
	ServerInfo struct {
		Name    *string `json:"name"`
		Version *string `json:"version"`
	} `json:"server_info"`
	Instructions *string           `json:"instructions"`
	Tools        []json.RawMessage `json:"tools"`
	Canonical    string            `json:"canonical"`
	SurfaceHash  string            `json:"surface_hash"`
	ToolHashes   map[string]string `json:"tool_hashes"`
}

func (v surfaceVector) input() SurfaceInput {
	return SurfaceInput{
		ServerName:    v.ServerInfo.Name,
		ServerVersion: v.ServerInfo.Version,
		Instructions:  v.Instructions,
		Tools:         v.Tools,
	}
}

func surfaceByID(tb testing.TB, id string) surfaceVector {
	tb.Helper()
	for _, v := range loadVectors(tb).Surface {
		if v.ID == id {
			return v
		}
	}
	tb.Fatalf("surface vector %q not found", id)
	return surfaceVector{}
}

type launchVector struct {
	ID      string `json:"id"`
	Context struct {
		Home      string `json:"home"`
		Workspace string `json:"workspace"`
	} `json:"context"`
	Input struct {
		Transport  string   `json:"transport"`
		Command    string   `json:"command"`
		Args       []string `json:"args"`
		EnvKeys    []string `json:"env_keys"`
		URL        string   `json:"url"`
		HeaderKeys []string `json:"header_keys"`
		Cwd        string   `json:"cwd"`
	} `json:"input"`
	Canonical string `json:"canonical"`
	LaunchID  string `json:"launch_id"`
	Pinned    *bool  `json:"pinned"`
}

func (v launchVector) entry() (Entry, Context) {
	return Entry{
		Transport:  v.Input.Transport,
		Command:    v.Input.Command,
		Args:       v.Input.Args,
		EnvKeys:    v.Input.EnvKeys,
		URL:        v.Input.URL,
		HeaderKeys: v.Input.HeaderKeys,
		Cwd:        v.Input.Cwd,
	}, Context{Home: v.Context.Home, Workspace: v.Context.Workspace}
}

func loadVectors(tb testing.TB) vectorFile {
	tb.Helper()
	return loadVectorFile(tb, vectorPath)
}

func loadVectorFile(tb testing.TB, path string) vectorFile {
	tb.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		tb.Fatalf("read vectors: %v", err)
	}
	raw = expandSecrets(tb, raw)
	var vf vectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		tb.Fatalf("decode %s: %v", path, err)
	}
	return vf
}

// expandSecrets replaces the fixture template {{secret:<pattern>:<n>}} (testdata/README.md) by
// the synthetic value of the reference vectors, assembled here so that no secret-shaped literal
// is stored. An unknown template fails the test.
func expandSecrets(tb testing.TB, raw []byte) []byte {
	tb.Helper()
	re := regexp.MustCompile(`\{\{secret:([a-z_]+):([0-9]+)\}\}`)
	return re.ReplaceAllFunc(raw, func(m []byte) []byte {
		switch sub := re.FindSubmatch(m); string(sub[1]) + ":" + string(sub[2]) {
		case "github_token:1":
			return []byte("gh" + "p_" + "0123456789abcdefghij" + "ABCDEFGHIJKLMNOP")
		case "github_token:2":
			return []byte("gh" + "p_" + strings.Repeat("Z", 36))
		default:
			tb.Fatalf("unknown secret template %s", m)
			return nil
		}
	})
}

// TestVectorsHoldNoTokenLiteral: the committed vector files write every GitHub token as a
// template, the rotated one included, and the two templates stand for different values.
func TestVectorsHoldNoTokenLiteral(t *testing.T) {
	t.Parallel()
	token := regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`)
	for _, path := range []string{vectorPath, randomPath} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read vectors: %v", err)
		}
		if n := len(token.FindAll(raw, -1)); n != 0 {
			t.Errorf("%s holds %d literal GitHub tokens; want the {{secret:github_token:<n>}} template", path, n)
		}
	}
	first, rotated := vectorByID(t, "npx-secret-arg"), vectorByID(t, "npx-env-secret-rotated")
	a, b := first.Input.Args[4], rotated.Input.Args[4]
	if !token.MatchString(a) || !token.MatchString(b) || a == b {
		t.Error("the rotated vector does not carry a second token value")
	}
}

func vectorByID(tb testing.TB, id string) launchVector {
	tb.Helper()
	for _, v := range loadVectors(tb).LaunchID {
		if v.ID == id {
			return v
		}
	}
	tb.Fatalf("vector %q not found", id)
	return launchVector{}
}

func pinnedString(p *bool) string {
	if p == nil {
		return "null"
	}
	if *p {
		return "true"
	}
	return "false"
}

// TestVectors asserts the exact canonical bytes, the launch_id and pinned of every launch_id
// vector, and the canonical bytes, the surface_hash and every tool_hash of every surface vector
// (scan-engine §8.4); none is skipped. The subtest random does the same for the random entries.
func TestVectors(t *testing.T) {
	t.Parallel()
	vf := loadVectors(t)
	if got := vf.AlgorithmVersions["launch_id"]; got != "sl1" {
		t.Fatalf("algorithm version = %q, want sl1", got)
	}
	const total = 36
	if len(vf.LaunchID) != total {
		t.Fatalf("got %d launch_id vectors, want %d", len(vf.LaunchID), total)
	}
	for _, v := range vf.LaunchID {
		t.Run(v.ID, func(t *testing.T) {
			t.Parallel()
			e, c := v.entry()
			got, err := LaunchID(e, c)
			if err != nil {
				t.Fatalf("LaunchID: %v", err)
			}
			for _, m := range vectorMismatches(got, v) {
				t.Error(m)
			}
		})
	}
	t.Run("random", func(t *testing.T) {
		t.Parallel()
		checkRandomVectors(t)
	})
	// The exact set of surface vectors is pinned so that a dropped vector fails here.
	wantSurface := []string{"surface-basic", "surface-description-changed", "surface-raw-unicode"}
	ids := make([]string, 0, len(vf.Surface))
	for _, s := range vf.Surface {
		ids = append(ids, s.ID)
	}
	if !slices.Equal(ids, wantSurface) {
		t.Fatalf("surface vectors %q, want exactly %q", ids, wantSurface)
	}
	if vf.AlgorithmVersions["surface_hash"] != "ss1" || vf.AlgorithmVersions["tool_hash"] != "st1" {
		t.Fatalf("algorithm versions = %v, want ss1 and st1", vf.AlgorithmVersions)
	}
	for _, v := range vf.Surface {
		t.Run(v.ID, func(t *testing.T) {
			t.Parallel()
			got, err := SurfaceHash(v.input())
			if err != nil {
				t.Fatalf("SurfaceHash: %v", err)
			}
			for _, m := range surfaceMismatches(got, v) {
				t.Error(m)
			}
			if len(got.DuplicateNames) != 0 {
				t.Errorf("duplicate names %q in a vector without duplicates", got.DuplicateNames)
			}
			// Every tool on its own hashes to its tool_hash as well.
			for _, raw := range v.Tools {
				var named struct {
					Name string `json:"name"`
				}
				if err := json.Unmarshal(raw, &named); err != nil {
					t.Fatalf("decode tool: %v", err)
				}
				h, err := ToolHash(raw)
				if err != nil || h != v.ToolHashes[named.Name] {
					t.Errorf("ToolHash(%s) = %s, %v; want %s", named.Name, h, err, v.ToolHashes[named.Name])
				}
			}
		})
	}
}

// checkRandomVectors compares LaunchID with the Python reference on entries that
// tools/gen/mcpid_ref.py drew from a fixed seed. The kinds of identity that the set must reach
// are asserted, so that a generator which draws only trivial entries fails here.
func checkRandomVectors(t *testing.T) {
	t.Helper()
	vf := loadVectorFile(t, randomPath)
	if got := vf.AlgorithmVersions["launch_id"]; got != "sl1" {
		t.Fatalf("algorithm version = %q, want sl1", got)
	}
	const total = 400
	if len(vf.LaunchID) != total {
		t.Fatalf("got %d random vectors, want %d", len(vf.LaunchID), total)
	}
	missing := []string{
		`"t":"http"`, `"t":"sse"`, `"t":"ws"`, `"url_unparsed":true`, `"cwd":`, `"cmd_dir":`, `"bin":`, `"launcher_args":`,
		`"cmd":"npx"`, `"cmd":"pnpm-dlx"`, `"cmd":"yarn-dlx"`, `"cmd":"bunx"`, `"cmd":"uvx"`, `"cmd":"pipx-run"`, `"cmd":"dnx"`,
		`"cmd":"docker-run"`, `"cmd":"podman-run"`, `<redacted>`, `<home>`, `<workspace>`, "pinned true", "pinned false", "pinned null",
	}
	for _, v := range vf.LaunchID {
		e, c := v.entry()
		got, err := LaunchID(e, c)
		if err != nil {
			t.Errorf("%s: LaunchID: %v", v.ID, err)
			continue
		}
		for _, m := range vectorMismatches(got, v) {
			t.Errorf("%s: %s", v.ID, m)
		}
		seen := v.Canonical + " pinned " + pinnedString(v.Pinned)
		missing = slices.DeleteFunc(missing, func(m string) bool { return strings.Contains(seen, m) })
	}
	if len(missing) != 0 {
		t.Errorf("no random vector has %q", missing)
	}
}

// TestSurfaceDescriptionChanged: between surface-basic and surface-description-changed only
// the changed tool's tool_hash and the surface_hash differ (scan-engine §8.3). The changed
// tool is found from the inputs (the one whose description differs), and every other tool's
// hash, however many the vectors hold, must be unchanged.
func TestSurfaceDescriptionChanged(t *testing.T) {
	t.Parallel()
	basic, changed := surfaceByID(t, "surface-basic"), surfaceByID(t, "surface-description-changed")
	before, errB := SurfaceHash(basic.input())
	after, errA := SurfaceHash(changed.input())
	if errB != nil || errA != nil {
		t.Fatalf("SurfaceHash: %v, %v", errB, errA)
	}
	if before.Hash == after.Hash {
		t.Error("surface_hash unchanged after a description change")
	}
	if !slices.Equal(slices.Sorted(maps.Keys(before.ToolHashes)), slices.Sorted(maps.Keys(after.ToolHashes))) {
		t.Fatalf("tool names differ: %v, %v", before.ToolHashes, after.ToolHashes)
	}
	descs := func(v surfaceVector) map[string]string {
		out := map[string]string{}
		for _, raw := range v.Tools {
			var tool struct {
				Name        string `json:"name"`
				Description string `json:"description"`
			}
			if err := json.Unmarshal(raw, &tool); err != nil {
				t.Fatalf("decode tool: %v", err)
			}
			out[tool.Name] = tool.Description
		}
		return out
	}
	was, now := descs(basic), descs(changed)
	var changedNames []string
	for name := range now {
		if was[name] != now[name] {
			changedNames = append(changedNames, name)
		}
	}
	if len(changedNames) != 1 || len(before.ToolHashes) < 2 {
		t.Fatalf("vectors change descriptions %q of %d tools; want exactly one of at least two", changedNames, len(before.ToolHashes))
	}
	for name, h := range before.ToolHashes {
		switch {
		case name == changedNames[0] && h == after.ToolHashes[name]:
			t.Errorf("tool_hash of the changed tool %s is unchanged", name)
		case name != changedNames[0] && h != after.ToolHashes[name]:
			t.Errorf("tool_hash of the unchanged tool %s: %s -> %s", name, h, after.ToolHashes[name])
		}
	}
}

// TestSurfaceRawUnicodeCodePoints: the invisible characters of the
// surface-raw-unicode fixture are exactly U+0301 (combining acute) and U+200B (zero-width
// space), written here as escapes, and the surface vectors equal the architecture copy.
func TestSurfaceRawUnicodeCodePoints(t *testing.T) {
	t.Parallel()
	type surfaceVector struct {
		ID    string `json:"id"`
		Tools []struct {
			Description string `json:"description"`
		} `json:"tools"`
	}
	type surfaceFile struct {
		Surface []surfaceVector `json:"surface"`
	}
	var copies [2]json.RawMessage
	for i, path := range []string{vectorPath, "../../docs/examples/mcpid/vectors.json"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		var sf surfaceFile
		var whole struct {
			Surface json.RawMessage `json:"surface"`
		}
		if err := json.Unmarshal(raw, &sf); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
		if err := json.Unmarshal(raw, &whole); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
		copies[i] = whole.Surface
		idx := slices.IndexFunc(sf.Surface, func(s surfaceVector) bool { return s.ID == "surface-raw-unicode" })
		if idx < 0 || len(sf.Surface[idx].Tools) != 1 {
			t.Fatalf("%s: surface-raw-unicode with one tool not found", path)
		}
		if got, want := sf.Surface[idx].Tools[0].Description, "cafe\u0301 \u200b"; got != want {
			t.Errorf("%s: description %+q, want %+q", path, got, want)
		}
	}
	a, errA := canon.Transform(copies[0])
	b, errB := canon.Transform(copies[1])
	if errA != nil || errB != nil || string(a) != string(b) {
		t.Errorf("surface vectors differ from the architecture copy (%v, %v)", errA, errB)
	}
}

// vectorMismatches compares one computed identity with its vector: the exact canonical bytes,
// the launch_id and pinned. An empty result means the two agree.
func vectorMismatches(got Launch, v launchVector) []string {
	var out []string
	if string(got.Canonical) != v.Canonical {
		out = append(out, "canonical\n got "+string(got.Canonical)+"\nwant "+v.Canonical)
	}
	if got.ID != v.LaunchID {
		out = append(out, "launch_id = "+got.ID+", want "+v.LaunchID)
	}
	if pinnedString(got.Pinned) != pinnedString(v.Pinned) {
		out = append(out, "pinned = "+pinnedString(got.Pinned)+", want "+pinnedString(v.Pinned))
	}
	return out
}

// surfaceMismatches compares one computed surface with its vector: the exact canonical bytes,
// the surface_hash and every tool_hash. An empty result means the two agree.
func surfaceMismatches(got Surface, v surfaceVector) []string {
	var out []string
	if string(got.Canonical) != v.Canonical {
		out = append(out, "canonical\n got "+string(got.Canonical)+"\nwant "+v.Canonical)
	}
	if got.Hash != v.SurfaceHash {
		out = append(out, "surface_hash = "+got.Hash+", want "+v.SurfaceHash)
	}
	if !maps.Equal(v.ToolHashes, got.ToolHashes) {
		out = append(out, fmt.Sprintf("tool_hashes\n got %v\nwant %v", got.ToolHashes, v.ToolHashes))
	}
	return out
}
