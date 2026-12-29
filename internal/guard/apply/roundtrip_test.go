// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/policies"
)

// Logical install inputs of the round trip; every path is re-rooted below a temporary directory.
const (
	rtHome    = "/home/alice"
	rtProject = "/home/alice/src/acme"
	rtBinary  = "/usr/local/bin/secruna"
)

// baselineCompiled is the baseline template in mode.
func baselineCompiled(t *testing.T, mode policy.Mode) *policy.Compiled {
	t.Helper()
	data, err := policies.Files.ReadFile("baseline.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := policy.Parse(data, policy.Options{File: "baseline", Layer: policy.LayerUser})
	if err != nil {
		t.Fatal(err)
	}
	doc.Mode = mode
	c, err := policy.Compile(policy.Merge([]policy.Source{{Doc: doc}}, policy.MergeOptions{}), policy.CompileOptions{
		Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Downgrades: policy.BuiltinDowngrades, Digests: map[string]string{"baseline": policy.Digest(data)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// roundTripPlan compiles the baseline in enforce for one client and scope (B.2) and re-roots its files below root.
// The Claude Code drop-in (owned_file) is merged into "{}" as System does. The Codex plan holds hooks.json and the
// owned rules file, at system scope hooks.json and requirements.toml.
func roundTripPlan(t *testing.T, root, client, scope string) InstallPlan {
	t.Helper()
	c := baselineCompiled(t, policy.ModeEnforce)
	var scopes map[string][]string
	if err := json.Unmarshal(readTestdata(t, "apply/scopes.json"), &scopes); err != nil {
		t.Fatal(err)
	}
	project := map[bool]string{true: rtProject}[scope == "project"]
	state := map[bool]string{true: "/var/lib/secruna", false: stateHome}[scope == "system"]
	ip := InstallPlan{Client: client, Surface: "any", Scope: scope, ProjectRoot: project, PolicyHash: c.PolicyHash, Mode: string(c.PolicyMode), TimeoutS: 120}
	add := func(path, strategy string, elems []compile.ClaudeElement) {
		if strategy == "owned_file" {
			strategy = "merge_json"
		}
		fp := FilePlan{Path: path, Format: "json", Strategy: strategy}
		for _, e := range elems {
			fp.Elements = append(fp.Elements, Element{Path: e.Path, Value: e.Value, Append: e.Append})
		}
		ip.Files = append(ip.Files, fp)
	}
	switch client {
	case "claude-code":
		p, err := compile.ClaudeCode(c, compile.ClaudeOptions{
			OS: "linux", Scope: scope, UserHome: rtHome, ProjectRoot: project, ConfigDir: rtHome + "/.claude",
			BinaryPath: rtBinary, StateHome: state, BuiltinScopes: scopes,
		})
		if err != nil {
			t.Fatal(err)
		}
		ip = FromClaude(p, c, scope, project, "2.1.300", "")
		ip.Files[0].Strategy = "merge_json"
	case "cursor":
		p, err := compile.Cursor(c, compile.CursorOptions{
			OS: "linux", Scope: scope, UserHome: rtHome, ProjectRoot: project, ConfigDir: rtHome + "/.cursor",
			BinaryPath: rtBinary, StateHome: state, BuiltinScopes: scopes,
		})
		if err != nil {
			t.Fatal(err)
		}
		ip.Surface = "cli"
		add(p.Hooks.Path, p.Hooks.Strategy, p.Hooks.Elements)
		if p.CLI != nil {
			add(p.CLI.Path, p.CLI.Strategy, p.CLI.Elements)
		}
	case "codex":
		p, err := compile.Codex(c, compile.CodexOptions{
			OS: "linux", Scope: scope, UserHome: rtHome, ProjectRoot: project, CodexHome: rtHome + "/.codex",
			BinaryPath: rtBinary, StateHome: state, ProjectTrust: "trusted",
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", t.TempDir())                       // no installed Codex parser participates in unit tests
		ip = FromCodex(p, c, scope, project, "0.171.0", "") // apply refuses a Codex below the minimum to install (B.9)
		if want := map[bool]string{true: "merge_toml", false: "owned_file"}[scope == "system"]; len(ip.Files) != 2 || ip.Files[1].Strategy != want {
			t.Fatalf("Codex plan at %s scope: %+v, want hooks.json and one %s", scope, ip.Files, want)
		}
	}
	for i := range ip.Files {
		ip.Files[i].Path = filepath.Join(root, filepath.FromSlash(ip.Files[i].Path))
		ip.Files[i].Root = filepath.Dir(ip.Files[i].Path)
	}
	return ip
}

// snapshot is the SHA-256 and mode of every regular file, the target of every link and every directory below root.
func snapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	m := map[string]string{}
	var files []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			m[p] = "link"
		case d.IsDir():
			m[p] = "dir"
		default:
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Links and files are read after the walk, outside its callback.
	for p, kind := range m {
		if kind != "link" {
			continue
		}
		target, err := os.Readlink(p)
		if err != nil {
			t.Fatal(err)
		}
		m[p] = "link " + target
	}
	for _, p := range files {
		info, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		m[p] = fmt.Sprintf("%x %04o", sha256.Sum256(b), info.Mode().Perm())
	}
	return m
}

// corpusCases are the case directories of one client: each holds primary.json (the hooks or settings file of the
// plan) and optionally secondary.json (the Cursor CLI configuration) or requirements.toml (Codex at system scope).
func corpusCases(t *testing.T, client string) []string {
	t.Helper()
	dirs, err := filepath.Glob(filepath.Join("testdata", "corpus", client, "*"))
	if err != nil || len(dirs) < 4 {
		t.Fatalf("corpus of %s: %d cases (%v), want at least 4", client, len(dirs), err)
	}
	slices.Sort(dirs)
	return dirs
}

// placeCase writes the corpus files of a case to the plan's files with mode 0640. With link, each of them is a
// symbolic link to a file in a sub-directory of its configuration root. An owned file has no corpus file: apply
// creates it.
func placeCase(t *testing.T, ip InstallPlan, dir string, link bool) {
	t.Helper()
	for i, fp := range ip.Files {
		name := []string{"primary.json", "secondary.json"}[i]
		switch fp.Strategy {
		case "owned_file":
			continue
		case "merge_toml":
			name = "requirements.toml"
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
		if os.IsNotExist(err) && name == "secondary.json" {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		path := fp.Path
		target := path
		if link {
			target = filepath.Join(filepath.Dir(path), "linked", filepath.Base(path))
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, data, 0o600); err != nil { //nolint:gosec // G703: writes below the test's own temporary directory

			t.Fatal(err)
		}
		if err := os.Chmod(target, 0o640); err != nil {
			t.Fatal(err)
		}
		if target != path {
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestApplyRemoveByteIdentical: acceptance 1 and 4, §22 row "Apply then remove is byte-identical", PRD §11.4
// criterion 5. For every client, every scope of B.2 and every corpus case (plus the files absent, and the files
// symbolic links), apply then remove leaves every file below the root with its SHA-256, mode and links as before.
func TestApplyRemoveByteIdentical(t *testing.T) {
	for _, client := range []string{"claude-code", "cursor", "codex"} {
		cases := append(corpusCases(t, client), "absent")
		for _, scope := range []string{"user", "project", "system"} {
			for _, dir := range cases {
				for _, link := range []bool{false, true} {
					if link && dir == "absent" {
						continue
					}
					name := fmt.Sprintf("%s/%s/%s/link=%t", client, scope, filepath.Base(dir), link)
					t.Run(name, func(t *testing.T) {
						root := filepath.Join(t.TempDir(), "fs")
						ip := roundTripPlan(t, root, client, scope)
						if err := os.MkdirAll(root, 0o750); err != nil {
							t.Fatal(err)
						}
						if dir != "absent" {
							placeCase(t, ip, dir, link)
						}
						before := snapshot(t, root)
						f := fixture{home: filepath.Join(t.TempDir(), "secruna")}
						res, err := Apply(t.Context(), f.options(), []InstallPlan{ip})
						if err != nil || res.Changed == 0 {
							t.Fatalf("apply: %d file(s), %v", res.Changed, err)
						}
						if diff := cmp.Diff(before, snapshot(t, root)); diff == "" {
							t.Fatal("apply changed nothing")
						}
						out, err := Remove(t.Context(), RemoveOptions{Home: f.home, Now: fixedNow, Roots: func(Install) []string { return []string{root} }})
						if err != nil || !out.ByteIdentical || out.Removed != 1 {
							t.Fatalf("remove: %+v, %v", out, err)
						}
						if diff := cmp.Diff(before, snapshot(t, root)); diff != "" {
							t.Errorf("apply then remove is not byte-identical (-before +after):\n%s", diff)
						}
						if left := entries(t, filepath.Join(f.home, "state", "backups")); len(left) != 0 {
							t.Errorf("backups left after remove: %v", left)
						}
					})
				}
			}
		}
	}
}
