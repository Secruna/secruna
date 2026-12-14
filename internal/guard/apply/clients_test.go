// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

func clientPlan(t *testing.T, f fixture, client string) InstallPlan {
	t.Helper()
	c := baselineCompiled(t, policy.ModeEnforce)
	if client == "cursor" {
		var scopes map[string][]string
		if err := json.Unmarshal(readTestdata(t, "apply/scopes.json"), &scopes); err != nil {
			t.Fatal(err)
		}
		p, err := compile.Cursor(c, compile.CursorOptions{OS: "linux", Scope: "user", UserHome: filepath.Dir(f.cfg), BinaryPath: rtBinary, StateHome: stateHome, BuiltinScopes: scopes})
		if err != nil {
			t.Fatal(err)
		}
		return FromCursor(p, c, "user", "", "3.0.0", filepath.Dir(p.Hooks.Path)) // the B.9 floor of Cursor IDE
	}
	scope, state := "user", stateHome
	if client == "codex-toml" {
		scope, state = "system", "/var/lib/secruna"
	}
	p, err := compile.Codex(c, compile.CodexOptions{OS: "linux", Scope: scope, UserHome: filepath.Dir(f.cfg), BinaryPath: rtBinary, StateHome: state})
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(f.dir, client)
	for i := range p.Files {
		p.Files[i].Path = filepath.Join(root, filepath.Base(p.Files[i].Path))
	}
	return FromCodex(p, c, "user", "", "0.166.0", root) // the B.9 install floor of Codex
}

func TestClientPlansApply(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // no installed Codex parser participates in unit tests
	for _, client := range []string{"cursor", "codex", "codex-toml"} {
		t.Run(client, func(t *testing.T) {
			f := newFixture(t)
			p := clientPlan(t, f, client)
			opt := f.options()
			opt.DryRun = true
			before := fileState(t, f.dir)
			res, err := Apply(t.Context(), opt, []InstallPlan{p})
			if err != nil || !strings.Contains(res.Output, "compilation") {
				t.Fatalf("dry run: %v, %s", err, res.Output)
			}
			for _, fp := range p.Files {
				if !strings.Contains(res.Output, "+++ "+fp.Path) {
					t.Errorf("missing diff for %s", fp.Path)
				}
			}
			if diff := cmp.Diff(before, fileState(t, f.dir)); diff != "" {
				t.Fatal(diff)
			}
			opt.DryRun = false
			res, err = Apply(t.Context(), opt, []InstallPlan{p})
			if err != nil || res.Changed != len(p.Files) {
				t.Fatalf("apply: %v, changed %d", err, res.Changed)
			}
			if err := schema.Validate("applied-v1", res.Manifest); err != nil {
				t.Fatal(err)
			}
			var m Manifest
			if err := json.Unmarshal(res.Manifest, &m); err != nil {
				t.Fatal(err)
			}
			for i, fp := range p.Files {
				r := m.Installs[0].Files[i]
				if r.Strategy != fp.Strategy || r.Format != fp.Format || len(r.Owned) == 0 {
					t.Fatalf("missing ownership: %+v", r)
				}
			}
			before = fileState(t, p.Files[0].Root)
			res, err = Apply(t.Context(), opt, []InstallPlan{p})
			if err != nil || res.Changed != 0 {
				t.Fatalf("reapply: %v, changed %d", err, res.Changed)
			}
			if diff := cmp.Diff(before, fileState(t, p.Files[0].Root)); diff != "" {
				t.Fatal(diff)
			}
			if err := json.Unmarshal(res.Manifest, &m); err != nil || m.Revision != 2 {
				t.Fatalf("revision: %d, %v", m.Revision, err)
			}
		})
	}
}

func TestClientPlansRollback(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for _, client := range []string{"cursor", "codex", "codex-toml"} {
		for _, step := range []string{stepBackup, stepTemp, stepRename, stepValidate} {
			t.Run(client+"/"+step, func(t *testing.T) {
				f := newFixture(t)
				p := clientPlan(t, f, client)
				opt := f.options()
				if _, err := Apply(t.Context(), opt, []InstallPlan{p}); err != nil {
					t.Fatal(err)
				}
				originals := make([][]byte, len(p.Files))
				for i, fp := range p.Files {
					originals[i] = readFile(t, fp.Path)
				}
				manifest := readFile(t, f.manifestPath())
				// Change both files while preserving valid compiler output and ownership.
				p.Files[0].Elements[1].Value = bytes.ReplaceAll(p.Files[0].Elements[1].Value, []byte(stateHome), []byte("/home/alice/other"))
				last := &p.Files[len(p.Files)-1]
				switch last.Strategy {
				case "owned_file":
					last.Data = append(last.Data, []byte("# updated\n")...)
				case "merge_toml":
					last.TOML = append(last.TOML, compile.TOMLTable{Name: "extra", Keys: []compile.TOMLKey{{Key: "enabled", Value: "true"}}})
				default:
					last.Elements = append(last.Elements, Element{Path: []string{"extra"}, Value: json.RawMessage(`true`)})
				}
				hits := 0
				opt.fault = func(s, path string) error {
					if s == step && path == last.Path {
						hits++
						return errInjected
					}
					return nil
				}
				if _, err := Apply(t.Context(), opt, []InstallPlan{p}); !errors.Is(err, ErrRolledBack) || hits != 1 {
					t.Fatalf("fault: %v, hits %d", err, hits)
				}
				for i, fp := range p.Files {
					if !bytes.Equal(originals[i], readFile(t, fp.Path)) {
						t.Errorf("not restored: %s", fp.Path)
					}
				}
				if !bytes.Equal(manifest, readFile(t, f.manifestPath())) {
					t.Fatal("manifest changed after rollback")
				}
			})
		}
	}
}

func TestCodexRefusesUnownedRulesAndInvalidTOML(t *testing.T) {
	for _, client := range []string{"codex", "codex-toml"} {
		t.Run(client, func(t *testing.T) {
			f := newFixture(t)
			p := clientPlan(t, f, client)
			last := p.Files[len(p.Files)-1]
			if err := os.MkdirAll(last.Root, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(last.Path, []byte("unparsed input\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Apply(t.Context(), f.options(), []InstallPlan{p}); !errors.Is(err, ErrRefused) {
				t.Fatalf("refusal: %v", err)
			}
			if _, err := os.Stat(p.Files[0].Path); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("hooks written: %v", err)
			}
		})
	}
}

func TestNewClientFilesRollback(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for _, client := range []string{"cursor", "codex", "codex-toml"} {
		for _, step := range []string{stepTemp, stepRename, stepValidate} {
			t.Run(client+"/"+step, func(t *testing.T) {
				f := newFixture(t)
				p := clientPlan(t, f, client)
				opt := f.options()
				opt.fault = func(s, path string) error {
					if s == step && path == p.Files[len(p.Files)-1].Path {
						return errInjected
					}
					return nil
				}
				if _, err := Apply(t.Context(), opt, []InstallPlan{p}); !errors.Is(err, ErrRolledBack) {
					t.Fatalf("rollback: %v", err)
				}
				for _, fp := range p.Files {
					if _, err := os.Stat(fp.Path); !errors.Is(err, fs.ErrNotExist) {
						t.Errorf("created file remains: %s: %v", fp.Path, err)
					}
				}
				if _, err := os.Stat(f.manifestPath()); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("manifest written: %v", err)
				}
			})
		}
	}
}
