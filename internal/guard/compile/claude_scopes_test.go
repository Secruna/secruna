// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

// TestClaudeFixtureScopesAreBuiltin ties the scope globs behind the golden deny lists to the
// product: for a path below each glob, the built-in rules of this binary block the same access
// that the native entry denies, in every session mode. A glob the product does not protect
// would be a native deny without a rule. Three published globs are wider than the rule; wider
// names the protected file below each, so the difference is stated and cannot grow unnoticed.
func TestClaudeFixtureScopesAreBuiltin(t *testing.T) {
	const home, repo = "/Volumes/Work/Dev", "/Volumes/Work/Repo"
	wider := map[string]string{
		"~/.codex/rules/**":                          home + "/.codex/rules/secruna.rules",
		"**/.codex/rules/**":                         repo + "/.codex/rules/secruna.rules",
		"/Library/Application Support/ClaudeCode/**": "/Library/Application Support/ClaudeCode/managed-settings.d/50-secruna.json",
	}
	_, o := claudeFixture(t, "baseline")
	p, err := Effective(EffectiveInputs{
		Host: selfprotect.Host{
			OS: "darwin", Home: home, GuardHome: home + "/.secruna", Binary: []string{o.BinaryPath},
			Files: []string{home + "/.codex/rules/secruna.rules", repo + "/.codex/rules/secruna.rules"}, // as applied.json lists them
		},
		Docs:    []policy.Input{{Data: []byte("version: 1\nname: acme\nmode: enforce\n"), File: "acme", Layer: policy.LayerUser}},
		Today:   "2026-11-28",
		Options: policy.CompileOptions{Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := action.PathContext{OS: "darwin", Home: home, Cwd: repo}
	if _, err := p.Bind(ctx, []string{repo}); err != nil {
		t.Fatal(err)
	}
	blocked := func(op, path, session string) (string, bool) {
		n, info := action.NormalisePath(path, ctx)
		if info.Unresolved {
			t.Fatal("unresolved probe", path)
		}
		d := p.Compiled.Evaluate(policy.Subject{Action: &action.Action{
			Kind: "file_" + op, Client: claudeClient, Session: schema.Session{Mode: session}, CWD: repo, WorkspaceRoots: []string{repo},
			Paths: []schema.PathRef{{Path: n, Op: op}},
		}})
		return d.RuleID, d.Decision == "blocked" && d.Enforced
	}
	for scope, access := range map[string]struct {
		rule string
		ops  []string
	}{
		"secrets":     {"builtin/secrets-read", []string{"read", "write"}},
		"guard":       {"builtin/guard-files-write", []string{"write"}},
		"guard-state": {"builtin/guard-files-read-state", []string{"read"}},
	} {
		if len(o.BuiltinScopes[scope]) == 0 {
			t.Fatal("empty scope", scope)
		}
		for _, glob := range o.BuiltinScopes[scope] {
			probe := glob
			if rest, ok := strings.CutPrefix(probe, "**/"); ok {
				probe = repo + "/" + rest
			}
			probe = strings.ReplaceAll(strings.ReplaceAll(probe, "**", "x"), "*", "x")
			if file, ok := wider[glob]; ok {
				if rule, _ := blocked("write", probe, "interactive"); rule == access.rule {
					t.Errorf("%s is protected as a whole; remove it from wider", glob)
				}
				probe = file
				delete(wider, glob)
			}
			for _, op := range access.ops {
				for _, session := range []string{"interactive", "unattended"} {
					if rule, ok := blocked(op, probe, session); !ok || rule != access.rule {
						t.Errorf("%s glob %s: %s in %s decided by %q (blocked %v), want blocked by %s", scope, glob, op, session, rule, ok, access.rule)
					}
				}
			}
		}
	}
	if len(wider) != 0 {
		t.Error("globs no longer in the fixture:", wider)
	}
	// Control: the engine does not block every path.
	if rule, ok := blocked("read", repo+"/README.md", "interactive"); ok {
		t.Fatal("ordinary file blocked by", rule)
	}
}
