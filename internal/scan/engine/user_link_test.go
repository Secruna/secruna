// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/parse"
)

const agentDoc = "---\nname: helper\ndescription: helps\n---\nHelp.\n"

// writeAgent writes an agent document at p and makes its directory.
func writeAgent(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(agentDoc), 0o600); err != nil {
		t.Fatal(err)
	}
}

// linkTo makes p a symbolic link to target.
func linkTo(t *testing.T, target, p string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
}

// userEnvironment places the user unit in home, with $CLAUDE at claudeDir
// unless that is "", and every other root at its default.
func userEnvironment(t *testing.T, home, claudeDir string) {
	t.Helper()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, v := range []string{"CLAUDE_CONFIG_DIR", "CODEX_HOME", "COPILOT_HOME", "CURSOR_CONFIG_DIR", "XDG_CONFIG_HOME", "ZDOTDIR", "APPDATA"} {
		t.Setenv(v, "") // restores the value after the test
		if err := os.Unsetenv(v); err != nil {
			t.Fatal(err)
		}
	}
	if claudeDir != "" {
		t.Setenv("CLAUDE_CONFIG_DIR", claudeDir)
	}
}

// linkFacts returns "<base name> <symlink fact>" of every Markdown file node,
// and the base names recorded as symlink_followed, both sorted.
func linkFacts(t *testing.T, res engine.Result) (facts, followed []string) {
	t.Helper()
	for _, n := range res.Nodes {
		if n.Kind != parse.KindFile || !strings.HasSuffix(n.File, ".md") {
			continue
		}
		v, _ := n.Root().Get("symlink")
		s, ok := v.Str()
		if !ok {
			s = "unknown"
		}
		facts = append(facts, filepath.Base(n.File)+" "+s)
	}
	for _, d := range res.Diagnostics {
		if d.Code == string(parse.CodeSymlinkFollowed) {
			followed = append(followed, filepath.Base(d.Path))
		}
	}
	slices.Sort(facts)
	slices.Sort(followed)
	return facts, followed
}

// TestScanUserLinkFacts: a user file reached through a symbolic link is
// recorded as symlink_followed and its file node says whether the target
// stays below the home directory or the relocated root; a regular file next
// to it has neither, also when the home directory itself is a link.
func TestScanUserLinkFacts(t *testing.T) {
	for _, relocated := range []bool{false, true} {
		name := "home"
		if relocated {
			name = "relocated"
		}
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			outside := filepath.Join(base, "elsewhere")
			home := filepath.Join(base, "home")
			if err := os.Mkdir(filepath.Join(base, "real-home"), 0o750); err != nil {
				t.Fatal(err)
			}
			linkTo(t, filepath.Join(base, "real-home"), home)
			claude, variable := filepath.Join(home, ".claude"), ""
			if relocated {
				claude = filepath.Join(base, "claude-root")
				variable = claude
			}
			agents := filepath.Join(claude, "agents")
			writeAgent(t, filepath.Join(agents, "regular.md"))
			writeAgent(t, filepath.Join(claude, "notes", "source.md"))
			writeAgent(t, filepath.Join(home, "notes", "home.md"))
			writeAgent(t, filepath.Join(outside, "target.md"))
			// A sibling whose name only starts with that of the home directory.
			writeAgent(t, filepath.Join(base, "real-home-2", "sibling.md"))
			linkTo(t, filepath.Join(claude, "notes", "source.md"), filepath.Join(agents, "root-link.md"))
			linkTo(t, filepath.Join(home, "notes", "home.md"), filepath.Join(agents, "home-link.md"))
			linkTo(t, filepath.Join(outside, "target.md"), filepath.Join(agents, "outside-link.md"))
			linkTo(t, filepath.Join(base, "real-home-2", "sibling.md"), filepath.Join(agents, "sibling-link.md"))

			userEnvironment(t, home, variable)
			res, err := engine.Scan(t.Context(), engine.Options{Home: home, Scope: "user"})
			if err != nil {
				t.Fatal(err)
			}
			facts, followed := linkFacts(t, res)
			if diff := cmp.Diff([]string{
				"home-link.md inside", "outside-link.md outside", "regular.md none", "root-link.md inside", "sibling-link.md outside",
			}, facts); diff != "" {
				t.Errorf("symlink facts (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff([]string{"home-link.md", "outside-link.md", "root-link.md", "sibling-link.md"}, followed); diff != "" {
				t.Errorf("symlink_followed (-want +got):\n%s", diff)
			}
		})
	}
}

// TestScanUserLinkedDirectoryFacts: a file below a linked directory is
// reached through that link, whose target decides the fact.
func TestScanUserLinkedDirectoryFacts(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	writeAgent(t, filepath.Join(base, "dotfiles", "agents", "shared.md"))
	linkTo(t, filepath.Join(base, "dotfiles", "agents"), filepath.Join(home, ".claude", "agents"))

	userEnvironment(t, home, "")
	res, err := engine.Scan(t.Context(), engine.Options{Home: home, Scope: "user"})
	if err != nil {
		t.Fatal(err)
	}
	facts, followed := linkFacts(t, res)
	if diff := cmp.Diff([]string{"shared.md outside"}, facts); diff != "" {
		t.Errorf("symlink facts (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"shared.md"}, followed); diff != "" {
		t.Errorf("symlink_followed (-want +got):\n%s", diff)
	}
}

// TestScanRepositoryLinkFacts: a repository link that stays below the unit
// root is inside; one that leaves it is refused and never said to be inside.
func TestScanRepositoryLinkFacts(t *testing.T) {
	base := t.TempDir()
	repo := filepath.Join(base, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".git", "config"), []byte("[remote \"origin\"]\n\turl = https://github.com/acme/links.git\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	agents := filepath.Join(repo, ".claude", "agents")
	writeAgent(t, filepath.Join(agents, "regular.md"))
	writeAgent(t, filepath.Join(repo, "notes", "source.md"))
	writeAgent(t, filepath.Join(base, "target.md"))
	linkTo(t, filepath.Join("..", "..", "notes", "source.md"), filepath.Join(agents, "inside-link.md"))
	linkTo(t, filepath.Join("..", "..", "..", "target.md"), filepath.Join(agents, "outside-link.md"))

	res, err := engine.Scan(t.Context(), engine.Options{Paths: []string{repo}, Scope: "repo"})
	if err != nil {
		t.Fatal(err)
	}
	facts, followed := linkFacts(t, res)
	if diff := cmp.Diff([]string{"inside-link.md inside", "outside-link.md unknown", "regular.md none"}, facts); diff != "" {
		t.Errorf("symlink facts (-want +got):\n%s", diff)
	}
	if len(followed) != 0 {
		t.Errorf("a repository scan recorded followed links: %v", followed)
	}
}
