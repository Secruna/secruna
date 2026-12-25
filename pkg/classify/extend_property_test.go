// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// propertyCommands returns command lines of which the built-in table classifies
// most as publish or outbound; the rest keep the generator honest about
// lower classes.
func propertyCommands() []string {
	return []string{
		"git push", "git push origin main", "git push --force origin main", "git -C /work/repo push",
		"git send-email a.patch", "git lfs push origin main", "gh pr create", "gh pr comment 1", "gh issue create",
		"gh issue close 1", "npm publish", "docker push registry.example.com/app", "cargo publish", "twine upload dist",
		"helm upgrade app chart", "terraform apply", "kubectl apply -f app.yaml", "ssh host.example.com", "scp a host.example.com:b",
		"mail -s subject alice@example.com", "uv publish", "aws s3 cp a s3://bucket/a",
		"git status", "git stash", "make ship", "ls",
	}
}

type propertyGrant struct{ entry, layer string }

// TestPropertyPolicyEntriesNeverLowerPublishOrOutbound checks PR-10
// (guard-classification §6.8 rules 2 and 3, NFR-3.3): for random policy
// entries in random layers with random permissions, the class of a command
// that the built-in table classifies as publish or outbound is lower only
// when the applied entry's layer holds a permission for the built-in entry,
// and no tag of the built-in verdict is ever missing. The generator is
// seeded with a constant, so every run checks the same tables.
func TestPropertyPolicyEntriesNeverLowerPublishOrOutbound(t *testing.T) {
	t.Parallel()
	type command struct {
		program string
		args    []string
		builtin EntryMatch
	}
	var commands []command
	var ids []string
	guarded := 0
	for _, line := range propertyCommands() {
		effs, err := Unwrap(line)
		if err != nil || len(effs) != 1 {
			t.Fatalf("Unwrap(%q) = %d segments, error %v", line, len(effs), err)
		}
		c := command{effs[0].Program, effs[0].Args, builtinTable(t).MatchEntry(effs[0].Program, effs[0].Args)}
		if c.builtin.Class == ClassPublish || c.builtin.Class == ClassOutbound {
			guarded++
			ids = append(ids, c.builtin.Rule)
		}
		commands = append(commands, c)
	}
	if guarded < 20 {
		t.Fatalf("only %d of the commands are built-in publish or outbound; the property would check too little", guarded)
	}

	r := rand.New(rand.NewPCG(208, 10)) //nolint:gosec // G404: deterministic test generator, not a secret
	pick := func(list []string) string { return list[r.IntN(len(list))] }
	some := func(list []string, limit int) []string {
		var out []string
		for range r.IntN(limit + 1) {
			if s := pick(list); !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
		return out
	}
	layers := []string{"org", "system", "team", "repo", "user"}
	classes := []Class{ClassRead, ClassLocal, ClassUnknown, ClassPublish, ClassOutbound}
	programs := []string{"*", "g*", "git", "gh", "npm", "docker", "cargo", "twine", "helm", "terraform", "kubectl", "ssh", "scp", "mail", "uv", "aws", "make", "ls"}
	subs := []string{"*", "push", "pu*", "pr", "pr create", "pr comment", "issue", "issue *", "lfs push", "send-email", "publish", "upload", "apply", "s3 cp", "status", "ship"}
	args := []string{"*", "origin", "main", "--force", "-*", "dist", "1", "a*"}
	tags := []string{"destructive", "install", "credential_access", "network", "privilege", "indirection", "self_modify", "history_rewrite"}

	var rejected, lowered, raised, kept int
	for i := range 400 {
		tab := builtinTable(t).Clone()
		grants := map[propertyGrant]bool{}
		for _, layer := range layers {
			if r.IntN(3) == 0 {
				continue
			}
			entries := make([]PolicyEntry, 1+r.IntN(4))
			for j := range entries {
				entries[j] = PolicyEntry{Program: some(programs, 2), Subcommand: some(subs, 2), ArgsMatch: some(args, 1), Class: classes[r.IntN(len(classes))], Tags: some(tags, 2)}
				if len(entries[j].Program) == 0 {
					entries[j].Program = []string{pick(programs)}
				}
			}
			if err := tab.Extend(entries, layer); err != nil {
				t.Fatalf("table %d: Extend(%s): %v", i, layer, err)
			}
		}
		for range r.IntN(4) {
			from := r.IntN(len(layers) - 1)
			by := layers[from+1+r.IntN(len(layers)-from-1)]
			id := pick(ids)
			if err := tab.AllowDowngrade(layers[from], id, by); err != nil {
				t.Fatalf("table %d: AllowDowngrade(%s, %s, %s): %v", i, layers[from], id, by, err)
			}
			grants[propertyGrant{id, by}] = true
		}
		for _, c := range commands {
			got := tab.MatchPolicy(c.program, c.args)
			for _, tag := range c.builtin.Tags {
				if !slices.Contains(got.Tags, tag) {
					t.Fatalf("table %d: %s %v lost the built-in tag %s (rule %s)", i, c.program, c.args, tag, got.Rule)
				}
			}
			if c.builtin.Class != ClassPublish && c.builtin.Class != ClassOutbound {
				continue
			}
			switch {
			case classRank(got.Class) < classRank(c.builtin.Class):
				layer, _, ok := strings.Cut(strings.TrimPrefix(got.Rule, "policy:"), "/")
				if !ok || !strings.HasPrefix(got.Rule, "policy:") || !grants[propertyGrant{c.builtin.Rule, layer}] {
					t.Fatalf("table %d: %s %v is %s by rule %s; the built-in entry %s gives %s and no permission covers it",
						i, c.program, c.args, got.Class, got.Rule, c.builtin.Rule, c.builtin.Class)
				}
				lowered++
			case strings.HasPrefix(got.Rule, "rejected_classify:policy:"):
				if got.Class != c.builtin.Class {
					t.Fatalf("table %d: %s %v rejected an entry and is %s, want the built-in %s", i, c.program, c.args, got.Class, c.builtin.Class)
				}
				rejected++
			case strings.HasPrefix(got.Rule, "policy:"):
				raised++
			default:
				kept++
			}
		}
	}
	// Every branch of the rule was exercised.
	if rejected < 100 || lowered < 10 || raised < 100 || kept < 100 {
		t.Fatalf("the generator is one-sided: %d rejected, %d lowered with permission, %d raised or equal, %d built-in", rejected, lowered, raised, kept)
	}
}

// TestPropertyPolicyRaisedBuiltinsNeverDecrease checks §6.8 against the
// public classifier, including detector and HTTP raises, with no grants.
func TestPropertyPolicyRaisedBuiltinsNeverDecrease(t *testing.T) {
	t.Parallel()
	commands := []string{
		"curl -X POST https://example.com/upload",
		"curl -X POST https://api.github.com/repos/acme/app/issues/1/comments",
		"gh api -X POST repos/acme/app/issues/1/comments",
		"az devops invoke --http-method POST --resource threads",
		"git push --force",
	}
	r := rand.New(rand.NewPCG(208, 68)) //nolint:gosec // G404: deterministic property generator, not a secret
	classes := []Class{ClassRead, ClassLocal, ClassUnknown, ClassPublish, ClassOutbound}
	for range 100 {
		tab := extendable(t)
		for _, layer := range []string{"user", "repo", "team", "system", "org"} {
			extend(t, tab, layer, PolicyEntry{Program: []string{"*"}, Class: classes[r.IntN(len(classes))]})
		}
		for _, command := range commands {
			plain, got := Classify(command, Scope{}, nil), Classify(command, Scope{}, tab)
			if len(got.Segments) != 1 || len(plain.Segments) != 1 || classRank(plain.Class) < classRank(ClassPublish) {
				t.Fatalf("unexpected fixture result: %q: %+v, %+v", command, plain, got)
			}
			if classRank(got.Class) < classRank(plain.Class) {
				t.Fatalf("%q: policy result %s below built-in %s", command, got.Class, plain.Class)
			}
			for _, tag := range plain.Tags {
				if !slices.Contains(got.Tags, tag) {
					t.Fatalf("%q lost tag %s", command, tag)
				}
			}
		}
	}
}

// TestPropertyPathPatterns checks the program patterns of policy entries on
// programs written as a path: a pattern with "/" is compared with the word as
// written, any other with the base name, the first matching entry decides, and
// neither form lowers a built-in publish or outbound class (§6.8 rule 2).
func TestPropertyPathPatterns(t *testing.T) {
	t.Parallel()
	dirs := []string{"", "./", "./bin/", "bin/", "../bin/", "/usr/bin/", "/work/repo/ops/"}
	commands := [][]string{{"git", "push"}, {"git", "status"}, {"npm", "publish"}, {"make", "ship"}, {"deploy", "prod"}, {"ls"}}
	patterns := []string{"git", "g*", "npm", "make", "deploy", "de*", "*", "bin", "usr*"}
	for _, dir := range dirs[1:] {
		patterns = append(patterns, dir+"*", dir+"git", dir+"g*", dir+"npm", dir+"make", dir+"deploy")
	}
	classes := []Class{ClassRead, ClassLocal, ClassUnknown, ClassPublish, ClassOutbound}
	r := rand.New(rand.NewPCG(208, 32)) //nolint:gosec // G404: deterministic test generator, not a secret

	var byPath, byBase, missed, rejected, kept int
	for i := range 400 {
		entries := make([]PolicyEntry, 1+r.IntN(4))
		for j := range entries {
			entries[j] = PolicyEntry{Program: []string{patterns[r.IntN(len(patterns))]}, Class: classes[r.IntN(len(classes))]}
		}
		tab := extendable(t)
		extend(t, tab, "repo", entries...)

		for _, words := range commands {
			for _, dir := range dirs {
				word := dir + words[0]
				want := builtinTable(t).MatchEntry(words[0], words[1:])
				first := slices.IndexFunc(entries, func(e PolicyEntry) bool {
					target := words[0]
					if strings.Contains(e.Program[0], "/") {
						target = word
					}
					prefix, star := strings.CutSuffix(e.Program[0], "*")
					return target == e.Program[0] || star && strings.HasPrefix(target, prefix)
				})
				for _, e := range entries[:max(first, 0)] {
					if strings.Contains(e.Program[0], "/") && strings.HasSuffix(e.Program[0], "/"+words[0]) {
						missed++ // the same base name under another path
					}
				}
				switch {
				case first < 0:
					kept++
				case classRank(want.Class) >= classRank(ClassPublish) && classRank(entries[first].Class) < classRank(want.Class):
					want.Rule = "rejected_classify:policy:repo/" + strconv.Itoa(first+1)
					rejected++
				default:
					want.Class, want.Rule = entries[first].Class, "policy:repo/"+strconv.Itoa(first+1)
					if strings.Contains(entries[first].Program[0], "/") {
						byPath++
					} else {
						byBase++
					}
				}
				if got := tab.MatchPolicy(word, words[1:]); got.Class != want.Class || got.Rule != want.Rule {
					t.Fatalf("table %d %+v: %s %v = %s, rule %s; want %s, rule %s", i, entries, word, words[1:], got.Class, got.Rule, want.Class, want.Rule)
				}
			}
		}
	}
	// Every branch of the rule was exercised.
	if byPath < 100 || byBase < 100 || missed < 100 || rejected < 100 || kept < 100 {
		t.Fatalf("the generator is one-sided: %d by path, %d by base name, %d under another path, %d rejected, %d built-in", byPath, byBase, missed, rejected, kept)
	}
}
