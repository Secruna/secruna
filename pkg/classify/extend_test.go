// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// extendable returns a copy of the built-in table that a test may extend.
func extendable(tb testing.TB) *Table {
	tb.Helper()
	return builtinTable(tb).Clone()
}

// TestDowngradeGrantLimits bounds stored permissions and rejects a whole
// call before granting anything when it exceeds the remaining capacity.
func TestDowngradeGrantLimits(t *testing.T) {
	t.Parallel()
	const limit = 256
	tab := extendable(t)
	extend(t, tab, "user", gitPushLocal())
	for i := range limit - 1 {
		if err := tab.AllowDowngrade("org", fmt.Sprintf("tool.entry-%d", i), "user"); err != nil {
			t.Fatal(err)
		}
	}
	before := len(tab.Programs)
	if err := tab.AllowDowngrade("org", "git.push", "user", "repo"); err == nil {
		t.Error("over-capacity call accepted")
	}
	if len(tab.Programs) != before || tab.DowngradeAllowed("git.push", "user") {
		t.Error("over-capacity call partially recorded permissions")
	}
	if got := tab.MatchPolicy("git", []string{"push"}); got.Class != ClassPublish {
		t.Errorf("rejected grant lowered git push: %+v", got)
	}
	clone := tab.Clone()
	if err := clone.AllowDowngrade("org", "git.push", "user"); err != nil {
		t.Fatal(err)
	}
	if tab.DowngradeAllowed("git.push", "user") || !clone.DowngradeAllowed("git.push", "user") {
		t.Error("grant changed another clone")
	}
	if err := clone.AllowDowngrade("org", "git.push-force", "user"); err == nil || clone.DowngradeAllowed("git.push-force", "user") {
		t.Error("full table accepted another permission")
	}
	if err := clone.AllowDowngrade("system", "git.push", "user", "user"); err != nil {
		t.Fatalf("duplicate at capacity: %v", err)
	}
}

func TestDowngradeGrantDeduplicationAndInputLimits(t *testing.T) {
	t.Parallel()
	tab := extendable(t)
	before := len(tab.Programs)
	for range 300 {
		if err := tab.AllowDowngrade("org", "git.push", "user", "user"); err != nil {
			t.Fatal(err)
		}
	}
	if got := len(tab.Programs) - before; got != 1 {
		t.Errorf("duplicates stored %d rows; want 1", got)
	}
	for _, tc := range []struct {
		name, from, entry string
		by                []string
	}{
		{"too many layers", "org", "git.push-force", slices.Repeat([]string{"user"}, 257)},
		{"long entry", "org", strings.Repeat("x", 513), []string{"user"}},
		{"invalid layer after valid", "org", "git.push-force", []string{"user", "invalid"}},
		{"not higher", "user", "git.push-force", []string{"user"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tab := tab.Clone()
			n := len(tab.Programs)
			if err := tab.AllowDowngrade(tc.from, tc.entry, tc.by...); err == nil {
				t.Fatal("invalid grant accepted")
			}
			if len(tab.Programs) != n || tab.DowngradeAllowed(tc.entry, "user") {
				t.Error("invalid grant mutated permissions")
			}
		})
	}
}

// TestPolicyProgramRows checks file-order prefix resolution, aliases and
// literal .exe names, including a trailing alias or prefix in a loaded table.
func TestPolicyProgramRows(t *testing.T) {
	t.Parallel()
	for _, reverse := range []bool{false, true} {
		t.Run(fmt.Sprintf("reverse=%t", reverse), func(t *testing.T) {
			rows := []string{
				"  - {program: \"tool*\", global_options: {value: [--profile]}, default: publish}\n",
				"  - {program: \"tool-long*\", global_options: {value: [--target]}, default: outbound}\n",
				"  - {program: tool.exe, alias_of: \"tool*\"}\n",
			}
			if reverse {
				slices.Reverse(rows)
			}
			tab, err := LoadTable([]byte(tableHead + "programs:\n" + strings.Join(rows, "")))
			if err != nil {
				t.Fatal(err)
			}
			entry := PolicyEntry{Program: []string{"tool*"}, Subcommand: []string{"send"}, Class: ClassRead}
			want := []Overlap{
				{Program: "tool*", Subcommand: "send", Entry: "default:tool*", Class: ClassPublish, Lowers: true},
				{Program: "tool-long*", Subcommand: "send", Entry: "default:tool-long*", Class: ClassOutbound, Lowers: true},
				{Program: "tool.exe", Subcommand: "send", Entry: "default:tool*", Class: ClassPublish, Lowers: true},
			}
			if reverse {
				slices.Reverse(want)
			}
			for _, layer := range []string{"user", "org"} {
				extend(t, tab, layer, entry)
				got, err := tab.Overlaps(entry)
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("Overlaps = %+v, %v; want %+v", got, err, want)
				}
			}
			option := "--profile"
			if reverse {
				option = "--target"
			}
			for _, tc := range []struct{ program, option string }{
				{"tool-long-version", option}, {"tool.exe", "--profile"},
			} {
				args := []string{tc.option, "send", "send"}
				plain, got := tab.MatchEntry(tc.program, args), tab.MatchPolicy(tc.program, args)
				if got.Class != plain.Class || got.Rule != "rejected_classify:policy:org/1" {
					t.Errorf("%s: policy %+v, built-in %+v", tc.program, got, plain)
				}
			}
		})
	}
}

func TestPolicyTruncatedGlobalOptions(t *testing.T) {
	t.Parallel()
	tab := extendable(t)
	extend(t, tab, "user", gitPushLocal())
	for _, args := range [][]string{{"-C"}, {"-c"}, {"--git-dir"}, {"-C", "acme", "--git-dir"}} {
		if got, want := tab.MatchPolicy("git", args), tab.MatchEntry("git", args); !reflect.DeepEqual(got, want) {
			t.Errorf("args %v: policy %+v, built-in %+v", args, got, want)
		}
	}
}

func TestPolicyTagStorageIsIndependent(t *testing.T) {
	t.Parallel()
	tab, err := LoadTable([]byte(tableHead + `programs:
  - program: tool
    entries:
      - {id: tool.send, sub: [send], class: publish, tags: [network]}
`))
	if err != nil {
		t.Fatal(err)
	}
	// Spare capacity exposes an append into shared storage to the race detector.
	tags := make([]string, 1, 8)
	tags[0] = "network"
	tab.Programs[0].Entries[0].Tags = tags
	for _, tag := range []string{"destructive", "install", "privilege"} {
		t.Run(tag, func(t *testing.T) {
			t.Parallel()
			clone := tab.Clone()
			extend(t, clone, "user", PolicyEntry{Program: []string{"tool"}, Class: ClassPublish, Tags: []string{tag}})
			for range 100 {
				got := clone.MatchPolicy("tool", []string{"send"})
				if !slices.Equal(got.Tags, []string{"network", tag}) {
					t.Fatalf("tags = %v", got.Tags)
				}
				got.Tags[0] = "indirection"
				if plain := tab.MatchEntry("tool", []string{"send"}); !slices.Equal(plain.Tags, []string{"network"}) {
					t.Fatalf("mutated built-in tags: %v", plain.Tags)
				}
			}
		})
	}
}

// TestPolicyRowsNeedTheirPrefix: a trailing row that is not registered by
// name but was not appended by Extend or AllowDowngrade stays a table row:
// Overlaps still sees it and the policy rows are only the appended ones.
func TestPolicyRowsNeedTheirPrefix(t *testing.T) {
	t.Parallel()
	tab, err := LoadTable([]byte(tableHead + "programs:\n  - {program: tool, default: publish}\n"))
	if err != nil {
		t.Fatal(err)
	}
	stray := &progRow{Program: "relay", Default: ClassOutbound}
	stray.base = stray
	tab.Programs = append(tab.Programs, stray)
	if rows := tab.policyRows(); len(rows) != 0 {
		t.Fatalf("policyRows = %d rows before Extend; want 0", len(rows))
	}
	extend(t, tab, "user", PolicyEntry{Program: []string{"*"}, Class: ClassRead})
	if err := tab.AllowDowngrade("org", "default:tool", "user"); err != nil {
		t.Fatal(err)
	}
	if rows := tab.policyRows(); len(rows) != 2 {
		t.Fatalf("policyRows = %d rows; want 2", len(rows))
	}
	got, err := tab.Overlaps(PolicyEntry{Program: []string{"*"}, Class: ClassRead})
	if err != nil || len(got) != 2 || got[1].Entry != "default:relay" {
		t.Errorf("Overlaps = %+v, %v; want default:tool and default:relay", got, err)
	}
}

// extend adds entries for layer and fails the test on an error.
func extend(tb testing.TB, tab *Table, layer string, entries ...PolicyEntry) {
	tb.Helper()
	if err := tab.Extend(entries, layer); err != nil {
		tb.Fatalf("Extend(%s): %v", layer, err)
	}
}

// policyFirst returns the policy-aware verdict for the first segment of
// command.
func policyFirst(tb testing.TB, tab *Table, command string) EntryMatch {
	tb.Helper()
	effs, err := Unwrap(command)
	if err != nil || len(effs) == 0 {
		tb.Fatalf("Unwrap(%q) = %d segments, error %v", command, len(effs), err)
	}
	return tab.MatchPolicy(effs[0].Program, effs[0].Args)
}

type policyVerdict struct {
	command string
	class   Class
	rule    string
	tags    []string
}

func checkVerdicts(t *testing.T, tab *Table, want []policyVerdict) {
	t.Helper()
	for _, w := range want {
		got := policyFirst(t, tab, w.command)
		if got.Class != w.class || got.Rule != w.rule || !slices.Equal(got.Tags, w.tags) {
			t.Errorf("%q = class %s, rule %s, tags %v; want class %s, rule %s, tags %v",
				w.command, got.Class, got.Rule, got.Tags, w.class, w.rule, w.tags)
		}
	}
}

func gitPushLocal() PolicyEntry {
	return PolicyEntry{Program: []string{"git"}, Subcommand: []string{"push"}, Class: ClassLocal}
}

func makeShip() PolicyEntry {
	return PolicyEntry{Program: []string{"make"}, Subcommand: []string{"ship"}, Class: ClassPublish}
}

// TestExtendCannotLowerBuiltinPublishOrOutbound covers
// guard-classification §6.8 rule 2, PR-10 and Example 9 row 8.
func TestExtendCannotLowerBuiltinPublishOrOutbound(t *testing.T) {
	t.Parallel()
	tab := extendable(t)
	extend(t, tab, "user", gitPushLocal(),
		PolicyEntry{Program: []string{"git"}, Subcommand: []string{"send-email"}, Class: ClassPublish},
		PolicyEntry{Program: []string{"npm"}, Class: ClassUnknown},
		PolicyEntry{Program: []string{"*"}, Class: ClassRead})
	checkVerdicts(t, tab, []policyVerdict{
		{"git push", ClassPublish, "rejected_classify:policy:user/1", []string{"network"}},
		{"git push origin main", ClassPublish, "rejected_classify:policy:user/1", []string{"network"}},
		{"git -C /work/repo push", ClassPublish, "rejected_classify:policy:user/1", []string{"network"}},
		{"git push --force", ClassPublish, "rejected_classify:policy:user/1", []string{"network", "history_rewrite", "destructive"}},
		// publish is lower than outbound, unknown is lower than publish
		{"git send-email a.patch", ClassOutbound, "rejected_classify:policy:user/2", []string{"network"}},
		{"npm publish", ClassPublish, "rejected_classify:policy:user/3", []string{"network"}},
		{"ssh host.example.com", ClassPublish, "rejected_classify:policy:user/4", []string{"network"}},
		// a class below publish may be lowered (§6.8 rule 1)
		{"git stash", ClassRead, "policy:user/4", []string{"destructive", "history_rewrite"}},
	})
	// A caller that does not know the rule keeps the built-in verdict.
	if got := first(t, tab, "git push"); got.Class != ClassPublish || got.Rule != "git.push" {
		t.Errorf("MatchEntry on an extended table = class %s, rule %s; want publish, git.push", got.Class, got.Rule)
	}
}

// TestAllowDowngradePermitsTheNamedEntry: a downgrade permission lowers only
// the built-in entry it names, and only for the layers it names.
func TestAllowDowngradePermitsTheNamedEntry(t *testing.T) {
	t.Parallel()
	tab := extendable(t)
	extend(t, tab, "user", gitPushLocal())
	extend(t, tab, "repo", PolicyEntry{Program: []string{"git"}, Subcommand: []string{"lfs push"}, Class: ClassLocal})
	if err := tab.AllowDowngrade("org", "git.push", "user"); err != nil {
		t.Fatalf("AllowDowngrade: %v", err)
	}
	if err := tab.AllowDowngrade("org", "git.lfs-push", "user", "team"); err != nil {
		t.Fatalf("AllowDowngrade: %v", err)
	}
	checkVerdicts(t, tab, []policyVerdict{
		{"git push", ClassLocal, "policy:user/1", []string{"network"}},
		{"git push origin main", ClassLocal, "policy:user/1", []string{"network"}},
		// another built-in entry, which the permission does not name
		{"git push --force", ClassPublish, "rejected_classify:policy:user/1", []string{"network", "history_rewrite", "destructive"}},
		// a permission for user and team is none for repo
		{"git lfs push origin main", ClassPublish, "rejected_classify:policy:repo/1", []string{"network"}},
	})
	if !tab.DowngradeAllowed("git.push", "user") || tab.DowngradeAllowed("git.push", "repo") || tab.DowngradeAllowed("git.push-force", "user") {
		t.Error("DowngradeAllowed differs from the permissions given")
	}
	for _, bad := range [][3]string{
		{"user", "git.push", "user"},
		{"repo", "git.push", "team"},
		{"team", "git.push", "org"},
		{"org", "", "user"},
		{"nobody", "git.push", "user"},
		{"org", "git.push", "nobody"},
		{"builtin", "git.push", "builtin"},
	} {
		c := extendable(t)
		extend(t, c, "user", gitPushLocal())
		if err := c.AllowDowngrade(bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("AllowDowngrade(%q, %q, %q) = nil, want an error", bad[0], bad[1], bad[2])
		}
		if got := policyFirst(t, c, "git push"); got.Class != ClassPublish {
			t.Errorf("after a refused AllowDowngrade(%q, %q, %q): git push is %s", bad[0], bad[1], bad[2], got.Class)
		}
	}
	if err := extendable(t).AllowDowngrade("org", "git.push"); err == nil {
		t.Error("AllowDowngrade without a layer = nil, want an error")
	}
}

// TestExtendRaisesAClass: a policy entry can raise a built-in class.
func TestExtendRaisesAClass(t *testing.T) {
	t.Parallel()
	tab := extendable(t)
	extend(t, tab, "repo", makeShip(),
		PolicyEntry{Program: []string{"deployctl", "shipit"}, Subcommand: []string{"release", "roll*"}, Class: ClassOutbound, Tags: []string{"network"}},
		PolicyEntry{Program: []string{"make"}, ArgsMatch: []string{"prod*", "ENV=live"}, Class: ClassPublish})
	checkVerdicts(t, tab, []policyVerdict{
		{"make ship", ClassPublish, "policy:repo/1", nil},
		{"make -j 4 ship", ClassPublish, "policy:repo/1", nil},
		{"make build", ClassLocal, "make.any", nil},
		{"gmake ship", ClassPublish, "policy:repo/1", nil},
		{"deployctl release", ClassOutbound, "policy:repo/2", []string{"network"}},
		{"shipit rollout now", ClassOutbound, "policy:repo/2", []string{"network"}},
		{"deployctl status", ClassUnknown, "", nil},
		{"make deploy prod-eu", ClassPublish, "policy:repo/3", nil},
		{"make deploy ENV=live", ClassPublish, "policy:repo/3", nil},
		{"make deploy staging", ClassLocal, "make.any", nil},
	})
	if got := policyFirst(t, tab, "make ship"); got.Subcommand != "ship" {
		t.Errorf("subcommand of make ship = %q, want ship", got.Subcommand)
	}
}

// TestExtendPathProgram: a program pattern containing "/" is compared with
// the program word as written, one without "/" with the base name, and the
// no-downgrade rule holds for both (project decision; policy-language A.3.2;
// Example 9).
func TestExtendPathProgram(t *testing.T) {
	t.Parallel()
	tab := extendable(t)
	extend(t, tab, "repo",
		PolicyEntry{Program: []string{"./ops/deploy"}, Class: ClassPublish},
		PolicyEntry{Program: []string{"./ops/migrate"}, Class: ClassPublish},
		PolicyEntry{Program: []string{"make"}, Subcommand: []string{"release*"}, Class: ClassPublish},
		PolicyEntry{Program: []string{"./bin/g*"}, Subcommand: []string{"push"}, Class: ClassLocal},
		PolicyEntry{Program: []string{"o*"}, Class: ClassOutbound})
	cases := []policyVerdict{
		{"./ops/deploy --env staging", ClassPublish, "policy:repo/1", nil},
		{"sudo ./ops/deploy", ClassPublish, "policy:repo/1", nil},
		{"./ops/migrate --env prod", ClassPublish, "policy:repo/2", nil},
		{"/work/repo/ops/deploy", ClassUnknown, "", nil}, // another word as written
		{"deploy --env staging", ClassUnknown, "", nil},
		{"make release-patch", ClassPublish, "policy:repo/3", nil},
		{"/usr/bin/make release-patch", ClassPublish, "policy:repo/3", nil}, // no "/": the base name
		{"./bin/git push", ClassPublish, "rejected_classify:policy:repo/4", []string{"network"}},
		{"git push", ClassPublish, "git.push", []string{"network"}},
		{"ops/tool", ClassUnknown, "", nil}, // "o*" has no "/": base name tool
	}
	for _, w := range cases {
		effs, err := Unwrap(w.command)
		if err != nil || len(effs) != 1 {
			t.Fatalf("Unwrap(%q) = %d segments, error %v", w.command, len(effs), err)
		}
		got := tab.MatchPolicy(effs[0].Word, effs[0].Args)
		if got.Class != w.class || got.Rule != w.rule || !slices.Equal(got.Tags, w.tags) {
			t.Errorf("%q = class %s, rule %s, tags %v; want class %s, rule %s, tags %v",
				w.command, got.Class, got.Rule, got.Tags, w.class, w.rule, w.tags)
		}
	}
	// Classify applies the entries of an extended table; the built-in table knows none.
	for _, c := range []struct {
		command       string
		ext, builtin  Class
		rule, without string
	}{
		{"./ops/deploy --env staging", ClassPublish, ClassUnknown, "policy:repo/1", ""},
		{"make release-patch", ClassPublish, ClassLocal, "policy:repo/3", "make.any"},
		{"./bin/git push", ClassPublish, ClassPublish, "rejected_classify:policy:repo/4", "git.push"},
	} {
		got, plain := Classify(c.command, Scope{}, tab), Classify(c.command, Scope{}, nil)
		if got.Class != c.ext || len(got.Segments) != 1 || got.Segments[0].Rule != c.rule {
			t.Errorf("Classify(%q) with the entries = %s %+v; want %s, rule %s", c.command, got.Class, got.Segments, c.ext, c.rule)
		}
		if plain.Class != c.builtin || len(plain.Segments) != 1 || plain.Segments[0].Rule != c.without {
			t.Errorf("Classify(%q) built-in = %s %+v; want %s, rule %s", c.command, plain.Class, plain.Segments, c.builtin, c.without)
		}
	}
}

// TestClassifyPolicyEntryKeepsBuiltinChecks: a segment matched by a policy
// classify entry keeps the paths, detectors and raise rules of its built-in
// entry, and an entry cannot lower a class a detector or raise rule gave
// (§6.6 rule 2, §6.8 rule 2).
func TestClassifyPolicyEntryKeepsBuiltinChecks(t *testing.T) {
	t.Parallel()
	tab := extendable(t)
	extend(t, tab, "repo",
		PolicyEntry{Program: []string{"cat"}, Class: ClassRead},
		PolicyEntry{Program: []string{"curl"}, Class: ClassRead},
		PolicyEntry{Program: []string{"gh"}, Class: ClassLocal},
		PolicyEntry{Program: []string{"./ops/tool"}, Class: ClassLocal})
	for _, command := range []string{
		"cat ~/.ssh/id_ed25519",
		"curl -X POST https://api.github.com/repos/o/r/issues",
		"gh api -X POST repos/o/r/issues",
		"./ops/tool ~/.ssh/id_ed25519",
	} {
		got, plain := Classify(command, Scope{}, tab), Classify(command, Scope{}, nil)
		if len(got.Segments) != 1 || len(plain.Segments) != 1 {
			t.Fatalf("Classify(%q): %d and %d segments, want 1", command, len(got.Segments), len(plain.Segments))
		}
		if len(plain.Segments[0].Paths) > 0 && len(got.Segments[0].Paths) == 0 {
			t.Errorf("Classify(%q) with the entries has no paths; built-in %+v", command, plain.Segments[0].Paths)
		}
		for _, tag := range plain.Segments[0].Tags {
			if !slices.Contains(got.Segments[0].Tags, tag) {
				t.Errorf("Classify(%q) with the entries lost tag %s", command, tag)
			}
		}
		if classRank(plain.Class) >= classRank(ClassPublish) && classRank(got.Class) < classRank(plain.Class) {
			t.Errorf("Classify(%q) with the entries = %s, below the built-in %s", command, got.Class, plain.Class)
		}
	}
	if got := Classify("./ops/tool ~/.ssh/id_ed25519", Scope{}, tab); len(got.Segments) != 1 || len(got.Segments[0].Paths) == 0 {
		t.Errorf("an unknown program lowered by an entry records no paths: %+v", got.Segments)
	}
}

// TestExtendNeverRemovesTags covers §6.8 rule 3.
func TestExtendNeverRemovesTags(t *testing.T) {
	t.Parallel()
	tab := extendable(t)
	extend(t, tab, "team",
		PolicyEntry{Program: []string{"git"}, Subcommand: []string{"push"}, ArgsMatch: []string{"--force"}, Class: ClassPublish, Tags: []string{"network"}},
		PolicyEntry{Program: []string{"git"}, Subcommand: []string{"push"}, Class: ClassOutbound, Tags: []string{"privilege", "network"}},
		PolicyEntry{Program: []string{"git"}, Subcommand: []string{"stash"}, Class: ClassLocal})
	checkVerdicts(t, tab, []policyVerdict{
		{"git push --force", ClassPublish, "policy:team/1", []string{"network", "history_rewrite", "destructive"}},
		{"git push", ClassOutbound, "policy:team/2", []string{"network", "privilege"}},
		{"git stash", ClassLocal, "policy:team/3", []string{"destructive", "history_rewrite"}},
	})
}

// TestExtendOrder: higher layers are tried first whatever the order of the
// calls, and entry order decides within a layer (§6.8 rule 4).
func TestExtendOrder(t *testing.T) {
	t.Parallel()
	tab := extendable(t)
	extend(t, tab, "user", PolicyEntry{Program: []string{"make"}, Subcommand: []string{"ship"}, Class: ClassRead})
	extend(t, tab, "org", makeShip(), PolicyEntry{Program: []string{"make"}, Class: ClassOutbound})
	extend(t, tab, "repo", PolicyEntry{Program: []string{"make"}, Class: ClassRead})
	extend(t, tab, "system", PolicyEntry{Program: []string{"make"}, Subcommand: []string{"lint"}, Class: ClassRead})
	checkVerdicts(t, tab, []policyVerdict{
		{"make ship", ClassPublish, "policy:org/1", nil},
		{"make all", ClassOutbound, "policy:org/2", nil},
		{"make lint", ClassOutbound, "policy:org/2", nil},
	})
}

// TestExtendRefusesWhatItCannotCompile: an error adds nothing to the table.
func TestExtendRefusesWhatItCannotCompile(t *testing.T) {
	t.Parallel()
	long := make([]byte, maxPolicyPattern+1)
	for i := range long {
		long[i] = 'a'
	}
	entry := func(change func(*PolicyEntry)) []PolicyEntry {
		e := PolicyEntry{Program: []string{"make"}, Subcommand: []string{"ship"}, Class: ClassPublish}
		change(&e)
		return []PolicyEntry{makeShip(), e}
	}
	cases := []struct {
		name    string
		layer   string
		entries []PolicyEntry
	}{
		{"unknown layer", "nobody", []PolicyEntry{makeShip()}},
		{"builtin layer", "builtin", []PolicyEntry{makeShip()}},
		{"empty layer", "", []PolicyEntry{makeShip()}},
		{"no program", "user", entry(func(e *PolicyEntry) { e.Program = nil })},
		{"empty program", "user", entry(func(e *PolicyEntry) { e.Program = []string{""} })},
		{"program path without a name", "user", entry(func(e *PolicyEntry) { e.Program = []string{"./ops/"} })},
		{"program path with an inner star", "user", entry(func(e *PolicyEntry) { e.Program = []string{"./o*/make"} })},
		{"program with two words", "user", entry(func(e *PolicyEntry) { e.Program = []string{"make ship"} })},
		{"program alternatives", "user", entry(func(e *PolicyEntry) { e.Program = []string{"make|git"} })},
		{"question mark", "user", entry(func(e *PolicyEntry) { e.Program = []string{"m?ke"} })},
		{"character class", "user", entry(func(e *PolicyEntry) { e.Subcommand = []string{"[sp]hip"} })},
		{"inner star", "user", entry(func(e *PolicyEntry) { e.Subcommand = []string{"s*p"} })},
		{"empty subcommand", "user", entry(func(e *PolicyEntry) { e.Subcommand = []string{""} })},
		{"double blank", "user", entry(func(e *PolicyEntry) { e.Subcommand = []string{"pr  create"} })},
		{"long pattern", "user", entry(func(e *PolicyEntry) { e.Subcommand = []string{string(long)} })},
		{"args of two words", "user", entry(func(e *PolicyEntry) { e.ArgsMatch = []string{"--env staging"} })},
		{"empty args pattern", "user", entry(func(e *PolicyEntry) { e.ArgsMatch = []string{""} })},
		{"args character class", "user", entry(func(e *PolicyEntry) { e.ArgsMatch = []string{"[a-z]"} })},
		{"no class", "user", entry(func(e *PolicyEntry) { e.Class = "" })},
		{"unknown class", "user", entry(func(e *PolicyEntry) { e.Class = "safe" })},
		{"unknown tag", "user", entry(func(e *PolicyEntry) { e.Tags = []string{"network", "harmless"} })},
		{"too many entries", "user", slices.Repeat([]PolicyEntry{makeShip()}, 257)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			tab := extendable(t)
			if err := tab.Extend(c.entries, c.layer); err == nil {
				t.Fatal("Extend = nil, want an error")
			}
			if got := policyFirst(t, tab, "make ship"); got.Class != ClassLocal || got.Rule != "make.any" {
				t.Errorf("after the error make ship = class %s, rule %s; want the built-in verdict", got.Class, got.Rule)
			}
		})
	}
	t.Run("repeated layer", func(t *testing.T) {
		t.Parallel()
		tab := extendable(t)
		extend(t, tab, "user", makeShip())
		if err := tab.Extend([]PolicyEntry{makeShip()}, "user"); err == nil {
			t.Fatal("the second Extend for a layer = nil, want an error")
		}
	})
	t.Run("shared built-in table", func(t *testing.T) {
		t.Parallel()
		if err := builtinTable(t).Extend([]PolicyEntry{makeShip()}, "user"); err == nil {
			t.Fatal("Extend on the table of Builtin = nil, want an error")
		}
		if err := builtinTable(t).AllowDowngrade("org", "git.push", "user"); err == nil {
			t.Fatal("AllowDowngrade on the table of Builtin = nil, want an error")
		}
	})
}

// TestExtendLimits: every limit accepts input of exactly its size and refuses
// one more. All patterns and entries are valid, so only the limit can refuse.
func TestExtendLimits(t *testing.T) {
	t.Parallel()
	entries := func(n int) []PolicyEntry {
		out := make([]PolicyEntry, n)
		for i := range out {
			out[i] = PolicyEntry{Program: []string{fmt.Sprintf("tool%d", i+1)}, Class: ClassPublish}
		}
		return out
	}
	// patterns returns n distinct words, the last of which is "last".
	patterns := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("word%d", i)
		}
		out[n-1] = "last"
		return out
	}
	one := func(e PolicyEntry) []PolicyEntry {
		e.Class = ClassPublish
		return []PolicyEntry{e}
	}
	for _, c := range []struct {
		name    string
		limit   int
		entries func(n int) []PolicyEntry
		command string // matches the last entry or pattern at the limit
		rule    string
		err     error
	}{
		{"entries", 256, entries, "tool256", "policy:user/256", errExtendLayer},
		{"program patterns", 64, func(n int) []PolicyEntry {
			return one(PolicyEntry{Program: patterns(n)})
		}, "last", "policy:user/1", errPolicyEntry},
		{"subcommand patterns", 64, func(n int) []PolicyEntry {
			return one(PolicyEntry{Program: []string{"tool"}, Subcommand: patterns(n)})
		}, "tool last", "policy:user/1", errPolicyEntry},
		{"args_match patterns", 64, func(n int) []PolicyEntry {
			return one(PolicyEntry{Program: []string{"tool"}, ArgsMatch: patterns(n)})
		}, "tool run last", "policy:user/1", errPolicyEntry},
		{"program bytes", 512, func(n int) []PolicyEntry {
			return one(PolicyEntry{Program: []string{strings.Repeat("a", n)}})
		}, strings.Repeat("a", 512), "policy:user/1", errPolicyEntry},
		{"subcommand bytes", 512, func(n int) []PolicyEntry {
			return one(PolicyEntry{Program: []string{"tool"}, Subcommand: []string{strings.Repeat("a", n)}})
		}, "tool " + strings.Repeat("a", 512), "policy:user/1", errPolicyEntry},
		{"args_match bytes", 512, func(n int) []PolicyEntry {
			return one(PolicyEntry{Program: []string{"tool"}, ArgsMatch: []string{strings.Repeat("a", n)}})
		}, "tool " + strings.Repeat("a", 512), "policy:user/1", errPolicyEntry},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			tab := extendable(t)
			before := len(tab.Programs)
			if err := tab.Extend(c.entries(c.limit+1), "user"); !errors.Is(err, c.err) {
				t.Fatalf("Extend with %d = %v, want %v", c.limit+1, err, c.err)
			}
			if len(tab.Programs) != before {
				t.Error("the refused call changed the table")
			}
			extend(t, tab, "user", c.entries(c.limit)...)
			checkVerdicts(t, tab, []policyVerdict{{c.command, ClassPublish, c.rule, nil}})
		})
	}
}

// TestCloneIsIndependent: extending a copy changes neither the built-in
// table nor another copy, and an extended table still validates.
func TestCloneIsIndependent(t *testing.T) {
	t.Parallel()
	a := extendable(t)
	extend(t, a, "repo", makeShip())
	b := a.Clone()
	extend(t, b, "user", gitPushLocal())
	if err := b.AllowDowngrade("org", "git.push", "user"); err != nil {
		t.Fatalf("AllowDowngrade: %v", err)
	}
	extend(t, a, "user", PolicyEntry{Program: []string{"git"}, Subcommand: []string{"push"}, Class: ClassOutbound})
	checkVerdicts(t, builtinTable(t), []policyVerdict{
		{"make ship", ClassLocal, "make.any", nil},
		{"git push", ClassPublish, "git.push", []string{"network"}},
	})
	checkVerdicts(t, a, []policyVerdict{
		{"make ship", ClassPublish, "policy:repo/1", nil},
		{"git push", ClassOutbound, "policy:user/1", []string{"network"}},
	})
	checkVerdicts(t, b, []policyVerdict{
		{"make ship", ClassPublish, "policy:repo/1", nil},
		{"git push", ClassLocal, "policy:user/1", []string{"network"}},
	})
	for name, tab := range map[string]*Table{"a": a, "b": b} {
		if err := tab.Validate(); err != nil {
			t.Errorf("Validate of %s: %v", name, err)
		}
	}
}

// TestOverlaps is the check behind the load-time warning of §6.8 rule 2 and
// behind POL-E027.
func TestOverlaps(t *testing.T) {
	t.Parallel()
	tab := extendable(t)
	cases := []struct {
		name  string
		entry PolicyEntry
		want  []Overlap
	}{
		{"git push as local", gitPushLocal(), []Overlap{
			{Program: "git", Subcommand: "push", Entry: "git.push-force", Class: ClassPublish, Lowers: true},
			{Program: "git", Subcommand: "push", Entry: "git.push", Class: ClassPublish, Lowers: true},
		}},
		{"git push as outbound", PolicyEntry{Program: []string{"git"}, Subcommand: []string{"push"}, Class: ClassOutbound}, []Overlap{
			{Program: "git", Subcommand: "push", Entry: "git.push-force", Class: ClassPublish},
			{Program: "git", Subcommand: "push", Entry: "git.push", Class: ClassPublish},
		}},
		{"a path program, by its base name", PolicyEntry{Program: []string{"./bin/git"}, Subcommand: []string{"push"}, Class: ClassLocal}, []Overlap{
			{Program: "git", Subcommand: "push", Entry: "git.push-force", Class: ClassPublish, Lowers: true},
			{Program: "git", Subcommand: "push", Entry: "git.push", Class: ClassPublish, Lowers: true},
		}},
		{"make ship", makeShip(), nil},
		{"git status", PolicyEntry{Program: []string{"git"}, Subcommand: []string{"status"}, Class: ClassRead}, nil},
		{"a program without a row", PolicyEntry{Program: []string{"deployctl"}, Class: ClassRead}, nil},
		{"every git sub-command", PolicyEntry{Program: []string{"git"}, Class: ClassPublish}, []Overlap{
			{Program: "git", Subcommand: "push", Entry: "git.push-force", Class: ClassPublish},
			{Program: "git", Subcommand: "push", Entry: "git.push", Class: ClassPublish},
			{Program: "git", Subcommand: "send-email", Entry: "git.send-email", Class: ClassOutbound, Lowers: true},
			{Program: "git", Subcommand: "lfs push", Entry: "git.lfs-push", Class: ClassPublish},
		}},
		{"a prefix and two words", PolicyEntry{Program: []string{"g*"}, Subcommand: []string{"lfs pu*", "issue create"}, Class: ClassUnknown}, []Overlap{
			{Program: "git", Subcommand: "lfs push", Entry: "git.lfs-push", Class: ClassPublish, Lowers: true},
			{Program: "gh", Subcommand: "issue create", Entry: "gh.issue-create", Class: ClassOutbound, Lowers: true},
			// gcloud.write has sub ["*"] and a condition on the words; the check ignores conditions
			{Program: "gcloud", Subcommand: "lfs pu*", Entry: "gcloud.write", Class: ClassPublish, Lowers: true},
		}},
		{"a shorter pattern than the entry", PolicyEntry{Program: []string{"git"}, Subcommand: []string{"lfs"}, Class: ClassLocal}, []Overlap{
			{Program: "git", Subcommand: "lfs push", Entry: "git.lfs-push", Class: ClassPublish, Lowers: true},
		}},
		{"a longer pattern than the entry", PolicyEntry{Program: []string{"twine"}, Subcommand: []string{"upload dist"}, Class: ClassLocal}, []Overlap{
			{Program: "twine", Subcommand: "upload dist", Entry: "twine.upload", Class: ClassPublish, Lowers: true},
		}},
		{"an entry without sub", PolicyEntry{Program: []string{"mail"}, Subcommand: []string{"-s"}, Class: ClassLocal}, []Overlap{
			{Program: "mail", Subcommand: "-s", Entry: "mail.send", Class: ClassOutbound, Lowers: true},
			{Program: "mailx", Subcommand: "-s", Entry: "mail.send", Class: ClassOutbound, Lowers: true},
			{Program: "sendmail", Subcommand: "-s", Entry: "mail.send", Class: ClassOutbound, Lowers: true},
			{Program: "msmtp", Subcommand: "-s", Entry: "mail.send", Class: ClassOutbound, Lowers: true},
			{Program: "mutt", Subcommand: "-s", Entry: "mail.send", Class: ClassOutbound, Lowers: true},
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got, err := tab.Overlaps(c.entry)
			if err != nil {
				t.Fatalf("Overlaps: %v", err)
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("Overlaps =\n %+v\nwant\n %+v", got, c.want)
			}
		})
	}
	if got, err := tab.Overlaps(PolicyEntry{Program: []string{"m?ke"}, Class: ClassRead}); err == nil || got != nil {
		t.Errorf("Overlaps of an entry that does not compile = %v, %v; want nil and an error", got, err)
	}
	all, err := tab.Overlaps(PolicyEntry{Program: []string{"*"}, Class: ClassRead})
	if err != nil || len(all) < 30 || slices.ContainsFunc(all, func(o Overlap) bool { return !o.Lowers }) {
		t.Errorf("Overlaps of every program as read = %d rows, error %v; want every built-in publish and outbound entry, lowered", len(all), err)
	}
}

// TestOverlapsPathPrefix covers path stars crossing directories (A.3.2), so
// the load-time POL-E027 check cannot miss reachable built-in entries.
func TestOverlapsPathPrefix(t *testing.T) {
	t.Parallel()
	tab := extendable(t)
	// A trailing star can consume more directories, then any built-in name.
	// Keep subcommand filtering: these must match exactly the same entries as *.
	for _, sub := range []string{"push", "lfs push", "unmatched-subcommand"} {
		entry := PolicyEntry{Program: []string{"*"}, Subcommand: []string{sub}, Class: ClassLocal}
		want, err := tab.Overlaps(entry)
		if err != nil {
			t.Fatal(err)
		}
		for _, pattern := range []string{"/usr/b*", "./x*", "./bin/git*", "/usr/bin/*"} {
			t.Run(pattern+"/"+sub, func(t *testing.T) {
				entry.Program = []string{pattern}
				got, err := tab.Overlaps(entry)
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(got, want) {
					t.Errorf("Overlaps =\n %+v\nwant\n %+v", got, want)
				}
			})
		}
	}
}

// TestExtendOnACustomTable covers what the built-in table has no row for: a
// publish default, an alias, a program named by a prefix, and a table that
// LoadTable returned (it is not shared, so it is extended without a Clone).
func TestExtendOnACustomTable(t *testing.T) {
	t.Parallel()
	tab, err := LoadTable([]byte(tableHead + `programs:
  - program: tool
    global_options: {value: [--profile], flag: [-q]}
    entries:
      - {id: tool.read, sub: ["get-*"], class: read}
    default: publish
  - {program: tl, alias_of: tool}
  - program: "sync-*"
    entries:
      - {id: sync.any, sub: [], class: outbound, tags: [network]}
`))
	if err != nil {
		t.Fatalf("LoadTable: %v", err)
	}
	extend(t, tab, "user",
		PolicyEntry{Program: []string{"tool", "tl"}, Subcommand: []string{"put-item"}, Class: ClassLocal},
		PolicyEntry{Program: []string{"sync-*"}, Class: ClassRead},
		PolicyEntry{Program: []string{"*"}, Subcommand: []string{"get-all"}, Class: ClassOutbound})
	if err := tab.AllowDowngrade("system", "default:tool", "user"); err != nil {
		t.Fatalf("AllowDowngrade: %v", err)
	}
	checkVerdicts(t, tab, []policyVerdict{
		{"tool --profile p -q put-item", ClassLocal, "policy:user/1", nil}, // global options are skipped; the default was permitted
		{"tl put-item", ClassLocal, "policy:user/1", nil},
		{"tool put-other", ClassPublish, "default:tool", nil},
		{"sync-mail now", ClassOutbound, "rejected_classify:policy:user/2", []string{"network"}},
		{"tool get-all", ClassOutbound, "policy:user/3", nil},
	})
	got, err := tab.Overlaps(PolicyEntry{Program: []string{"t*", "sync-a*"}, Subcommand: []string{"put-item"}, Class: ClassLocal})
	want := []Overlap{
		{Program: "tool", Subcommand: "put-item", Entry: "default:tool", Class: ClassPublish, Lowers: true},
		{Program: "tl", Subcommand: "put-item", Entry: "default:tool", Class: ClassPublish, Lowers: true},
		{Program: "sync-*", Subcommand: "put-item", Entry: "sync.any", Class: ClassOutbound, Lowers: true},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("Overlaps = %+v, %v\nwant %+v", got, err, want)
	}
}

// TestExtendDebtClassifierPath exercises policy entries through Classify,
// including aliases and ambiguous option arity (§6.7–6.8).
func TestExtendDebtClassifierPath(t *testing.T) {
	t.Parallel()
	tab := extendable(t)
	extend(t, tab, "user", gitPushLocal(), makeShip(),
		PolicyEntry{Program: []string{"git"}, Subcommand: []string{"push"}, Class: ClassRead})
	for _, command := range []string{"make ship", "gmake ship", "/usr/bin/gmake ship", "make -B ship", "make -k ship", "make -j 4 ship", "gmake -j4 ship", "make --jobs=4 ship", "make -- ship"} {
		got := Classify(command, Scope{}, tab)
		if got.Class != ClassPublish || len(got.Segments) != 1 || got.Segments[0].Rule != "policy:user/2" || got.Segments[0].Subcommand != "ship" {
			t.Errorf("Classify(%q) = %+v; want publish by policy:user/2, subcommand ship", command, got)
		}
	}
	got := Classify("git push", Scope{}, tab)
	if got.Class != ClassPublish || len(got.Segments) != 1 || got.Segments[0].Rule != "rejected_classify:policy:user/1" {
		t.Fatalf("git push = %+v; want rejected user entry", got)
	}
	if err := tab.AllowDowngrade("org", "git.push", "user"); err != nil {
		t.Fatal(err)
	}
	got = Classify("git push", Scope{}, tab)
	if got.Class != ClassLocal || len(got.Segments) != 1 || got.Segments[0].Rule != "policy:user/1" || !slices.Contains(got.Tags, TagNetwork) {
		t.Errorf("permitted git push = %+v; want local with network tag", got)
	}
}

// TestExtendDebtRaisedVerdicts checks rejection against built-in raises,
// through both the entry matcher and the public classifier (§6.8 rule 2).
func TestExtendDebtRaisedVerdicts(t *testing.T) {
	t.Parallel()
	tab := extendable(t)
	extend(t, tab, "user", PolicyEntry{Program: []string{"*"}, Class: ClassLocal})
	for _, command := range []string{
		"curl -X POST https://example.com/upload",
		"curl -X POST https://api.github.com/repos/acme/app/issues/1/comments",
		"gh api -X POST repos/acme/app/issues/1/comments",
		"az devops invoke --http-method POST --resource threads",
	} {
		plain := Classify(command, Scope{}, nil)
		if len(plain.Segments) != 1 || classRank(plain.Class) < classRank(ClassPublish) {
			t.Fatalf("fixture %q = %+v", command, plain)
		}
		matched := policyFirst(t, tab, command)
		got := Classify(command, Scope{}, tab)
		if matched.Class != plain.Class || matched.Rule != "rejected_classify:policy:user/1" {
			t.Errorf("MatchPolicy(%q) = %+v; want %s and rejected user entry", command, matched, plain.Class)
		}
		if got.Class != plain.Class || len(got.Segments) != 1 || got.Segments[0].Rule != "rejected_classify:policy:user/1" {
			t.Errorf("Classify(%q) = %+v; want %s and rejected user entry", command, got, plain.Class)
		}
	}
}

// TestExtendDebtAliasOverlap keeps runtime matching and load-time overlap
// warnings consistent for aliases, without widening path-specific patterns.
func TestExtendDebtAliasOverlap(t *testing.T) {
	t.Parallel()
	tab, err := LoadTable([]byte(tableHead + `programs:
  - program: tool
    entries:
      - {id: tool.send, sub: [send], class: outbound, tags: [network]}
  - {program: tl, alias_of: tool}
`))
	if err != nil {
		t.Fatal(err)
	}
	entry := PolicyEntry{Program: []string{"tool"}, Subcommand: []string{"send"}, Class: ClassLocal}
	extend(t, tab, "user", entry)
	checkVerdicts(t, tab, []policyVerdict{{"tl send", ClassOutbound, "rejected_classify:policy:user/1", []string{"network"}}})
	got, err := tab.Overlaps(entry)
	if err != nil || len(got) != 2 || got[1].Program != "tl" || got[1].Entry != "tool.send" || !got[1].Lowers {
		t.Errorf("Overlaps = %+v, %v; want tool and tl", got, err)
	}
	pathTable := extendable(t)
	extend(t, pathTable, "repo", PolicyEntry{Program: []string{"./bin/make"}, Subcommand: []string{"ship"}, Class: ClassPublish})
	if got := pathTable.MatchPolicy("./bin/gmake", []string{"ship"}); got.Class != ClassLocal || got.Rule != "make.any" {
		t.Errorf("path-specific policy reached an alias: %+v", got)
	}
}

// An unresolved program word cannot acquire a lower policy classification (§6.8).
func TestPolicyCannotLowerDynamicProgram(t *testing.T) {
	tab := extendable(t)
	extend(t, tab, "user", PolicyEntry{Program: []string{"*"}, Class: ClassRead})
	for _, word := range []string{ProgramDynamic, "$G", "${G}", "$(echo git)", "`echo git`", "/usr/bin/$G"} {
		m := tab.MatchPolicy(word, []string{"push", "origin", "main"})
		if m.Class != ClassUnknown || strings.HasPrefix(m.Rule, "policy:") {
			t.Errorf("dynamic program %q: class %s, rule %s; want built-in unknown", word, m.Class, m.Rule)
		}
	}
	for _, cmd := range []string{"G=git; $G push origin main", "${G} push", "/usr/bin/$G push"} {
		got := Classify(cmd, Scope{}, tab)
		if got.Class != ClassUnknown {
			t.Errorf("%q: class %s; want unknown", cmd, got.Class)
		}
	}
	// The same entry must still respect the known publish floor.
	m := tab.MatchPolicy("git", []string{"push"})
	if m.Class != ClassPublish || !strings.HasPrefix(m.Rule, "rejected_classify:") {
		t.Errorf("literal git push lost its publish floor: %+v", m)
	}
}

// TestAllowDowngradeOfARaisedClass: a permission for the built-in entry also
// covers the class a detector raised that entry to, for its layer only; the
// raise rules that follow the entry still apply (§6.6, §6.8 rule 2).
func TestAllowDowngradeOfARaisedClass(t *testing.T) {
	t.Parallel()
	const (
		comment = "gh api -X POST repos/acme/app/issues/1/comments"
		thread  = "az devops invoke --http-method POST --resource threads"
		item    = "az devops invoke --http-method POST --resource items"
		upload  = "curl -X POST https://example.com/upload"
	)
	const applied, rejected = "policy:user/1", "rejected_classify:policy:user/1"
	for _, c := range []struct {
		command, entry, by string
		plain, matched     Class // the built-in class, and that of MatchPolicy
		class              Class // the class of Classify
		rule               string
	}{
		{comment, "gh.api", "user", ClassOutbound, ClassLocal, ClassLocal, applied},
		{thread, "az.devops-invoke", "user", ClassOutbound, ClassLocal, ClassLocal, applied},
		{item, "az.devops-invoke", "user", ClassPublish, ClassLocal, ClassLocal, applied},
		// another layer, and another entry
		{comment, "gh.api", "repo", ClassOutbound, ClassOutbound, ClassOutbound, rejected},
		{comment, "az.devops-invoke", "user", ClassOutbound, ClassOutbound, ClassOutbound, rejected},
		{thread, "gh.api", "user", ClassOutbound, ClassOutbound, ClassOutbound, rejected},
		// the write marker of an http client is a raise rule, which no permission removes
		{upload, "curl.any", "user", ClassPublish, ClassLocal, ClassPublish, applied},
	} {
		tab := extendable(t)
		extend(t, tab, "user", PolicyEntry{Program: []string{"*"}, Class: ClassLocal})
		if err := tab.AllowDowngrade("org", c.entry, c.by); err != nil {
			t.Fatalf("AllowDowngrade(%s, %s): %v", c.entry, c.by, err)
		}
		if plain := Classify(c.command, Scope{}, nil); plain.Class != c.plain {
			t.Fatalf("built-in %q = %s, want %s", c.command, plain.Class, c.plain)
		}
		if m := policyFirst(t, tab, c.command); m.Class != c.matched || m.Rule != c.rule {
			t.Errorf("%s for %s: MatchPolicy(%q) = %s, rule %s; want %s, rule %s", c.entry, c.by, c.command, m.Class, m.Rule, c.matched, c.rule)
		}
		if got := Classify(c.command, Scope{}, tab); got.Class != c.class || len(got.Segments) != 1 || got.Segments[0].Rule != c.rule {
			t.Errorf("%s for %s: Classify(%q) = %s %+v; want %s, rule %s", c.entry, c.by, c.command, got.Class, got.Segments, c.class, c.rule)
		}
	}
}

// TestRaiseRuleLiftsAPolicyClass: the raise rules of the scope apply after a
// policy entry and may lift the class it sets; the segment keeps the rule of
// the entry (§6.6, §6.8).
func TestRaiseRuleLiftsAPolicyClass(t *testing.T) {
	t.Parallel()
	tab := extendable(t)
	extend(t, tab, "repo",
		PolicyEntry{Program: []string{"mytool"}, Class: ClassRead},
		PolicyEntry{Program: []string{"make"}, Subcommand: []string{"fmt"}, Class: ClassLocal},
		PolicyEntry{Program: []string{"make"}, Subcommand: []string{"ship"}, Class: ClassPublish})
	sc := Scope{Roots: []string{"/work/repo"}, Home: "/home/dev", Cwd: "/work/repo"}
	for _, c := range []struct {
		command string
		class   Class
		rule    string
	}{
		{"mytool a", ClassRead, "policy:repo/1"},
		{"mytool a > out.txt", ClassLocal, "policy:repo/1"},
		{"mytool a > /etc/motd", ClassUnknown, "policy:repo/1"},
		{"mytool /etc/hosts", ClassUnknown, "policy:repo/1"},
		{"make fmt > out.txt", ClassLocal, "policy:repo/2"},
		{"make fmt > /etc/motd", ClassUnknown, "policy:repo/2"},
		{"make ship > /etc/motd", ClassPublish, "policy:repo/3"}, // a raise never lowers
	} {
		if got := Classify(c.command, sc, tab); got.Class != c.class || len(got.Segments) != 1 || got.Segments[0].Rule != c.rule {
			t.Errorf("Classify(%q) = %s %+v; want %s, rule %s", c.command, got.Class, got.Segments, c.class, c.rule)
		}
	}
}
