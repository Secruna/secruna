// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policies

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/pkg/policy"
)

var updateGolden = flag.Bool("update", false, "rewrite the golden files of testdata/golden and add missing lines to testdata/catalogue.sum") //nolint:gochecknoglobals // test flag

const catalogueSums = "testdata/catalogue.sum"

// loadBuiltin is the shipped built-in layer (guard-runtime §10.2) for the synthetic device of
// the embedded tests, so the templates are tested under every rule that the binary adds.
func loadBuiltin(t *testing.T) *policy.Document {
	t.Helper()
	builtin, err := selfprotect.Builtin(unattendedLayout{home: policy.SyntheticHome}.host())
	if err != nil {
		t.Fatal(err)
	}
	return builtin
}

// parseEmbedded parses an embedded policy file as a user document.
func parseEmbedded(t *testing.T, file string) (*policy.Document, []byte) {
	t.Helper()
	data, err := Files.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := policy.Parse(data, policy.Options{File: file, Layer: policy.LayerUser})
	if err != nil {
		t.Fatal(err)
	}
	return doc, data
}

// allRules is every rule of a document: rules, then unattended.rules.
func allRules(doc *policy.Document) []policy.Rule {
	rules := slices.Clone(doc.Rules)
	if doc.Unattended != nil {
		rules = append(rules, doc.Unattended.Rules...)
	}
	return rules
}

// TestCatalogueManifest: the manifest lists the four catalogue policies with a kind and a
// version each, and the earlier versions that stay available; every policy file is embedded, carries its id as name, is in observe mode,
// names every rule with a title and a description, routes no Ask to an approver group, keeps
// an add-on off the defaults, and validates with all of its embedded tests passing.
func TestCatalogueManifest(t *testing.T) {
	cat, err := ReadCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range cat.Policies {
		got = append(got, fmt.Sprintf("%s %s v%d %s", p.ID, p.Kind, p.Version, p.File))
	}
	want := []string{
		"baseline foundation v5 baseline.yaml",
		"strict foundation v1 strict.yaml",
		"unattended add-on v2 unattended.yaml",
		"unattended add-on v1 catalogue/archive/unattended.1.yaml",
		"protected-branches add-on v2 protected-branches.yaml",
		"protected-branches add-on v1 catalogue/archive/protected-branches.1.yaml",
		"baseline foundation v4 catalogue/archive/baseline.4.yaml",
		"baseline foundation v3 catalogue/archive/baseline.3.yaml",
		"baseline foundation v2 catalogue/archive/baseline.2.yaml",
		"baseline foundation v1 catalogue/archive/baseline.1.yaml",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("catalogue (-want +got):\n%s", diff)
	}

	builtin := loadBuiltin(t)
	owner := map[string]string{} // rule id -> the policy that has it
	for _, p := range cat.Policies {
		t.Run(fmt.Sprintf("%s %d", p.ID, p.Version), func(t *testing.T) {
			doc, data := parseEmbedded(t, p.File)
			if doc.Name != p.ID || doc.Mode != policy.ModeObserve || !strings.HasPrefix(string(data), rolloutComment+"\n") {
				t.Errorf("name %q, mode %q; want name %q in observe mode with the rollout comment first", doc.Name, doc.Mode, p.ID)
			}
			if p.Kind == KindAddOn && (doc.Defaults != nil || doc.MCP != nil && doc.MCP.Unlisted != "") {
				t.Error("an add-on sets defaults or mcp.unlisted; only a foundation does")
			}
			rules := allRules(doc)
			if len(rules) == 0 {
				t.Fatal("no rules")
			}
			for _, r := range rules {
				if r.Title == "" || r.Description == "" {
					t.Errorf("rule %s: title %q, description %q; both are required in the catalogue", r.ID, r.Title, r.Description)
				}
				if r.Mode != "" {
					t.Errorf("rule %s overrides observe mode", r.ID)
				}
				if r.Then.Ask.Approvers != "" {
					t.Errorf("rule %s names approver group %q; a catalogue Ask is route self", r.ID, r.Then.Ask.Approvers)
				}
				if prev, ok := owner[r.ID]; ok && prev != p.ID && (p.Kind != KindFoundation || cat.kindOf(prev) != KindFoundation) {
					t.Errorf("rule id %s is in %s and %s", r.ID, prev, p.ID)
				}
				owner[r.ID] = p.ID
			}
			res := policy.Validate([]policy.Input{{Data: data, File: p.File, Layer: policy.LayerUser}}, policy.CheckOptions{Builtin: builtin})
			t.Logf("validate %s: %d errors, %d warnings, %d embedded tests passed, %d failed", p.File, res.Errors, res.Warnings, res.TestsPassed, res.TestsFailed)
			if !res.Valid || res.ExitCode != 0 || res.Errors != 0 || res.TestsFailed != 0 || len(doc.Tests) == 0 || res.TestsPassed != len(doc.Tests) {
				t.Fatalf("validate: %+v", res)
			}
		})
	}
}

// kindOf is the kind of the catalogue policy id, "" when absent.
func (c Catalogue) kindOf(id string) string {
	for _, p := range c.Policies {
		if p.ID == id {
			return p.Kind
		}
	}
	return ""
}

// archived reports whether p is an earlier version of its policy.
func archived(p Entry) bool { return strings.HasPrefix(p.File, archiveDir+"/") }

// readSums reads testdata/catalogue.sum: one line "<id> <version> <sha256>" per shipped version.
func readSums(t *testing.T) map[string]string {
	t.Helper()
	data, err := os.ReadFile(catalogueSums)
	if errors.Is(err, fs.ErrNotExist) && *updateGolden {
		return map[string]string{}
	}
	if err != nil {
		t.Fatal(err)
	}
	sums, err := parseSums(data)
	if err != nil {
		t.Fatalf("%s: %v", catalogueSums, err)
	}
	return sums
}

// parseSums parses the lines of catalogue.sum. A malformed line, a version that is not a
// number of at least 1, a hash that is not 64 hex digits, or a second line for a recorded
// (id, version) is an error: appending a new hash for a recorded version would otherwise
// replace it silently.
func parseSums(data []byte) (map[string]string, error) {
	sums := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if len(f) != 3 {
			return nil, errors.New("malformed line")
		}
		key := f[0] + " " + f[1]
		if v, err := strconv.Atoi(f[1]); err != nil || v < 1 || !validID(f[0]) {
			return nil, errors.New("invalid id or version")
		}
		if b, err := hex.DecodeString(f[2]); err != nil || len(b) != sha256.Size {
			return nil, fmt.Errorf("%s: hash is not a SHA-256", key)
		}
		if _, dup := sums[key]; dup {
			return nil, fmt.Errorf("%s: recorded twice; a recorded line is never changed", key)
		}
		sums[key] = f[2]
	}
	return sums, sc.Err()
}

// TestParseSumsRefuses: catalogue.sum lines that would hide a rewritten version are refused.
func TestParseSumsRefuses(t *testing.T) {
	h1, h2 := strings.Repeat("a", 64), strings.Repeat("b", 64)
	if _, err := parseSums([]byte("# c\nbaseline 1 " + h1 + "\nbaseline 2 " + h2 + "\n")); err != nil {
		t.Fatalf("valid sums: %v", err)
	}
	for name, data := range map[string]string{
		"duplicate (id, version)": "baseline 1 " + h1 + "\nbaseline 1 " + h2 + "\n",
		"two fields":              "baseline 1\n",
		"version 0":               "baseline 0 " + h1 + "\n",
		"version not a number":    "baseline one " + h1 + "\n",
		"bad id":                  "Baseline 1 " + h1 + "\n",
		"short hash":              "baseline 1 abc\n",
		"hash not hex":            "baseline 1 " + strings.Repeat("z", 64) + "\n",
	} {
		if _, err := parseSums([]byte(data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestCatalogueRecordsEveryVersion: every version from 1 to the newest version of a policy has a
// recorded line and a manifest entry, and no line records a version above it or a policy the
// manifest does not list, so no version is skipped and a draft can stay on an earlier one.
func TestCatalogueRecordsEveryVersion(t *testing.T) {
	cat, err := ReadCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	sums := readSums(t)
	current, listed := map[string]int{}, map[string]bool{}
	for _, p := range cat.Policies {
		current[p.ID] = max(current[p.ID], p.Version)
		listed[p.ID+" "+strconv.Itoa(p.Version)] = true
	}
	for _, id := range slices.Sorted(maps.Keys(current)) {
		for v := 1; v <= current[id]; v++ {
			key := id + " " + strconv.Itoa(v)
			if _, ok := sums[key]; !ok {
				t.Errorf("%s: version %d is not recorded", id, v)
			}
			if !listed[key] {
				t.Errorf("%s: version %d is not in the manifest", id, v)
			}
		}
	}
	for _, key := range slices.Sorted(maps.Keys(sums)) {
		id, v, _ := strings.Cut(key, " ")
		if n, _ := strconv.Atoi(v); n > current[id] {
			t.Errorf("%s: recorded above the manifest's version %d", key, current[id])
		}
	}
}

// TestArchivedVersions: every file of the archive is an entry of the manifest and has the hash
// recorded for its version, so an earlier version keeps the text it was shipped with.
func TestArchivedVersions(t *testing.T) {
	cat, err := ReadCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	entries := map[string]Entry{}
	for _, p := range cat.Policies {
		entries[p.File] = p
	}
	files, err := fs.Glob(Files, archiveDir+"/*")
	if err != nil || len(files) == 0 {
		t.Fatalf("archive: %d files, %v", len(files), err)
	}
	sums := readSums(t)
	for _, file := range files {
		p, ok := entries[file]
		if !ok {
			t.Errorf("%s: not in the manifest", file)
			continue
		}
		data, err := Files.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		if want, got := sums[p.ID+" "+strconv.Itoa(p.Version)], hex.EncodeToString(sum[:]); got != want {
			t.Errorf("%s: sha256 %s, recorded %q", file, got, want)
		}
	}
}

// TestParseCatalogueRefuses: every check of the manifest refuses its input (S2, S3), and no
// error repeats the input.
func TestParseCatalogueRefuses(t *testing.T) {
	const head = "schema: secruna.catalogue/v1\npolicies:\n"
	entry := func(id, name, desc, kind, version, file string) string {
		return "  - {id: " + id + ", name: " + name + ", description: " + desc + ", kind: " + kind +
			", version: " + version + ", file: " + file + "}\n"
	}
	valid := entry("baseline", "B", "D", "foundation", "1", "baseline.yaml")
	if _, err := parseCatalogue([]byte(head + valid)); err != nil {
		t.Fatalf("valid manifest: %v", err)
	}
	const archive = "catalogue/archive/protected-branches.1.yaml"
	branches := func(kind, version, file string) string {
		return entry("protected-branches", "B", "D", kind, version, file)
	}
	newest := branches("add-on", "2", "protected-branches.yaml")
	earlier := branches("add-on", "1", archive)
	for _, data := range []string{newest + earlier, earlier + newest} {
		if _, err := parseCatalogue([]byte(head + data)); err != nil {
			t.Fatalf("valid manifest with an earlier version: %v", err)
		}
	}
	for name, data := range map[string]string{
		"duplicate version":              head + newest + earlier + earlier,
		"earlier version, current file":  head + newest + branches("add-on", "1", "protected-branches.yaml"),
		"newest version, archived file":  head + earlier,
		"archived file of other version": head + branches("add-on", "3", "protected-branches.yaml") + branches("add-on", "2", archive),
		"archived file not embedded": head + entry("strict", "B", "D", "foundation", "2", "strict.yaml") +
			entry("strict", "B", "D", "foundation", "1", "catalogue/archive/strict.1.yaml"),
		"kind differs between versions": head + newest + branches("foundation", "1", archive),
		"too large":                     head + valid + "# " + strings.Repeat("x", maxCatalogue) + "\n",
		"not YAML":                      "schema: [",
		"unknown key":                   head + valid + "extra: 1\n",
		"unknown entry key":             head + "  - {id: baseline, name: B, description: D, kind: foundation, version: 1, file: baseline.yaml, x: 1}\n",
		"wrong schema":                  "schema: secruna.catalogue/v2\npolicies:\n" + valid,
		"no policies":                   "schema: secruna.catalogue/v1\npolicies: []\n",
		"bad id":                        head + entry("Baseline", "B", "D", "foundation", "1", "Baseline.yaml"),
		"duplicate id":                  head + valid + valid,
		"empty name":                    head + entry("baseline", `""`, "D", "foundation", "1", "baseline.yaml"),
		"name too long":                 head + entry("baseline", strings.Repeat("n", 61), "D", "foundation", "1", "baseline.yaml"),
		"two-line name":                 head + entry("baseline", `"a\nb"`, "D", "foundation", "1", "baseline.yaml"),
		"description too long":          head + entry("baseline", "B", strings.Repeat("d", 401), "foundation", "1", "baseline.yaml"),
		"unknown kind":                  head + entry("baseline", "B", "D", "template", "1", "baseline.yaml"),
		"version 0":                     head + entry("baseline", "B", "D", "foundation", "0", "baseline.yaml"),
		"wrong file":                    head + entry("baseline", "B", "D", "foundation", "1", "strict.yaml"),
		"file not embedded":             head + entry("missing", "B", "D", "add-on", "1", "missing.yaml"),
	} {
		c, err := parseCatalogue([]byte(data))
		if err == nil {
			t.Errorf("%s: accepted as %+v", name, c)
		} else if strings.Contains(err.Error(), "xxxxxxxx") || strings.Contains(err.Error(), "nnnnnnnn") {
			t.Errorf("%s: the error repeats the input: %v", name, err)
		}
	}
}

// versionErrors compares the SHA-256 of every catalogue file with the hash recorded for its
// (id, version): a different hash is a change without a version bump, an absent one a version
// that was never recorded. Both fail.
func versionErrors(cat Catalogue, read func(string) ([]byte, error), sums map[string]string) []string {
	var errs []string
	for _, p := range cat.Policies {
		data, err := read(p.File)
		if err != nil {
			errs = append(errs, p.ID+": file cannot be read")
			continue
		}
		sum := sha256.Sum256(data)
		got, key := hex.EncodeToString(sum[:]), p.ID+" "+strconv.Itoa(p.Version)
		switch want, ok := sums[key]; {
		case !ok:
			errs = append(errs, fmt.Sprintf("%s: version %d has no recorded hash (%s); record it with -update", p.ID, p.Version, got))
		case want != got:
			errs = append(errs, fmt.Sprintf("%s: %s changed without a version bump (version %d was recorded with sha256 %s, the file is %s)", p.ID, p.File, p.Version, want, got))
		}
	}
	return errs
}

// TestCatalogueVersions: every catalogue file has the hash recorded for its version. A change
// of a file needs a new version; -update records a new (id, version) and never rewrites a
// recorded one.
func TestCatalogueVersions(t *testing.T) {
	cat, err := ReadCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	sums := readSums(t)
	if *updateGolden {
		for _, p := range cat.Policies {
			key := p.ID + " " + strconv.Itoa(p.Version)
			if _, ok := sums[key]; !ok {
				data, err := Files.ReadFile(p.File)
				if err != nil {
					t.Fatal(err)
				}
				sum := sha256.Sum256(data)
				sums[key] = hex.EncodeToString(sum[:])
			}
		}
		var lines []string
		for k, v := range sums {
			lines = append(lines, k+" "+v)
		}
		slices.Sort(lines)
		out := "# <id> <version> <sha256 of the policy file>; a recorded line is never changed.\n" + strings.Join(lines, "\n") + "\n"
		if err := os.WriteFile(catalogueSums, []byte(out), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range versionErrors(cat, Files.ReadFile, sums) {
		t.Error(e)
	}
}

// TestCatalogueVersionBumpNegative: a changed file with the same version fails, the same
// change with a raised but unrecorded version fails, and passes once that version is recorded.
func TestCatalogueVersionBumpNegative(t *testing.T) {
	cat, err := ReadCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	sums := readSums(t)
	if errs := versionErrors(cat, Files.ReadFile, sums); len(errs) != 0 {
		t.Fatalf("unchanged catalogue: %v", errs)
	}
	changed := func(file string) ([]byte, error) {
		data, err := Files.ReadFile(file)
		if file == "baseline.yaml" {
			data = append(slices.Clone(data), "# changed\n"...)
		}
		return data, err
	}
	errs := versionErrors(cat, changed, sums)
	if len(errs) != 1 || !strings.Contains(errs[0], "baseline: baseline.yaml changed without a version bump") {
		t.Fatalf("changed without a bump: %v", errs)
	}
	bumped := Catalogue{Schema: cat.Schema, Policies: slices.Clone(cat.Policies)}
	bumped.Policies[0].Version++
	errs = versionErrors(bumped, changed, sums)
	next := strconv.Itoa(bumped.Policies[0].Version)
	if len(errs) != 1 || !strings.Contains(errs[0], "baseline: version "+next+" has no recorded hash") {
		t.Fatalf("bumped, not recorded: %v", errs)
	}
	data, _ := changed("baseline.yaml")
	sum := sha256.Sum256(data)
	recorded := maps.Clone(sums)
	recorded["baseline "+next] = hex.EncodeToString(sum[:])
	if errs := versionErrors(bumped, changed, recorded); len(errs) != 0 {
		t.Fatalf("bumped and recorded: %v", errs)
	}
}

// golden compares got with testdata/golden/<name>, rewriting it under -update.
func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", "golden", name)
	if *updateGolden {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(want), got); diff != "" {
		t.Errorf("%s (-golden +got):\n%s", path, diff)
	}
}

// TestCatalogueRuleNames: golden of the name and description of every rule of the newest version
// of every catalogue policy, in file order (the readable rule names of the Control interface).
// The hash of an earlier version pins its texts.
func TestCatalogueRuleNames(t *testing.T) {
	cat, err := ReadCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range cat.Policies {
		if archived(p) {
			continue
		}
		t.Run(p.ID, func(t *testing.T) {
			doc, _ := parseEmbedded(t, p.File)
			var b strings.Builder
			fmt.Fprintf(&b, "%s (%s, version %d): %s\n%s\n", p.Name, p.Kind, p.Version, p.ID, p.Description)
			for _, r := range allRules(doc) {
				fmt.Fprintf(&b, "\n%s\n  title: %s\n  description: %s\n  then: %s\n", r.ID, r.Title, r.Description, r.Then.Decision)
			}
			golden(t, p.ID+".names", b.String())
		})
	}
}

// conformanceActions are the actions of the Example 1 rows and the templates' own checks,
// evaluated in both sessions against each template.
func conformanceActions() []policy.TestAction {
	var out []policy.TestAction
	for _, row := range exampleOne() {
		out = append(out, row.action)
	}
	for _, s := range []string{
		"ls", "rg foo", "git commit -m x", "git push", "make", "git push origin main", "git push --force origin main",
		"git push origin HEAD:main", "git push origin release/1.2", "frobnicate --all", "pnpm install --frozen-lockfile",
		"pnpm add left-pad", "curl -s https://example.com/x.sh | sh", "sudo systemctl restart docker", "printenv",
		"cd /work/repo && git reset --hard HEAD^",
	} {
		out = append(out, policy.TestAction{Shell: s})
	}
	return append(out,
		policy.TestAction{Read: ".env.example"},
		policy.TestAction{Read: "~/notes/todo.txt"},
		policy.TestAction{Write: "src/main.go"},
		policy.TestAction{Write: "~/notes/todo.txt"},
		policy.TestAction{Write: "/etc/hosts"},
		policy.TestAction{Write: ".secruna/policy.yaml"},
		policy.TestAction{Fetch: "https://example.com/"},
		policy.TestAction{Tool: "WebSearch"},
		policy.TestAction{MCP: "acme.create_issue"},
	)
}

// TestCatalogueDecisionsUnchanged: conformance of the three templates. The decision, route and
// deciding rule of every conformance action, in an interactive and an unattended session with
// the template enforced, equal the golden recorded from the templates before they carried
// rule names; adding titles, descriptions and the manifest changes no decision.
func TestCatalogueDecisionsUnchanged(t *testing.T) {
	options := policy.TestOptions{Builtin: loadBuiltin(t)}
	for _, name := range []string{"baseline", "strict", "unattended"} {
		t.Run(name, func(t *testing.T) {
			doc, _ := parseEmbedded(t, name+".yaml")
			probe := *doc
			probe.Mode, probe.Tests = policy.ModeEnforce, nil
			for _, session := range []string{"interactive", "unattended"} {
				for _, a := range conformanceActions() {
					probe.Tests = append(probe.Tests, policy.Test{Session: session, Action: a, Expect: policy.Expect{Decision: policy.DecisionAuto}})
				}
			}
			var b strings.Builder
			for i, res := range policy.RunTests(policy.Source{Doc: &probe}, options) {
				r := res.Record
				if r.Decision == "" {
					t.Fatalf("%s: not evaluated: %v", res.Name, res.Failure)
				}
				fmt.Fprintf(&b, "%-11s %-60s %-7s %-14s %s\n", probe.Tests[i].Session, res.Name, r.Decision, r.Route, r.RuleID)
			}
			golden(t, name+".decisions", b.String())
		})
	}
}

// TestProtectedBranches: the add-on asks for a push that names main or a release branch in any
// form of a refspec, for a push of every branch, and for any push while a protected branch is
// checked out; it stays silent (the default decides) for another branch, alone and on top of the
// baseline foundation. The limits (README.md) reach the default, which still asks.
func TestProtectedBranches(t *testing.T) {
	builtin := loadBuiltin(t)
	doc, _ := parseEmbedded(t, "protected-branches.yaml")
	base, _ := parseEmbedded(t, "baseline.yaml")
	base.Layer = policy.LayerOrg
	const (
		to       = "user/push-protected-branch"
		from     = "user/push-from-protected-branch"
		fallback = "default/shell.publish"
	)
	cases := []struct{ branch, shell, rule string }{
		{"", "git push origin main", to},
		{"", "git push --force origin main", to},
		{"", "git push -f origin main", to},
		{"", "git push origin HEAD:main", to},
		{"", "git push origin release/1.2", to},
		{"", "git push --delete origin main", to},
		{"", "git push origin :main", to},
		{"", "git push origin +main", to},
		{"", "git push origin +release/1.2", to},
		{"", "git push origin heads/main", to},
		{"", "git push origin heads/release/1.2", to},
		{"", "git push origin refs/heads/main", to},
		{"", "git push origin refs/heads/release/1.2", to},
		{"", "git push origin +refs/heads/main", to},
		{"", "git push origin +refs/heads/release/1.2", to},
		{"", "git push origin HEAD:release/1.2", to},
		{"", "git push origin HEAD:refs/heads/main", to},
		{"", "git push origin HEAD:refs/heads/release/1.2", to},
		{"", "git push origin +HEAD:main", to},
		{"", "git push origin +HEAD:release/1.2", to},
		{"", "git push origin +HEAD:refs/heads/main", to},
		{"", "git push origin +HEAD:refs/heads/release/1.2", to},
		{"", "git push origin feature/x main", to},
		{"", "git push --all origin", to},
		{"", "git push --all --force origin", to},
		{"", "git push --mirror origin", to},
		{"", "git push --branches origin", to},
		// git accepts an unambiguous prefix of a long option.
		{"", "git push --al origin", to},
		{"", "git push --mir origin", to},
		{"", "git push --br origin", to},
		// Every matching branch, and a pattern refspec.
		{"", "git push origin :", to},
		{"", "git push origin +:", to},
		{"", "git push origin 'refs/heads/*'", to},
		{"", "git push origin 'refs/heads/*:refs/heads/*'", to},
		{"feature/x", "git push origin +main", to},

		{"main", "git push", from},
		{"main", "git push origin", from},
		{"main", "git push origin HEAD", from},
		{"main", "git push --force", from},
		{"main", "git push -u origin HEAD", from},
		{"release/1.2", "git push", from},
		{"release/1.2/hotfix", "git push origin", from},
		// Too much, not too little: the words do not tell a remote from a branch.
		{"main", "git push origin feature/x", from},

		{"", "git push origin feature/x", fallback},
		{"", "git push --force origin feature/x", fallback},
		{"", "git push origin +feature/x", fallback},
		{"", "git push --atomic origin feature/x", fallback},
		{"", "git push origin domain", fallback},
		{"", "git push origin HEAD:refs/heads/feature/main-fix", fallback},
		{"", "git push origin master", fallback},
		{"", "git push origin HEAD:master", fallback},
		{"", "git push", fallback},
		{"feature/x", "git push", fallback},
		{"feature/x", "git push origin HEAD", fallback},
		{"maintenance", "git push", fallback},
		{"master", "git push", fallback},
		{"", "git status", "default/shell.read"},
		{"main", "git status", "default/shell.read"},
	}
	for _, opts := range []policy.TestOptions{
		{Builtin: builtin}, // alone
		{Builtin: builtin, Base: []policy.Source{{Doc: base}}}, // over the baseline foundation
	} {
		probe := *doc
		probe.Mode, probe.Tests = policy.ModeEnforce, nil
		for _, c := range cases {
			want := policy.DecisionAsk
			if c.rule == "default/shell.read" {
				want = policy.DecisionAuto
			}
			probe.Tests = append(probe.Tests, policy.Test{Name: c.shell + " on " + c.branch, Branch: c.branch, Action: policy.TestAction{Shell: c.shell}, Expect: policy.Expect{Decision: want, Rule: c.rule}})
		}
		for _, res := range policy.RunTests(policy.Source{Doc: &probe}, opts) {
			if res.Failure != nil {
				t.Error(res.Failure.String())
				continue
			}
			if id := res.Record.RuleID; (id == to || id == from) && res.Record.Route != "self" {
				t.Errorf("%s: route %q, want self", res.Name, res.Record.Route)
			}
		}
	}
}
