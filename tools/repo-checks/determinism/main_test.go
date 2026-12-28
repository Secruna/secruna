// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// fakeBinary builds testdata/fakesecruna under the given name, which selects
// its renderer branch.
func fakeBinary(t *testing.T, name string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), name)
	out, err := exec.CommandContext(t.Context(), "go", "build", "-o", bin, "./testdata/fakesecruna").CombinedOutput()
	if err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

func runTool(ctx context.Context, args ...string) (int, string) {
	var out bytes.Buffer
	code := run(ctx, args, strings.NewReader(""), &out, &out)
	return code, out.String()
}

// scanLeg scans testdata/root with bin in a work directory under parent and
// returns the output directory.
func scanLeg(t *testing.T, bin, parent string) string {
	t.Helper()
	out := filepath.Join(parent, "out")
	code, log := runTool(t.Context(), "scan", "-bin", bin, "-root", "testdata/root", "-min", "6", "-work", filepath.Join(parent, "work"), "-out", out)
	if code != 0 {
		t.Fatalf("scan exit %d:\n%s", code, log)
	}
	return out
}

// TestScanListsEveryFixtureWithATree: the corpus fixtures and rule cases with
// a tree/ or home/ are scanned, in byte order, including both scopes together.
func TestScanListsEveryFixtureWithATree(t *testing.T) {
	out := scanLeg(t, fakeBinary(t, "stable"), t.TempDir())
	sums, err := os.ReadFile(filepath.Join(out, sumsFile))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range strings.Split(strings.TrimSpace(string(sums)), "\n") {
		got = append(got, l[strings.Index(l, "  ")+2:])
	}
	want := []string{
		"corpus/one.all.json", "corpus/one.all.sarif", "corpus/one.json", "corpus/one.sarif",
		"corpus/one.user.json", "corpus/one.user.sarif", "corpus/useronly.user.json", "corpus/useronly.user.sarif",
		"rules/SCN-900.tests/tp-1.json", "rules/SCN-900.tests/tp-1.sarif",
		"rules/SCN-900.tests/useronly.user.json", "rules/SCN-900.tests/useronly.user.sarif",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("%s (-want +got):\n%s", sumsFile, diff)
	}
}

// TestCompareIdenticalLegs: two checkout-like work directories with different
// absolute paths give identical hashes, and the hash table is printed.
func TestCompareIdenticalLegs(t *testing.T) {
	bin := fakeBinary(t, "stable")
	a := scanLeg(t, bin, t.TempDir())
	b := scanLeg(t, bin, filepath.Join(t.TempDir(), "a", "longer", "path"))
	code, log := runTool(t.Context(), "compare", "first="+a, "second="+b)
	if code != 0 {
		t.Fatalf("compare exit %d, want 0:\n%s", code, log)
	}
	for _, want := range []string{"corpus/one.json", "rules/SCN-900.tests/tp-1.sarif", "first", "second", "identical"} {
		if !strings.Contains(log, want) {
			t.Errorf("log lacks %q:\n%s", want, log)
		}
	}
}

// TestCompareCatchesMapOrder: a renderer branch that
// depends on map iteration order makes the comparison fail and print the
// first differing fixture with a unified diff of its JSON. Go randomises map
// iteration; a few attempts make an accidental equal order negligible.
func TestCompareCatchesMapOrder(t *testing.T) {
	bin := fakeBinary(t, "maporder")
	for range 10 {
		a := scanLeg(t, bin, t.TempDir())
		b := scanLeg(t, bin, t.TempDir())
		code, log := runTool(t.Context(), "compare", "first="+a, "second="+b)
		if code == 0 {
			continue
		}
		if code != 1 {
			t.Fatalf("compare exit %d, want 1:\n%s", code, log)
		}
		for _, want := range []string{"first difference: corpus/one.all.json", "--- first/corpus/one.all.json", "+++ second/corpus/one.all.json", "@@ -"} {
			if !strings.Contains(log, want) {
				t.Errorf("log lacks %q:\n%s", want, log)
			}
		}
		return
	}
	t.Fatal("ten map-order runs compared equal")
}

// TestPackRoundTrip: a packed leg compares equal with its directory.
func TestPackRoundTrip(t *testing.T) {
	a := scanLeg(t, fakeBinary(t, "stable"), t.TempDir())
	code, packed := runTool(t.Context(), "pack", a)
	if code != 0 {
		t.Fatalf("pack exit %d: %s", code, packed)
	}
	// The comparing job concatenates the values of pack_1 … pack_8.
	var joined strings.Builder
	for i, line := range strings.Split(strings.TrimSuffix(packed, "\n"), "\n") {
		value, ok := strings.CutPrefix(line, fmt.Sprintf("pack_%d=", i+1))
		if !ok || i >= packChunks {
			t.Fatalf("pack line %d is %q", i+1, line)
		}
		joined.WriteString(value)
	}
	file := filepath.Join(t.TempDir(), "leg.b64")
	if err := os.WriteFile(file, []byte(joined.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, log := runTool(t.Context(), "compare", "dir="+a, "packed="+file); code != 0 {
		t.Fatalf("compare exit %d, want 0:\n%s", code, log)
	}
}

// TestPackComparesSARIFByHash: a pack carries no SARIF content, yet a SARIF
// file that differs from the packed leg's recorded hash still fails.
func TestPackComparesSARIFByHash(t *testing.T) {
	bin := fakeBinary(t, "stable")
	a := scanLeg(t, bin, t.TempDir())
	code, packed := runTool(t.Context(), "pack", a)
	if code != 0 {
		t.Fatalf("pack exit %d: %s", code, packed)
	}
	var joined strings.Builder
	for _, line := range strings.Split(strings.TrimSuffix(packed, "\n"), "\n") {
		_, value, _ := strings.Cut(line, "=")
		joined.WriteString(value)
	}
	file := filepath.Join(t.TempDir(), "leg.b64")
	if err := os.WriteFile(file, []byte(joined.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	files, err := unpack(file)
	if err != nil {
		t.Fatal(err)
	}
	for name := range files {
		if strings.HasSuffix(name, hashOnlyExt) {
			t.Errorf("the pack carries %s", name)
		}
	}

	// b differs from a only in one SARIF file, with SHA256SUMS updated.
	b := scanLeg(t, bin, t.TempDir())
	sarif := filepath.Join(b, "corpus", "one.sarif")
	old, err := os.ReadFile(sarif)
	if err != nil {
		t.Fatal(err)
	}
	changed := append(old, ' ')
	if err := os.WriteFile(sarif, changed, 0o600); err != nil { //nolint:gosec // G703: a file of the test's own temp leg
		t.Fatal(err)
	}
	sums, err := os.ReadFile(filepath.Join(b, sumsFile))
	if err != nil {
		t.Fatal(err)
	}
	oldSum, newSum := sha256.Sum256(old), sha256.Sum256(changed)
	sums = bytes.Replace(sums, []byte(hex.EncodeToString(oldSum[:])+"  corpus/one.sarif"), []byte(hex.EncodeToString(newSum[:])+"  corpus/one.sarif"), 1)
	if err := os.WriteFile(filepath.Join(b, sumsFile), sums, 0o600); err != nil { //nolint:gosec // G703: a file of the test's own temp leg
		t.Fatal(err)
	}
	code, log := runTool(t.Context(), "compare", "dir="+b, "packed="+file)
	if code != 1 || !strings.Contains(log, "first difference: corpus/one.sarif") || !strings.Contains(log, "compared by hash only") {
		t.Fatalf("compare exit %d, want 1 naming corpus/one.sarif by hash:\n%s", code, log)
	}
}

// TestUnpackRefusesOversizedPack: a pack file larger than the step outputs of
// pack can hold is refused before it is decoded, even when its content is a
// valid pack (base64 ignores the line breaks that pad it here); one of exactly
// that size is read.
func TestUnpackRefusesOversizedPack(t *testing.T) {
	a := scanLeg(t, fakeBinary(t, "stable"), t.TempDir())
	code, packed := runTool(t.Context(), "pack", a)
	if code != 0 {
		t.Fatalf("pack exit %d: %s", code, packed)
	}
	var joined strings.Builder
	for _, line := range strings.Split(strings.TrimSuffix(packed, "\n"), "\n") {
		_, value, _ := strings.Cut(line, "=")
		joined.WriteString(value)
	}
	file := filepath.Join(t.TempDir(), "leg.b64")
	for _, tc := range []struct {
		size, code int
		want       string
	}{
		{packChunks * chunkBytes, 0, "identical"},
		{packChunks*chunkBytes + 1, kit.ExitCannotRun, "larger than"},
	} {
		padded := joined.String() + strings.Repeat("\n", tc.size-joined.Len())
		if err := os.WriteFile(file, []byte(padded), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, log := runTool(t.Context(), "compare", "dir="+a, "packed="+file); code != tc.code || !strings.Contains(log, tc.want) {
			t.Errorf("pack of %d bytes: exit %d, want %d with %q:\n%s", tc.size, code, tc.code, tc.want, log)
		}
	}
}

// rewrite changes one output of a leg and records its new hash in SHA256SUMS,
// as a scan on another OS would.
func rewrite(t *testing.T, leg, file string) {
	t.Helper()
	name := filepath.Join(leg, filepath.FromSlash(file))
	old, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	changed := append(slices.Clone(old), ' ')
	if err := os.WriteFile(name, changed, 0o600); err != nil { //nolint:gosec // G703: a file of the test's own temp leg
		t.Fatal(err)
	}
	sums, err := os.ReadFile(filepath.Join(leg, sumsFile))
	if err != nil {
		t.Fatal(err)
	}
	oldSum, newSum := sha256.Sum256(old), sha256.Sum256(changed)
	sums = bytes.Replace(sums, []byte(hex.EncodeToString(oldSum[:])+"  "+file+"\n"), []byte(hex.EncodeToString(newSum[:])+"  "+file+"\n"), 1)
	if err := os.WriteFile(filepath.Join(leg, sumsFile), sums, 0o600); err != nil { //nolint:gosec // G703: a file of the test's own temp leg
		t.Fatal(err)
	}
}

// TestCompareAcrossOS: across operating systems, user- and all-scope results
// may differ but must be present in every leg; repository-scope results must
// still be identical, and without -across-os every difference fails.
func TestCompareAcrossOS(t *testing.T) {
	bin := fakeBinary(t, "stable")
	a := scanLeg(t, bin, t.TempDir())

	userOnly := scanLeg(t, bin, t.TempDir())
	for _, file := range []string{"corpus/one.user.json", "corpus/one.all.json", "corpus/one.all.sarif", "rules/SCN-900.tests/useronly.user.sarif"} {
		rewrite(t, userOnly, file)
	}
	code, log := runTool(t.Context(), "compare", "-across-os", "linux="+a, "windows="+userOnly)
	if code != 0 || !strings.Contains(log, "per OS") || !strings.Contains(log, "compared on each OS only") {
		t.Fatalf("user- and all-scope differences across OSes: exit %d, want 0 with per-OS rows:\n%s", code, log)
	}
	if code, log := runTool(t.Context(), "compare", "first="+a, "second="+userOnly); code != 1 || !strings.Contains(log, "first difference: corpus/one.all.json") {
		t.Fatalf("the same differences on one OS: exit %d, want 1 naming corpus/one.all.json:\n%s", code, log)
	}

	repo := scanLeg(t, bin, t.TempDir())
	rewrite(t, repo, "corpus/one.json")
	if code, log := runTool(t.Context(), "compare", "-across-os", "linux="+a, "macos="+repo); code != 1 || !strings.Contains(log, "first difference: corpus/one.json") {
		t.Fatalf("a repository-scope difference across OSes: exit %d, want 1 naming corpus/one.json:\n%s", code, log)
	}

	missing := scanLeg(t, bin, t.TempDir())
	if err := os.Remove(filepath.Join(missing, "corpus", "one.user.json")); err != nil {
		t.Fatal(err)
	}
	sums, err := os.ReadFile(filepath.Join(missing, sumsFile))
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	for _, line := range strings.SplitAfter(string(sums), "\n") {
		if !strings.HasSuffix(line, "  corpus/one.user.json\n") {
			kept = append(kept, line)
		}
	}
	if err := os.WriteFile(filepath.Join(missing, sumsFile), []byte(strings.Join(kept, "")), 0o600); err != nil { //nolint:gosec // G703: a file of the test's own temp leg
		t.Fatal(err)
	}
	if code, log := runTool(t.Context(), "compare", "-across-os", "linux="+a, "macos="+missing); code != 1 || !strings.Contains(log, "first difference: corpus/one.user.json") {
		t.Fatalf("a user-scope result absent on one OS: exit %d, want 1 naming corpus/one.user.json:\n%s", code, log)
	}
}

// TestScopes: -scopes user,all scans only those outputs, and compare -scopes
// user,all compares such a leg with a full leg on those outputs alone.
func TestScopes(t *testing.T) {
	bin := fakeBinary(t, "stable")
	full := scanLeg(t, bin, t.TempDir())
	part := filepath.Join(t.TempDir(), "out")
	if code, log := runTool(t.Context(), "scan", "-scopes", "user,all", "-bin", bin, "-root", "testdata/root", "-work", filepath.Join(t.TempDir(), "w"), "-out", part); code != 0 {
		t.Fatalf("scan -scopes user,all exit %d:\n%s", code, log)
	}
	sums, err := os.ReadFile(filepath.Join(part, sumsFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(sums)), "\n") {
		if _, file, _ := strings.Cut(line, "  "); scopeOf(file) == "repo" {
			t.Errorf("scan -scopes user,all wrote %s", file)
		}
	}
	code, log := runTool(t.Context(), "compare", "-scopes", "user,all", "first="+full, "second="+part)
	if code != 0 || strings.Contains(log, "corpus/one.json ") {
		t.Fatalf("compare -scopes user,all exit %d, want 0 without repository rows:\n%s", code, log)
	}
	if code, log := runTool(t.Context(), "compare", "first="+full, "second="+part); code != 1 {
		t.Fatalf("compare of all scopes with a partial leg: exit %d, want 1:\n%s", code, log)
	}
	for name, args := range map[string][]string{
		"unknown scope":         {"scan", "-scopes", "org", "-bin", bin, "-root", "testdata/root", "-work", t.TempDir(), "-out", t.TempDir()},
		"repeated scope":        {"compare", "-scopes", "user,user", "first=" + full, "second=" + part},
		"across-os with scopes": {"compare", "-across-os", "-scopes", "repo", "first=" + full, "second=" + part},
	} {
		if code, log := runTool(t.Context(), args...); code == 0 {
			t.Errorf("%s: exit 0, want non-zero:\n%s", name, log)
		}
	}
}

// TestFailsClosed: a failing scanner, too few legs, an empty or missing leg,
// a file missing in one leg, a file that does not match its recorded hash and
// an unreadable pack never pass.
func TestFailsClosed(t *testing.T) {
	ctx := t.Context()
	if code, log := runTool(ctx, "scan", "-bin", fakeBinary(t, "failing"), "-root", "testdata/root", "-min", "6", "-work", t.TempDir(), "-out", t.TempDir()); code == 0 {
		t.Errorf("scan with a failing binary passed:\n%s", log)
	}
	if code, log := runTool(ctx, "scan", "-bin", fakeBinary(t, "stable"), "-root", t.TempDir(), "-min", "1", "-work", t.TempDir(), "-out", t.TempDir()); code == 0 {
		t.Errorf("scan of a root without fixtures passed:\n%s", log)
	}

	bin := fakeBinary(t, "stable")
	a := scanLeg(t, bin, t.TempDir())
	missing := scanLeg(t, bin, t.TempDir())
	if err := os.Remove(filepath.Join(missing, "corpus", "one.sarif")); err != nil {
		t.Fatal(err)
	}
	tampered := scanLeg(t, bin, t.TempDir())
	if err := os.WriteFile(filepath.Join(tampered, "corpus", "one.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	unrecorded := scanLeg(t, bin, t.TempDir())
	if err := os.WriteFile(filepath.Join(unrecorded, sumsFile), []byte("0000  corpus/one.json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	garbage := filepath.Join(t.TempDir(), "garbage.b64")
	if err := os.WriteFile(garbage, []byte("not base64"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"no leg":             {"compare"},
		"one leg":            {"compare", "a=" + a},
		"empty leg":          {"compare", "a=" + a, "b=" + t.TempDir()},
		"absent leg":         {"compare", "a=" + a, "b=" + filepath.Join(t.TempDir(), "absent")},
		"leg without name":   {"compare", "a=" + a, missing},
		"file missing":       {"compare", "a=" + a, "b=" + missing},
		"hash mismatch":      {"compare", "a=" + a, "b=" + tampered},
		"fewer files":        {"compare", "a=" + a, "b=" + unrecorded},
		"garbage pack":       {"compare", "a=" + a, "b=" + garbage},
		"unknown command":    {"frobnicate"},
		"across-os, one leg": {"compare", "-across-os", "a=" + a},
		"pack without a dir": {"pack"},
	} {
		if code, log := runTool(ctx, args...); code == 0 {
			t.Errorf("%s: exit 0, want non-zero:\n%s", name, log)
		}
	}
}

func TestUnifiedDiff(t *testing.T) {
	got := unifiedDiff("a", "b", []byte("1\n2\n3\n4\n5\n6\n7\n8\n9\n"), []byte("1\n2\n3\n4\nX\n6\n7\n8\n9\n"))
	want := "--- a\n+++ b\n@@ -2,7 +2,7 @@\n 2\n 3\n 4\n-5\n+X\n 6\n 7\n 8\n"
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("unified diff (-want +got):\n%s", diff)
	}
}

// The renderer records only the files of the requested scope. User results
// must contain the materialised home, with no files from another fixture.
func TestScanUserInputs(t *testing.T) {
	out := scanLeg(t, fakeBinary(t, "stable"), t.TempDir())
	for _, tc := range []struct {
		file, homeFile string
		repo           bool
	}{
		{"corpus/one.json", "", true},
		{"corpus/one.user.json", "home/.claude/settings.json", false},
		{"corpus/one.all.json", "home/.claude/settings.json", true},
		{"corpus/useronly.user.json", "home/notes.txt", false},
		{"rules/SCN-900.tests/useronly.user.json", "home/rule.txt", false},
	} {
		t.Run(tc.file, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(out, filepath.FromSlash(tc.file)))
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]int64
			if err := json.Unmarshal(data, &got); err != nil {
				t.Fatal(err)
			}
			_, repo := got["repo/.claude/settings.json"]
			if repo != tc.repo {
				t.Errorf("repository present = %v, want %v", repo, tc.repo)
			}
			homes := map[string]int64{}
			for k, v := range got {
				if strings.HasPrefix(k, "home/") {
					homes[k] = v
				}
			}
			want := map[string]int64{}
			if tc.homeFile != "" {
				want[tc.homeFile] = 8
			}
			if diff := cmp.Diff(want, homes); diff != "" {
				t.Errorf("home inputs (-want +got):\n%s", diff)
			}
		})
	}
}

func TestCompareCatchesHomePathLeak(t *testing.T) {
	for _, scope := range []string{"user", "all"} {
		for _, format := range []string{"json", "sarif"} {
			t.Run(scope+"/"+format, func(t *testing.T) {
				bin := fakeBinary(t, "homeleak-"+scope+"-"+format)
				a := scanLeg(t, bin, t.TempDir())
				b := scanLeg(t, bin, filepath.Join(t.TempDir(), "longer", "path"))
				code, log := runTool(t.Context(), "compare", "first="+a, "second="+b)
				if code != 1 {
					t.Fatalf("home-path leak: compare exit %d, want 1", code)
				}
				file := "corpus/one." + scope + "." + format
				for _, want := range []string{"first difference: " + file, "--- first/" + file, "+++ second/" + file, "@@ -"} {
					if !strings.Contains(log, want) {
						t.Errorf("log lacks %q", want)
					}
				}
			})
		}
	}
}

// Exercise the real scanner so user units and findings must reach both formats.
func TestScanRealUserScopes(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "secruna")
	out, err := exec.CommandContext(t.Context(), "go", "build", "-o", bin, "../../../cmd/secruna").CombinedOutput()
	if err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	root := t.TempDir()
	for _, name := range []string{"mixed", "useronly"} {
		dir := filepath.Join(root, "testdata", "fixtures", "corpus", name)
		if err := writeFile(filepath.Join(dir, "home", "dot-claude", "settings.json"), []byte(`{"permissions":{"defaultMode":"bypassPermissions"}}`)); err != nil {
			t.Fatal(err)
		}
		if name == "mixed" {
			if err := writeFile(filepath.Join(dir, "tree", "dot-claude", "settings.json"), []byte(`{}`)); err != nil {
				t.Fatal(err)
			}
		}
	}
	var legs []string
	for _, parent := range []string{t.TempDir(), filepath.Join(t.TempDir(), "longer", "path")} {
		dst := filepath.Join(parent, "out")
		code, log := runTool(t.Context(), "scan", "-bin", bin, "-root", root, "-min", "4", "-work", filepath.Join(parent, "work"), "-out", dst)
		if code != 0 {
			t.Fatalf("scan exit %d: %s", code, log)
		}
		t.Log(strings.TrimSpace(log))
		legs = append(legs, dst)
		for _, name := range []string{"mixed.user", "mixed.all", "useronly.user"} {
			for _, format := range []string{"json", "sarif"} {
				data, err := os.ReadFile(filepath.Join(dst, "corpus", name+"."+format))
				if err != nil {
					t.Fatal(err)
				}
				var result struct {
					Findings []struct {
						RuleID string `json:"rule_id"`
						Unit   string
					}
					Runs []struct {
						Results []struct {
							RuleID string `json:"ruleId"`
						}
					}
				}
				if err := json.Unmarshal(data, &result); err != nil {
					t.Fatal(err)
				}
				found := false
				for _, finding := range result.Findings {
					found = found || (finding.RuleID == "SCN-104" && finding.Unit == "user")
				}
				for _, run := range result.Runs {
					for _, finding := range run.Results {
						found = found || finding.RuleID == "SCN-104"
					}
				}
				if !found {
					t.Errorf("%s.%s lacks user finding", name, format)
				}
			}
		}
	}
	code, log := runTool(t.Context(), "compare", "first="+legs[0], "second="+legs[1])
	if code != 0 {
		t.Fatalf("compare exit %d:\n%s", code, log)
	}
	t.Log(log)
}

func TestScanRejectsInvalidHome(t *testing.T) {
	bin := fakeBinary(t, "stable")
	for _, name := range []string{"not-directory", "oversized-file"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "testdata", "fixtures", "corpus", "bad")
			if err := writeFile(filepath.Join(dir, "tree", "notes.txt"), []byte("text")); err != nil {
				t.Fatal(err)
			}
			file, data := filepath.Join(dir, "home"), []byte("text")
			if name == "oversized-file" {
				file = filepath.Join(file, "notes.txt")
				data = make([]byte, maxFileBytes+1)
			}
			if err := writeFile(file, data); err != nil {
				t.Fatal(err)
			}
			out := t.TempDir()
			code, log := runTool(t.Context(), "scan", "-bin", bin, "-root", root, "-min", "1", "-work", t.TempDir(), "-out", out)
			if code != 2 {
				t.Fatalf("scan exit %d, want 2: %s", code, log)
			}
			if _, err := os.Stat(filepath.Join(out, sumsFile)); !os.IsNotExist(err) {
				t.Fatalf("invalid input published a manifest: %v", err)
			}
		})
	}
}

func TestFixtureScopeNameCollision(t *testing.T) {
	root := t.TempDir()
	for _, input := range []string{"one/home", "one.user/tree"} {
		if err := os.MkdirAll(filepath.Join(root, "testdata", "fixtures", "corpus", filepath.FromSlash(input)), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, _, err := fixtures(root); err == nil {
		t.Fatal("ambiguous scope names silently omit a fixture")
	}

	// A repository-only fixture named like a scope output would be compared
	// as a user- or all-scope result across OSes.
	for _, name := range []string{"two.user", "two.all"} {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "testdata", "fixtures", "corpus", name, "tree"), 0o750); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := fixtures(root); err == nil {
			t.Errorf("fixture %s accepted", name)
		}
	}
}

// commonModule writes a module example.test/m whose package p declares tests
// in files for both, one or none of linux and windows, and returns its root.
func commonModule(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"go.mod":                  "module example.test/m // comment\n\ngo 1.27\n",
		"p/p.go":                  "package p\n",
		"p/a_test.go":             "package p\n\nimport \"testing\"\n\nfunc TestBoth(t *testing.T) {}\n\nfunc FuzzBoth(f *testing.F) {}\n\ntype x struct{}\n\nfunc (x) TestMethodUnix() {}\n",
		"p/split_unix_test.go":    "//go:build unix\n\npackage p\n\nimport \"testing\"\n\nfunc TestSplit(t *testing.T) {}\n\nfunc TestUnixOnly(t *testing.T) {}\n",
		"p/split_windows_test.go": "package p\n\nimport \"testing\"\n\nfunc TestSplit(t *testing.T) {}\n\nfunc TestWindowsOnly(t *testing.T) {}\n",
		"p/ext_test.go":           "package p_test\n\nimport \"testing\"\n\nfunc TestExternal(t *testing.T) {}\n",
		"p/linux_test.go":         "//go:build linux\n\npackage p_test\n\nimport \"testing\"\n\nfunc TestLinuxExternal(t *testing.T) {}\n",
		"p/tagged_test.go":        "//go:build integration\n\npackage p\n\nimport \"testing\"\n\nfunc TestIntegration(t *testing.T) {}\n",
		"p/arm_arm64_test.go":     "package p\n\nimport \"testing\"\n\nfunc TestArm(t *testing.T) {}\n",
		"p/race_test.go":          "//go:build race\n\npackage p\n\nimport \"testing\"\n\nfunc TestRace(t *testing.T) {}\n",
	}
	for name, content := range files {
		if err := writeFile(filepath.Join(root, filepath.FromSlash(name)), []byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// runCommon writes list to a file, runs common on root and returns the exit
// code, the report and the kept list.
func runCommon(t *testing.T, root, list string, flags ...string) (int, string, string) {
	t.Helper()
	dir := t.TempDir()
	in, out := filepath.Join(dir, "passed.txt"), filepath.Join(dir, "common.txt")
	if err := os.WriteFile(in, []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	args := append(append([]string{"common", "-root", root}, flags...), "-out", out, in)
	code, report := runTool(t.Context(), args...)
	kept, err := os.ReadFile(out)
	if err != nil && code == 0 {
		t.Fatal(err)
	}
	return code, report, string(kept)
}

// TestCommonKeepsTestsBuiltForBothOS: of a list of passed tests, the tests
// declared in a file built for Linux and for Windows stay, in the internal and
// the external test package and with their subtests; a test declared only in a
// unix, linux or windows file is left out and named in the report.
func TestCommonKeepsTestsBuiltForBothOS(t *testing.T) {
	root := commonModule(t)
	list := strings.Join([]string{
		"example.test/m/p FuzzBoth",
		"example.test/m/p TestBoth",
		"example.test/m/p TestBoth/sub/deeper",
		"example.test/m/p TestExternal",
		"example.test/m/p TestLinuxExternal",
		"example.test/m/p TestSplit",
		"example.test/m/p TestUnixOnly",
		"example.test/m/p TestUnixOnly/case",
		"example.test/m/p TestWindowsOnly",
	}, "\n") + "\n"
	code, report, kept := runCommon(t, root, list)
	if code != 0 {
		t.Fatalf("common exit %d:\n%s", code, report)
	}
	wantKept := "example.test/m/p FuzzBoth\nexample.test/m/p TestBoth\nexample.test/m/p TestBoth/sub/deeper\nexample.test/m/p TestExternal\nexample.test/m/p TestSplit\n"
	if diff := cmp.Diff(wantKept, kept); diff != "" {
		t.Errorf("kept (-want +got):\n%s", diff)
	}
	wantReport := "determinism: excluded, built for linux only: example.test/m/p TestLinuxExternal\n" +
		"determinism: excluded, built for linux only: example.test/m/p TestUnixOnly\n" +
		"determinism: excluded, built for linux only: example.test/m/p TestUnixOnly/case\n" +
		"determinism: excluded, built for windows only: example.test/m/p TestWindowsOnly\n" +
		"determinism: 5 of 9 passed tests are built for linux and windows; 4 built for only some of them are excluded\n"
	if diff := cmp.Diff(wantReport, report); diff != "" {
		t.Errorf("report (-want +got):\n%s", diff)
	}

	// Another pair of systems: darwin builds the unix file too, so only the
	// linux test is left out (a windows test would be declared for neither).
	list = strings.Replace(list, "example.test/m/p TestWindowsOnly\n", "", 1)
	code, report, kept = runCommon(t, root, list, "-goos", "darwin,linux")
	if code != 0 || !strings.Contains(kept, " TestUnixOnly/case\n") || strings.Contains(kept, "TestLinuxExternal") || !strings.Contains(report, "7 of 8 passed tests") {
		t.Errorf("-goos darwin,linux: exit %d, kept:\n%s\nreport:\n%s", code, kept, report)
	}
}

// TestCommonFailsClosed: a list the filter cannot read, a test it cannot
// find and an empty result fail and write no list.
func TestCommonFailsClosed(t *testing.T) {
	root := commonModule(t)
	broken := commonModule(t)
	if err := os.WriteFile(filepath.Join(broken, "p", "bad_test.go"), []byte("package p\n\nfunc {\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		root, list string
		flags      []string
		want       string
	}{
		"empty list":             {root, "", nil, "no test of the 0 lines"},
		"only one-OS tests":      {root, "example.test/m/p TestUnixOnly\nexample.test/m/p TestWindowsOnly\n", nil, "no test of the 2 lines"},
		"no test name":           {root, "example.test/m/p\n", nil, "line 1"},
		"blank line":             {root, "example.test/m/p TestBoth\n\n", nil, "line 2"},
		"name not a function":    {root, "example.test/m/p /sub\n", nil, "line 1"},
		"package outside module": {root, "example.test/other TestBoth\n", nil, "not in module example.test/m"},
		"package prefix only":    {root, "example.test/mx TestBoth\n", nil, "not in module example.test/m"},
		"package not on disk":    {root, "example.test/m/q TestBoth\n", nil, "no directory"},
		"test declared nowhere":  {root, "example.test/m/p TestBoth\nexample.test/m/p TestMissing\n", nil, "declares no TestMissing"},
		"tag of no runner":       {root, "example.test/m/p TestBoth\nexample.test/m/p TestIntegration\n", nil, "declares no TestIntegration"},
		"other architecture":     {root, "example.test/m/p TestBoth\nexample.test/m/p TestArm\n", nil, "declares no TestArm"},
		"race build only":        {root, "example.test/m/p TestBoth\nexample.test/m/p TestRace\n", nil, "declares no TestRace"},
		"method is no test":      {root, "example.test/m/p TestBoth\nexample.test/m/p TestMethodUnix\n", nil, "declares no TestMethodUnix"},
		"unparsable test file":   {broken, "example.test/m/p TestBoth\n", nil, "bad_test.go"},
		"no go.mod":              {t.TempDir(), "example.test/m/p TestBoth\n", nil, "go.mod"},
		"empty goos":             {root, "example.test/m/p TestBoth\n", []string{"-goos", ""}, "-goos"},
		"repeated goos":          {root, "example.test/m/p TestBoth\n", []string{"-goos", "linux,linux"}, "-goos"},
		"malformed goos":         {root, "example.test/m/p TestBoth\n", []string{"-goos", "linux,Windows"}, "-goos"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			code, report, kept := runCommon(t, c.root, c.list, c.flags...)
			if code != 2 || !strings.Contains(report, c.want) || kept != "" {
				t.Errorf("exit %d, want 2 with %q; report:\n%s\nkept:\n%s", code, c.want, report, kept)
			}
		})
	}
	for name, args := range map[string][]string{
		"no -out":     {"common", "-root", root, filepath.Join(root, "go.mod")},
		"no list":     {"common", "-root", root, "-out", filepath.Join(t.TempDir(), "o")},
		"two lists":   {"common", "-root", root, "-out", filepath.Join(t.TempDir(), "o"), "a", "b"},
		"absent list": {"common", "-root", root, "-out", filepath.Join(t.TempDir(), "o"), filepath.Join(root, "absent")},
	} {
		if code, out := runTool(t.Context(), args...); code != 2 {
			t.Errorf("%s: exit %d, want 2:\n%s", name, code, out)
		}
	}
}

// TestScanRefusesTooFewFixtures: a missing floor, or fewer fixture scopes than
// the floor (a narrowed glob, a renamed corpus, a sparse checkout), never
// publishes a manifest.
func TestScanRefusesTooFewFixtures(t *testing.T) {
	bin := fakeBinary(t, "stable")
	for name, floor := range map[string][]string{"no floor": nil, "zero": {"-min", "0"}, "above": {"-min", "7"}, "garbage": {"-min", "x"}} {
		out := t.TempDir()
		args := append([]string{"scan", "-bin", bin, "-root", "testdata/root", "-work", t.TempDir(), "-out", out}, floor...)
		if code, log := runTool(t.Context(), args...); code != kit.ExitCannotRun {
			t.Errorf("%s: exit %d, want %d:\n%s", name, code, kit.ExitCannotRun, log)
		}
		if _, err := os.Stat(filepath.Join(out, sumsFile)); !os.IsNotExist(err) {
			t.Errorf("%s: published a manifest: %v", name, err)
		}
	}
}

// TestFixturesRefuseCaseWithoutInput: a case directory with no tree/, home/
// or managed/ (for example cases nested one level deeper) is an error, not a
// silently smaller corpus; a managed-only or PENDING case is listed as not
// scanned.
func TestFixturesRefuseCaseWithoutInput(t *testing.T) {
	scans, _, skipped, err := fixtures("testdata/root")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"corpus/driveonly (system paths only)", "corpus/pending (PENDING)", "rules/SCN-900.tests/managedonly (system paths only)"}
	if diff := cmp.Diff(want, skipped); diff != "" {
		t.Errorf("skipped cases (-want +got):\n%s", diff)
	}
	if len(scans) != 6 {
		t.Errorf("%d scans, want 6", len(scans))
	}
	_, log := runTool(t.Context(), "scan", "-bin", fakeBinary(t, "stable"), "-root", "testdata/root", "-min", "6", "-work", t.TempDir(), "-out", t.TempDir())
	if !strings.Contains(log, strings.Join(want, ", ")) {
		t.Errorf("the scan log does not name the skipped cases:\n%s", log)
	}

	root := t.TempDir()
	for _, p := range []string{"rules/SCN-1.tests/tp-1/tree/a.yml", "rules/SCN-1.tests/group/tp-2/tree/a.yml"} {
		if err := writeFile(filepath.Join(root, filepath.FromSlash(p)), []byte("a: 1\n")); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, _, err := fixtures(root); err == nil || !strings.Contains(err.Error(), "group") {
		t.Fatalf("a case without an input passed: %v", err)
	}
}

// TestFixturesCoverRuleCatalogue: a rule file without a scanned case (a
// renamed .tests directory, a sparse checkout, only system-path cases) is an
// error that names every such rule, however many other fixtures there are.
func TestFixturesCoverRuleCatalogue(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{
		"rules/SCN-1.yaml", "rules/SCN-1.tests/tp-1/tree/a.yml",
		"rules/SCN-2.yaml", "rules/SCN-2.tests/tp-1/home/a.yml",
	} {
		if err := writeFile(filepath.Join(root, filepath.FromSlash(p)), []byte("a: 1\n")); err != nil {
			t.Fatal(err)
		}
	}
	if _, names, _, err := fixtures(root); err != nil || len(names) != 2 {
		t.Fatalf("a covered catalogue: %d scans, %v; want 2", len(names), err)
	}
	for _, p := range []string{
		"rules/SCN-3.yaml", "rules/SCN-3.cases/tp-1/tree/a.yml",
		"rules/SCN-4.yaml", "rules/SCN-4.tests/tp-1/managed/a.yml",
	} {
		if err := writeFile(filepath.Join(root, filepath.FromSlash(p)), []byte("a: 1\n")); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, _, err := fixtures(root); err == nil || !strings.Contains(err.Error(), "SCN-3, SCN-4") || strings.Contains(err.Error(), "SCN-1") {
		t.Fatalf("want an error that names SCN-3 and SCN-4 only, got: %v", err)
	}
}

// TestEOL: the working tree keeps the line endings of the index for every
// file; a converted file, a missing worktree file, a malformed line or an
// empty listing fails.
func TestEOL(t *testing.T) {
	for _, tc := range []struct {
		name, in, named string
		want            int
	}{
		{"same", "i/lf    w/lf    attr/-text            \ttestdata/a.json\ni/none  w/none  attr/-text            \trules/x.tests/tp-8/tree/a\ni/-text w/-text attr/-text            \ttestdata/bomb.gz\n", "", kit.ExitClean},
		{"crlf in the worktree", "i/lf    w/lf    attr/-text            \ttestdata/a\ni/lf    w/crlf  attr/text eol=crlf    \trules/b\n", "rules/b", kit.ExitViolation},
		{"absent in the worktree", "i/lf    w/      attr/-text            \ttestdata/c\n", "testdata/c", kit.ExitViolation},
		{"malformed", "i/lf w/lf\n", "", kit.ExitCannotRun},
		{"empty", "", "", kit.ExitCannotRun},
	} {
		var out bytes.Buffer
		if code := run(t.Context(), []string{"eol"}, strings.NewReader(tc.in), &out, &out); code != tc.want {
			t.Errorf("%s: exit %d, want %d:\n%s", tc.name, code, tc.want, out.String())
		}
		if !strings.Contains(out.String(), tc.named) || (tc.want == kit.ExitViolation && strings.Contains(out.String(), "testdata/a\n")) {
			t.Errorf("%s: want only %q named:\n%s", tc.name, tc.named, out.String())
		}
	}
}
