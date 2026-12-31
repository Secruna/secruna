// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/pkg/canon"
)

// TestMain adds the flag -update-merge, which rewrites testdata/merge/golden from
// MergeJSON: tools/go test ./internal/guard/apply -run TestMergeGoldenCorpus -update-merge,
// and -update-applied, which rewrites testdata/applied.json (TestManifestGolden).
func TestMain(m *testing.M) {
	flag.Bool("update-merge", false, "rewrite internal/guard/apply/testdata/merge/golden from MergeJSON")
	flag.Bool("update-applied", false, "rewrite internal/guard/apply/testdata/applied.json")
	os.Exit(m.Run())
}

const (
	userSettings = "~/.claude/settings.json"
	binA         = "/opt/homebrew/bin/secruna"
	binB         = "/usr/local/Cellar/secruna/2.0/bin/secruna"
)

// testPlan mirrors the shape of compile.ClaudeCode output for user scope: hook
// groups appended to hooks.<Event>, strings appended to permissions.deny and a
// scalar written only when absent.
func testPlan(t testing.TB, bin string) []Element {
	t.Helper()
	group := func(event, matcher string) json.RawMessage {
		type hook struct {
			Type          string   `json:"type"`
			Command       string   `json:"command"`
			Args          []string `json:"args"`
			Timeout       int      `json:"timeout"`
			StatusMessage string   `json:"statusMessage"`
		}
		type grp struct {
			Matcher string `json:"matcher,omitempty"`
			Hooks   []hook `json:"hooks"`
		}
		b, err := json.Marshal([]grp{{Matcher: matcher, Hooks: []hook{{
			Type: "command", Command: bin, Timeout: 10, StatusMessage: "Secruna Guard",
			Args: []string{"guard", "hook", "--client", "claude-code", "--event", event, "--home", "/home/alice/.secruna"},
		}}}})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return []Element{
		{Path: []string{"hooks", "PreToolUse"}, Value: group("PreToolUse", "*"), Append: true},
		{Path: []string{"hooks", "SessionStart"}, Value: group("SessionStart", ""), Append: true},
		{Path: []string{"permissions", "deny"}, Value: json.RawMessage(`["Read(./secrets/**)","Edit(./secrets/**)","Bash(secruna guard remove:*)"]`), Append: true},
		{Path: []string{"permissions", "disableBypassPermissionsMode"}, Value: json.RawMessage(`"disable"`)},
	}
}

func readFixture(t *testing.T, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "merge", rel))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func corpusNames(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join("testdata", "merge", "corpus"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	if len(names) < 12 {
		t.Fatalf("corpus has %d files, want at least 12 (B.14 row 2)", len(names))
	}
	return names
}

// report is the golden form of the merge's records.
type report struct {
	Owned     []Owned  `json:"owned"`
	Conflicts []Report `json:"conflicts"`
	Present   []Report `json:"present"`
}

// TestMergeGoldenCorpus merges the plan into every corpus file and compares
// the result and its records with the golden files (B.14 row 2).
func TestMergeGoldenCorpus(t *testing.T) {
	t.Parallel()
	for _, name := range corpusNames(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			in := readFixture(t, filepath.Join("corpus", name))
			got, err := MergeJSON(t.Context(), userSettings, in, testPlan(t, binA), nil)
			if err != nil {
				t.Fatalf("MergeJSON: %v", err)
			}
			rep, err := json.MarshalIndent(report{got.Owned, got.Conflicts, got.Present}, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			rep = append(rep, '\n')
			out := filepath.Join("testdata", "merge", "golden", name)
			if flag.Lookup("update-merge").Value.String() == "true" {
				if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(out, got.Data, 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(out+".report", rep, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if diff := cmp.Diff(string(readFixture(t, filepath.Join("golden", name))), string(got.Data)); diff != "" {
				t.Errorf("merged bytes differ from golden (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(string(readFixture(t, filepath.Join("golden", name+".report"))), string(rep)); diff != "" {
				t.Errorf("records differ from golden (-want +got):\n%s", diff)
			}
			if _, err := json.Marshal(json.RawMessage(standardJSON(t, got.Data))); err != nil {
				t.Errorf("merged file is not valid JSON after standardisation: %v", err)
			}
		})
	}
}

// TestMergeBytesOutsideOwnedRanges is the byte-range diff of B.14 row 2: with
// every Guard-owned range cut out of the input and of the output, the remaining
// bytes are identical.
func TestMergeBytesOutsideOwnedRanges(t *testing.T) {
	t.Parallel()
	for _, name := range corpusNames(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			in := readFixture(t, filepath.Join("corpus", name))
			got, err := MergeJSON(t.Context(), userSettings, in, testPlan(t, binA), nil)
			if err != nil {
				t.Fatalf("MergeJSON: %v", err)
			}
			assertOutsideEqual(t, in, nil, got)
		})
	}
}

// TestMergeReapplyNewBinaryPath re-applies with a different binary path: the
// registration is replaced, never duplicated, and the result equals a fresh
// apply with the new path (B.14 row 3). Re-applying the same plan is idempotent.
func TestMergeReapplyNewBinaryPath(t *testing.T) {
	t.Parallel()
	for _, name := range corpusNames(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			in := readFixture(t, filepath.Join("corpus", name))
			first, err := MergeJSON(t.Context(), userSettings, in, testPlan(t, binA), nil)
			if err != nil {
				t.Fatalf("first apply: %v", err)
			}
			second, err := MergeJSON(t.Context(), userSettings, first.Data, testPlan(t, binB), first.Owned)
			if err != nil {
				t.Fatalf("re-apply: %v", err)
			}
			fresh, err := MergeJSON(t.Context(), userSettings, in, testPlan(t, binB), nil)
			if err != nil {
				t.Fatalf("fresh apply: %v", err)
			}
			if diff := cmp.Diff(string(fresh.Data), string(second.Data)); diff != "" {
				t.Errorf("re-apply differs from a fresh apply (-fresh +reapply):\n%s", diff)
			}
			if diff := cmp.Diff(fresh.Owned, second.Owned); diff != "" {
				t.Errorf("re-apply records differ (-fresh +reapply):\n%s", diff)
			}
			if bytes.Contains(second.Data, []byte(binA)) {
				t.Errorf("re-apply kept the earlier binary path")
			}
			for _, event := range []string{"PreToolUse", "SessionStart"} {
				if n := guardGroups(t, second.Data, event); n != 1 {
					t.Errorf("hooks.%s has %d Guard groups after re-apply, want 1", event, n)
				}
			}
			again, err := MergeJSON(t.Context(), userSettings, second.Data, testPlan(t, binB), second.Owned)
			if err != nil {
				t.Fatalf("idempotent re-apply: %v", err)
			}
			if !bytes.Equal(again.Data, second.Data) {
				t.Errorf("re-applying the same plan changed the file:\n%s", cmp.Diff(string(second.Data), string(again.Data)))
			}
		})
	}
}

// TestMergeReplacesEarlierRegistration replaces registrations an earlier
// release wrote at another binary path, found by the marker alone.
func TestMergeReplacesEarlierRegistration(t *testing.T) {
	t.Parallel()
	in := readFixture(t, "corpus/08-earlier-guard.json")
	got, err := MergeJSON(t.Context(), userSettings, in, testPlan(t, binA), nil)
	if err != nil {
		t.Fatalf("MergeJSON: %v", err)
	}
	if bytes.Contains(got.Data, []byte("/opt/old-release")) {
		t.Errorf("earlier registration still present:\n%s", got.Data)
	}
	for _, event := range []string{"PreToolUse", "SessionStart"} {
		if n := guardGroups(t, got.Data, event); n != 1 {
			t.Errorf("hooks.%s has %d Guard groups, want 1", event, n)
		}
	}
	// The registration is the last element of the event array, never inside another group.
	root := mustParse(t, got.Data)
	arr := root.Get("hooks").Get("PreToolUse")
	last := arr.Elements[len(arr.Elements)-1]
	if !OwnedHookGroup(standardJSON(t, rawNode(got.Data, last))) {
		t.Errorf("the last PreToolUse element is not the Guard group")
	}
}

// TestMergeWeakerScalarConflict leaves a weaker existing scalar unchanged and
// reports it as a conflict with the required value (B.14 row 6).
func TestMergeWeakerScalarConflict(t *testing.T) {
	t.Parallel()
	in := readFixture(t, "corpus/11-weaker-scalar.json")
	got, err := MergeJSON(t.Context(), userSettings, in, testPlan(t, binA), nil)
	if err != nil {
		t.Fatalf("MergeJSON: %v", err)
	}
	want := []Report{{Pointer: "/permissions/disableBypassPermissionsMode", Value: json.RawMessage(`"disable"`)}}
	if diff := cmp.Diff(want, got.Conflicts); diff != "" {
		t.Errorf("conflicts (-want +got):\n%s", diff)
	}
	if !bytes.Contains(got.Data, []byte(`"disableBypassPermissionsMode": "enable",`)) {
		t.Errorf("the existing value was changed:\n%s", got.Data)
	}
	for _, o := range got.Owned {
		if o.Pointer == "/permissions/disableBypassPermissionsMode" {
			t.Errorf("a conflicting scalar is recorded as owned: %+v", o)
		}
	}
}

// TestMergeScalarRules writes an absent scalar as an owned member and leaves
// an equal or stricter one alone without a record.
func TestMergeScalarRules(t *testing.T) {
	t.Parallel()
	version := []Element{{Path: []string{"requiredMinimumVersion"}, Value: json.RawMessage(`"2.1.295"`)}}
	// "disable" is the only documented value of the bypass lock, so any other
	// value, however strict it reads, is a conflict.
	bypass := []Element{{Path: []string{"permissions", "disableBypassPermissionsMode"}, Value: json.RawMessage(`"disable"`)}}
	tests := []struct {
		name      string
		in        string
		elems     []Element
		owned     int
		conflicts int
	}{
		{"absent is created", "{}\n", version, 1, 0},
		{"equal is left", `{"requiredMinimumVersion": "2.1.295"}`, version, 0, 0},
		{"newer is stricter", `{"requiredMinimumVersion": "2.3.0"}`, version, 0, 0},
		{"older is weaker", `{"requiredMinimumVersion": "2.0.9"}`, version, 0, 1},
		{"unparsable is a conflict", `{"requiredMinimumVersion": "latest"}`, version, 0, 1},
		{"wrong type is a conflict", `{"requiredMinimumVersion": 3}`, version, 0, 1},
		{"bypass lock equal is left", `{"permissions": {"disableBypassPermissionsMode": "disable"}}`, bypass, 0, 0},
		{"bypass lock in another case is a conflict", `{"permissions": {"disableBypassPermissionsMode": "DISABLE"}}`, bypass, 0, 1},
		{"bypass lock with an unknown word is a conflict", `{"permissions": {"disableBypassPermissionsMode": "always"}}`, bypass, 0, 1},
		{"bypass lock as a boolean is a conflict", `{"permissions": {"disableBypassPermissionsMode": true}}`, bypass, 0, 1},
		{"bypass lock null is a conflict", `{"permissions": {"disableBypassPermissionsMode": null}}`, bypass, 0, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := MergeJSON(t.Context(), userSettings, []byte(tt.in), tt.elems, nil)
			if err != nil {
				t.Fatalf("MergeJSON: %v", err)
			}
			if len(got.Owned) != tt.owned || len(got.Conflicts) != tt.conflicts {
				t.Fatalf("owned %d conflicts %d, want %d and %d", len(got.Owned), len(got.Conflicts), tt.owned, tt.conflicts)
			}
			if tt.owned == 0 && !bytes.Equal(got.Data, []byte(tt.in)) {
				t.Errorf("file changed: %q", got.Data)
			}
			if tt.owned == 1 {
				sum := sha256.Sum256([]byte(`"2.1.295"`))
				want := Owned{Pointer: "/requiredMinimumVersion", Kind: "member", ValueSHA256: hex.EncodeToString(sum[:]), Prior: "absent"}
				if diff := cmp.Diff(want, got.Owned[0]); diff != "" {
					t.Errorf("record (-want +got):\n%s", diff)
				}
			}
		})
	}
}

// TestMergeSkipsIdenticalUserString leaves a string the user already has as
// the user's and reports it as already present (B.4 rule 4).
func TestMergeSkipsIdenticalUserString(t *testing.T) {
	t.Parallel()
	in := readFixture(t, "corpus/12-user-deny-list.json")
	got, err := MergeJSON(t.Context(), userSettings, in, testPlan(t, binA), nil)
	if err != nil {
		t.Fatalf("MergeJSON: %v", err)
	}
	want := []Report{{Pointer: "/permissions/deny", Value: json.RawMessage(`"Read(./secrets/**)"`)}}
	if diff := cmp.Diff(want, got.Present); diff != "" {
		t.Errorf("present (-want +got):\n%s", diff)
	}
	if n := bytes.Count(got.Data, []byte(`"Read(./secrets/**)"`)); n != 1 {
		t.Errorf("the string appears %d times, want 1", n)
	}
	for _, o := range got.Owned {
		if o.Kind == "array_element" && o.Pointer == "/permissions/deny" {
			if o.ValueSHA256 == hexSum(t, `"Read(./secrets/**)"`) {
				t.Errorf("the user's string is recorded as owned")
			}
			if o.Prior != "present" {
				t.Errorf("element appended into an existing array has prior %q, want present", o.Prior)
			}
		}
	}
}

// TestMergeRefuses refuses duplicate member names and unparsable files with a
// message naming the file, and returns no bytes.
func TestMergeRefuses(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"duplicate-member.json", "duplicate-nested.json", "truncated.json"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			in := readFixture(t, filepath.Join("refuse", name))
			got, err := MergeJSON(t.Context(), userSettings, in, testPlan(t, binA), nil)
			if !errors.Is(err, ErrRefused) {
				t.Fatalf("err = %v, want ErrRefused", err)
			}
			if !strings.Contains(err.Error(), userSettings) {
				t.Errorf("message %q does not name the file", err)
			}
			if strings.HasPrefix(name, "duplicate") && !strings.Contains(err.Error(), "duplicate member name") {
				t.Errorf("message %q does not say why", err)
			}
			if strings.Contains(err.Error(), "sonnet") || strings.Contains(err.Error(), "Read(./x)") {
				t.Errorf("message %q echoes file content", err)
			}
			if got.Data != nil || got.Owned != nil {
				t.Errorf("refused merge returned data or records")
			}
		})
	}
	for _, tt := range []struct{ name, in string }{
		{"empty", ""},
		{"array root", "[]"},
		{"hooks not an object", `{"hooks": []}`},
		{"event not an array", `{"hooks": {"PreToolUse": {}}}`},
		{"double BOM", "\xef\xbb\xbf\xef\xbb\xbf{}"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := MergeJSON(t.Context(), userSettings, []byte(tt.in), testPlan(t, binA), nil)
			if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), userSettings) {
				t.Fatalf("err = %v, want ErrRefused naming the file", err)
			}
		})
	}
}

// TestMergeKeepsUserHooks checks US-3.2 row 3: every user matcher group in
// ~/.claude/settings.json is present, byte for byte, in the same event array
// after merge, and the Guard group follows it.
func TestMergeKeepsUserHooks(t *testing.T) {
	t.Parallel()
	checked := 0
	for _, name := range corpusNames(t) {
		in := readFixture(t, filepath.Join("corpus", name))
		got, err := MergeJSON(t.Context(), userSettings, in, testPlan(t, binA), nil)
		if err != nil {
			t.Fatalf("%s: MergeJSON: %v", name, err)
		}
		before, after := mustParse(t, in).Get("hooks"), mustParse(t, got.Data).Get("hooks")
		if before == nil {
			continue
		}
		for _, m := range before.Members {
			var want, have []string
			var mixed []bool
			for _, g := range m.Value.Elements {
				if raw := rawNode(in, g); !OwnedHookGroup(standardJSON(t, raw)) {
					hs := g.Get("hooks")
					mixed = append(mixed, hs != nil && slices.ContainsFunc(hs.Elements, func(h *parse.Node) bool {
						return GuardHandler(standardJSON(t, rawNode(in, h)))
					}))
					want = append(want, userPart(t, in, g, mixed[len(mixed)-1]))
				}
			}
			for _, g := range after.Get(m.Name).Elements {
				if raw := rawNode(got.Data, g); !OwnedHookGroup(standardJSON(t, raw)) {
					have = append(have, userPart(t, got.Data, g, len(have) < len(mixed) && mixed[len(have)]))
				}
			}
			if diff := cmp.Diff(want, have); diff != "" {
				t.Errorf("%s: user groups of hooks.%s changed (-before +after):\n%s", name, m.Name, diff)
			}
			checked += len(want)
		}
	}
	if checked < 4 {
		t.Fatalf("only %d user groups checked; the corpus lost its user hooks", checked)
	}
}

// userPart returns a user matcher group byte for byte or, when the input group
// held a Guard handler (which re-apply takes out), its matcher and the user's
// handlers byte for byte.
func userPart(t *testing.T, data []byte, g *parse.Node, mixed bool) string {
	t.Helper()
	hs := g.Get("hooks")
	if !mixed || hs == nil {
		return string(rawNode(data, g))
	}
	out := "matcher"
	if m := g.Get("matcher"); m != nil {
		out += " " + string(rawNode(data, m))
	}
	for _, h := range hs.Elements {
		if raw := rawNode(data, h); !GuardHandler(standardJSON(t, raw)) {
			out += "\nhandler " + string(raw)
		}
	}
	return out
}

const (
	oldGuardGroup   = `{"matcher": "*", "hooks": [{"type": "command", "command": "/opt/old-release/bin/secruna guard hook --client claude-code --event PreToolUse", "statusMessage": "Secruna Guard"}]}`
	oldGuardHandler = `{"type": "command", "command": "/opt/old-release/bin/secruna guard hook --client claude-code --event PreToolUse", "statusMessage": "Secruna Guard"}`
	userGroup       = `{"matcher": "Bash", "hooks": [{"type": "command", "command": "/home/alice/bin/a.sh"}]}`
)

// TestMergeKeepsCommentsNearGuard removes earlier Guard groups that sit next to
// user comments, and fills user containers that hold only a comment: every
// comment survives, and the byte-range oracle agrees.
func TestMergeKeepsCommentsNearGuard(t *testing.T) {
	t.Parallel()
	tests := []struct{ name, pre, perms string }{
		{"line comment after user element", "[USER, // keep\n  OLD]", "{}"},
		{"block comment before comma", "[USER /* c */, OLD]", "{}"},
		{"comment between guard and user", "[OLD,\n  // my formatter\n  USER]", "{}"},
		{"only child after a comment", "[ // note\n  OLD ]", "{}"},
		{"only child with trailing comma", "[OLD, /* trailing */ ]", "{}"},
		{"empty with comment", "[ /* empty */ ]", "{ /* note */ }"},
		{"line comment in empty object", "[]", "{ // note\n}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			pre := strings.NewReplacer("USER", userGroup, "OLD", oldGuardGroup).Replace(tt.pre)
			in := []byte(`{"permissions": ` + tt.perms + `, "hooks": {"PreToolUse": ` + pre + "}}\n")
			got, err := MergeJSON(t.Context(), userSettings, in, testPlan(t, binA), nil)
			if err != nil {
				t.Fatalf("MergeJSON: %v", err)
			}
			for _, c := range strings.Split(strings.TrimSpace(comments(in)), "\n") {
				if c != "" && bytes.Count(got.Data, []byte(c)) != 1 {
					t.Errorf("comment %q lost:\n%s", c, got.Data)
				}
			}
			if bytes.Contains(got.Data, []byte("/opt/old-release")) || guardGroups(t, got.Data, "PreToolUse") != 1 {
				t.Errorf("earlier registration not replaced:\n%s", got.Data)
			}
			assertOutsideEqual(t, in, nil, got)
			again, err := MergeJSON(t.Context(), userSettings, got.Data, testPlan(t, binB), got.Owned)
			if err != nil {
				t.Fatalf("re-apply: %v", err)
			}
			assertOutsideEqual(t, got.Data, got.Owned, again)
		})
	}
}

// TestOutsideOracleSeesLostComments proves that the byte-range oracle fails
// when a merge drops a user comment inside a container whose other children
// are all Guard's, or inside an empty user container the merge filled.
func TestOutsideOracleSeesLostComments(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ in, comment string }{
		{`{"hooks": {"PreToolUse": [ // mine` + "\n" + oldGuardGroup + " ]}}\n", "// mine"},
		{`{"permissions": { /* note */ }}` + "\n", "/* note */"},
		{`{"hooks": {"PreToolUse": [` + userGroup + ", // keep\n" + oldGuardGroup + "]}}\n", "// keep"},
	} {
		got, err := MergeJSON(t.Context(), userSettings, []byte(tt.in), testPlan(t, binA), nil)
		if err != nil {
			t.Fatalf("MergeJSON: %v", err)
		}
		if diff := outsideDiff(t, []byte(tt.in), nil, got); diff != "" {
			t.Fatalf("the real merge differs:\n%s", diff)
		}
		got.Data = bytes.Replace(got.Data, []byte(tt.comment), nil, 1)
		if outsideDiff(t, []byte(tt.in), nil, got) == "" {
			t.Errorf("the oracle missed the lost comment %q", tt.comment)
		}
	}
}

// TestMergeStripsGuardHandlerFromUserGroup re-applies when a user or a client
// UI added a handler to Guard's group: the stale Guard handler leaves that
// group, the user's handler stays, and exactly one Guard registration remains.
func TestMergeStripsGuardHandlerFromUserGroup(t *testing.T) {
	t.Parallel()
	in := []byte(`{"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [` + oldGuardHandler +
		`, {"type": "command", "command": "/home/alice/bin/audit.sh"}]}]}}` + "\n")
	got, err := MergeJSON(t.Context(), userSettings, in, testPlan(t, binB), nil)
	if err != nil {
		t.Fatalf("MergeJSON: %v", err)
	}
	if bytes.Contains(got.Data, []byte("/opt/old-release")) {
		t.Errorf("the stale Guard handler is still present:\n%s", got.Data)
	}
	if !bytes.Contains(got.Data, []byte(`[{"type": "command", "command": "/home/alice/bin/audit.sh"}]`)) {
		t.Errorf("the user's handler changed:\n%s", got.Data)
	}
	if n := guardHandlers(t, got.Data, "PreToolUse"); n != 1 {
		t.Errorf("%d Guard handlers in hooks.PreToolUse, want 1:\n%s", n, got.Data)
	}
	assertOutsideEqual(t, in, nil, got)
}

// TestMergeReapplyLeavesUserAdditionsUnclaimed re-applies after the user added
// content to containers an earlier apply created: no member record covers the
// user's content, so a remover that follows the records cannot delete it.
func TestMergeReapplyLeavesUserAdditionsUnclaimed(t *testing.T) {
	t.Parallel()
	first, err := MergeJSON(t.Context(), userSettings, []byte("{}\n"), testPlan(t, binA), nil)
	if err != nil {
		t.Fatalf("first apply: %v", err)
	}
	edited := strings.Replace(string(first.Data), `"PreToolUse": [`, `"PreToolUse": [`+userGroup+",", 1)
	edited = strings.Replace(edited, `"permissions": {`, `"permissions": {"allow": ["Read(./src/**)"],`, 1)
	second, err := MergeJSON(t.Context(), userSettings, []byte(edited), testPlan(t, binB), first.Owned)
	if err != nil {
		t.Fatalf("re-apply: %v", err)
	}
	root := mustParse(t, second.Data)
	for _, o := range second.Owned {
		if o.Kind != "member" {
			continue
		}
		n := (&parse.Tree{Root: root}).Lookup(o.Pointer)
		if n == nil {
			t.Fatalf("record %s names no member", o.Pointer)
		}
		if raw := rawNode(second.Data, n); bytes.Contains(raw, []byte("/home/alice/bin/a.sh")) || bytes.Contains(raw, []byte("Read(./src/**)")) {
			t.Errorf("record %s claims the user's content", o.Pointer)
		}
	}
	if !bytes.Contains(second.Data, []byte(userGroup)) || !bytes.Contains(second.Data, []byte(`"allow": ["Read(./src/**)"]`)) {
		t.Errorf("the user's additions changed:\n%s", second.Data)
	}
	if guardGroups(t, second.Data, "PreToolUse") != 1 || bytes.Contains(second.Data, []byte(binA)) {
		t.Errorf("registration not replaced:\n%s", second.Data)
	}
}

// TestMergeKeepsUserCopyOfOwnedElement re-applies and removes after the user
// added an exact copy of a string Guard owns: one record covers one element, so
// Guard's goes and the copy stays the user's.
func TestMergeKeepsUserCopyOfOwnedElement(t *testing.T) {
	t.Parallel()
	deny := []Element{{Path: []string{"permissions", "deny"}, Value: json.RawMessage(`["Read(./a)","Read(./b)"]`), Append: true}}
	first, err := MergeJSON(t.Context(), userSettings, []byte(`{"permissions": {"deny": ["Bash(rm:*)"]}}`), deny, nil)
	if err != nil {
		t.Fatalf("first apply: %v", err)
	}
	edited := bytes.Replace(first.Data, []byte(`"Read(./b)"`), []byte("\"Read(./b)\",\n    // mine\n    \"Read(./a)\""), 1)
	if bytes.Equal(edited, first.Data) {
		t.Fatal("the edit did not apply")
	}
	prior := slices.Clone(first.Owned)
	second, err := MergeJSON(t.Context(), userSettings, edited, deny, prior)
	if err != nil {
		t.Fatalf("re-apply: %v", err)
	}
	if diff := cmp.Diff(first.Owned, prior); diff != "" {
		t.Errorf("the caller's records changed (-want +got):\n%s", diff)
	}
	want := []Owned{{Pointer: "/permissions/deny", Kind: "array_element", ValueSHA256: hexSum(t, `"Read(./b)"`), Prior: "present"}}
	if diff := cmp.Diff(want, second.Owned); diff != "" {
		t.Errorf("owned (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]Report{{Pointer: "/permissions/deny", Value: json.RawMessage(`"Read(./a)"`)}}, second.Present); diff != "" {
		t.Errorf("present (-want +got):\n%s", diff)
	}
	for name, f := range map[string]struct {
		data  []byte
		owned []Owned
	}{"after the edit": {edited, first.Owned}, "after the re-apply": {second.Data, second.Owned}} {
		left, err := stripOwned(t.Context(), File{Path: userSettings, Strategy: "merge_json", Owned: f.owned}, f.data)
		if err != nil {
			t.Fatalf("remove %s: %v", name, err)
		}
		if got, want := string(standardJSON(t, left)), `{"permissions":{"deny":["Bash(rm:*)","Read(./a)"]}}`; got != want {
			t.Errorf("remove %s left %s, want %s", name, got, want)
		}
		if !bytes.Contains(left, []byte("// mine\n    \"Read(./a)\"")) {
			t.Errorf("remove %s took the user's copy:\n%s", name, left)
		}
	}
}

// TestMergeReapplySmallerPlan re-applies with a plan that no longer writes an
// event, an array and a scalar of the first one: what the records name leaves
// the file, so that the result equals a fresh apply of the smaller plan.
func TestMergeReapplySmallerPlan(t *testing.T) {
	t.Parallel()
	for _, name := range corpusNames(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			in := readFixture(t, filepath.Join("corpus", name))
			for keep := range 3 { // no element, the first event, both events
				first, err := MergeJSON(t.Context(), userSettings, in, testPlan(t, binA), nil)
				if err != nil {
					t.Fatalf("first apply: %v", err)
				}
				second, err := MergeJSON(t.Context(), userSettings, first.Data, testPlan(t, binB)[:keep], first.Owned)
				if err != nil {
					t.Fatalf("re-apply of %d elements: %v", keep, err)
				}
				fresh, err := MergeJSON(t.Context(), userSettings, in, testPlan(t, binB)[:keep], nil)
				if err != nil {
					t.Fatalf("fresh apply of %d elements: %v", keep, err)
				}
				if diff := cmp.Diff(fresh.Owned, second.Owned); diff != "" {
					t.Errorf("records of %d elements differ (-fresh +reapply):\n%s", keep, diff)
				}
				if bytes.Contains(second.Data, []byte(binA)) {
					t.Errorf("re-apply of %d elements kept a registration the plan dropped:\n%s", keep, second.Data)
				}
				if bytes.Contains(in, []byte("Secruna Guard")) {
					continue // the fresh apply leaves an earlier registration without a record in a dropped event
				}
				if diff := cmp.Diff(string(fresh.Data), string(second.Data)); diff != "" {
					t.Errorf("re-apply of %d elements differs from a fresh apply (-fresh +reapply):\n%s", keep, diff)
				}
			}
		})
	}
}

// TestMergeSmallerPlanKeepsUserContent drops Guard's elements after the user
// edited around them: only what still has the recorded value or the marker
// leaves, and a container goes only when nothing of the user's is in it.
func TestMergeSmallerPlanKeepsUserContent(t *testing.T) {
	t.Parallel()
	const audit = `{"type": "command", "command": "/home/alice/bin/audit.sh"}`
	for _, tt := range []struct{ name, in, old, edit, want string }{
		{"string added to a created array", "{}\n", `"Read(./secrets/**)",`, `"Bash(rm:*)", "Read(./secrets/**)",`, `{"permissions":{"deny":["Bash(rm:*)"]}}`},
		{"member added to a created object", "{}\n", `"permissions": {`, `"permissions": {"allow": ["Read(./src/**)"],`, `{"permissions":{"allow":["Read(./src/**)"]}}`},
		{"scalar changed", "{}\n", `"disableBypassPermissionsMode": "disable"`, `"disableBypassPermissionsMode": "enable"`, `{"permissions":{"disableBypassPermissionsMode":"enable"}}`},
		{"comment in a created array", "{}\n", `"deny": [`, `"deny": [ // mine`, `{"permissions":{"deny":[]}}`},
		{"handler added to Guard's group", "{}\n", `"hooks": [`, `"hooks": [` + audit + `,`, `{"hooks":{"PreToolUse":[{"hooks":[{"command":"/home/alice/bin/audit.sh","type":"command"}],"matcher":"*"}]}}`},
		{"empty containers of the user", `{"permissions": {"deny": []}}`, `"hooks"`, `"hooks"`, `{"permissions":{"deny":[]}}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			first, err := MergeJSON(t.Context(), userSettings, []byte(tt.in), testPlan(t, binA), nil)
			if err != nil {
				t.Fatalf("first apply: %v", err)
			}
			if !bytes.Contains(first.Data, []byte(tt.old)) {
				t.Fatalf("the edit does not apply to:\n%s", first.Data)
			}
			edited := bytes.Replace(first.Data, []byte(tt.old), []byte(tt.edit), 1)
			second, err := MergeJSON(t.Context(), userSettings, edited, nil, first.Owned)
			if err != nil {
				t.Fatalf("re-apply: %v", err)
			}
			if diff := cmp.Diff(tt.want, string(standardJSON(t, second.Data))); diff != "" {
				t.Errorf("after the drop (-want +got):\n%s", diff)
			}
			if len(second.Owned) != 0 {
				t.Errorf("an empty plan owns %+v", second.Owned)
			}
			if strings.Contains(tt.edit, "// mine") && !bytes.Contains(second.Data, []byte("// mine")) {
				t.Errorf("the user's comment is lost:\n%s", second.Data)
			}
		})
	}
}

// TestMergeSmallerPlanForeignRecords gives the merge records that no longer
// match the shape of the file: nothing is removed and nothing fails.
func TestMergeSmallerPlanForeignRecords(t *testing.T) {
	t.Parallel()
	in := `{"hooks": "none", "permissions": {"deny": {"a": 1}}}`
	got, err := MergeJSON(t.Context(), userSettings, []byte(in), nil, []Owned{
		{Pointer: "/hooks/PreToolUse", Kind: "array_element", ValueSHA256: hexSum(t, "1"), Prior: "absent"},
		{Pointer: "/permissions/deny", Kind: "array_element", ValueSHA256: hexSum(t, "1"), Prior: "absent"},
		{Pointer: "/permissions/deny/a", Kind: "member", ValueSHA256: hexSum(t, "1"), Prior: "present"},
		{Pointer: "/gone", Kind: "member", ValueSHA256: hexSum(t, "1"), Prior: "absent"},
		{Pointer: "", Kind: "member", ValueSHA256: hexSum(t, `{"hooks":"none","permissions":{"deny":{"a":1}}}`), Prior: "absent"},
	})
	if err != nil {
		t.Fatalf("MergeJSON: %v", err)
	}
	if string(got.Data) != in {
		t.Errorf("file changed: %s", got.Data)
	}
}

// TestRemoveAfterUserFillsCreatedContainers: the value_sha256 of a container
// Guard created covers the whole container and stops matching when the user
// adds to it. Remove then takes Guard's own children and leaves the user's.
func TestRemoveAfterUserFillsCreatedContainers(t *testing.T) {
	t.Parallel()
	first, err := MergeJSON(t.Context(), userSettings, []byte("{}\n"), testPlan(t, binA), nil)
	if err != nil {
		t.Fatalf("first apply: %v", err)
	}
	edited := strings.Replace(string(first.Data), `"PreToolUse": [`, `"PreToolUse": [`+userGroup+",", 1)
	edited = strings.Replace(edited, `"permissions": {`, `"permissions": {"allow": ["Read(./src/**)"],`, 1)
	left, err := stripOwned(t.Context(), File{Path: userSettings, Strategy: "merge_json", Owned: first.Owned}, []byte(edited))
	if err != nil {
		t.Fatalf("stripOwned: %v", err)
	}
	for _, s := range []string{userGroup, `"allow": ["Read(./src/**)"]`} {
		if !bytes.Contains(left, []byte(s)) {
			t.Errorf("remove took the user's %s:\n%s", s, left)
		}
	}
	for _, s := range []string{binA, `"deny"`, "disableBypassPermissionsMode"} {
		if bytes.Contains(left, []byte(s)) {
			t.Errorf("remove left Guard's %s:\n%s", s, left)
		}
	}
}

// TestRemoveTakesGuardHandlerFromMixedGroup: a group that got a handler of the
// user no longer has the recorded value; remove takes Guard's handler out by
// the marker, so that no Guard hook stays registered, and leaves the user's.
func TestRemoveTakesGuardHandlerFromMixedGroup(t *testing.T) {
	t.Parallel()
	const audit = `{"type": "command", "command": "/home/alice/bin/audit.sh"}`
	first, err := MergeJSON(t.Context(), userSettings, []byte("{}\n"), testPlan(t, binA), nil)
	if err != nil {
		t.Fatalf("first apply: %v", err)
	}
	edited := bytes.Replace(first.Data, []byte(`"hooks": [`), []byte(`"hooks": [`+audit+`,`), 1)
	left, err := stripOwned(t.Context(), File{Path: userSettings, Strategy: "merge_json", Owned: first.Owned}, edited)
	if err != nil {
		t.Fatalf("stripOwned: %v", err)
	}
	want := `{"hooks":{"PreToolUse":[{"hooks":[{"command":"/home/alice/bin/audit.sh","type":"command"}],"matcher":"*"}]}}`
	if diff := cmp.Diff(want, string(standardJSON(t, left))); diff != "" {
		t.Errorf("after the remove (-want +got):\n%s", diff)
	}
}

// TestMergeReplacesCursorEntries recognises a Cursor registration by the
// marker, without a prior record: it is replaced and the user's entry stays.
func TestMergeReplacesCursorEntries(t *testing.T) {
	t.Parallel()
	const user = `{"command": "./hooks/audit.sh", "timeout": 5}`
	plan := func(bin string) []Element {
		return []Element{{Path: []string{"hooks", "preToolUse"}, Append: true, Value: json.RawMessage(
			`[{"command":"` + bin + ` guard hook --client cursor --event preToolUse","timeout":120,"failClosed":true}]`)}}
	}
	in := []byte(`{"version": 1, "hooks": {"preToolUse": [` + user + `]}}` + "\n")
	first, err := MergeJSON(t.Context(), "hooks.json", in, plan(binA), nil)
	if err != nil {
		t.Fatalf("first apply: %v", err)
	}
	second, err := MergeJSON(t.Context(), "hooks.json", first.Data, plan(binB), nil)
	if err != nil {
		t.Fatalf("re-apply: %v", err)
	}
	fresh, err := MergeJSON(t.Context(), "hooks.json", in, plan(binB), nil)
	if err != nil {
		t.Fatalf("fresh apply: %v", err)
	}
	if diff := cmp.Diff(string(fresh.Data), string(second.Data)); diff != "" {
		t.Errorf("re-apply differs from a fresh apply (-want +got):\n%s", diff)
	}
	if !bytes.Contains(second.Data, []byte(user)) {
		t.Errorf("the user's entry changed:\n%s", second.Data)
	}
}

// TestMergeMixedLineEndings inserts with the line ending used where the value
// goes, not with one that occurs elsewhere in the file.
func TestMergeMixedLineEndings(t *testing.T) {
	t.Parallel()
	deny := []Element{{Path: []string{"deny"}, Value: json.RawMessage(`["b"]`), Append: true}}
	for _, tt := range []struct{ name, in, want string }{
		{"LF around, CRLF later", "{\n  \"deny\": [\n    \"a\"\n  ],\n  \"x\": 1\r\n}\r\n", "{\n  \"deny\": [\n    \"a\",\n    \"b\"\n  ],\n  \"x\": 1\r\n}\r\n"},
		{"CRLF around, LF earlier", "{\n  \"x\": 1,\r\n  \"deny\": [\r\n    \"a\"\r\n  ]\n}\n", "{\n  \"x\": 1,\r\n  \"deny\": [\r\n    \"a\",\r\n    \"b\"\r\n  ]\n}\n"},
		{"first line, CRLF follows", "{\"deny\": [\"a\"]}\r\n", "{\"deny\": [\"a\",\r\n  \"b\"]}\r\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := MergeJSON(t.Context(), userSettings, []byte(tt.in), deny, nil)
			if err != nil {
				t.Fatalf("MergeJSON: %v", err)
			}
			if string(got.Data) != tt.want {
				t.Errorf("got %q, want %q", got.Data, tt.want)
			}
		})
	}
}

// BenchmarkMergeJSON re-applies 100 deny strings to a settings file of about
// 64 KiB: every edit parses the file again.
func BenchmarkMergeJSON(b *testing.B) {
	var in, deny []string
	for i := range 1500 {
		in = append(in, fmt.Sprintf(`"Bash(tool-%04d --with --some --arguments:*)"`, i))
	}
	for i := range 100 {
		deny = append(deny, fmt.Sprintf(`"Read(./guard-%03d/**)"`, i))
	}
	elems := append(testPlan(b, binA), Element{
		Path: []string{"permissions", "ask"}, Value: json.RawMessage("[" + strings.Join(deny, ",") + "]"), Append: true,
	})
	data := []byte("{\n  \"permissions\": {\n    \"allow\": [\n      " + strings.Join(in, ",\n      ") + "\n    ]\n  }\n}\n")
	first, err := MergeJSON(b.Context(), userSettings, data, elems, nil)
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(first.Data)))
	for b.Loop() {
		if _, err := MergeJSON(b.Context(), userSettings, first.Data, elems, first.Owned); err != nil {
			b.Fatal(err)
		}
	}
}

func guardHandlers(t *testing.T, data []byte, event string) int {
	t.Helper()
	n := 0
	for _, g := range mustParse(t, data).Get("hooks").Get(event).Elements {
		for _, h := range g.Get("hooks").Elements {
			if GuardHandler(standardJSON(t, rawNode(data, h))) {
				n++
			}
		}
	}
	return n
}

// assertOutsideEqual is the byte-range diff of B.14 row 2; see outsideDiff.
func assertOutsideEqual(t *testing.T, in []byte, prior []Owned, got Merged) {
	t.Helper()
	if diff := outsideDiff(t, in, prior, got); diff != "" {
		t.Errorf("bytes outside Guard-owned ranges differ (-before +after):\n%s", diff)
	}
}

// outsideDiff removes the Guard-owned elements from in (found by the marker and
// the prior records) and from the merge result (found by its records) and
// returns the difference of what remains. Only the element bytes are removed.
// A separator region (the bytes between two user children, or a bracket and a
// user child) that held a Guard-owned element in either file is compared by its
// comments, in order, because the separating comma and white space move with
// the element; every other byte, including all comments, is compared exactly.
func outsideDiff(t testing.TB, in []byte, prior []Owned, got Merged) string {
	t.Helper()
	inBody, inBOM := bytes.CutPrefix(in, []byte("\xef\xbb\xbf"))
	outBody, outBOM := bytes.CutPrefix(got.Data, []byte("\xef\xbb\xbf"))
	if inBOM != outBOM {
		return "BOM presence changed"
	}
	inOwned := ownedBy(t, inBody, prior, true)
	outOwned := ownedBy(t, outBody, got.Owned, false)
	touched := map[string]bool{}
	skeleton(t, inBody, inOwned, touched, true)
	skeleton(t, outBody, outOwned, touched, true)
	return cmp.Diff(skeleton(t, inBody, inOwned, touched, false), skeleton(t, outBody, outOwned, touched, false))
}

// ownedBy returns the ownership test of the oracle: manifest records by
// pointer (members) or pointer and value_sha256 (array elements), and, for the
// input, hook groups and handlers recognised by the marker.
func ownedBy(t testing.TB, body []byte, records []Owned, marker bool) func(*parse.Node) bool {
	t.Helper()
	return func(n *parse.Node) bool {
		parent := n.Pointer[:strings.LastIndex(n.Pointer, "/")]
		raw := rawNode(body, n)
		jcs, err := canon.Transform(standardJSON(t, raw))
		for _, o := range records {
			switch {
			case o.Kind == "member" && o.Pointer == n.Pointer:
				return true
			case o.Kind == "array_element" && o.Pointer == parent && err == nil && o.ValueSHA256 == hexSum(t, string(jcs)):
				return true
			}
		}
		if !marker || !strings.HasPrefix(parent, "/hooks/") {
			return false
		}
		depth := strings.Count(parent, "/")
		return depth == 2 && OwnedHookGroup(standardJSON(t, raw)) ||
			depth == 4 && strings.HasSuffix(parent, "/hooks") && GuardHandler(standardJSON(t, raw))
	}
}

// skeleton renders body without its owned children. Children are keyed by their
// position among the unowned children, so that the input and the output align.
// With mark it records in touched every separator region that holds an owned
// child; otherwise a touched region is rendered as its comments only.
func skeleton(t testing.TB, body []byte, owned func(*parse.Node) bool, touched map[string]bool, mark bool) string {
	t.Helper()
	var out strings.Builder
	var walk func(n *parse.Node, key string)
	walk = func(n *parse.Node, key string) {
		if n.Kind != parse.KindObject && n.Kind != parse.KindArray {
			out.Write(body[n.StartOffset:n.EndOffset])
			return
		}
		type kid struct {
			start int
			name  string
			node  *parse.Node
		}
		var kids []kid
		for _, m := range n.Members {
			kids = append(kids, kid{m.NameStartOffset, m.Name, m.Value})
		}
		for _, e := range n.Elements {
			kids = append(kids, kid{e.StartOffset, "", e})
		}
		out.WriteByte(body[n.StartOffset])
		at, region, user := n.StartOffset+1, 0, 0
		var gap []byte
		hit := false
		flush := func() {
			rk := key + "\x00" + strconv.Itoa(region)
			switch {
			case mark && hit:
				touched[rk] = true
			case !mark && touched[rk]:
				out.WriteString(comments(gap))
			case !mark:
				out.Write(gap)
			}
			gap, hit = nil, false
			region++
		}
		for _, k := range kids {
			gap = append(gap, body[at:k.start]...)
			at = k.node.EndOffset
			if owned(k.node) {
				hit = true
				continue
			}
			flush()
			childKey := key + "/" + k.name
			if n.Kind == parse.KindArray {
				childKey = key + "/" + strconv.Itoa(user)
			}
			user++
			out.Write(body[k.start:k.node.StartOffset])
			walk(k.node, childKey)
		}
		gap = append(gap, body[at:n.EndOffset-1]...)
		flush()
		out.WriteByte(body[n.EndOffset-1])
	}
	root := mustParse(t, body)
	out.Write(body[:root.StartOffset])
	walk(root, "")
	out.Write(body[root.EndOffset:])
	return out.String()
}

// comments returns the comments of a separator region (white space, commas and
// comments only), one per line.
func comments(gap []byte) string {
	var out strings.Builder
	for i := 0; i < len(gap); i++ {
		switch {
		case bytes.HasPrefix(gap[i:], []byte("//")):
			end := bytes.IndexByte(gap[i:], '\n')
			if end < 0 {
				end = len(gap) - i
			}
			out.WriteString(strings.TrimRight(string(gap[i:i+end]), "\r") + "\n")
			i += end
		case bytes.HasPrefix(gap[i:], []byte("/*")):
			end := bytes.Index(gap[i+2:], []byte("*/")) + 4
			if end < 4 {
				end = len(gap) - i
			}
			out.WriteString(string(gap[i:i+end]) + "\n")
			i += end - 1
		}
	}
	return out.String()
}

func mustParse(t testing.TB, data []byte) *parse.Node {
	t.Helper()
	tree, diags := parse.JSONC(t.Context(), parse.Input{Data: data, Syntax: parse.SyntaxJSON})
	if tree == nil {
		t.Fatalf("parse: %v", diags)
	}
	return tree.Root
}

// rawNode returns the source bytes of a node (offsets are after the BOM).
func rawNode(data []byte, n *parse.Node) []byte {
	body := bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	return body[n.StartOffset:n.EndOffset]
}

// standardJSON strips comments and trailing commas by re-encoding the tree.
func standardJSON(t testing.TB, data []byte) []byte {
	t.Helper()
	var enc func(n *parse.Node) any
	enc = func(n *parse.Node) any {
		switch n.Kind {
		case parse.KindObject:
			m := map[string]any{}
			for _, mem := range n.Members {
				m[mem.Name] = enc(mem.Value)
			}
			return m
		case parse.KindArray:
			a := []any{}
			for _, e := range n.Elements {
				a = append(a, enc(e))
			}
			return a
		case parse.KindString:
			return n.String
		case parse.KindNumber:
			return json.Number(n.Number)
		case parse.KindBool:
			return n.Bool
		case parse.KindNull:
			return nil
		default:
			t.Fatalf("unknown kind %d", n.Kind)
			return nil
		}
	}
	b, err := json.Marshal(enc(mustParse(t, data)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func guardGroups(t *testing.T, data []byte, event string) int {
	t.Helper()
	n := 0
	for _, g := range mustParse(t, data).Get("hooks").Get(event).Elements {
		if OwnedHookGroup(standardJSON(t, rawNode(data, g))) {
			n++
		}
	}
	return n
}

func hexSum(t testing.TB, s string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// FuzzMergeJSON checks that any input is either refused or merged into a file
// that parses, never a panic or an unparsable result (S2), that a re-apply
// of an empty plan takes every registration out again, and that a remove
// strips the merged file again.
func FuzzMergeJSON(f *testing.F) {
	entries, err := os.ReadDir(filepath.Join("testdata", "merge", "corpus"))
	if err != nil {
		f.Fatal(err)
	}
	for _, e := range entries {
		if b, err := os.ReadFile(filepath.Join("testdata", "merge", "corpus", e.Name())); err == nil {
			f.Add(b)
		}
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		got, err := MergeJSON(t.Context(), userSettings, in, testPlan(t, binA), nil)
		if err != nil {
			if !errors.Is(err, ErrRefused) {
				t.Fatalf("error is not ErrRefused: %v", err)
			}
			return
		}
		if _, err := parseDocument(t.Context(), bytes.TrimPrefix(got.Data, []byte("\xef\xbb\xbf"))); err != nil {
			t.Fatalf("merged file does not parse: %v", err)
		}
		dropped, err := MergeJSON(t.Context(), userSettings, got.Data, nil, got.Owned)
		if err != nil {
			t.Fatalf("re-apply of an empty plan: %v", err)
		}
		if bytes.Contains(dropped.Data, []byte(binA)) && !bytes.Contains(in, []byte(binA)) {
			t.Fatalf("an empty plan left a Guard registration:\n%s", dropped.Data)
		}
		checkStrip(t, File{Path: userSettings, Format: "json", Strategy: "merge_json", Owned: got.Owned}, in, got.Data)
	})
}
