// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/schema"
)

const goldenPath = "../../../testdata/fixtures/skeleton/expected-result.json"

func ptr[T any](v T) *T { return &v }

// skeletonInput is the skeleton fixture: two units, four findings of the
// worked examples of scan-engine §5.5 (fingerprints and ids computed the
// same way), two diagnostics and two not-assessed entries.
func skeletonInput() Input {
	return Input{
		Tool: Tool{
			Version:      "0.1.0",
			RulesVersion: "2026.11",
			RulesCount:   4,
			Feed:         Feed{Version: 1, PublishedAt: "2026-11-01T00:00:00.000Z", Source: "embedded", Entries: 0},
		},
		Run: Run{
			Scope: "all", Mode: "local", Complete: true, FilesExamined: 12,
			FailOn: "high", ExitCode: 1, OS: "linux",
		},
		Units: []Unit{
			{ID: "user", Kind: "user", FilesExamined: 3, GitIndex: "not_applicable"},
			{ID: "github.com/acme/app", Kind: "repository", FilesExamined: 9, GitIndex: "read"},
		},
		Rules: []RuleInfo{
			{ID: "SCN-101", ASI: []string{"ASI05"}},
			{ID: "SCN-501", ASI: []string{"ASI03"}},
			{ID: "SCN-702", ASI: []string{"ASI02", "ASI03"}},
			{ID: "SCN-704", ASI: []string{"ASI06"}},
		},
		Findings: []schema.Finding{
			{
				ID: "f_9feb5afb06ea", RuleID: "SCN-704", RuleVersion: 1, Severity: "low", Confidence: "medium",
				Title: "Agent instructions file is missing", Message: "No agent instructions file in the repository.",
				Target: "repo", ASI: []string{"ASI06"}, Unit: "github.com/acme/app",
				Location: schema.Location{Path: ".", StartLine: 1}, Scope: "project",
				Evidence: json.RawMessage(`{}`), Remediation: "Add an instructions file.",
				References:  []string{"https://docs.example.com/rules/SCN-704"},
				Fingerprint: "sha256:5ea93d62a06245a7c7f06f1b94742fe57dfac0cc4c7cc7c21c88ecd68a91ad13",
			},
			{
				ID: "f_dbc2fc9e0ef3", RuleID: "SCN-702", RuleVersion: 1, Severity: "high", Confidence: "high",
				Title: "Shell alias skips permission prompts", Message: "Alias cc runs the client without permission prompts.",
				Target: "claude-code", ASI: []string{"ASI02", "ASI03"}, Unit: "user", Client: "claude-code",
				Location:    schema.Location{Path: "~/.zshrc", StartLine: 14, EndLine: 14, KeyFormat: "line"},
				Scope:       "user",
				Evidence:    json.RawMessage(`{"alias":"cc","severity_modifiers":[{"from":"medium","modifier":"user_scope","to":"high"}]}`),
				Remediation: "Remove the alias.", References: []string{"https://docs.example.com/rules/SCN-702"},
				Fingerprint:     "sha256:6a21dd097845cc44e073897f49071f170a50c54f2616a4dae9f5dba106f0486d",
				CountsForFailOn: ptr(true),
			},
			{
				ID: "f_42a54f365153", RuleID: "SCN-101", RuleVersion: 2, Severity: "medium", Confidence: "high",
				Title: "Hook runs a repository script", Message: "PreToolUse hook runs node .claude/hooks/check.js.",
				Target: "claude-code", ASI: []string{"ASI05"}, Unit: "github.com/acme/app", Client: "claude-code",
				Location: schema.Location{
					Path: ".claude/settings.json", StartLine: 6, EndLine: 9, StartColumn: 9, EndColumn: 10,
					Key: "/hooks/PreToolUse/0/hooks/0", KeyFormat: "json_pointer",
				},
				Scope: "project", GitTracked: ptr(true),
				Evidence:    json.RawMessage(`{"event":"PreToolUse","command_redacted":"node .claude/hooks/check.js"}`),
				Remediation: "Review the hook.", References: []string{"https://docs.example.com/rules/SCN-101"},
				Fingerprint:     "sha256:88f95cc242076023ec7b9aa8a5586bd034b306d6f24f8bbaa32be0ce44b5cf1d",
				CountsForFailOn: ptr(false),
			},
			{
				ID: "f_7106794a7fc7", RuleID: "SCN-501", RuleVersion: 1, Severity: "high", Confidence: "high",
				Title: "Literal secret in MCP server environment", Message: "TRACKER_API_KEY looks like an API key (<redacted:generic_api_key>).",
				Target: "mcp", ASI: []string{"ASI03"}, Unit: "github.com/acme/app", Client: "claude-code",
				Location: schema.Location{
					Path: ".mcp.json", StartLine: 7, EndLine: 7, StartColumn: 28, EndColumn: 70,
					Key: "/mcpServers/tracker/env/TRACKER_API_KEY", KeyFormat: "json_pointer",
				},
				Scope: "project", GitTracked: ptr(false),
				Evidence:        json.RawMessage(`{"secret":{"pattern":"generic_api_key","prefix4":"tk_a","length":40,"sha256_8":"0a1b2c3d"}}`),
				Remediation:     "Move the value into an environment reference.",
				References:      []string{"https://docs.example.com/rules/SCN-501"},
				Fingerprint:     "sha256:142e062bf115f969663342d4e267ed78a60dd57499f61154baf63d854c41347a",
				CountsForFailOn: ptr(true),
			},
		},
		Diagnostics: []schema.Diagnostic{
			{Code: "parse_error", Class: "warning", Unit: "github.com/acme/app", Path: ".cursor/mcp.json", Line: 3, Column: 5, Message: "value is not valid JSON"},
			{Code: "file_too_large", Class: "warning", Unit: "github.com/acme/app", Path: ".claude/agents/big.md", Message: "file exceeds the size limit"},
		},
		NotAssessed: []schema.NotAssessed{
			{RuleID: "SCN-702", Unit: "user", Path: "~/.bashrc", Reason: "input_unparsed"},
			{ASI: "ASI07", Reason: "no_rule_in_version"},
		},
	}
}

func render(t *testing.T, in Input) []byte {
	t.Helper()

	res, err := Assemble(in)
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}

	out, err := RenderJSON(res)
	if err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}

	return out
}

// TestSkeletonMatchesGoldenAndSchema: criterion 1 and the golden file.
func TestSkeletonMatchesGoldenAndSchema(t *testing.T) {
	t.Parallel()

	out := render(t, skeletonInput())

	if err := schema.Validate(schema.ScanV1, out); err != nil {
		t.Fatalf("output does not validate against scan-v1: %v", err)
	}

	// The golden file is written by hand (or from this output after review);
	// the test never rewrites it.
	want, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}

	if diff := firstDiff(string(want), string(out)); diff != "" {
		t.Errorf("output differs from %s: %s", goldenPath, diff)
	}
}

// TestSummaryCountsReportedFindings checks the summary of the skeleton.
func TestSummaryCountsReportedFindings(t *testing.T) {
	t.Parallel()

	res, err := Assemble(skeletonInput())
	if err != nil {
		t.Fatal(err)
	}

	var got map[string]any
	if err := json.Unmarshal(res.Summary, &got); err != nil {
		t.Fatal(err)
	}

	want := map[string]any{
		"total":         4.0,
		"by_severity":   map[string]any{"critical": 0.0, "high": 2.0, "medium": 1.0, "low": 1.0, "info": 0.0},
		"by_confidence": map[string]any{"high": 3.0, "medium": 1.0, "low": 0.0},
		"suppressed":    0.0,
		"baselined":     0.0,
		"fail_on_count": 2.0,
		"hidden":        0.0,
		"top_rules": []any{
			map[string]any{"rule_id": "SCN-101", "count": 1.0},
			map[string]any{"rule_id": "SCN-501", "count": 1.0},
			map[string]any{"rule_id": "SCN-702", "count": 1.0},
			map[string]any{"rule_id": "SCN-704", "count": 1.0},
		},
	}
	if !reflect.DeepEqual(want, got) {
		t.Errorf("summary = %v, want %v", got, want)
	}
}

// TestShuffledInputGivesIdenticalBytes: criterion 2. The shuffles use a
// fixed seed, so the test itself is deterministic.
func TestShuffledInputGivesIdenticalBytes(t *testing.T) {
	t.Parallel()

	want := render(t, skeletonInput())
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: a fixed-seed shuffle for a test, not a secret.

	for i := range 20 {
		in := skeletonInput()
		rng.Shuffle(len(in.Findings), func(a, b int) { in.Findings[a], in.Findings[b] = in.Findings[b], in.Findings[a] })
		rng.Shuffle(len(in.Units), func(a, b int) { in.Units[a], in.Units[b] = in.Units[b], in.Units[a] })
		rng.Shuffle(len(in.Diagnostics), func(a, b int) {
			in.Diagnostics[a], in.Diagnostics[b] = in.Diagnostics[b], in.Diagnostics[a]
		})
		rng.Shuffle(len(in.NotAssessed), func(a, b int) {
			in.NotAssessed[a], in.NotAssessed[b] = in.NotAssessed[b], in.NotAssessed[a]
		})

		if got := render(t, in); !bytes.Equal(got, want) {
			t.Fatalf("shuffle %d changed the output: %s", i, firstDiff(string(want), string(got)))
		}
	}
}

// TestFindingOrder checks each sort key of scan-engine §5.7 in turn:
// severity, unit, path in byte order, start line, rule id, fingerprint.
// IDs run opposite to the expected order so the final ID tie-break cannot
// hide a missing required sort key.
func TestFindingOrder(t *testing.T) {
	t.Parallel()

	base := skeletonInput().Findings[3] // SCN-501, high
	mk := func(id, sev, unit, path string, line int, rule, fp string) schema.Finding {
		f := base
		f.ID, f.Severity, f.Unit, f.RuleID, f.Fingerprint = id, sev, unit, rule, fp
		f.Location = schema.Location{Path: path, StartLine: line}

		return f
	}
	fpA := "sha256:" + strings.Repeat("a", 64)
	fpB := "sha256:" + strings.Repeat("b", 64)

	findings := []schema.Finding{
		mk("f_000000000000", "info", "a", "a", 1, "SCN-101", fpA),
		mk("f_000000000001", "low", "a", "a", 1, "SCN-101", fpA),
		mk("f_000000000002", "medium", "a", "a", 1, "SCN-101", fpA),
		mk("f_000000000003", "high", "b", "a", 1, "SCN-101", fpA),
		mk("f_000000000004", "high", "a", "a", 1, "SCN-101", fpA),  // path "a" after "B" in byte order
		mk("f_000000000005", "high", "a", "B", 10, "SCN-101", fpA), // line 10 after line 2
		mk("f_000000000006", "high", "a", "B", 2, "SCN-202", fpA),
		mk("f_000000000007", "high", "a", "B", 2, "SCN-101", fpB),
		mk("f_000000000008", "high", "a", "B", 2, "SCN-101", fpA),
		mk("f_000000000009", "critical", "z", "z", 9, "SCN-999", fpB),
	}

	in := skeletonInput()
	in.Units = []Unit{{ID: "b", Kind: "repository"}, {ID: "z", Kind: "repository"}, {ID: "a", Kind: "repository"}}
	in.Findings = findings

	res, err := Assemble(in)
	if err != nil {
		t.Fatal(err)
	}

	var gotIDs []string
	for _, f := range res.Findings {
		gotIDs = append(gotIDs, f.ID)
	}

	wantIDs := []string{
		"f_000000000009", "f_000000000008", "f_000000000007", "f_000000000006", "f_000000000005",
		"f_000000000004", "f_000000000003", "f_000000000002", "f_000000000001", "f_000000000000",
	}
	if !slices.Equal(wantIDs, gotIDs) {
		t.Errorf("finding order = %v, want %v", gotIDs, wantIDs)
	}

	var units []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(res.Units, &units); err != nil {
		t.Fatal(err)
	}

	if got := []string{units[0].ID, units[1].ID, units[2].ID}; !slices.Equal(got, []string{"a", "b", "z"}) {
		t.Errorf("unit order = %v, want [a b z]", got)
	}
}

// TestSkeletonFingerprintsFollowSection55 recomputes every skeleton
// fingerprint and id from its scan-engine §5.5 canonical JSON, so the
// fixture cannot carry a value the documented algorithm does not produce.
func TestSkeletonFingerprintsFollowSection55(t *testing.T) {
	t.Parallel()

	canonical := map[string]string{
		"SCN-101": `{"anchor":"key:/hooks/PreToolUse/*/hooks/*","discriminator":"PreToolUse|sha256:` +
			`2ab67899116a2aa9aa38b7e04cbfc4681c5dbdb87b518f8d1d2a64751ccc1f96","path":".claude/settings.json",` +
			`"rule_id":"SCN-101","v":1}`,
		"SCN-501": `{"anchor":"key:/mcpServers/tracker/env/TRACKER_API_KEY","discriminator":"","path":".mcp.json",` +
			`"rule_id":"SCN-501","v":1}`,
		"SCN-702": `{"anchor":"line:21a1d56cd5dee535cfe3e664d672f1814c276607afd0b1f007a2609bde1946c1",` +
			`"discriminator":"","path":"~/.zshrc","rule_id":"SCN-702","v":1}`,
		"SCN-704": `{"anchor":"unit:","discriminator":"","path":".","rule_id":"SCN-704","v":1}`,
	}

	findings := skeletonInput().Findings
	if len(findings) != len(canonical) {
		t.Fatalf("skeleton has %d findings, test knows %d", len(findings), len(canonical))
	}

	for _, f := range findings {
		c, ok := canonical[f.RuleID]
		if !ok {
			t.Fatalf("no canonical JSON for %s", f.RuleID)
		}

		fp := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(c)))
		if f.Fingerprint != fp {
			t.Errorf("%s fingerprint = %s, want %s", f.RuleID, f.Fingerprint, fp)
		}

		id := fmt.Sprintf("f_%x", sha256.Sum256([]byte(f.Unit+"\n"+fp)))[:14]
		if f.ID != id {
			t.Errorf("%s id = %s, want %s", f.RuleID, f.ID, id)
		}
	}
}

// TestDiagnosticOrder checks the §5.7 diagnostic keys (unit, path, line,
// code). Each pair ties on every earlier key and its later tie-break fields
// (column, class, key, rule id, message) run opposite to the expected order,
// so dropping the key under test reorders the pair.
func TestDiagnosticOrder(t *testing.T) {
	t.Parallel()

	mk := func(unit, path string, line int, code string, column int, tail string) schema.Diagnostic {
		return schema.Diagnostic{
			Unit: unit, Path: path, Line: line, Code: code, Column: column,
			Class: "warning", Key: "/" + tail, RuleID: "SCN-" + tail, Message: tail,
		}
	}

	in := skeletonInput()
	in.Diagnostics = []schema.Diagnostic{
		mk("u", "p", 2, "a_code", 1, "1"),
		mk("u", "p", 1, "z_code", 9, "9"), // line 1 before line 2 despite code, column and tail
		mk("u", "q", 1, "b_code", 5, "5"),
		mk("u", "q", 1, "a_code", 6, "6"), // code a before b despite column and tail
		mk("t", "z", 9, "z_code", 9, "9"),
		mk("u", "a", 9, "z_code", 9, "9"),
	}

	res, err := Assemble(in)
	if err != nil {
		t.Fatal(err)
	}

	type key struct {
		Unit, Path string
		Line       int
		Code       string
	}

	got := make([]key, 0, len(res.Diagnostics))
	for _, d := range res.Diagnostics {
		got = append(got, key{d.Unit, d.Path, d.Line, d.Code})
	}

	want := []key{
		{"t", "z", 9, "z_code"},
		{"u", "a", 9, "z_code"},
		{"u", "p", 1, "z_code"},
		{"u", "p", 2, "a_code"},
		{"u", "q", 1, "a_code"},
		{"u", "q", 1, "b_code"},
	}
	if !slices.Equal(want, got) {
		t.Errorf("diagnostic order = %v, want %v", got, want)
	}
}

// TestKeysSortedAtEveryDepthAndOneFinalNewline: criterion 4.
func TestKeysSortedAtEveryDepthAndOneFinalNewline(t *testing.T) {
	t.Parallel()

	out := render(t, skeletonInput())

	if !bytes.HasSuffix(out, []byte("}\n")) || bytes.HasSuffix(out, []byte("\n\n")) {
		t.Errorf("output does not end with exactly one newline after the object")
	}

	if !bytes.Contains(out, []byte("\n  \"diagnostics\": [")) {
		t.Errorf("output is not indented with two spaces")
	}

	objects := assertSortedKeys(t, json.NewDecoder(bytes.NewReader(out)))
	if objects < 20 {
		t.Errorf("walked %d objects, want the whole nested document", objects)
	}
}

// assertSortedKeys walks one JSON value and fails when the keys of an object
// are not in strictly increasing byte order. It returns the objects seen.
func assertSortedKeys(t *testing.T, dec *json.Decoder) int {
	t.Helper()

	tok, err := dec.Token()
	if err != nil {
		t.Fatalf("token: %v", err)
	}

	switch tok {
	case json.Delim('{'):
		n, prev := 1, ""
		for i := 0; dec.More(); i++ {
			k, err := dec.Token()
			if err != nil {
				t.Fatal(err)
			}

			key, _ := k.(string)
			if i > 0 && key <= prev {
				t.Errorf("key %q follows %q", key, prev)
			}

			prev = key
			n += assertSortedKeys(t, dec)
		}

		_, _ = dec.Token()

		return n
	case json.Delim('['):
		n := 0
		for dec.More() {
			n += assertSortedKeys(t, dec)
		}

		_, _ = dec.Token()

		return n
	default:
		return 0
	}
}

// TestWriteJSONWritesAtomically writes into a directory and checks the bytes,
// the mode and that no temporary file is left.
func TestWriteJSONWritesAtomically(t *testing.T) {
	t.Parallel()

	res, err := Assemble(skeletonInput())
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "result.json")

	if err := WriteJSON(context.Background(), path, res); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if want := render(t, skeletonInput()); !bytes.Equal(got, want) {
		t.Errorf("file content differs from RenderJSON")
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	// Windows keeps no permission bits: a writable file reports 0666.
	want := os.FileMode(0o644)
	if runtime.GOOS == "windows" {
		want = 0o666
	}
	if mode := info.Mode().Perm(); mode != want {
		t.Errorf("mode = %o, want %o", mode, want)
	}

	if names := dirNames(t, dir); !slices.Equal(names, []string{"result.json"}) {
		t.Errorf("directory holds %v, want only result.json", names)
	}
}

// TestWriteJSONFailureLeavesNoPartialFile checks the package part of criterion 3.
// Each case makes a different step of the write fail; none leaves a file behind
// or changes an existing one. ExitCode is checked here; the caller half is
// tested by internal/cli TestScanSkeletonEndToEnd in its subtests "write
// failure exits 3 without output" and "unwritable directory exits 3 and keeps
// no output". That caller writes through SafeWriter.ToFile (writeAtomic) and
// maps write errors to exit 3 in internalError, independently of ExitCode.
func TestWriteJSONFailureLeavesNoPartialFile(t *testing.T) {
	t.Parallel()

	res, err := Assemble(skeletonInput())
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		setup func(t *testing.T, dir string) (target string, want []string)
	}{
		{
			name: "unwritable directory with an earlier result",
			setup: func(t *testing.T, dir string) (string, []string) {
				t.Helper()

				if err := os.WriteFile(filepath.Join(dir, "result.json"), []byte("old\n"), 0o644); err != nil {
					t.Fatal(err)
				}

				return unwritableTarget(t, dir, "result.json"), []string{"result.json"}
			},
		},
		{
			name: "parent is a regular file",
			setup: func(t *testing.T, dir string) (string, []string) {
				t.Helper()

				if err := os.WriteFile(filepath.Join(dir, "file"), nil, 0o644); err != nil {
					t.Fatal(err)
				}

				return filepath.Join(dir, "file", "result.json"), []string{"file"}
			},
		},
		{
			name: "target is a non-empty directory, so the final rename fails",
			setup: func(t *testing.T, dir string) (string, []string) {
				t.Helper()

				target := filepath.Join(dir, "result.json")
				if err := os.MkdirAll(filepath.Join(target, "keep"), 0o755); err != nil {
					t.Fatal(err)
				}

				return target, []string{"result.json"}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			target, want := tc.setup(t, dir)

			err := WriteJSON(context.Background(), target, res)
			if err == nil {
				t.Fatal("WriteJSON succeeded, want an error")
			}

			if !errors.Is(err, ErrWrite) {
				t.Errorf("error %v is not ErrWrite", err)
			}

			if code := ExitCode(err); code != ExitInternal || ExitInternal != 3 {
				t.Errorf("ExitCode = %d, want 3", code)
			}

			if names := dirNames(t, dir); !slices.Equal(names, want) {
				t.Errorf("directory holds %v, want %v", names, want)
			}

			if old, err := os.ReadFile(filepath.Join(dir, "result.json")); err == nil && string(old) != "old\n" {
				t.Errorf("earlier result was changed to %q", old)
			}
		})
	}
}

// TestFailsClosed: input that cannot be rendered correctly is an error that
// names the cause, and nothing is written. The control case is the same input
// unchanged: it is written, so that a renderer that refuses everything does
// not pass.
func TestFailsClosed(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		mutate func(in *Input)
		cause  string // part of the error text; "" when the input is valid
	}{
		{"control: unchanged input", func(*Input) {}, ""},
		{"unknown severity", func(in *Input) { in.Findings[0].Severity = "severe" }, "finding 0 has an unknown severity"},
		{"unknown confidence", func(in *Input) { in.Findings[0].Confidence = "certain" }, "finding 0 has an unknown confidence"},
		{"duplicate finding id", func(in *Input) { in.Findings[1].ID = in.Findings[0].ID }, "finding 1 repeats a finding id"},
		{"finding without asi", func(in *Input) { in.Findings[0].ASI = nil }, "/asi ("},
		{"finding without evidence", func(in *Input) { in.Findings[0].Evidence = nil }, "/evidence ("},
		{"tool version not semver", func(in *Input) { in.Tool.Version = "dev" }, "/tool/version ("},
		{"unknown not-assessed reason", func(in *Input) { in.NotAssessed[0].Reason = "fine" }, "/reason ("},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			in := skeletonInput()
			tc.mutate(&in)

			dir := t.TempDir()

			res, err := Assemble(in)
			if err == nil {
				err = WriteJSON(context.Background(), filepath.Join(dir, "r.json"), res)
			}

			names := dirNames(t, dir)

			if tc.cause == "" {
				if err != nil || !slices.Equal(names, []string{"r.json"}) {
					t.Fatalf("error %v and files %v, want the valid input written", err, names)
				}

				return
			}

			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.cause) {
				t.Fatalf("error = %v, want ErrInvalid naming %q", err, tc.cause)
			}

			if strings.Contains(err.Error(), "severe") || strings.Contains(err.Error(), "certain") {
				t.Errorf("error echoes the input value: %v", err)
			}

			if len(names) != 0 {
				t.Errorf("directory holds %v after a refused write", names)
			}
		})
	}
}

// TestWriteJSONRefusesLateSecret: text that looks like a secret and reached
// the result unredacted stops the write; an earlier result stays.
func TestWriteJSONRefusesLateSecret(t *testing.T) {
	t.Parallel()

	secret, core := synthetic(rand.New(rand.NewPCG(5, 6)), "github_token") //nolint:gosec // G404: a synthetic value for a test, not a secret.

	in := skeletonInput()
	in.Findings[0].Message = "The file holds " + secret + "."

	res, err := Assemble(in)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "result.json")

	if err := os.WriteFile(path, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	err = WriteJSON(context.Background(), path, res)
	if !errors.Is(err, ErrLateRedaction) {
		t.Fatalf("error = %v, want ErrLateRedaction", err)
	}

	if code := ExitCode(err); code != 3 {
		t.Errorf("ExitCode = %d, want 3", code)
	}

	if shows([]byte(err.Error()), core) {
		t.Error("the error shows the secret")
	}

	if got, err := os.ReadFile(path); err != nil || string(got) != "old\n" {
		t.Errorf("earlier result = %d bytes, %v; want it unchanged", len(got), err)
	}

	if names := dirNames(t, dir); !slices.Equal(names, []string{"result.json"}) {
		t.Errorf("directory holds %v, want only result.json", names)
	}
}

// TestWriteJSONOverOpenTarget replaces a result that a reader holds open.
// Windows may refuse to rename over an open file; the write is then an error
// and the earlier result stays whole. No temporary file is left either way.
func TestWriteJSONOverOpenTarget(t *testing.T) {
	t.Parallel()

	res, err := Assemble(skeletonInput())
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "result.json")

	if err := os.WriteFile(path, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	reader, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}

	err = WriteJSON(context.Background(), path, res)
	_ = reader.Close()

	want := string(render(t, skeletonInput()))

	if err != nil {
		if runtime.GOOS != "windows" || !errors.Is(err, ErrWrite) {
			t.Fatalf("WriteJSON: %v", err)
		}

		want = "old\n"
	}

	if got, err := os.ReadFile(path); err != nil || string(got) != want {
		t.Errorf("result = %d bytes, %v; want %d bytes", len(got), err, len(want))
	}

	if names := dirNames(t, dir); !slices.Equal(names, []string{"result.json"}) {
		t.Errorf("directory holds %v, want only result.json", names)
	}
}

// TestSyncDir: the directory of a result can be synced, and one that cannot
// be opened is an error. Windows has no directory sync, so nothing is opened.
func TestSyncDir(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if err := syncDir(dir); err != nil {
		t.Errorf("syncDir: %v", err)
	}

	if err := syncDir(filepath.Join(dir, "absent")); (err == nil) != (runtime.GOOS == "windows") {
		t.Errorf("syncDir of a missing directory = %v", err)
	}
}

// TestWriteJSONIntoUnreadableDirectory: a directory that may be written but
// not read cannot be synced; the result is in place by then, so the write
// succeeds.
func TestWriteJSONIntoUnreadableDirectory(t *testing.T) {
	t.Parallel()

	res, err := Assemble(skeletonInput())
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	if err := os.Chmod(dir, 0o300); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

	path := filepath.Join(dir, "result.json")
	if err := WriteJSON(context.Background(), path, res); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}

	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, render(t, skeletonInput())) {
		t.Errorf("result = %d bytes, %v; want the rendered result", len(got), err)
	}
}

// TestRenderJSONRefusesOversizedResult: a result over the document limit is
// an error that says so, never a cut document.
func TestRenderJSONRefusesOversizedResult(t *testing.T) {
	t.Parallel()

	res, err := Assemble(skeletonInput())
	if err != nil {
		t.Fatal(err)
	}

	res.Findings[0].Remediation = strings.Repeat("a", schema.MaxDocumentSize)

	out, err := RenderJSON(res)
	if out != nil || !errors.Is(err, ErrInvalid) || !errors.Is(err, schema.ErrTooLarge) {
		t.Errorf("RenderJSON = %d bytes, %v; want no bytes and ErrTooLarge", len(out), err)
	}
}

// unwritableTarget makes dir read-only and returns dir/name. Mode 0555 does
// not stop a privileged user (root on a CI runner), so a probe checks that
// the mode binds; where it does not, the target moves into a directory that
// does not exist, which refuses the temporary file for every user, and the
// assertions on dir stay the same.
func unwritableTarget(t *testing.T, dir, name string) string {
	t.Helper()

	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

	probe, err := os.CreateTemp(dir, ".probe-*")
	if err != nil {
		return filepath.Join(dir, name)
	}

	_ = probe.Close()
	if err := os.Remove(probe.Name()); err != nil {
		t.Fatal(err)
	}

	t.Logf("mode 0555 does not bind this user (euid %d); using a missing directory", os.Geteuid())

	return filepath.Join(dir, "missing", name)
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()

	entries, err := os.ReadDir(dir) // sorted by name
	if err != nil {
		t.Fatal(err)
	}

	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}

	return names
}

// firstDiff names the first line where got differs from want, or "".
func firstDiff(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := range max(len(w), len(g)) {
		var a, b string
		if i < len(w) {
			a = w[i]
		}

		if i < len(g) {
			b = g[i]
		}

		if a != b {
			return fmt.Sprintf("line %d: want %q, got %q", i+1, a, b)
		}
	}

	return ""
}
