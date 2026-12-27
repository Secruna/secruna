// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"bytes"
	stdcmp "cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/baseline"
	"github.com/secruna/secruna/internal/scan/config"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
)

// corpusDir is the scan fixture corpus of Scan v0.1: the skeleton
// repository. Path elements that start with dot- become dot files when the
// tree is copied (testdata/fixtures/skeleton, see internal/cli/scan_test.go).
const corpusDir = "../../../testdata/fixtures/skeleton/repo"

var secretTemplate = regexp.MustCompile(`\{\{secret:password_pair:1\}\}`)

// copyCorpus copies the corpus to dst with dot- renamed to "." and the one
// secret template expanded from parts (testdata/README.md). Both trees are
// accessed through os.Root.
func copyCorpus(t *testing.T, dst string) {
	t.Helper()

	if err := os.MkdirAll(dst, 0o755); err != nil {
		t.Fatalf("create %s: %v", dst, err)
	}

	src, err := os.OpenRoot(corpusDir)
	if err != nil {
		t.Fatalf("open corpus: %v", err)
	}

	defer func() { _ = src.Close() }()

	out, err := os.OpenRoot(dst)
	if err != nil {
		t.Fatalf("open %s: %v", dst, err)
	}

	defer func() { _ = out.Close() }()

	token := []byte("lin" + "_api_" + "0123456789abcdefghij" + "ABCDEFGHIJKL")

	err = fs.WalkDir(src.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == "." {
			return err
		}

		parts := strings.Split(p, "/")
		for i, s := range parts {
			if rest, ok := strings.CutPrefix(s, "dot-"); ok {
				parts[i] = "." + rest
			}
		}

		name := filepath.FromSlash(strings.Join(parts, "/"))
		if d.IsDir() {
			return out.MkdirAll(name, 0o755)
		}

		data, err := src.ReadFile(filepath.FromSlash(p))
		if err != nil {
			return err
		}

		return out.WriteFile(name, secretTemplate.ReplaceAll(data, token), 0o644)
	})
	if err != nil {
		t.Fatalf("copy corpus: %v", err)
	}
}

// stepClock returns at on the first call and at+step on every later call:
// the start and the end of a run.
func stepClock(at time.Time, step time.Duration) engine.Clock {
	calls := 0

	return func() time.Time {
		calls++
		if calls == 1 {
			return at
		}

		return at.Add(step)
	}
}

type runOpts struct {
	deterministic bool
	today         string
	host          string
	os            string // run.os: darwin, linux or windows
	clock         engine.Clock
	suppress      []baseline.Entry // applied on the start date, as internal/cli does
}

// scanCorpus exercises the report pipeline with injected host and clock
// facts and suppressions. It does not exercise CLI configuration.
func scanCorpus(t *testing.T, dir string, o runOpts) []byte {
	t.Helper()

	repo := filepath.Join(dir, "repo")
	copyCorpus(t, repo)

	start, err := engine.StartRun(o.clock, o.today)
	if err != nil {
		t.Fatalf("StartRun: %v", err)
	}

	var cat rules.Catalogue

	rs, err := cat.Rules()
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}

	res, err := engine.Scan(context.Background(), engine.Options{Paths: []string{repo}, Rules: rs})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	applied, err := baseline.Apply(res.Findings, o.suppress, start.Today)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}

	root := filepath.ToSlash(repo)
	in := report.Input{
		Tool: report.Tool{
			Version: "0.1.0", RulesVersion: "2026.11", RulesCount: len(rs),
			Feed: report.Feed{Version: 1, PublishedAt: "2026-11-01T00:00:00.000Z", Source: "embedded"},
		},
		Run: report.Run{
			Scope: "repo", Mode: "local", Complete: true, FailOn: "none", Deterministic: o.deterministic,
			Roots: []string{root}, Host: o.host, OS: o.os,
		},
		Findings: applied.Findings, Suppressed: applied.Suppressed, NotAssessed: res.NotAssessed,
		Diagnostics: append(slices.Clone(res.Diagnostics), applied.Diagnostics...),
	}

	for i := range in.Findings {
		counts := false
		in.Findings[i].CountsForFailOn = &counts
	}

	for _, u := range res.Units {
		in.Units = append(in.Units, report.Unit{ID: u.ID, Kind: "repository", FilesExamined: u.FilesExamined, Root: root})
		in.Paths.Units = append(in.Paths.Units, report.UnitRoot{ID: u.ID, Root: root})
		in.Run.FilesExamined += u.FilesExamined
	}

	result, err := report.Assemble(in)
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}

	facts := report.RunFacts{Deterministic: o.deterministic, StartedAt: start.At, FinishedAt: o.clock()}
	if start.Fixed {
		facts.Today = start.Today
	}

	result, err = report.Finish(result, facts)
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}

	data, err := report.RenderJSON(result)
	if err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}

	if len(bytes.TrimSpace(data)) == 0 {
		t.Fatal("empty result")
	}

	return data
}

// twoCheckouts returns two directories with different absolute paths.
func twoCheckouts(t *testing.T) (string, string) {
	t.Helper()

	a := filepath.Join(t.TempDir(), "a")
	b := filepath.Join(t.TempDir(), "checkout", "second", "b")

	return a, b
}

func sha(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func decodeAny(t *testing.T, data []byte) map[string]any {
	t.Helper()

	var v map[string]any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("decode result: %v", err)
	}

	return v
}

// TestDeterministicTwoRootsIdenticalBytes (FR-1.21, NFR-0.10): two runs with --deterministic on copies of the corpus
// under different directories, on different hosts and operating systems, at
// different times, produce byte-identical JSON.
func TestDeterministicTwoRootsIdenticalBytes(t *testing.T) {
	t.Parallel()

	dirA, dirB := twoCheckouts(t)

	a := scanCorpus(t, dirA, runOpts{
		deterministic: true, host: "host-a.example.test", os: "linux",
		clock: stepClock(time.Date(2027, 1, 10, 8, 0, 0, 0, time.UTC), 1500*time.Millisecond),
	})
	b := scanCorpus(t, dirB, runOpts{
		deterministic: true, host: "host-b.example.test", os: "windows",
		clock: stepClock(time.Date(2027, 1, 10, 17, 45, 12, 345e6, time.UTC), 9*time.Second),
	})

	if sha(a) != sha(b) {
		t.Fatalf("SHA-256 differs: %s and %s\n%s", sha(a), sha(b), cmp.Diff(string(a), string(b)))
	}

	for _, leak := range []string{filepath.ToSlash(dirA), filepath.ToSlash(dirB), "host-a", "host-b", "started_at", "finished_at", "duration_ms", `"roots"`, `"root"`, `"host"`, `"os"`} {
		if bytes.Contains(a, []byte(leak)) {
			t.Errorf("deterministic result contains %q", leak)
		}
	}

	run := decodeAny(t, a)["run"].(map[string]any)
	if run["deterministic"] != true {
		t.Errorf("run.deterministic = %v, want true", run["deterministic"])
	}

	if diff := cmp.Diff([]any{"--deterministic"}, run["flags"]); diff != "" {
		t.Errorf("run.flags (-want +got):\n%s", diff)
	}

	units := decodeAny(t, a)["units"].([]any)
	if len(units) != 1 {
		t.Fatalf("units = %d, want 1", len(units))
	}
}

// TestWithoutDeterministicOnlyListedFieldsDiffer is criterion 2: without the
// flag the two runs differ, and only in the members of §5.7.
func TestWithoutDeterministicOnlyListedFieldsDiffer(t *testing.T) {
	t.Parallel()

	dirA, dirB := twoCheckouts(t)

	a := scanCorpus(t, dirA, runOpts{
		host: "host-a.example.test", os: "linux", clock: stepClock(time.Date(2027, 1, 10, 8, 0, 0, 0, time.UTC), 1500*time.Millisecond),
	})
	b := scanCorpus(t, dirB, runOpts{
		host: "host-b.example.test", os: "linux", clock: stepClock(time.Date(2027, 1, 10, 17, 45, 12, 345e6, time.UTC), 9*time.Second),
	})

	if bytes.Equal(a, b) {
		t.Fatal("two runs without --deterministic are identical; the test proves nothing")
	}

	va, vb := decodeAny(t, a), decodeAny(t, b)

	// Each member of §5.7 is present and differs. baseline.created_at is not
	// a member of secruna.scan/v1 yet (Scan v0.1 writes no baseline).
	for _, path := range []string{"run.started_at", "run.finished_at", "run.duration_ms", "run.host", "run.roots", "units[].root"} {
		ga, gb := member(va, path), member(vb, path)
		if ga == nil || gb == nil || cmp.Equal(ga, gb) {
			t.Errorf("%s: %v and %v, want present in both and different", path, ga, gb)
		}
	}

	runA := va["run"].(map[string]any)
	if runA["started_at"] != "2027-01-10T08:00:00.000Z" || runA["finished_at"] != "2027-01-10T08:00:01.500Z" || runA["duration_ms"] != 1500.0 {
		t.Errorf("run timestamps = %v, %v, %v", runA["started_at"], runA["finished_at"], runA["duration_ms"])
	}

	if runA["deterministic"] != false {
		t.Errorf("run.deterministic = %v, want false", runA["deterministic"])
	}

	// run.os stays in a result without --deterministic.
	if runA["os"] != "linux" {
		t.Errorf("run.os = %v, want linux", runA["os"])
	}

	for _, v := range []map[string]any{va, vb} {
		run := v["run"].(map[string]any)
		for _, k := range []string{"started_at", "finished_at", "duration_ms", "host", "roots"} {
			delete(run, k)
		}

		for _, u := range v["units"].([]any) {
			delete(u.(map[string]any), "root")
		}
	}

	if diff := cmp.Diff(va, vb); diff != "" {
		t.Errorf("runs differ outside the members of §5.7 (-a +b):\n%s", diff)
	}
}

// member returns the value at a dotted path; "units[]" collects the member
// of every unit.
func member(v map[string]any, path string) any {
	head, rest, _ := strings.Cut(path, ".")
	if head == "units[]" {
		var out []any
		for _, u := range v["units"].([]any) {
			out = append(out, u.(map[string]any)[rest])
		}

		return out
	}

	obj, ok := v[head].(map[string]any)
	if !ok {
		return nil
	}

	return obj[rest]
}

// expiryOutcome is the part of a result that suppression expiry changes.
type expiryOutcome struct {
	Active  int      // SCN-501 findings reported
	Applied []string // expires of the entry that suppressed each finding
	Expired int      // suppression_expired diagnostics
}

// TestTodayIsRecordedAndChangesExpiry: --today is recorded in run.flags, and on the same tree with the same clock it decides which entry
// of the expiry fixture applies, up to the finding being reported again.
func TestTodayIsRecordedAndChangesExpiry(t *testing.T) {
	t.Parallel()

	clockAt := time.Date(2027, 1, 10, 8, 0, 0, 0, time.UTC)

	fixture, err := os.ReadFile(filepath.Join("testdata", "deterministic", "expiry-scan.yaml"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}

	if _, err := config.Parse(context.Background(), fixture); err != nil {
		t.Fatalf("fixture is not a valid scan configuration: %v", err)
	}

	entries, err := baseline.Parse(fixture, baseline.RepoConfigPath)
	if err != nil {
		t.Fatalf("parse the suppressions: %v", err)
	}

	if len(entries) != 3 {
		t.Fatalf("fixture has %d suppressions, want 3", len(entries))
	}

	for _, tc := range []struct {
		name, today string
		flags       []any
		want        expiryOutcome
	}{
		{"clock date", "", []any{"--deterministic"}, expiryOutcome{Applied: []string{"2027-01-14"}}},
		{"first expired", "2027-01-15", []any{"--deterministic", "--today=2027-01-15"}, expiryOutcome{Applied: []string{"2027-01-15"}, Expired: 1}},
		{"all expired", "2027-01-21", []any{"--deterministic", "--today=2027-01-21"}, expiryOutcome{Active: 1, Expired: 3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			data := scanCorpus(t, t.TempDir(), runOpts{
				deterministic: true, today: tc.today, clock: stepClock(clockAt, time.Second), suppress: entries,
			})

			var res struct {
				Run         struct{ Flags []any }
				Findings    []schema.Finding
				Suppressed  []schema.Suppressed
				Diagnostics []schema.Diagnostic
			}
			if err := json.Unmarshal(data, &res); err != nil {
				t.Fatalf("decode result: %v", err)
			}

			if diff := cmp.Diff(tc.flags, res.Run.Flags); diff != "" {
				t.Errorf("run.flags (-want +got):\n%s", diff)
			}

			var got expiryOutcome
			for _, f := range res.Findings {
				if f.RuleID == "SCN-501" {
					got.Active++
				}
			}

			for _, s := range res.Suppressed {
				got.Applied = append(got.Applied, s.Suppression.Expires)
			}

			for _, d := range res.Diagnostics {
				if d.Code == "suppression_expired" {
					got.Expired++
				}
			}

			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("outcome (-want +got):\n%s", diff)
			}

			// engine.Expired and the suppressions judge a date the same way.
			today := stdcmp.Or(tc.today, clockAt.Format(time.DateOnly))
			expired := 0

			for _, e := range entries {
				exp, err := engine.Expired(e.Expires, today)
				if err != nil {
					t.Fatalf("Expired: %v", err)
				}

				if exp {
					expired++
				}
			}

			if expired != got.Expired {
				t.Errorf("engine.Expired counts %d expired entries, the result %d", expired, got.Expired)
			}
		})
	}
}

// assembled returns a minimal assembled result with host facts and a
// diagnostic whose message names absolute paths.
func assembled(t *testing.T) schema.Result {
	t.Helper()

	res, err := report.Assemble(report.Input{
		Tool: report.Tool{Version: "0.1.0", RulesVersion: "2026.11", Feed: report.Feed{Version: 1, PublishedAt: "2026-11-01T00:00:00.000Z", Source: "embedded"}},
		Run: report.Run{
			Scope: "repo", Mode: "local", Complete: true, FailOn: "high",
			Roots: []string{"/work/acme/app"}, Host: "host-a.example.test", Flags: []string{"--fail-on=high"},
		},
		Units: []report.Unit{{ID: "github.com/acme/app", Kind: "repository", Root: "/work/acme/app"}},
		Diagnostics: []schema.Diagnostic{
			{Code: "parse_error", Class: "error", Unit: "github.com/acme/app", Path: ".mcp.json", Key: "/mcpServers/a", Message: `include "/home/alice/x.json" not read; key /mcpServers/a`},
			{Code: "parse_error", Class: "error", Unit: "github.com/acme/app", Path: ".mcp.json", Message: `see C:\Users\bob\cfg.json`},
		},
		Paths: report.PathMap{Units: []report.UnitRoot{{ID: "github.com/acme/app", Root: "/work/acme/app"}}},
	})
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}

	return res
}

// TestFinishDeterministicStripsHostFacts: Finish alone removes every member
// of §5.7, even from a result assembled without the flag, and replaces
// absolute paths in diagnostic messages; JSON pointers stay.
func TestFinishDeterministicStripsHostFacts(t *testing.T) {
	t.Parallel()

	at := time.Date(2027, 1, 10, 8, 0, 0, 0, time.UTC)

	res, err := report.Finish(assembled(t), report.RunFacts{Deterministic: true, StartedAt: at, FinishedAt: at.Add(time.Second)})
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}

	data, err := report.RenderJSON(res)
	if err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}

	for _, leak := range []string{"/work/acme", "host-a", "/home/alice", `C:\\Users`, "started_at", `"roots"`, `"root"`} {
		if bytes.Contains(data, []byte(leak)) {
			t.Errorf("result contains %q:\n%s", leak, data)
		}
	}

	var msgs []string
	for _, d := range res.Diagnostics {
		msgs = append(msgs, d.Message)
	}

	slices.Sort(msgs)

	want := []string{`include "<absolute path>" not read; key /mcpServers/a`, `see <absolute path>`}
	if diff := cmp.Diff(want, msgs); diff != "" {
		t.Errorf("diagnostic messages (-want +got):\n%s", diff)
	}

	run := decodeAny(t, data)["run"].(map[string]any)
	if diff := cmp.Diff([]any{"--fail-on=high", "--deterministic"}, run["flags"]); diff != "" {
		t.Errorf("run.flags (-want +got):\n%s", diff)
	}
}

// TestFinishRefusesBadFacts: without --deterministic a missing start, an end
// before the start, and a malformed --today are errors, never a result
// with invented times (fail closed).
func TestFinishRefusesBadFacts(t *testing.T) {
	t.Parallel()

	at := time.Date(2027, 1, 10, 8, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name  string
		facts report.RunFacts
	}{
		{"no start", report.RunFacts{FinishedAt: at}},
		{"end before start", report.RunFacts{StartedAt: at, FinishedAt: at.Add(-time.Millisecond)}},
		{"bad today", report.RunFacts{Deterministic: true, Today: "2027-1-15"}},
	} {
		_, err := report.Finish(assembled(t), tc.facts)
		if !errors.Is(err, report.ErrInvalid) {
			t.Errorf("%s: error = %v, want ErrInvalid", tc.name, err)
		}
	}
}

// TestFinishRefusesUnreadableRun: a run member that is not an object, null
// included, is an error, never a panic or a result without run facts.
func TestFinishRefusesUnreadableRun(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{"", "null", "[]", `"run"`, "{", `{"flags":"--strict"}`} {
		t.Run(raw, func(t *testing.T) {
			t.Parallel()

			res := assembled(t)
			res.Run = json.RawMessage(raw)

			if _, err := report.Finish(res, report.RunFacts{Deterministic: true}); !errors.Is(err, report.ErrInvalid) {
				t.Errorf("error = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestFinishRedactsAbsoluteDiagnosticPaths(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ name, message, key, want string }{
		{"data", "read /data/acme/config.json", "", "read <absolute path>"},
		{"nix", "/nix/store/acme/config.json", "", "<absolute path>"},
		{"build", "read [/build/acme/config.json]", "", "read [<absolute path>]"},
		{"usr", "read </usr/local/acme/config.json>", "", "read <<absolute path>>"},
		{"arbitrary root", "read !/custom/acme/config.json", "", "read !<absolute path>"},
		{"drive", `read [D:\build\acme\config.json]`, "", "read [<absolute path>]"},
		{"drive slash", "read <D:/build/acme/config.json>", "", "read <<absolute path>>"},
		{"UNC", `read \\files.example.test\share\acme\config.json`, "", "read <absolute path>"},
		{"UNC slash", "read //files.example.test/share/acme/config.json", "", "read <absolute path>"},
		{"quoted spaces", `read "/data/acme project/config.json"`, "", `read "<absolute path>"`},
		{"single quoted spaces", `read 'C:\acme project\config.json'`, "", `read '<absolute path>'`},
		{"backticks", "read `/data/acme project/config.json`", "", "read `<absolute path>`"},
		{"root", "read /", "", "read <absolute path>"},
		{"joined to an option", "run cc -I/data/acme/include", "", "run cc -I<absolute path>"},
		{"option first", `-ID:\acme\include is not read`, "", "-I<absolute path> is not read"},
		{"option-like name", "read lib-I/include and --I/include", "", "read lib-I/include and --I/include"},
		{"pointer", "key /home/config~1path", "/home/config~1path", "key /home/config~1path"},
		{"pointer and path", "key /home/config; read /home/config", "/home/config", "key /home/config; read <absolute path>"},
		{"unlabelled path", "read /home/config", "/home/config", "read <absolute path>"},
		{"relative and URL", "read config/file.json; see https://example.com/help", "", "read config/file.json; see https://example.com/help"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			input := assembled(t)
			input.Diagnostics = []schema.Diagnostic{{Code: "parse_error", Class: "error", Key: tc.key, Message: tc.message}}
			got, err := report.Finish(input, report.RunFacts{Deterministic: true})
			if err != nil {
				t.Fatal(err)
			}

			if diff := cmp.Diff(tc.want, got.Diagnostics[0].Message); diff != "" {
				t.Errorf("message (-want +got):\n%s", diff)
			}

			if diff := cmp.Diff(tc.message, input.Diagnostics[0].Message); diff != "" {
				t.Errorf("input mutated (-want +got):\n%s", diff)
			}
		})
	}
}

// TestFinishKeepsFindingText: Finish replaces paths in diagnostic messages
// only. The text of a finding is that of the scanned file, so a path in it is
// evidence and the same in every checkout; Assemble has already replaced the
// host roots of the run.
func TestFinishKeepsFindingText(t *testing.T) {
	t.Parallel()

	input := assembled(t)
	input.Findings = []schema.Finding{{
		Title: "Hook runs /opt/acme/hook.sh", Message: "The hook runs /opt/acme/hook.sh.",
		Location: schema.Location{Path: ".claude/settings.json", Key: "/hooks/PreToolUse/0"},
		Evidence: json.RawMessage(`{"command_redacted":"/opt/acme/hook.sh"}`),
	}}
	input.Suppressed = []schema.Suppressed{{Finding: input.Findings[0]}}
	input.NotAssessed = []schema.NotAssessed{{RuleID: "SCN-101", Reason: "input_unparsed", Detail: "text /opt/acme"}}

	got, err := report.Finish(input, report.RunFacts{Deterministic: true})
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}

	for _, d := range []string{
		cmp.Diff(input.Findings, got.Findings),
		cmp.Diff(input.Suppressed, got.Suppressed),
		cmp.Diff(input.NotAssessed, got.NotAssessed),
	} {
		if d != "" {
			t.Errorf("Finish changed scanned text (-want +got):\n%s", d)
		}
	}
}

func TestDeterministicDiagnosticPathsAcrossHosts(t *testing.T) {
	t.Parallel()

	var outputs [][]byte
	for _, message := range []string{
		`read [/build/acme/config.json]; include "\\files.example.test\share\acme project\config.json"; key /home/config`,
		`read [/nix/store/acme/config.json]; include "D:\acme project\config.json"; key /home/config`,
	} {
		input := assembled(t)
		input.Diagnostics = []schema.Diagnostic{{Code: "parse_error", Class: "error", Key: "/home/config", Message: message}}
		result, err := report.Finish(input, report.RunFacts{Deterministic: true})
		if err != nil {
			t.Fatal(err)
		}

		data, err := report.RenderJSON(result)
		if err != nil {
			t.Fatal(err)
		}

		outputs = append(outputs, data)
	}

	if sha(outputs[0]) != sha(outputs[1]) {
		t.Fatalf("diagnostic SHA-256 differs: %s and %s\n%s", sha(outputs[0]), sha(outputs[1]), cmp.Diff(string(outputs[0]), string(outputs[1])))
	}
}

// withFlags returns the assembled result with run.flags set to flags.
func withFlags(t *testing.T, flags []string) schema.Result {
	t.Helper()

	res := assembled(t)

	var run map[string]any
	if err := json.Unmarshal(res.Run, &run); err != nil {
		t.Fatal(err)
	}

	run["flags"] = flags

	b, err := json.Marshal(run)
	if err != nil {
		t.Fatal(err)
	}

	res.Run = b

	return res
}

// TestFinishKeepsCallerFlags: Finish keeps the caller's run.flags in their
// order and appends only the flags it records, once. Under --deterministic
// an absolute path in a flag value is replaced, so it cannot differ between
// checkouts.
func TestFinishKeepsCallerFlags(t *testing.T) {
	t.Parallel()

	at := time.Date(2027, 1, 10, 8, 0, 0, 0, time.UTC)
	caller := []string{"--strict", "--config=/home/alice/scan.yaml", "--baseline", "--strict"}

	for _, tc := range []struct {
		name  string
		flags []string
		facts report.RunFacts
		want  []any
	}{
		{
			"deterministic", caller,
			report.RunFacts{Deterministic: true, Today: "2027-01-15"},
			[]any{"--strict", "--config=<absolute path>", "--baseline", "--strict", "--deterministic", "--today=2027-01-15"},
		},
		{
			"already recorded",
			[]string{"--today=2027-01-15", "--deterministic"},
			report.RunFacts{Deterministic: true, Today: "2027-01-15"},
			[]any{"--today=2027-01-15", "--deterministic"},
		},
		{
			"not deterministic", caller,
			report.RunFacts{StartedAt: at, FinishedAt: at},
			[]any{"--strict", "--config=/home/alice/scan.yaml", "--baseline", "--strict"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := report.Finish(withFlags(t, tc.flags), tc.facts)
			if err != nil {
				t.Fatalf("Finish: %v", err)
			}

			var run map[string]any
			if err := json.Unmarshal(got.Run, &run); err != nil {
				t.Fatal(err)
			}

			if diff := cmp.Diff(tc.want, run["flags"]); diff != "" {
				t.Errorf("run.flags (-want +got):\n%s", diff)
			}
		})
	}
}

// writeTree writes files (slash paths) under dir.
func writeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()

	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

const (
	orderMCP      = `{"mcpServers":{"zeta":{"command":"npx","args":["-y","@acme/zeta@1.0.0"]},"alpha":{"command":"npx","args":["-y","@acme/alpha@1.0.0"]}}}`
	orderWorkflow = "on: pull_request_target\njobs:\n  review:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: anthropics/claude-code-action@v1\n"
)

// orderRepo returns the files of a repository with the given remote: two
// clients, several MCP servers, two agent workflows and a broken file.
func orderRepo(remote string) map[string]string {
	return map[string]string{
		".git/config":                "[remote \"origin\"]\n\turl = https://github.com/acme/" + remote + ".git\n",
		".mcp.json":                  orderMCP,
		".cursor/mcp.json":           orderMCP,
		".vscode/mcp.json":           "{ not json",
		".github/workflows/zeta.yml": orderWorkflow,
		".github/workflows/beta.yml": orderWorkflow,
	}
}

// orderedResult is the part of the result whose lists §5.7 orders.
type orderedResult struct {
	Units      []struct{ ID string } `json:"units"`
	Suppressed []struct {
		Finding schema.Finding `json:"finding"`
	} `json:"suppressed"`
	Inventory struct {
		Clients    []struct{ Unit, Client, Scope string } `json:"clients"`
		MCPServers []struct {
			Unit, Client, Scope, Name string
			ConfigPath                string `json:"config_path"`
		} `json:"mcp_servers"`
		Workflows []struct{ Unit, Path string } `json:"workflows"`
	} `json:"inventory"`
	Diagnostics []struct {
		Unit, Path, Code string
		Line             int
	} `json:"diagnostics"`
	NotAssessed []struct {
		RuleID                  string `json:"rule_id"`
		ASI, Unit, Path, Reason string
	} `json:"not_assessed"`
}

// sortKeys returns the §5.7 sort key of every entry of every list.
func (o orderedResult) sortKeys() map[string][][]string {
	keys := map[string][][]string{}
	for _, u := range o.Units {
		keys["units"] = append(keys["units"], []string{u.ID})
	}

	for _, s := range o.Suppressed {
		f := s.Finding
		rank := slices.Index([]string{"critical", "high", "medium", "low", "info"}, string(f.Severity))
		keys["suppressed"] = append(keys["suppressed"], []string{
			fmt.Sprint(rank), f.Unit, f.Location.Path, fmt.Sprintf("%09d", f.Location.StartLine), f.RuleID, f.Fingerprint,
		})
	}

	for _, c := range o.Inventory.Clients {
		keys["inventory.clients"] = append(keys["inventory.clients"], []string{c.Unit, c.Client, c.Scope})
	}

	for _, m := range o.Inventory.MCPServers {
		keys["inventory.mcp_servers"] = append(keys["inventory.mcp_servers"], []string{m.Unit, m.Client, m.Scope, m.Name, m.ConfigPath})
	}

	for _, w := range o.Inventory.Workflows {
		keys["inventory.workflows"] = append(keys["inventory.workflows"], []string{w.Unit, w.Path})
	}

	for _, d := range o.Diagnostics {
		keys["diagnostics"] = append(keys["diagnostics"], []string{d.Unit, d.Path, fmt.Sprintf("%09d", d.Line), d.Code})
	}

	for _, n := range o.NotAssessed {
		keys["not_assessed"] = append(keys["not_assessed"], []string{n.RuleID, n.ASI, n.Unit, n.Path, n.Reason})
	}

	return keys
}

// TestEveryListOrderedAcrossInputOrder (scan-engine §5.7): with two units
// and every input list in forward and in reverse order, the JSON is
// byte-identical and every list of the result is in its §5.7 order.
// Findings have their own key-by-key test (TestFindingOrder).
func TestEveryListOrderedAcrossInputOrder(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	repos := []string{filepath.Join(dir, "zz-lib"), filepath.Join(dir, "aa-app")}
	writeTree(t, repos[0], orderRepo("lib"))
	writeTree(t, repos[1], orderRepo("app"))

	var cat rules.Catalogue

	rs, err := cat.Rules()
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}

	res, err := engine.Scan(context.Background(), engine.Options{Paths: repos, Rules: rs})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	applied, err := baseline.Apply(res.Findings, []baseline.Entry{
		{Rule: "*", Path: ".github/**", Reason: "Fixture entry.", Source: baseline.RepoConfigPath, Line: 1},
	}, "2027-01-15")
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}

	render := func(reverse bool) []byte {
		in := report.Input{
			Tool:     report.Tool{Version: "0.1.0", RulesVersion: "2026.11", RulesCount: len(rs), Feed: report.Feed{Version: 1, PublishedAt: "2026-11-01T00:00:00.000Z", Source: "embedded"}},
			Run:      report.Run{Scope: "repo", Mode: "local", Complete: true, FailOn: "none", Deterministic: true},
			Findings: slices.Clone(applied.Findings), Diagnostics: slices.Clone(res.Diagnostics),
			Suppressed:  slices.Clone(applied.Suppressed),
			NotAssessed: slices.Clone(res.NotAssessed),
		}

		// As internal/cli/output.go: the inventory reads nodes of a file of
		// an agent client only.
		clients := []string{"claude-code", "cursor", "github-actions", "vscode"}
		for _, n := range res.Nodes {
			if n.File != "" && slices.Contains(clients, n.Client) {
				in.Nodes = append(in.Nodes, n)
			}
		}

		for i := range in.Findings {
			counts := false
			in.Findings[i].CountsForFailOn = &counts
		}

		for _, u := range res.Units {
			in.Units = append(in.Units, report.Unit{ID: u.ID, Kind: "repository", FilesExamined: u.FilesExamined})
			in.Run.FilesExamined += u.FilesExamined
		}

		for _, f := range res.ConfigFiles {
			if !slices.Contains(clients, f.Client) {
				continue
			}

			in.ConfigFiles = append(in.ConfigFiles, report.ConfigFile{Unit: f.Unit, Client: f.Client, Scope: f.Scope, Path: f.Path, AlsoReadBy: f.AlsoReadBy})
		}

		if reverse {
			slices.Reverse(in.Findings)
			slices.Reverse(in.Suppressed)
			slices.Reverse(in.Diagnostics)
			slices.Reverse(in.NotAssessed)
			slices.Reverse(in.Nodes)
			slices.Reverse(in.Units)
			slices.Reverse(in.ConfigFiles)
		}

		result, err := report.Assemble(in)
		if err != nil {
			t.Fatalf("Assemble: %v", err)
		}

		if result, err = report.Finish(result, report.RunFacts{Deterministic: true}); err != nil {
			t.Fatalf("Finish: %v", err)
		}

		data, err := report.RenderJSON(result)
		if err != nil {
			t.Fatalf("RenderJSON: %v", err)
		}

		return data
	}

	forward, reverse := render(false), render(true)
	if sha(forward) != sha(reverse) {
		t.Fatalf("input order changed the JSON:\n%s", cmp.Diff(string(forward), string(reverse)))
	}

	var out orderedResult
	if err := json.Unmarshal(forward, &out); err != nil {
		t.Fatal(err)
	}

	keys := out.sortKeys()
	for _, name := range []string{"units", "suppressed", "inventory.clients", "inventory.mcp_servers", "inventory.workflows", "diagnostics", "not_assessed"} {
		if len(keys[name]) < 2 {
			t.Errorf("%s has %d entries; the test needs at least 2 to prove an order", name, len(keys[name]))
		}

		if !slices.IsSortedFunc(keys[name], slices.Compare) {
			t.Errorf("%s is not in §5.7 order: %v", name, keys[name])
		}
	}
}

// orderInput adds to in one entry of list with the given §5.7 sort key. tail
// fills the members that break a tie after the sort key.
func orderInput(in *report.Input, server model.Node, list string, key []string, tail string) {
	switch list {
	case "inventory.clients":
		in.ConfigFiles = append(in.ConfigFiles, report.ConfigFile{Unit: key[0], Client: key[1], Scope: key[2], Path: tail})
	case "inventory.mcp_servers":
		n := server
		n.Unit, n.Client, n.Scope, n.File = key[0], key[1], model.Scope(key[2]), key[4]
		n.Fields = slices.Clone(n.Fields)

		for i, m := range n.Fields {
			switch m.Key {
			case "name":
				n.Fields[i].Value = model.NewString(key[3], "", model.Loc{})
			case "key":
				n.Fields[i].Value = model.NewString("/"+tail, "", model.Loc{})
			case "launch_id":
				n.Fields[i].Value = model.NewString("sl1:"+tail, "", model.Loc{})
			}
		}

		in.Nodes = append(in.Nodes, n)
	case "not_assessed":
		in.NotAssessed = append(in.NotAssessed, schema.NotAssessed{RuleID: key[0], ASI: key[1], Unit: key[2], Path: key[3], Reason: key[4], Detail: tail})
	}
}

// TestEachOrderKeyDecides: every sort key of §5.7 decides the order of two
// entries that agree on the keys before it, although every later key and the
// tie-breakers say the opposite. A key missing from the comparison, or
// compared too late, swaps the pair.
func TestEachOrderKeyDecides(t *testing.T) {
	t.Parallel()

	repo := filepath.Join(t.TempDir(), "app")
	writeTree(t, repo, orderRepo("app"))

	res, err := engine.Scan(context.Background(), engine.Options{Paths: []string{repo}})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	i := slices.IndexFunc(res.Nodes, func(n model.Node) bool { return n.Kind == "mcp_server" })
	if i < 0 {
		t.Fatal("the scan found no MCP server")
	}

	server := res.Nodes[i]

	// For each list the sort keys in order, each with a lower and a higher value.
	for list, keys := range map[string][][2]string{
		"inventory.clients":     {{"u1", "u2"}, {"claude-code", "cursor"}, {"local", "project"}},
		"inventory.mcp_servers": {{"u1", "u2"}, {"claude-code", "cursor"}, {"local", "project"}, {"alpha", "zeta"}, {"a.json", "z.json"}},
		"not_assessed":          {{"SCN-101", "SCN-102"}, {"ASI01", "ASI02"}, {"u1", "u2"}, {"a.json", "z.json"}, {"input_unparsed", "network_disabled"}},
	} {
		for k := range keys {
			t.Run(fmt.Sprintf("%s key %d", list, k+1), func(t *testing.T) {
				t.Parallel()

				var first, second []string
				for j, v := range keys {
					switch {
					case j < k:
						first, second = append(first, v[0]), append(second, v[0])
					case j == k:
						first, second = append(first, v[0]), append(second, v[1])
					default:
						first, second = append(first, v[1]), append(second, v[0])
					}
				}

				// Repeated because the clients are collected in a map, whose
				// random order can hide a missing key in a single run.
				for run := range 32 {
					in := report.Input{
						Tool: report.Tool{Version: "0.1.0", RulesVersion: "2026.11", Feed: report.Feed{Version: 1, PublishedAt: "2026-11-01T00:00:00.000Z", Source: "embedded"}},
						Run:  report.Run{Scope: "repo", Mode: "local", Complete: true, FailOn: "none"},
					}

					if run%2 == 0 {
						orderInput(&in, server, list, first, "z")
						orderInput(&in, server, list, second, "a")
					} else {
						orderInput(&in, server, list, second, "a")
						orderInput(&in, server, list, first, "z")
					}

					result, err := report.Assemble(in)
					if err != nil {
						t.Fatalf("Assemble: %v", err)
					}

					data, err := json.Marshal(result)
					if err != nil {
						t.Fatal(err)
					}

					var out orderedResult
					if err := json.Unmarshal(data, &out); err != nil {
						t.Fatal(err)
					}

					if diff := cmp.Diff([][]string{first, second}, out.sortKeys()[list]); diff != "" {
						t.Fatalf("run %d: order (-want +got):\n%s", run, diff)
					}
				}
			})
		}
	}
}

// TestFinishReordersDiagnosticsAfterPathReplacement: two diagnostics that
// differ only in the message are ordered by the message as written, not by
// the host path it named, so two checkouts give the same order.
func TestFinishReordersDiagnosticsAfterPathReplacement(t *testing.T) {
	t.Parallel()

	for _, dirs := range [][2]string{{"/a", "/z"}, {"/z", "/a"}} {
		in := assembled(t)
		in.Diagnostics = []schema.Diagnostic{
			{Code: "parse_error", Class: "error", Message: dirs[0] + " is zeta"},
			{Code: "parse_error", Class: "error", Message: dirs[1] + " is beta"},
		}

		// The order Assemble leaves: by the message that still names the path.
		slices.SortFunc(in.Diagnostics, func(a, b schema.Diagnostic) int { return strings.Compare(a.Message, b.Message) })

		got, err := report.Finish(in, report.RunFacts{Deterministic: true})
		if err != nil {
			t.Fatalf("Finish: %v", err)
		}

		var msgs []string
		for _, d := range got.Diagnostics {
			msgs = append(msgs, d.Message)
		}

		if diff := cmp.Diff([]string{"<absolute path> is beta", "<absolute path> is zeta"}, msgs); diff != "" {
			t.Errorf("paths %v: messages (-want +got):\n%s", dirs, diff)
		}
	}
}
