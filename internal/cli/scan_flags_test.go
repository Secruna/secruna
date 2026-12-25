// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// flagResult is the part of a secruna.scan/v1 result that the flag tests read.
type flagResult struct {
	Findings []struct {
		RuleID   string `json:"rule_id"`
		Severity string `json:"severity"`
	} `json:"findings"`
	Diagnostics []flagDiag `json:"diagnostics"`
	NotAssessed []flagNA   `json:"not_assessed"`
	Baselined   struct {
		Count int `json:"count"`
	} `json:"baselined"`
	Summary struct {
		Hidden int `json:"hidden"`
	} `json:"summary"`
	Assessment *struct {
		PerUnit []struct {
			Unit string `json:"unit"`
		} `json:"per_unit"`
	} `json:"assessment"`
	Run struct {
		Scope            string   `json:"scope"`
		Complete         bool     `json:"complete"`
		IncompleteReason string   `json:"incomplete_reason"`
		Deterministic    bool     `json:"deterministic"`
		ExitCode         int      `json:"exit_code"`
		Flags            []string `json:"flags"`
	} `json:"run"`
}

type flagDiag struct {
	Code  string `json:"code"`
	Class string `json:"class"`
}

type flagNA struct {
	RuleID string `json:"rule_id"`
	Reason string `json:"reason"`
}

func decodeFlags(t *testing.T, data string) flagResult {
	t.Helper()

	var r flagResult
	if err := json.Unmarshal([]byte(data), &r); err != nil {
		t.Fatalf("output is not a JSON result: %v\n%s", err, data)
	}

	return r
}

// flagTrees are the trees of the flag tests: the skeleton with its one high
// SCN-501 finding, a work tree without agent configuration, a work tree whose
// .mcp.json does not parse, and one whose .secruna/scan.yaml is invalid.
type flagTrees struct {
	work, skeleton, clean, broken, badConfig string
}

func makeFlagTrees(t *testing.T) flagTrees {
	t.Helper()

	work := t.TempDir()
	tr := flagTrees{
		work: work, skeleton: filepath.Join(work, "repo"), clean: filepath.Join(work, "clean"),
		broken: filepath.Join(work, "broken"), badConfig: filepath.Join(work, "badconfig"),
	}

	materialise(t, tr.skeleton)
	gitRepo(t, tr.clean, "clean")
	gitRepo(t, tr.broken, "broken")
	materialise(t, tr.badConfig)

	writeFile(t, filepath.Join(tr.broken, ".mcp.json"), `{"mcpServers": {"x": `)
	writeFile(t, filepath.Join(tr.badConfig, ".secruna", "scan.yaml"), "schema: secruna.scan-config/v1\nno_such_key: [\n")
	writeFile(t, filepath.Join(work, "good.yaml"), "schema: secruna.scan-config/v1\n")
	writeFile(t, filepath.Join(work, "bad.yaml"), "schema: secruna.scan-config/v1\nrules: {include: 7}\n")

	return tr
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("create %s: %v", filepath.Dir(path), err)
	}

	root := openRoot(t, filepath.Dir(path))
	if err := root.WriteFile(filepath.Base(path), []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func wantCode(t *testing.T, got run, code int) {
	t.Helper()

	if got.code != code {
		t.Fatalf("exit code = %d, want %d; stderr:\n%s", got.code, code, got.stderr)
	}
}

// noEntry fails when dir holds a name with the prefix (a file or a leftover
// temporary file of the atomic writer).
func noEntry(t *testing.T, dir, prefix string) {
	t.Helper()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}

	for _, e := range entries {
		if strings.HasPrefix(e.Name(), prefix) || strings.HasPrefix(e.Name(), "."+prefix) {
			t.Errorf("%s holds %s after a failed run", dir, e.Name())
		}
	}
}

// TestScanOutputs checks several --output values in
// one run, at most one on stdout, files written atomically and none left
// behind by a failed write (FR-1.9, FR-1.10).
func TestScanOutputs(t *testing.T) {
	bin := buildBinary(t)
	tr := makeFlagTrees(t)

	t.Run("two files and json on stdout", func(t *testing.T) {
		dir := t.TempDir()
		md, sar := filepath.Join(dir, "report.md"), filepath.Join(dir, "out.sarif")

		got := runBinary(t, bin, dir, "scan", tr.skeleton, "--output", "md=report.md", "--output", "sarif=out.sarif", "--output", "json")
		wantCode(t, got, 1)

		if r := decodeFlags(t, got.stdout); len(r.Findings) != 1 || r.Findings[0].RuleID != wantRule {
			t.Errorf("stdout findings = %+v, want one %s", r.Findings, wantRule)
		}

		mdData, err := os.ReadFile(md)
		if err != nil || !strings.Contains(string(mdData), "# Secruna Scan report") || !strings.Contains(string(mdData), wantRule) {
			t.Errorf("report.md: %v\n%s", err, mdData)
		}

		var l sarifLog
		if data, err := os.ReadFile(sar); err != nil || json.Unmarshal(data, &l) != nil || len(l.Runs) != 1 {
			t.Errorf("out.sarif: %v\n%s", err, data)
		}

		checkNoToken(t, got.stdout, got.stderr, string(mdData))
	})

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"two stdout formats", []string{"--output", "json", "--output", "md"}},
		{"one format twice on stdout", []string{"--output", "json", "--output", "json"}},
		{"format flag and stdout output", []string{"--format", "md", "--output", "json"}},
	} {
		t.Run(tc.name+" exit 2", func(t *testing.T) {
			dir := t.TempDir()
			args := append([]string{"scan", tr.skeleton, "--output", "md=report.md"}, tc.args...)

			got := runBinary(t, bin, dir, args...)
			wantCode(t, got, 2)

			if got.stdout != "" {
				t.Errorf("stdout = %q, want nothing", got.stdout)
			}

			noEntry(t, dir, "report.md")
		})
	}

	t.Run("format flag selects stdout with file outputs", func(t *testing.T) {
		dir := t.TempDir()

		got := runBinary(t, bin, dir, "scan", tr.skeleton, "--format", "json", "--output", "sarif=out.sarif")
		wantCode(t, got, 1)
		decodeFlags(t, got.stdout)
	})

	t.Run("file outputs only leave stdout empty", func(t *testing.T) {
		dir := t.TempDir()

		got := runBinary(t, bin, dir, "scan", tr.skeleton, "--output", "table=out.txt")
		wantCode(t, got, 1)

		data, err := os.ReadFile(filepath.Join(dir, "out.txt"))
		if got.stdout != "" || err != nil || !strings.Contains(string(data), wantRule) || strings.Contains(string(data), "\x1b[") {
			t.Errorf("stdout %q, out.txt %v:\n%s", got.stdout, err, data)
		}
	})

	t.Run("write failure exits 3 and leaves no partial file", func(t *testing.T) {
		dir := t.TempDir()

		got := runBinary(t, bin, dir, "scan", tr.skeleton,
			"--output", "md=report.md", "--write-baseline", "base.json", "--output", "json=missing/result.json", "--output", "json")
		wantCode(t, got, 3)

		if got.stdout != "" {
			t.Errorf("stdout = %q, want nothing", got.stdout)
		}

		for _, p := range []string{"report.md", "base.json"} {
			if _, err := os.Stat(filepath.Join(dir, p)); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("%s exists after a failed run: %v", p, err)
			}
		}

		noEntry(t, dir, "report.md")
		noEntry(t, dir, "base.json")
	})

	t.Run("default stdout is markdown when not a terminal", func(t *testing.T) {
		got := runBinary(t, bin, tr.work, "scan", tr.skeleton)
		wantCode(t, got, 1)

		if !strings.Contains(got.stdout, "# Secruna Scan report") {
			t.Errorf("stdout = %q, want the Markdown report", got.stdout)
		}
	})
}

// TestScanHiddenFindingsStillFail keeps the display threshold independent
// from the gate, including when a repository chooses its own display filter.
func TestScanHiddenFindingsStillFail(t *testing.T) {
	bin := buildBinary(t)
	for _, tc := range []struct {
		name       string
		repoConfig bool
		args       []string
		code       int
		hidden     int
		visible    int
	}{
		{"flag", false, []string{"--min-severity", "critical"}, 1, 1, 0},
		{"repository config", true, nil, 1, 1, 0},
		{"flag overrides config", true, []string{"--min-severity", "low"}, 1, 0, 1},
		{"ignore config", true, []string{"--ignore-repo-config"}, 1, 0, 1},
		{"none still exits zero", true, []string{"--fail-on", "none"}, 0, 1, 0},
		{"higher fail threshold", true, []string{"--fail-on", "critical"}, 0, 1, 0},
		{"strict wins", true, []string{"--strict"}, 2, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := makeFlagTrees(t)
			if tc.repoConfig {
				writeFile(t, filepath.Join(tr.skeleton, ".secruna", "scan.yaml"), "schema: secruna.scan-config/v1\nrules:\n  min_severity: critical\n")
			}
			args := []string{"scan", tr.skeleton, "--output", "json"}
			if tc.code == 2 {
				args = append(args, tr.broken)
			}
			got := runBinary(t, bin, tr.work, append(args, tc.args...)...)
			wantCode(t, got, tc.code)
			r := decodeFlags(t, got.stdout)
			if r.Run.ExitCode != tc.code || r.Summary.Hidden != tc.hidden || len(r.Findings) != tc.visible {
				t.Errorf("exit %d, hidden %d, visible %d; want %d, %d, %d", r.Run.ExitCode, r.Summary.Hidden, len(r.Findings), tc.code, tc.hidden, tc.visible)
			}
			for _, f := range decode(t, got.stdout).Findings {
				if f.CountsForFailOn == nil || !*f.CountsForFailOn {
					t.Errorf("visible finding lost counts_for_fail_on: %+v", f)
				}
			}
		})
	}

	t.Run("baseline excludes hidden finding from gate", func(t *testing.T) {
		tr := makeFlagTrees(t)
		base := filepath.Join(tr.work, "base.json")
		got := runBinary(t, bin, tr.work, "scan", tr.skeleton, "--min-severity", "critical", "--write-baseline", base, "--output", "json")
		wantCode(t, got, 1)
		got = runBinary(t, bin, tr.work, "scan", tr.skeleton, "--min-severity", "critical", "--baseline", base, "--output", "json")
		wantCode(t, got, 0)
		r := decodeFlags(t, got.stdout)
		if r.Baselined.Count != 1 || r.Summary.Hidden != 0 || len(r.Findings) != 0 {
			t.Errorf("baselined %d, hidden %d, visible %d; want 1, 0, 0", r.Baselined.Count, r.Summary.Hidden, len(r.Findings))
		}
	})
}

// TestScanExitCodes reproduces the table of scan-engine §5.8 with one
// case per row and the rule that the highest applicable code wins
// (FR-1.10, FR-1.4).
// scanFlagsV01 are the flags of ux §2.2 and the global flags that the
// scan command registers (--staged belongs to the git index extension).
var scanFlagsV01 = []string{ //nolint:gochecknoglobals // test table
	"--scope", "--max-depth", "--output", "--fail-on", "--min-severity", "--rule", "--skip-rule",
	"--baseline", "--write-baseline", "--report", "--strict", "--deterministic", "--config",
	"--ignore-repo-config", "--experimental", "--unit-label", "--today",
	"--format", "--no-color", "--quiet", "--verbose", "--detect-versions",
}

// TestScanHelp checks that --help lists every Scan v0.1 flag, the
// upload flags (scan-engine §10.5), the compare flags (§7.3), the SARIF flags
// (§6.1) and no other flag of Scan v0.2.
func TestScanHelp(t *testing.T) {
	bin := buildBinary(t)

	got := runBinary(t, bin, t.TempDir(), "scan", "--help")
	wantCode(t, got, 0)

	for _, f := range scanFlagsV01 {
		if !strings.Contains(got.stdout, f+" ") {
			t.Errorf("scan --help does not list %s", f)
		}
	}

	for _, f := range []string{
		"--upload ", "--upload-required ", "--compare ", "--fail-on-new ",
		"--sarif-split ", "--sarif-include-user ", "--sarif-category ",
	} {
		if !strings.Contains(got.stdout, f) {
			t.Errorf("scan --help does not list %s", f)
		}
	}

	for _, f := range []string{
		"--github-org", "--github-repo", "--mcp-introspect", "--allow-exec", "--verify-lock",
		"--emit-policy", "--fix",
	} {
		if strings.Contains(got.stdout, f) {
			t.Errorf("scan --help lists the Scan v0.2 flag %s", f)
		}
	}
}

// TestScanEveryFlag runs each flag of scanFlagsV01 once on the built binary
// and checks observable effects where implemented (FR-1.1, FR-1.2,
// FR-1.10). Depth, labels and colour currently have acceptance-only coverage;
// experimental has metadata-only coverage until an experimental rule ships.
func TestScanEveryFlag(t *testing.T) {
	bin := buildBinary(t)
	tr := makeFlagTrees(t)
	sk := tr.skeleton

	scan := func(t *testing.T, code int, args ...string) (run, flagResult) {
		t.Helper()

		got := runBinary(t, bin, tr.work, append([]string{"scan", sk, "--output", "json"}, args...)...)
		wantCode(t, got, code)

		if code > 1 && got.stdout == "" {
			return got, flagResult{}
		}

		return got, decodeFlags(t, got.stdout)
	}

	t.Run("scope", func(t *testing.T) {
		_, r := scan(t, 1, "--scope", "repo")
		if r.Run.Scope != "repo" || !r.Run.Complete {
			t.Errorf("repo: run = %+v, want scope repo, complete", r.Run)
		}

		// The user unit is scanned: an empty home is a complete run
		// without a finding.
		got, r := scan(t, 0, "--scope", "user")
		if r.Run.Scope != "user" || !r.Run.Complete || r.Run.IncompleteReason != "" || len(r.Findings) != 0 {
			t.Errorf("user: run = %+v, %d findings; want scope user, complete, no finding", r.Run, len(r.Findings))
		}

		if strings.Contains(got.stderr, "incomplete") {
			t.Errorf("user: stderr = %q, want no incomplete-run warning", got.stderr)
		}

		_, r = scan(t, 1, "--scope", "all")
		if r.Run.Scope != "all" || !r.Run.Complete {
			t.Errorf("all: run = %+v, want scope all, complete", r.Run)
		}

		scan(t, 2, "--scope", "galaxy")
	})

	t.Run("max-depth", func(t *testing.T) {
		// Search below non-worktree PATHs is not implemented by the engine.
		scan(t, 1, "--max-depth", "5")
		scan(t, 2, "--max-depth", "11")
		scan(t, 2, "--max-depth", "-1")
	})

	t.Run("fail-on", func(t *testing.T) {
		scan(t, 0, "--fail-on", "critical")
		scan(t, 1, "--fail-on", "medium")
		scan(t, 2, "--fail-on", "severe")
	})

	t.Run("min-severity", func(t *testing.T) {
		_, r := scan(t, 1, "--min-severity", "critical")
		if len(r.Findings) != 0 || r.Summary.Hidden != 1 {
			t.Errorf("findings %d, hidden %d; want 0 and 1", len(r.Findings), r.Summary.Hidden)
		}

		scan(t, 2, "--min-severity", "severe")
	})

	t.Run("rule and skip-rule", func(t *testing.T) {
		if _, r := scan(t, 1, "--rule", "SCN-5*"); len(r.Findings) != 1 {
			t.Errorf("--rule SCN-5*: findings %d, want 1", len(r.Findings))
		}

		_, r := scan(t, 0, "--skip-rule", wantRule)
		if len(r.Findings) != 0 || !slices.ContainsFunc(r.NotAssessed, func(n flagNA) bool {
			return n.RuleID == wantRule && n.Reason == "rule_skipped"
		}) {
			t.Errorf("--skip-rule: findings %d, not_assessed %+v; want 0 and a rule_skipped record", len(r.Findings), r.NotAssessed)
		}

		scan(t, 2, "--rule", "SCN-9999")
		scan(t, 2, "--rule", "not a glob")
	})

	t.Run("baseline and write-baseline", func(t *testing.T) {
		base := filepath.Join(t.TempDir(), "base.json")
		scan(t, 1, "--write-baseline", base)

		if _, err := os.Stat(base); err != nil {
			t.Fatalf("baseline not written: %v", err)
		}

		_, r := scan(t, 0, "--baseline", base)
		if len(r.Findings) != 0 || r.Baselined.Count != 1 {
			t.Errorf("findings %d, baselined %d; want 0 and 1", len(r.Findings), r.Baselined.Count)
		}

		writeFile(t, base, "{}")
		scan(t, 2, "--baseline", base)
	})

	t.Run("report assessment", func(t *testing.T) {
		_, r := scan(t, 1, "--report", "assessment")
		if r.Assessment == nil || len(r.Assessment.PerUnit) != 1 || r.Assessment.PerUnit[0].Unit != wantUnit {
			t.Errorf("assessment = %+v, want one per_unit row for %s", r.Assessment, wantUnit)
		}

		scan(t, 2, "--report", "summary")
	})

	t.Run("strict", func(t *testing.T) {
		_, r := scan(t, 1, "--strict")
		if !slices.Contains(r.Run.Flags, "--strict") {
			t.Errorf("run.flags = %v, want --strict", r.Run.Flags)
		}
	})

	t.Run("deterministic and today", func(t *testing.T) {
		a, r := scan(t, 1, "--deterministic", "--today", "2026-11-20")
		b, _ := scan(t, 1, "--deterministic", "--today", "2026-11-20")

		if a.stdout != b.stdout {
			t.Errorf("two deterministic runs differ:\n%s\n%s", a.stdout, b.stdout)
		}

		if !r.Run.Deterministic || !slices.Contains(r.Run.Flags, "--today=2026-11-20") {
			t.Errorf("run = %+v, want deterministic and --today in flags", r.Run)
		}

		scan(t, 2, "--today", "2026-13-01")
	})

	t.Run("config and ignore-repo-config", func(t *testing.T) {
		scan(t, 1, "--config", filepath.Join(tr.work, "good.yaml"))
		cfg := filepath.Join(t.TempDir(), "exclude.yaml")
		writeFile(t, cfg, "schema: secruna.scan-config/v1\nrules:\n  exclude: [SCN-501]\n")
		_, r := scan(t, 0, "--config", cfg)
		if len(r.Findings) != 0 || !slices.ContainsFunc(r.NotAssessed, func(n flagNA) bool {
			return n.RuleID == wantRule && n.Reason == "rule_skipped"
		}) {
			t.Errorf("--config: findings %+v, not_assessed %+v; want excluded SCN-501", r.Findings, r.NotAssessed)
		}
		scan(t, 2, "--config", filepath.Join(tr.work, "absent.yaml"))

		got := runBinary(t, bin, tr.work, "scan", tr.badConfig, "--output", "json", "--ignore-repo-config")
		wantCode(t, got, 1)
	})

	t.Run("experimental", func(t *testing.T) {
		// The catalogue has no experimental rules: only recording is observable.
		_, before := scan(t, 1)
		_, after := scan(t, 1, "--experimental")
		if slices.Contains(before.Run.Flags, "--experimental") || !slices.Contains(after.Run.Flags, "--experimental") {
			t.Errorf("experimental flag recording: before %v, after %v", before.Run.Flags, after.Run.Flags)
		}
	})

	t.Run("unit-label", func(t *testing.T) {
		// The engine still has a fixed user-unit ID; only validation is covered.
		scan(t, 0, "--scope", "user", "--unit-label", "laptop-1")
		scan(t, 2, "--unit-label", "laptop-1")
		scan(t, 2, "--scope", "user", "--unit-label", "a/b")
	})

	t.Run("format", func(t *testing.T) {
		got := runBinary(t, bin, tr.work, "scan", sk, "--format", "json")
		wantCode(t, got, 1)
		decodeFlags(t, got.stdout)

		got = runBinary(t, bin, tr.work, "scan", sk, "--format", "sarif")
		wantCode(t, got, 2)
	})

	t.Run("no-color", func(t *testing.T) {
		// CLI does not yet pass the environment needed to enable terminal colour.
		got := runBinary(t, bin, tr.work, "scan", sk, "--output", "table", "--no-color")
		wantCode(t, got, 1)

		if strings.Contains(got.stdout, "\x1b[") || !strings.Contains(got.stdout, wantRule) {
			t.Errorf("stdout = %q, want the table without escape sequences", got.stdout)
		}
	})

	t.Run("quiet and verbose", func(t *testing.T) {
		writeFile(t, filepath.Join(tr.work, "home", ".secruna", "feed", "feed.dsse.json"), `{}`)
		before, _ := scan(t, 1)
		if !strings.Contains(before.stderr, "feed_invalid") {
			t.Fatalf("expected an invalid-feed warning, got %q", before.stderr)
		}
		got, _ := scan(t, 1, "--quiet")
		if got.stderr != "" {
			t.Errorf("--quiet: stderr = %q, want nothing", got.stderr)
		}

		writeFile(t, filepath.Join(sk, ".cursor", "environment.json"), `{"install":"npm ci"}`)
		_, normal := scan(t, 1)
		_, verbose := scan(t, 1, "--verbose")
		_, explicit := scan(t, 1, "--verbose", "--min-severity", "low")
		hasInfo := func(r flagResult) bool {
			for _, f := range r.Findings {
				if f.RuleID == "SCN-203" && f.Severity == "info" {
					return true
				}
			}
			return false
		}
		if hasInfo(normal) || !hasInfo(verbose) || hasInfo(explicit) || normal.Summary.Hidden != 1 || verbose.Summary.Hidden != 0 {
			t.Errorf("info visibility: normal %+v, verbose %+v, explicit %+v", normal.Findings, verbose.Findings, explicit.Findings)
		}
		scan(t, 2, "--quiet", "--verbose")
	})
}

// TestScanFindsWorkTrees runs the built binary on a directory that is not in a
// git work tree: the work trees below it within --max-depth are scanned as
// units and named on stderr; with none found the run exits 2 with a message
// that points at --max-depth and --scope user (FR-1.2, scan-engine §2.6).
func TestScanFindsWorkTrees(t *testing.T) {
	bin := buildBinary(t)
	work := t.TempDir()
	parent := filepath.Join(work, "projects")
	materialise(t, filepath.Join(parent, "a", "repo"))
	gitRepo(t, filepath.Join(parent, "deep", "x", "y", "clean"), "clean")
	writeFile(t, filepath.Join(parent, "notes", "todo.txt"), "plain\n")

	unitIDs := func(t *testing.T, got run) []string {
		t.Helper()

		var u struct {
			Units []struct {
				ID string `json:"id"`
			} `json:"units"`
		}
		if err := json.Unmarshal([]byte(got.stdout), &u); err != nil {
			t.Fatalf("output is not a JSON result: %v\n%s", err, got.stdout)
		}

		var ids []string
		for _, x := range u.Units {
			ids = append(ids, x.ID)
		}
		slices.Sort(ids)

		return ids
	}

	t.Run("default depth finds the work tree within 3", func(t *testing.T) {
		got := runBinary(t, bin, work, "scan", parent, "--output", "json")
		wantCode(t, got, 1)
		if ids := unitIDs(t, got); len(ids) != 1 {
			t.Errorf("units = %v, want the one work tree within depth 3", ids)
		}
		if !strings.Contains(got.stderr, "a/repo") || strings.Contains(got.stderr, "y/clean") {
			t.Errorf("stderr = %q, want the found work tree a/repo named and no deeper one", got.stderr)
		}
	})

	t.Run("larger depth finds both", func(t *testing.T) {
		got := runBinary(t, bin, work, "scan", parent, "--max-depth", "4", "--output", "json")
		wantCode(t, got, 1)
		if ids := unitIDs(t, got); len(ids) != 2 || !slices.Contains(ids, "github.com/acme/clean") {
			t.Errorf("units = %v, want both work trees", ids)
		}
	})

	t.Run("none found exits 2 with hints", func(t *testing.T) {
		for _, args := range [][]string{
			{"scan", parent, "--max-depth", "1"},
			{"scan", filepath.Join(parent, "notes")},
			{"scan", parent, "--max-depth", "0"},
		} {
			got := runBinary(t, bin, work, args...)
			wantCode(t, got, 2)
			if got.stdout != "" || !strings.Contains(got.stderr, "--max-depth") || !strings.Contains(got.stderr, "--scope user") {
				t.Errorf("%v: stdout %q, stderr %q; want nothing on stdout and hints for --max-depth and --scope user", args, got.stdout, got.stderr)
			}
		}
	})

	t.Run("a work tree named twice still exits 2", func(t *testing.T) {
		got := runBinary(t, bin, work, "scan", filepath.Join(parent, "a", "repo"), filepath.Join(parent, "a", "repo"))
		wantCode(t, got, 2)
	})
}

// labelUnits walks a decoded JSON result and collects the ids of its units
// and every "unit" field anywhere in it (findings, diagnostics, not-assessed
// records, nodes, configuration files, assessment rows).
func labelUnits(v any, units, fields *[]string) {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			if s, ok := child.(string); ok && k == "unit" {
				*fields = append(*fields, s)
			}

			if list, ok := child.([]any); ok && k == "units" {
				for _, u := range list {
					if m, isMap := u.(map[string]any); isMap {
						if id, isStr := m["id"].(string); isStr {
							*units = append(*units, id)
						}
					}
				}
			}

			labelUnits(child, units, fields)
		}
	case []any:
		for _, child := range x {
			labelUnits(child, units, fields)
		}
	}
}

// TestScanUnitLabel checks that --unit-label renames the user unit to
// user:LABEL in the written result, for the home-only scan of --scope user
// and for the per-path scan of --scope all.
func TestScanUnitLabel(t *testing.T) {
	for _, v := range relocationVars {
		t.Setenv(v, "")
	}

	fx := materialiseCorpus(t, "multi-client", t.TempDir())
	t.Setenv("HOME", fx.home)
	t.Setenv("USERPROFILE", fx.home)

	const want = "user:laptop"

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"scope user", []string{"--scope", "user"}},
		{"scope all", []string{"--scope", "all", fx.repo}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "out.json")
			args := append([]string{"scan", "--unit-label", "laptop", "--fail-on", "none", "--output", "json=" + out}, tc.args...)

			stdout, stderr, code := runCLI(t, args...)
			if code != 0 {
				t.Fatalf("exit code = %d, want 0; stdout:\n%s\nstderr:\n%s", code, stdout, stderr)
			}

			data, err := os.ReadFile(out)
			if err != nil {
				t.Fatalf("read %s: %v", out, err)
			}

			var doc map[string]any
			if err := json.Unmarshal(data, &doc); err != nil {
				t.Fatalf("output is not JSON: %v", err)
			}

			var units, fields []string
			labelUnits(doc, &units, &fields)

			if !slices.Contains(units, want) {
				t.Errorf("units %v hold no %s", units, want)
			}

			if slices.Contains(units, "user") || slices.Contains(fields, "user") {
				t.Errorf("the bare user unit remains: units %v, unit fields %v", units, fields)
			}

			findings, _ := doc["findings"].([]any)
			if !slices.ContainsFunc(findings, func(f any) bool {
				m, _ := f.(map[string]any)
				return m["unit"] == want
			}) {
				t.Errorf("no finding on %s", want)
			}
		})
	}
}

// scanDoc runs the scan in process with a JSON output and returns the decoded
// result; the scan must exit 0.
func scanDoc(t *testing.T, args ...string) map[string]any {
	t.Helper()

	out := filepath.Join(t.TempDir(), "out.json")
	args = append([]string{"scan", "--deterministic", "--today", "2026-11-20", "--fail-on", "none", "--output", "json=" + out}, args...)

	if stdout, stderr, code := runCLI(t, args...); code != 0 {
		t.Fatalf("%v: exit code = %d, want 0; stdout:\n%s\nstderr:\n%s", args, code, stdout, stderr)
	}

	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read %s: %v", out, err)
	}

	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}

	return doc
}

// userRecords returns the records of the user unit in doc, as sorted JSON lines
// with the member they are in: its units entry, findings, suppressed
// findings, diagnostics, not_assessed records and inventory entries.
func userRecords(t *testing.T, doc map[string]any) []string {
	t.Helper()

	var out []string

	add := func(member string, list any) {
		records, _ := list.([]any)
		for _, r := range records {
			m, _ := r.(map[string]any)
			of := m["unit"]

			switch member {
			case "units":
				of = m["id"]
			case "suppressed":
				f, _ := m["finding"].(map[string]any)
				of = f["unit"]
			}

			if of != "user" {
				continue
			}

			line, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}

			out = append(out, member+" "+string(line))
		}
	}

	for _, member := range []string{"units", "findings", "suppressed", "diagnostics", "not_assessed"} {
		add(member, doc[member])
	}

	inventory, _ := doc["inventory"].(map[string]any)
	for member, list := range inventory {
		add("inventory."+member, list)
	}

	slices.Sort(out)

	return out
}

// TestScanAllSeveralPaths checks that --scope all with several PATHs reports
// the user unit once: with a second repository every record of the user unit
// is that of a scan of one PATH. A suppression in the configuration of one
// repository does not hide a user finding that the scan with another
// repository reports, in either order of the PATHs.
func TestScanAllSeveralPaths(t *testing.T) {
	for _, v := range relocationVars {
		t.Setenv(v, "")
	}

	work := t.TempDir()
	fx := materialiseCorpus(t, "multi-client", work)
	t.Setenv("HOME", fx.home)
	t.Setenv("USERPROFILE", fx.home)

	second, suppressing, excluding := filepath.Join(work, "second"), filepath.Join(work, "suppressing"), filepath.Join(work, "excluding")
	gitRepo(t, second, "second")
	gitRepo(t, suppressing, "suppressing")
	gitRepo(t, excluding, "excluding")

	want := userRecords(t, scanDoc(t, "--scope", "all", fx.repo))

	var finding struct {
		RuleID string `json:"rule_id"`
	}

	for _, r := range want {
		if data, ok := strings.CutPrefix(r, "findings "); ok {
			if err := json.Unmarshal([]byte(data), &finding); err != nil {
				t.Fatal(err)
			}
		}
	}

	if finding.RuleID == "" {
		t.Fatalf("the fixture has no finding on the user unit: %v", want)
	}

	writeFile(t, filepath.Join(suppressing, ".secruna", "scan.yaml"),
		"schema: secruna.scan-config/v1\nsuppress:\n  - rule: "+finding.RuleID+"\n    reason: accepted for this repository\n")
	writeFile(t, filepath.Join(excluding, ".secruna", "scan.yaml"),
		"schema: secruna.scan-config/v1\nrules:\n  exclude: ["+finding.RuleID+"]\n")

	of := func(records []string, member string) []string {
		var out []string
		for _, r := range records {
			if strings.HasPrefix(r, member+" ") {
				out = append(out, r)
			}
		}
		return out
	}

	t.Run("two and three paths", func(t *testing.T) {
		for _, paths := range [][]string{{fx.repo, second}, {second, fx.repo}, {second, fx.repo, suppressing}} {
			doc := scanDoc(t, append([]string{"--scope", "all"}, paths...)...)
			if got := userRecords(t, doc); !slices.Equal(got, want) {
				t.Errorf("%v: records of the user unit:\n%s\nwant those of one PATH:\n%s", paths, strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			if units, _ := doc["units"].([]any); len(units) != len(paths)+1 {
				t.Errorf("%v: %d units, want one per PATH and the user unit", paths, len(units))
			}
		}
	})

	t.Run("a suppression or exclusion in one repository", func(t *testing.T) {
		for _, paths := range [][]string{{suppressing, second}, {second, suppressing}, {excluding, second}, {second, excluding}} {
			got := userRecords(t, scanDoc(t, append([]string{"--scope", "all"}, paths...)...))
			if !slices.Equal(of(got, "findings"), of(want, "findings")) {
				t.Errorf("%v: a user finding is hidden:\n%s", paths, strings.Join(of(got, "findings"), "\n"))
			}
			if s := of(got, "suppressed"); len(s) != 0 {
				t.Errorf("%v: a reported finding is also suppressed: %v", paths, s)
			}
		}
	})

	// A repository's own scan.yaml never reaches the user unit (scan-engine
	// §7.1), so the suppression of a user finding comes from --config, which
	// applies to every unit: it is reported once, whatever the PATH count.
	t.Run("suppressed with every path", func(t *testing.T) {
		again := filepath.Join(work, "again")
		gitRepo(t, again, "again")
		config := filepath.Join(work, "suppress-all.yaml")
		writeFile(t, config,
			"schema: secruna.scan-config/v1\nsuppress:\n  - rule: "+finding.RuleID+"\n    reason: accepted on this machine\n")

		one := of(userRecords(t, scanDoc(t, "--scope", "all", "--config", config, suppressing)), "suppressed")
		both := of(userRecords(t, scanDoc(t, "--scope", "all", "--config", config, suppressing, again)), "suppressed")

		if len(one) == 0 || !slices.Equal(both, one) {
			t.Errorf("suppressed records:\n%s\nwant those of the first PATH:\n%s", strings.Join(both, "\n"), strings.Join(one, "\n"))
		}
	})
}

// TestScanAssessmentInventory checks that --report assessment holds the
// inventory parts of the roll-up (scan-engine §6.4), and that the Markdown
// output shows its two sections only with the flag.
func TestScanAssessmentInventory(t *testing.T) {
	for _, v := range relocationVars {
		t.Setenv(v, "")
	}

	fx := materialiseCorpus(t, "multi-client", t.TempDir())
	t.Setenv("HOME", fx.home)
	t.Setenv("USERPROFILE", fx.home)

	doc := scanDoc(t, "--scope", "all", "--report", "assessment", fx.repo)

	raw, err := json.Marshal(doc["assessment"])
	if err != nil {
		t.Fatal(err)
	}

	var got struct {
		Organisation struct {
			Units   int `json:"units"`
			Clients []struct {
				Client string `json:"client"`
				Units  int    `json:"units"`
			} `json:"clients"`
			MCPServers []struct {
				LaunchID string `json:"launch_id"`
				Units    int    `json:"units"`
			} `json:"mcp_servers_by_frequency"`
		} `json:"organisation"`
		PerUnit []struct {
			Unit       string   `json:"unit"`
			Clients    []string `json:"clients"`
			MCPServers int      `json:"mcp_servers"`
			Workflows  *int     `json:"workflows_with_agents"`
		} `json:"per_unit"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}

	if got.Organisation.Units != 2 || len(got.PerUnit) != 2 {
		t.Fatalf("assessment = %s, want the repository and the user unit", raw)
	}

	if len(got.Organisation.Clients) == 0 || len(got.Organisation.MCPServers) == 0 {
		t.Errorf("organisation = %+v, want clients and MCP servers", got.Organisation)
	}

	for _, u := range got.PerUnit {
		if len(u.Clients) == 0 || u.MCPServers == 0 || u.Workflows == nil {
			t.Errorf("per_unit row %+v, want its clients, MCP servers and workflow count", u)
		}
	}

	sections := []string{"## Organisation summary", "## Per-repository table"}
	for _, args := range [][]string{{"--report", "assessment"}, nil} {
		stdout, stderr, code := runCLI(t, append([]string{"scan", "--scope", "all", "--fail-on", "none", "--output", "md", fx.repo}, args...)...)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0; stderr:\n%s", code, stderr)
		}

		for _, s := range sections {
			if strings.Contains(stdout, s) != (args != nil) {
				t.Errorf("args %v: Markdown holds %q = %v, want %v", args, s, args == nil, args != nil)
			}
		}
	}
}
