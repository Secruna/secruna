// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/schema"
)

// The golden files of the table are modelled on the sample of ux §2.2;
// the test never rewrites them. sample-100 and empty-100 follow the sample
// line by line and were checked by hand. The wrapped lines of sample-80,
// sample-verbose and the wrapped lines of sample-100 were produced by a
// throwaway script with the same greedy word-wrap rule as wrap, so they are
// not an independent check of the wrapping; TestTableLinesFitTheWidth and
// the hand-computed cases of TestWrap check it separately.
const (
	sampleTableResult = "testdata/table/sample-result.json"
	hostileResult     = "../../../testdata/fixtures/hostile-names/result.json"
)

func loadResult(t *testing.T, path string) schema.Result {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	var res schema.Result
	if err := json.Unmarshal(data, &res); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}

	return res
}

func renderTable(t *testing.T, res schema.Result, opts TableOptions) string {
	t.Helper()

	out, err := RenderTable(res, opts)
	if err != nil {
		t.Fatalf("RenderTable: %v", err)
	}

	return string(out)
}

func checkGolden(t *testing.T, path, got string) {
	t.Helper()

	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v", path, err)
	}

	if diff := cmp.Diff(string(want), got); diff != "" {
		t.Errorf("table differs from %s (-want +got):\n%s", path, diff)
	}
}

// TestTableGolden: criterion 1, the layout of ux §2.2 at widths 100
// and 80, and with --verbose.
func TestTableGolden(t *testing.T) {
	t.Parallel()

	res := loadResult(t, sampleTableResult)

	tests := []struct {
		name   string
		opts   TableOptions
		golden string
	}{
		{"width 100", TableOptions{Width: 100}, "testdata/table/sample-100.golden"},
		{"default width is 100", TableOptions{}, "testdata/table/sample-100.golden"},
		{"width 80", TableOptions{Width: 80}, "testdata/table/sample-80.golden"},
		{"verbose", TableOptions{Width: 100, ShowInfo: true}, "testdata/table/sample-verbose.golden"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			checkGolden(t, tc.golden, renderTable(t, res, tc.opts))
		})
	}
}

// TestTableLinesFitTheWidth: no line is wider than the terminal.
func TestTableLinesFitTheWidth(t *testing.T) {
	t.Parallel()

	for _, w := range []int{60, 80, 100} {
		for _, res := range []schema.Result{loadResult(t, sampleTableResult), loadResult(t, hostileResult)} {
			for i, line := range strings.Split(renderTable(t, res, TableOptions{Width: w, ShowInfo: true}), "\n") {
				if n := len([]rune(line)); n > w {
					t.Errorf("width %d: line %d has %d characters", w, i+1, n)
				}
			}
		}
	}
}

// TestTableEmpty: criterion 4 at the renderer, a result with no finding and
// an empty inventory prints the message of ux §2.2. TestTableEmptyCLI
// separately checks the message and process exit status through the CLI.
func TestTableEmpty(t *testing.T) {
	t.Parallel()

	res, err := Assemble(Input{
		Tool: Tool{
			Version: "0.1.0", RulesVersion: "2026.11", RulesCount: 45,
			Feed: Feed{Version: 1, PublishedAt: "2026-11-01T00:00:00.000Z", Source: "embedded"},
		},
		Run:   Run{Scope: "repo", Mode: "local", Complete: true, FilesExamined: 412, FailOn: "high", ExitCode: 0},
		Units: []Unit{{ID: "github.com/acme/app", Kind: "repository", FilesExamined: 412, GitIndex: "read"}},
	})
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}

	checkGolden(t, "testdata/table/empty-100.golden", renderTable(t, res, TableOptions{Width: 100}))
}

// TestTableEmptyCLI exercises criterion 4 on an empty Git work tree through
// the built binary. Explicit table output selects the terminal renderer while
// stdout is captured by a pipe; the CLI requires paths inside Git work trees.
func TestTableEmptyCLI(t *testing.T) {
	// tools/go is a POSIX shell script; on Windows the toolchain of go.mod is on PATH.
	bin, goTool := filepath.Join(t.TempDir(), "secruna"), "../../../tools/go"
	if runtime.GOOS == "windows" {
		bin, goTool = bin+".exe", "go"
	}
	build := exec.CommandContext(t.Context(), goTool, "build", "-o", bin, "github.com/secruna/secruna/cmd/secruna")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build secruna: %v\n%s", err, out)
	}

	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}

	config := "[remote \"origin\"]\n\turl = https://example.com/acme/empty.git\n"
	if err := os.WriteFile(filepath.Join(dir, ".git", "config"), []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	cmd := exec.CommandContext(t.Context(), bin, "scan", ".", "--scope", "repo",
		"--output", "table", "--no-color", "--deterministic", "--today", "2026-11-27")
	cmd.Dir = dir
	home := filepath.Join(t.TempDir(), "home")
	cmd.Env = []string{"HOME=" + home, "USERPROFILE=" + home, "PATH=/usr/bin:/bin"}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run secruna: %v", err)
		}
	}

	if code := cmd.ProcessState.ExitCode(); code != 0 {
		t.Errorf("exit code = %d, want 0; stderr:\n%s", code, stderr.String())
	}
	for _, want := range []string{"Secruna Scan ", "Scanned  ", "No agent configuration found.\n", "Checked  ", "Tip      --scope user"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout.String())
		}
	}
}

// TestTableEmptyCheckedByScope: the Checked line names what the scope of the
// run covers: repository paths, the settings of the user and the machine, or
// both. An unknown scope claims nothing.
func TestTableEmptyCheckedByScope(t *testing.T) {
	t.Parallel()

	const (
		repoPaths = "Checked  .claude/  .cursor/  .codex/  .mcp.json"
		userText  = "settings of this user and machine for Claude Code, Cursor, Codex, GitHub Copilot, VS Code"
		tip       = "Tip      --scope user"
	)

	for _, tc := range []struct {
		scope      string
		want, lack []string
	}{
		{"repo", []string{repoPaths, tip}, []string{userText}},
		{"user", []string{"Checked  " + userText}, []string{".mcp.json", tip}},
		{"all", []string{repoPaths, "\n         " + userText}, []string{tip}},
		{"unknown", nil, []string{"Checked", tip}},
	} {
		res, err := Assemble(Input{
			Tool: Tool{Version: "0.1.0", RulesVersion: "2026.11", RulesCount: 45},
			Run:  Run{Scope: tc.scope, Mode: "local", Complete: true, FailOn: "high"},
		})
		if err != nil {
			t.Fatalf("Assemble: %v", err)
		}

		got := renderTable(t, res, TableOptions{Width: 200})
		for _, w := range append(tc.want, "No agent configuration found.") {
			if !strings.Contains(got, w) {
				t.Errorf("scope %s: output lacks %q:\n%s", tc.scope, w, got)
			}
		}

		for _, l := range tc.lack {
			if strings.Contains(got, l) {
				t.Errorf("scope %s: output has %q:\n%s", tc.scope, l, got)
			}
		}
	}
}

// TestTableDuration: the Scanned line ends with the duration of the run in
// seconds, rounded to a tenth. A run without one, as with --deterministic,
// or with a negative one shows none.
func TestTableDuration(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ name, member, want string }{
		{"rounded", `"duration_ms":849,`, "(1 repository, 3 files, 0.8 s)\n"},
		{"rounded up to a second", `"duration_ms":950,`, "(1 repository, 3 files, 1.0 s)\n"},
		{"zero", `"duration_ms":0,`, "(1 repository, 3 files, 0.0 s)\n"},
		{"over a minute", `"duration_ms":75240,`, "(1 repository, 3 files, 75.2 s)\n"},
		{"none", "", "(1 repository, 3 files)\n"},
		{"negative", `"duration_ms":-1,`, "(1 repository, 3 files)\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			res, err := Assemble(Input{
				Tool:  Tool{Version: "0.1.0", RulesVersion: "2026.11", RulesCount: 45},
				Run:   Run{Scope: "repo", Mode: "local", Complete: true, FilesExamined: 3, FailOn: "high"},
				Units: []Unit{{ID: "github.com/acme/app", Kind: "repository", FilesExamined: 3}},
			})
			if err != nil {
				t.Fatalf("Assemble: %v", err)
			}

			res.Run = json.RawMessage("{" + tc.member + strings.TrimPrefix(string(res.Run), "{"))

			if got := renderTable(t, res, TableOptions{}); !strings.Contains(got, tc.want) {
				t.Errorf("output lacks %q:\n%s", tc.want, got)
			}
		})
	}
}

// TestTableEmptyIsNotCleanWhenIncomplete: an incomplete run or a file that
// could not be read is said, also when nothing was found (fail closed).
func TestTableEmptyIsNotCleanWhenIncomplete(t *testing.T) {
	t.Parallel()

	res, err := Assemble(Input{
		Tool: Tool{Version: "0.1.0", RulesVersion: "2026.11", RulesCount: 45},
		Run: Run{
			Scope: "repo", Mode: "local", Complete: false, IncompleteReason: "walk limit reached",
			FilesExamined: 3, FailOn: "high",
		},
		Units: []Unit{{ID: "github.com/acme/app", Kind: "repository", FilesExamined: 3}},
		Diagnostics: []schema.Diagnostic{
			{Code: "parse_error", Class: "error", Unit: "github.com/acme/app", Path: ".mcp.json", Message: "value is not valid JSON"},
		},
	})
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}

	got := renderTable(t, res, TableOptions{})
	for _, want := range []string{"Incomplete walk limit reached", "Unread   1 file could not be read", "No agent configuration found."} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q:\n%s", want, got)
		}
	}
}

// TestTableEmptyExitLine: when nothing is found but the exit
// code is not 0, the no-configuration output still says the exit code; with
// exit 0 it ends at the Tip line as in ux §2.2.
func TestTableEmptyExitLine(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		code   int
		reason string // incomplete reason; empty for a complete run
		want   string
	}{
		{2, "parse error", "Exit 2\n"},
		{1, "", "Exit 1 (findings at or above: high)\n"},
		{0, "", "Tip      --scope user also checks this machine's agent settings.\n"},
	} {
		res, err := Assemble(Input{
			Tool: Tool{Version: "0.1.0", RulesVersion: "2026.11", RulesCount: 45},
			Run: Run{
				Scope: "repo", Mode: "local", Complete: tc.reason == "", IncompleteReason: tc.reason,
				FilesExamined: 3, FailOn: "high", ExitCode: tc.code,
			},
			Units: []Unit{{ID: "github.com/acme/app", Kind: "repository", FilesExamined: 3}},
		})
		if err != nil {
			t.Fatalf("Assemble: %v", err)
		}

		got := renderTable(t, res, TableOptions{})
		if !strings.Contains(got, "No agent configuration found.") || !strings.HasSuffix(got, tc.want) {
			t.Errorf("exit %d: output does not end with %q:\n%s", tc.code, tc.want, got)
		}
	}
}

// TestTableClientNames: the display names of the client ids of the result
// schema. The id generic stands for several products and is printed as it is;
// so is claude-desktop, as the golden file of the PDF data has it. An unknown
// id is printed neutralised.
func TestTableClientNames(t *testing.T) {
	t.Parallel()

	for id, want := range map[string]string{
		"claude-code": "Claude Code", "claude-desktop": "claude-desktop", "codex": "Codex", "copilot": "GitHub Copilot",
		"cursor": "Cursor", "gemini-cli": "Gemini CLI", "generic": "generic", "github-actions": "GitHub Actions",
		"vscode": "VS Code", "windsurf": "Windsurf",
	} {
		if got := clientName(id); got != want {
			t.Errorf("clientName(%q) = %q, want %q", id, got, want)
		}
	}

	if got := clientName("x\x1b[1m\u202e"); got != `x[1m\u{202E}` {
		t.Errorf("an unknown id is not neutralised: %q", got)
	}
}

// TestWrap: hand-computed cases of the greedy word wrap, independent of the
// golden files.
func TestWrap(t *testing.T) {
	t.Parallel()

	tests := []struct {
		line, cont string
		width      int
		want       []string
	}{
		{"short", "  ", 10, []string{"short"}},
		{"exactly 10", "  ", 10, []string{"exactly 10"}},
		{"aaa bbb ccc ddd", "  ", 10, []string{"aaa bbb", "  ccc ddd"}},
		{"aaaaaaaaaaaaaaa", "  ", 10, []string{"aaaaaaaaaa", "  aaaaa"}},
		{"aaa bbbbbbbbbbbbbbb", "  ", 10, []string{"aaa", "  bbbbbbbb", "  bbbbbbb"}},
		{"aaa bbb   ", "", 7, []string{"aaa bbb"}},
	}
	for _, tc := range tests {
		if diff := cmp.Diff(tc.want, wrap(tc.line, tc.cont, tc.width)); diff != "" {
			t.Errorf("wrap(%q, %q, %d) (-want +got):\n%s", tc.line, tc.cont, tc.width, diff)
		}
	}
}

// TestTableHeader: the feed date, "known-bad feed: none" until the feed
// exists, and the hosts when the network was used.
func TestTableHeader(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, tool, run, want string
	}{
		{
			"no feed",
			`{"version":"0.1.0","rules_version":"2026.11","rules_count":45,"feed":{"feed_version":1,"published_at":"2026-11-01T00:00:00.000Z","source":"embedded","entries":0}}`,
			`{"network_used":false}`,
			"Secruna Scan 0.1.0 · rules 2026.11 (45) · known-bad feed: none · no network used\n",
		},
		{
			"feed and network",
			`{"version":"0.1.0","rules_version":"2026.11","rules_count":45,"feed":{"feed_version":1,"published_at":"2026-11-18T00:00:00.000Z","source":"embedded","entries":12}}`,
			`{"network_used":true,"network_hosts":["api.example.com"]}`,
			"Secruna Scan 0.1.0 · rules 2026.11 (45) · known-bad feed 2026-11-18 · network used: api.example.com\n",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			res := loadResult(t, sampleTableResult)
			res.Tool = json.RawMessage(tc.tool)
			res.Run = json.RawMessage(tc.run)

			got := renderTable(t, res, TableOptions{})
			if first, _, _ := strings.Cut(got, "\n"); first+"\n" != tc.want {
				t.Errorf("header = %q, want %q", first, tc.want)
			}
		})
	}
}

// TestTableMinSeverityInfo: info findings appear with --verbose or
// --min-severity info, and are counted as hidden otherwise.
func TestTableMinSeverityInfo(t *testing.T) {
	t.Parallel()

	res := loadResult(t, sampleTableResult)

	if got := renderTable(t, res, TableOptions{}); strings.Contains(got, "SCN-708") || !strings.Contains(got, "1 hidden") {
		t.Errorf("default output shows the info finding or does not count it as hidden:\n%s", got)
	}

	if got := renderTable(t, res, TableOptions{ShowInfo: true}); !strings.Contains(got, "INFO      SCN-708") {
		t.Errorf("ShowInfo output lacks the info finding:\n%s", got)
	}
}

// TestTableColour: criterion 2. Colour only when stdout is a TTY, NO_COLOR
// is unset and --no-color is absent; without colour no byte 0x1b is
// written; with colour the severity is still a word.
func TestTableColour(t *testing.T) {
	t.Parallel()

	env := func(m map[string]string) func(string) (string, bool) {
		return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
	}

	tests := []struct {
		name    string
		tty     bool
		noColor bool
		env     map[string]string
		want    bool
	}{
		{"terminal", true, false, nil, true},
		{"NO_COLOR=1", true, false, map[string]string{"NO_COLOR": "1"}, false},
		{"NO_COLOR set but empty", true, false, map[string]string{"NO_COLOR": ""}, false},
		{"--no-color", true, true, nil, false},
		{"pipe", false, false, nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			colour := TableColor(tc.tty, tc.noColor, env(tc.env))
			if colour != tc.want {
				t.Fatalf("TableColor = %v, want %v", colour, tc.want)
			}

			for _, path := range []string{sampleTableResult, hostileResult} {
				got := renderTable(t, loadResult(t, path), TableOptions{Color: colour, ShowInfo: true})
				if has := bytes.IndexByte([]byte(got), 0x1b) >= 0; has != tc.want {
					t.Errorf("%s: escape byte present = %v, want %v", path, has, tc.want)
				}

				if !strings.Contains(got, "HIGH") {
					t.Errorf("%s: severity word missing", path)
				}
			}
		})
	}

	got := renderTable(t, loadResult(t, sampleTableResult), TableOptions{Color: true})
	if !strings.Contains(got, "\x1b[1;31mCRITICAL\x1b[0m  SCN-602") {
		t.Errorf("colour output lacks the coloured severity word:\n%q", got)
	}
}

// TestDefaultStdoutFormat: table on a terminal, Markdown otherwise.
func TestDefaultStdoutFormat(t *testing.T) {
	t.Parallel()

	if got := DefaultStdoutFormat(true); got != "table" {
		t.Errorf("terminal: %q, want table", got)
	}

	if got := DefaultStdoutFormat(false); got != "md" {
		t.Errorf("pipe: %q, want md", got)
	}
}

// TestForStdout: criterion 2 on a real stdout. A pipe and a regular file get
// Markdown and no colour; a character device (os.DevNull stands in for the
// terminal) gets the table, coloured only without NO_COLOR and --no-color;
// the width follows COLUMNS; info is shown with --verbose or --min-severity
// info. The table written with the options of a pipe has no byte 0x1b.
func TestForStdout(t *testing.T) {
	t.Parallel()

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}

	t.Cleanup(func() { _ = r.Close(); _ = w.Close() })

	regular, err := os.Create(filepath.Join(t.TempDir(), "out.txt"))
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	t.Cleanup(func() { _ = regular.Close() })

	device, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatalf("open %s: %v", os.DevNull, err)
	}

	t.Cleanup(func() { _ = device.Close() })

	env := func(kv ...string) func(string) (string, bool) {
		return func(k string) (string, bool) {
			for i := 0; i+1 < len(kv); i += 2 {
				if kv[i] == k {
					return kv[i+1], true
				}
			}

			return "", false
		}
	}

	tests := []struct {
		name       string
		stdout     *os.File
		settings   StdoutSettings
		wantFormat string
		wantOpts   TableOptions
	}{
		{"pipe", w, StdoutSettings{LookupEnv: env()}, "md", TableOptions{Width: 100}},
		{"regular file", regular, StdoutSettings{LookupEnv: env()}, "md", TableOptions{Width: 100}},
		{"nil stdout", nil, StdoutSettings{LookupEnv: env()}, "md", TableOptions{Width: 100}},
		{"terminal", device, StdoutSettings{LookupEnv: env()}, "table", TableOptions{Color: true, Width: 100}},
		{"terminal NO_COLOR=1", device, StdoutSettings{LookupEnv: env("NO_COLOR", "1")}, "table", TableOptions{Width: 100}},
		{"terminal --no-color", device, StdoutSettings{NoColorFlag: true, LookupEnv: env()}, "table", TableOptions{Width: 100}},
		{"terminal no environment", device, StdoutSettings{}, "table", TableOptions{Width: 100}},
		{"COLUMNS=80", device, StdoutSettings{LookupEnv: env("COLUMNS", "80")}, "table", TableOptions{Color: true, Width: 80}},
		{"COLUMNS not a number", device, StdoutSettings{LookupEnv: env("COLUMNS", "wide")}, "table", TableOptions{Color: true, Width: 100}},
		{"COLUMNS=0", device, StdoutSettings{LookupEnv: env("COLUMNS", "0")}, "table", TableOptions{Color: true, Width: 100}},
		{"--verbose", w, StdoutSettings{Verbose: true, LookupEnv: env()}, "md", TableOptions{Width: 100, ShowInfo: true}},
		{"--min-severity info", w, StdoutSettings{MinSeverity: "info", LookupEnv: env()}, "md", TableOptions{Width: 100, ShowInfo: true}},
		{"--min-severity low", w, StdoutSettings{MinSeverity: "low", LookupEnv: env()}, "md", TableOptions{Width: 100}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			format, opts := ForStdout(tc.stdout, tc.settings)
			if format != tc.wantFormat {
				t.Errorf("format = %q, want %q", format, tc.wantFormat)
			}

			if diff := cmp.Diff(tc.wantOpts, opts); diff != "" {
				t.Errorf("options (-want +got):\n%s", diff)
			}

			if !opts.Color {
				for _, path := range []string{sampleTableResult, hostileResult} {
					if got := renderTable(t, loadResult(t, path), opts); strings.ContainsRune(got, 0x1b) {
						t.Errorf("%s: escape byte without colour", path)
					}
				}
			}
		})
	}
}

// TestTableFailsClosed: a result whose members do not decode, or are a
// literal JSON null (which json.Unmarshal accepts as the zero value), is an
// error and no output, never an empty ("clean") table.
func TestTableFailsClosed(t *testing.T) {
	t.Parallel()

	// Values that json.Unmarshal rejects for every member, plus the null
	// forms it accepts; [] and {} are rejected only where the shape differs.
	bad := map[string][]string{
		"tool":      {"", `"x"`, `[]`, `null`, " null\n"},
		"run":       {"", `"x"`, `[]`, `null`, " null\n"},
		"units":     {"", `"x"`, `{}`, `null`, " null\n"},
		"inventory": {"", `"x"`, `[]`, `null`, " null\n"},
		"coverage":  {"", `"x"`, `[]`, `null`, " null\n"},
		"summary":   {"", `"x"`, `[]`, `null`, " null\n"},
	}
	for _, member := range []string{"tool", "run", "units", "inventory", "coverage", "summary"} {
		for _, value := range bad[member] {
			res := loadResult(t, sampleTableResult)
			raw := json.RawMessage(value)

			switch member {
			case "tool":
				res.Tool = raw
			case "run":
				res.Run = raw
			case "units":
				res.Units = raw
			case "inventory":
				res.Inventory = raw
			case "coverage":
				res.Coverage = raw
			case "summary":
				res.Summary = raw
			}

			out, err := RenderTable(res, TableOptions{})
			if !errors.Is(err, ErrInvalid) || out != nil {
				t.Errorf("%s = %q: RenderTable = %d bytes, %v; want nil, ErrInvalid", member, value, len(out), err)
			}
		}
	}
}

// TestTableOWASPPerCategory: each ASI category with rules shows its
// findings and whether it was fully, partly or not assessed; only a
// category without any rule says "not assessed by Scan". An unknown or
// absent status never reads as assessed, and the reasons of the rules
// not assessed are counted.
func TestTableOWASPPerCategory(t *testing.T) {
	t.Parallel()

	res := loadResult(t, sampleTableResult)
	cov := map[string]CoverageEntry{
		"ASI01": {Status: "assessed", Findings: 1, Rules: []string{"SCN-101"}},
		"ASI02": {Status: "not_assessed", Findings: 2, Rules: []string{"SCN-102", "SCN-103"}, RulesNotAssessed: []string{"SCN-102", "SCN-103"}},
		"ASI03": {Status: "partially_assessed", Findings: 1, Rules: []string{"SCN-104"}, RulesNotAssessed: []string{"SCN-104"}},
		"ASI04": {Status: "bogus", Findings: 0, Rules: []string{"SCN-105"}},
		"ASI05": {Status: "not_assessed", Findings: 1, RulesNotAssessed: []string{"SCN-106"}},
		"ASI07": {Status: "not_assessed"},
		"ASI08": {Status: "not_assessed"},
		"ASI09": {Status: "assessed", Findings: 0, Rules: []string{"SCN-107"}},
		"ASI10": {Status: "not_assessed"},
	}

	raw, err := json.Marshal(cov)
	if err != nil {
		t.Fatalf("marshal coverage: %v", err)
	}

	res.Coverage = raw
	res.NotAssessed = []schema.NotAssessed{
		{RuleID: "SCN-102", Unit: "github.com/acme/app", Path: ".vscode/mcp.json", Reason: "input_unparsed"},
		{RuleID: "SCN-103", Unit: "github.com/acme/app", Path: ".vscode/mcp.json", Reason: "input_unparsed"},
		{RuleID: "SCN-104", Unit: "github.com/acme/app", Reason: "scope_excluded"},
	}

	got := renderTable(t, res, TableOptions{Width: 200})
	want := "OWASP     ASI01 1 · ASI02 2 (not assessed) · ASI03 1 (partial) · ASI04 0 (not assessed) · " +
		"ASI05 1 (not assessed) · ASI09 0\n" +
		"          ASI06, ASI07, ASI08, ASI10: not assessed by Scan 0.1\n" +
		"          Rule checks not assessed: input_unparsed 2 · scope_excluded 1; details: --output md=report.md\n"

	if !strings.Contains(got, want) {
		t.Errorf("OWASP lines differ; want\n%s\ngot\n%s", want, got)
	}
}

// TestTableOWASPAllRulesNotAssessed: when every category with rules was not
// assessed, the table still says which categories have rules and their
// findings instead of reading as if Scan had no rule for them.
func TestTableOWASPAllRulesNotAssessed(t *testing.T) {
	t.Parallel()

	res := loadResult(t, sampleTableResult)
	cov := map[string]CoverageEntry{}

	for i := 1; i <= asiCount; i++ {
		cov[fmt.Sprintf("ASI%02d", i)] = CoverageEntry{Status: "not_assessed", Rules: []string{"SCN-101"}}
	}

	raw, err := json.Marshal(cov)
	if err != nil {
		t.Fatalf("marshal coverage: %v", err)
	}

	res.Coverage = raw
	res.NotAssessed = nil

	got := renderTable(t, res, TableOptions{Width: 300})
	if strings.Contains(got, "not assessed by Scan") {
		t.Errorf("categories with rules read as without rules:\n%s", got)
	}

	for _, want := range []string{"ASI01 0 (not assessed)", "ASI10 0 (not assessed)", "Rule checks not assessed: reason not recorded"} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q:\n%s", want, got)
		}
	}
}

// TestTableUnreadNamesFiles: the files that could not be read are named
// with the parser's message and a hint, at most ten of them, and their
// names pass SanitiseTerminal.
func TestTableUnreadNamesFiles(t *testing.T) {
	t.Parallel()

	res := loadResult(t, sampleTableResult)
	res.Diagnostics = []schema.Diagnostic{
		{Code: "parse_error", Class: "error", Unit: "user", Path: ".codex/config.toml", Line: 3, Message: "hook event is not a list"},
		{Code: "parse_error", Class: "error", Unit: "user", Path: ".vscode/mcp.json", Message: "value is not valid JSON"},
		{Code: "parse_error", Class: "error", Unit: "user", Path: ".vscode/mcp.json", Line: 9, Message: "value is not valid JSON"},
		{Code: "duplicate_key", Class: "warning", Unit: "user", Path: ".mcp.json", Message: "duplicate key"},
		{Code: "parse_error", Class: "error", Unit: "user", Path: "evil\x1b[2J\u202e.md", Message: "front matter\x07 is not YAML"},
	}

	got := renderTable(t, res, TableOptions{Width: 100})
	want := "Unread   3 files could not be read; rules on them are not assessed. Fix them and run again:\n" +
		"         .codex/config.toml:3   hook event is not a list\n" +
		"         .vscode/mcp.json   value is not valid JSON\n" +
		"         evil" + SanitiseTerminal("\x1b[2J\u202e") + ".md   front matter is not YAML\n"

	if !strings.Contains(got, want) {
		t.Errorf("Unread lines differ; want\n%s\ngot\n%s", want, got)
	}

	if strings.ContainsAny(got, "\x1b\x07\u202e") {
		t.Errorf("a control or bidirectional character reached the table:\n%q", got)
	}

	for i := range 12 {
		res.Diagnostics = append(res.Diagnostics, schema.Diagnostic{
			Code: "parse_error", Class: "error", Unit: "user", Path: fmt.Sprintf("skills/s%02d/SKILL.md", i), Message: "front matter is not YAML",
		})
	}

	got = renderTable(t, res, TableOptions{Width: 100})
	for _, want := range []string{
		"Unread   15 files could not be read",
		"         skills/s06/SKILL.md   front matter is not YAML\n",
		"         … 5 more; details: --output md=report.md\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q:\n%s", want, got)
		}
	}

	if strings.Contains(got, "skills/s07/SKILL.md") {
		t.Errorf("more than ten unread files are listed:\n%s", got)
	}
}

// TestTableSuppressed: every suppressed finding is listed with its location,
// expiry and reason (FR-1.11, scan-engine §7.1 item 6), info findings
// included; the text is sanitised and wrapped.
func TestTableSuppressed(t *testing.T) {
	t.Parallel()

	res := loadResult(t, sampleTableResult)
	entry := func(rule, severity string, loc schema.Location, reason, expires string) schema.Suppressed {
		return schema.Suppressed{
			Finding:     schema.Finding{RuleID: rule, Severity: severity, Location: loc},
			Suppression: schema.Suppression{Rule: rule, Reason: reason, Expires: expires, Source: ".secruna/scan.yaml"},
		}
	}

	if got := renderTable(t, res, TableOptions{}); strings.Contains(got, "\nSuppressed\n") {
		t.Errorf("a result without a suppressed finding has the block:\n%s", got)
	}

	res.Suppressed = []schema.Suppressed{
		entry("SCN-701", "critical", schema.Location{Path: ".claude/settings.json", StartLine: 4}, "The hook is reviewed by the team", "2027-06-30"),
		entry("SCN-708", "info", schema.Location{Path: "evil\x1b[2J\u202e.md"}, "Reviewed\x07 on\x1b[31m Monday", ""),
	}

	got := renderTable(t, res, TableOptions{Width: 100})
	want := "\nSuppressed\n" +
		"          SCN-701  .claude/settings.json:4   expires 2027-06-30\n" +
		"          Reason: The hook is reviewed by the team\n" +
		"          SCN-708  evil" + SanitiseTerminal("\x1b[2J\u202e") + ".md   expires never\n" +
		"          Reason: " + SanitiseTerminal("Reviewed\x07 on\x1b[31m Monday") + "\n\nSummary "

	if !strings.Contains(got, want) {
		t.Errorf("Suppressed block differs; want\n%s\ngot\n%s", want, got)
	}

	if strings.ContainsAny(got, "\x1b\x07\u202e") {
		t.Errorf("a control or bidirectional character reached the table:\n%q", got)
	}

	res.Suppressed[0].Suppression.Reason = strings.Repeat("reviewed by the team ", 20)

	for i, line := range strings.Split(renderTable(t, res, TableOptions{Width: 60}), "\n") {
		if n := len([]rune(line)); n > 60 {
			t.Errorf("line %d has %d characters", i+1, n)
		}
	}
}

// TestTableSuppressedWithoutInventory: a run whose only finding is suppressed
// lists it even when the inventory is empty.
func TestTableSuppressedWithoutInventory(t *testing.T) {
	t.Parallel()

	res, err := Assemble(Input{
		Tool:  Tool{Version: "0.1.0", RulesVersion: "2026.11", RulesCount: 45},
		Run:   Run{Scope: "repo", Mode: "local", Complete: true, FailOn: "high"},
		Units: []Unit{{ID: "github.com/acme/app", Kind: "repository", GitIndex: "read"}},
		Suppressed: []schema.Suppressed{{
			Finding:     schema.Finding{RuleID: "SCN-710", Severity: "high", Location: schema.Location{Path: ".secruna/scan.yaml"}},
			Suppression: schema.Suppression{Rule: "SCN-710", Reason: "The change is reviewed", Source: "config.yaml"},
		}},
	})
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}

	got := renderTable(t, res, TableOptions{Width: 100})
	for _, want := range []string{"SCN-710  .secruna/scan.yaml", "Reason: The change is reviewed", "1 suppressed"} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q:\n%s", want, got)
		}
	}
}
