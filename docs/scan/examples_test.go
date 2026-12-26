// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || linux

package scandocs

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// pages are the pages of the Scan user guide whose commands the docs test runs. A page with a
// console block that is missing here fails TestEveryConsolePageIsRun.
func pages() []string { return []string{"reports.md", "custom-rules.md", "feed.md"} }

// localFeed is the path of an installed feed below $SECRUNA_HOME. The import rules keep the feed
// package out of this one; the default case of TestFeedHomeIsTheVariable fails if the path is wrong.
const localFeed = "feed/feed.dsse.json"

// Markers of a page for the docs test. fileMarker before a fenced block: the block is a file of
// the fixture repository at the named path. exitMarker before a console block: every command of
// the block exits with that code (default 0).
const (
	fileMarker = "<!-- docs-test: file "
	exitMarker = "<!-- docs-test: exit "
	markerEnd  = " -->"
)

// step is a file to write (file set) or a command to run (args set) with its expected exit code
// and the output lines the page shows for it.
type step struct {
	line          int
	file, content string
	args          []string
	exit          int
	want          []string
}

// steps reads the steps of a page in document order. A command shown in a fenced block other
// than a console block is an error: it would not be run.
func steps(t *testing.T, page string) []step {
	t.Helper()
	data, err := os.ReadFile(page)
	if err != nil {
		t.Fatal(err)
	}
	var (
		out         []step
		inFence     bool
		lang, file  string
		exit, start int
		block       []string
	)
	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case !inFence && strings.HasPrefix(trimmed, "```"):
			inFence, lang, block, start = true, strings.TrimPrefix(trimmed, "```"), nil, i+1
		case inFence && trimmed == "```":
			inFence = false
			switch {
			case file != "":
				out = append(out, step{line: start, file: file, content: strings.Join(block, "\n") + "\n"})
			case lang == "console":
				out = append(out, commands(t, page, start, block, exit)...)
			default:
				for n, l := range block {
					if strings.Contains(l, "secruna ") {
						t.Errorf("%s:%d: a command outside a console block is not run by the docs test: %s", page, start+n+1, l)
					}
				}
			}
			file, exit = "", 0
		case inFence:
			block = append(block, line)
		case strings.HasPrefix(trimmed, fileMarker) && strings.HasSuffix(trimmed, markerEnd):
			file = strings.TrimSuffix(strings.TrimPrefix(trimmed, fileMarker), markerEnd)
			if !filepath.IsLocal(file) {
				t.Fatalf("%s:%d: fixture path %q is not local", page, i+1, file)
			}
		case strings.HasPrefix(trimmed, exitMarker) && strings.HasSuffix(trimmed, markerEnd):
			if exit, err = strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(trimmed, exitMarker), markerEnd)); err != nil {
				t.Fatalf("%s:%d: %v", page, i+1, err)
			}
		}
	}
	if inFence || file != "" || exit != 0 {
		t.Fatalf("%s: unclosed block or marker without a block", page)
	}
	return out
}

// commands reads a console block: each line "$ secruna …" is a command, every other non-empty
// line is output that the preceding command must print.
func commands(t *testing.T, page string, start int, block []string, exit int) []step {
	t.Helper()
	var out []step
	for n, l := range block {
		switch trimmed := strings.TrimSpace(l); {
		case strings.HasPrefix(trimmed, "$ "):
			fields := strings.Fields(strings.TrimPrefix(trimmed, "$ "))
			if fields[0] != "secruna" {
				t.Fatalf("%s:%d: a console line runs %q; only secruna commands are allowed", page, start+n+1, fields[0])
			}
			out = append(out, step{line: start + n + 1, args: fields[1:], exit: exit})
		case trimmed == "":
		case len(out) == 0:
			t.Fatalf("%s:%d: output before the first command", page, start+n+1)
		default:
			out[len(out)-1].want = append(out[len(out)-1].want, strings.TrimRight(l, " "))
		}
	}
	return out
}

// TestEveryConsolePageIsRun: each page of the guide with a console block is in pages, and each
// page in pages shows at least one command.
func TestEveryConsolePageIsRun(t *testing.T) {
	all, err := filepath.Glob("*.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, page := range all {
		data, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte("```console")) && !slices.Contains(pages(), page) {
			t.Errorf("%s has a console block but is not run by the docs test", page)
		}
	}
	for _, page := range pages() {
		if !slices.ContainsFunc(steps(t, page), func(s step) bool { return s.args != nil }) {
			t.Errorf("%s shows no command", page)
		}
	}
}

// TestUnshippedFlagsHaveNoExample: no code block of the guide shows a Scan flag or command that
// the binary does not accept yet.
func TestUnshippedFlagsHaveNoExample(t *testing.T) {
	all, err := filepath.Glob("*.md")
	if err != nil {
		t.Fatal(err)
	}
	unshipped := []string{"--github-org", "--github-repo", "--mcp-introspect", "--write-lock", "--verify-lock", "--emit-policy", "lock update"}
	for _, page := range all {
		data, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		for i, block := range strings.Split(string(data), "```") {
			for _, flag := range unshipped {
				if i%2 == 1 && strings.Contains(block, flag) {
					t.Errorf("%s: a code block shows %s, which secruna does not accept yet", page, flag)
				}
			}
		}
	}
}

// TestDocumentedCommandsRun is the docs test: for each page, on a new fixture repository with an
// empty home and no other program on PATH (so no Typst), the page's files are written and its
// commands run in document order from the repository. Each command exits with the code the
// page states and prints every output line the page shows; a refused command with -o writes no
// file. The proxy of the environment does not answer, so secruna feed update runs without a
// download and must install nothing.
func TestDocumentedCommandsRun(t *testing.T) {
	bin := build(t)
	for _, page := range pages() {
		t.Run(page, func(t *testing.T) {
			f := newFixture(t)
			for _, s := range steps(t, page) {
				if s.file != "" {
					path := filepath.Join(f.repo, filepath.FromSlash(s.file))
					if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, []byte(s.content), 0o600); err != nil {
						t.Fatal(err)
					}
					continue
				}
				exit, out := f.run(t, bin, s.args...)
				cmd := "secruna " + strings.Join(s.args, " ")
				if exit != s.exit {
					t.Fatalf("%s:%d: %s exited %d, the page says %d:\n%s", page, s.line, cmd, exit, s.exit, out)
				}
				for _, want := range s.want {
					if !printed(out, want) {
						t.Errorf("%s:%d: %s does not print %q:\n%s", page, s.line, cmd, want, out)
					}
				}
				if o := slices.Index(s.args, "-o"); s.exit != 0 && o >= 0 && o+1 < len(s.args) {
					if _, err := os.Stat(filepath.Join(f.repo, s.args[o+1])); !errors.Is(err, os.ErrNotExist) {
						t.Errorf("%s:%d: %s failed but wrote %s (%v)", page, s.line, cmd, s.args[o+1], err)
					}
				}
				if _, err := os.Stat(filepath.Join(f.home, ".secruna", filepath.FromSlash(localFeed))); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("%s:%d: %s installed a feed without a download (%v)", page, s.line, cmd, err)
				}
			}
		})
	}
}

// TestFeedUpdateIsRun: the feed page shows secruna feed update in a console block, so the docs
// test runs it.
func TestFeedUpdateIsRun(t *testing.T) {
	if !slices.ContainsFunc(steps(t, "feed.md"), func(s step) bool { return slices.Equal(s.args, []string{"feed", "update"}) }) {
		t.Error("feed.md shows no secruna feed update in a console block")
	}
}

// TestFeedStatusFields: the feed page shows every line that secruna feed status prints, in order.
func TestFeedStatusFields(t *testing.T) {
	names := func(lines []string) []string {
		var out []string
		for _, l := range lines {
			name, _, _ := strings.Cut(l, " ")
			out = append(out, name)
		}
		return out
	}
	i := slices.IndexFunc(steps(t, "feed.md"), func(s step) bool { return len(s.args) > 1 && s.args[1] == "status" })
	if i < 0 {
		t.Fatal("feed.md shows no secruna feed status")
	}
	shown := steps(t, "feed.md")[i]
	exit, out := newFixture(t).run(t, build(t), shown.args...)
	if exit != 0 {
		t.Fatalf("exit %d:\n%s", exit, out)
	}
	if diff := cmp.Diff(names(strings.Split(strings.TrimSpace(out), "\n")), names(shown.want)); diff != "" {
		t.Errorf("lines of secruna feed status (-printed +shown):\n%s", diff)
	}
}

// TestFeedHomeIsTheVariable: the feed is looked for in the directory that the variable SECRUNA_HOME
// names, ~/.secruna without it, and only there. An invalid local feed shows which directory is read.
func TestFeedHomeIsTheVariable(t *testing.T) {
	bin := build(t)
	for name, tc := range map[string]struct{ variable, inHome, read bool }{
		"default":                {false, true, true},
		"variable":               {true, false, true},
		"home with the variable": {true, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			state := filepath.Join(f.tmp, "state")
			if tc.variable {
				f.env = []string{"SECRUNA_HOME=" + state}
			}
			dir := state
			if tc.inHome {
				dir = filepath.Join(f.home, ".secruna")
			}
			file := filepath.Join(dir, filepath.FromSlash(localFeed))
			if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
			exit, out := f.run(t, bin, "feed", "status")
			if exit != 0 || strings.Contains(out, "feed_invalid") != tc.read {
				t.Errorf("exit %d, want feed_invalid %v:\n%s", exit, tc.read, out)
			}
		})
	}
}

// printed reports whether out has the output line that a page shows. A line that ends in "…"
// stands for a line with that beginning and some value after it.
func printed(out, want string) bool {
	prefix, elided := strings.CutSuffix(want, "…")
	if !elided {
		return strings.Contains(out, want)
	}
	return slices.ContainsFunc(strings.Split(out, "\n"), func(l string) bool {
		value, ok := strings.CutPrefix(l, prefix)
		return ok && strings.TrimSpace(value) != ""
	})
}

func TestPrinted(t *testing.T) {
	const out = "source   embedded\nversion  4\ndate     \n"
	for want, ok := range map[string]bool{
		"source   embedded": true,
		"source   updated":  false,
		"version  …":        true,
		"date     …":        false, // no value
		"entries  …":        false,
		"ersion  …":         false, // not the beginning of a line
	} {
		if printed(out, want) != ok {
			t.Errorf("printed(%q) = %v, want %v", want, !ok, ok)
		}
	}
}

// fixture is an empty home, a repository with a git directory, an empty PATH directory and a
// temporary directory. env adds variables to the environment of a run.
type fixture struct {
	home, repo, path, tmp string
	env                   []string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{home: filepath.Join(dir, "home"), repo: filepath.Join(dir, "repo"), path: filepath.Join(dir, "bin"), tmp: filepath.Join(dir, "tmp")}
	for _, d := range []string{f.home, filepath.Join(f.repo, ".git"), f.path, f.tmp} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	config := "[remote \"origin\"]\n\turl = https://example.com/acme/app.git\n"
	if err := os.WriteFile(filepath.Join(f.repo, ".git", "config"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// noProxy is a proxy address on which nothing listens: a command that opens a connection fails
// instead of reaching the network.
const noProxy = "http://127.0.0.1:9"

// run runs the binary in the repository with only HOME, PATH, TMPDIR and env of the fixture
// and noProxy set.
func (f *fixture) run(t *testing.T, bin string, args ...string) (int, string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), bin, args...)
	cmd.Dir = f.repo
	cmd.Env = append([]string{"HOME=" + f.home, "PATH=" + f.path, "TMPDIR=" + f.tmp, "HTTPS_PROXY=" + noProxy, "HTTP_PROXY=" + noProxy}, f.env...)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return cmd.ProcessState.ExitCode(), string(out)
}

// build compiles cmd/secruna into the test's directory.
func build(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "secruna")
	cmd := exec.CommandContext(t.Context(), "../../tools/go", "build", "-o", bin, "../../cmd/secruna")
	if out, err := cmd.CombinedOutput(); err != nil {
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			t.Log(sc.Text())
		}
		t.Fatalf("build: %v", err)
	}
	return bin
}
