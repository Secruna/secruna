// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || linux

package guarddocs

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/rules/ruletest"
)

// textCommands returns the lines "secruna guard …" of the text blocks of a page.
func textCommands(t *testing.T, page string) []string {
	t.Helper()
	data, err := os.ReadFile(page)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	in := false
	for _, line := range strings.Split(string(data), "\n") {
		switch line = strings.TrimSpace(line); {
		case strings.HasPrefix(line, "```"):
			in = !in && line == "```text"
		case in && strings.HasPrefix(line, "secruna guard "):
			out = append(out, line)
		}
	}
	return out
}

// words splits a command line of the guide at spaces outside quotes and removes the quotes.
func words(line string) []string {
	var out []string
	for _, w := range regexp.MustCompile(`(?:[^\s'"]|'[^']*'|"[^"]*")+`).FindAllString(line, -1) {
		if len(w) > 1 && (w[0] == '\'' || w[0] == '"') && w[len(w)-1] == w[0] {
			w = w[1 : len(w)-1]
		}
		out = append(out, w)
	}
	return out
}

// initPolicy writes the starter policy, so that the hook and explain have a user layer.
func (f *fixture) initPolicy(t *testing.T, bin string) {
	t.Helper()
	if exit, out := f.run(t, bin, "guard", "init"); exit != 0 {
		t.Fatalf("guard init exited %d:\n%s", exit, out)
	}
}

// files maps every file and directory below the fixture's home to a digest of its content.
func (f *fixture) files(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(f.user, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			out[path] = "directory"
			return err
		}
		data, err := os.ReadFile(path) //nolint:gosec // G304: a file of the test's own fixture home.
		out[path] = fmt.Sprintf("%x", sha256.Sum256(data))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestGuideCommandsExist: every "secruna guard" command in a text block of the guide is a command of this build,
// and its help lists every flag the guide gives it. While guard remove is missing from the build, the guide says so.
func TestGuideCommandsExist(t *testing.T) {
	bin := build(t)
	f := newFixture(t)
	pages, err := filepath.Glob("*.md")
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, page := range pages {
		for _, line := range textCommands(t, page) {
			seen++
			args := words(line)[1:]
			path := args[:2]
			if args[1] == "except" {
				path = args[:3]
			}
			_, help := f.run(t, bin, append(slices.Clone(path), "--help")...)
			if !strings.Contains(help, "\n  secruna "+strings.Join(path, " ")) {
				t.Errorf("%s: %q is not a command of this build:\n%s", page, line, help)
			}
			for _, a := range args {
				if name, _, _ := strings.Cut(strings.Trim(a, "[]"), "="); strings.HasPrefix(name, "--") &&
					!regexp.MustCompile(`(?m)^ +(-\w, )?`+name+`\b`).MatchString(help) {
					t.Errorf("%s: %q: the help has no flag %s", page, line, name)
				}
			}
		}
	}
	if seen < 20 {
		t.Errorf("found %d commands in the text blocks of the guide, want at least 20", seen)
	}
	_, help := f.run(t, bin, "guard", "remove", "--help")
	offered := strings.Contains(help, "\n  secruna guard remove")
	for page, note := range map[string]string{
		"README.md":     "`remove` is not yet offered on the command line",
		"quickstart.md": "This build does not yet offer `secruna guard remove` on the command line",
	} {
		data, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.Join(strings.Fields(strings.ReplaceAll(string(data), "\n> ", "\n")), " ")
		if strings.Contains(text, note) == offered {
			t.Errorf("%s: guard remove offered=%v, but the note %q says otherwise", page, offered, note)
		}
	}
}

// TestExplainWritesNothing: every command of explain.md exits 0 and leaves the home directory as it was: no event,
// no grant and no other file.
func TestExplainWritesNothing(t *testing.T) {
	bin := build(t)
	f := newFixture(t)
	f.initPolicy(t, bin)
	before := f.files(t)
	commands := textCommands(t, "explain.md")
	if len(commands) == 0 {
		t.Fatal("explain.md shows no command")
	}
	for _, line := range commands {
		if exit, out := f.run(t, bin, words(line)[1:]...); exit != 0 {
			t.Errorf("%s exited %d:\n%s", line, exit, out)
		}
	}
	after := f.files(t)
	for path, sum := range after {
		if before[path] != sum {
			t.Errorf("explain wrote %s", path)
		}
	}
	for path := range before {
		if _, ok := after[path]; !ok {
			t.Errorf("explain removed %s", path)
		}
	}
}

// TestEventLogRedactsAndVerifies: as event-log.md states, a secret in a tool call is redacted before the record is
// written, --verify exits 0 on an intact log and 1, naming the sequence number, on a changed, removed or absent record.
func TestEventLogRedactsAndVerifies(t *testing.T) {
	bin := build(t)
	f := newFixture(t)
	f.initPolicy(t, bin)
	verify := func(name string, exit int, want string) {
		t.Helper()
		if got, out := f.run(t, bin, "guard", "log", "--verify"); got != exit || !strings.Contains(out, want) {
			t.Errorf("%s: --verify exited %d with %q, want %d and %q", name, got, out, exit, want)
		}
	}
	verify("no records", 1, "no_records")

	raw, _, err := ruletest.Expand([]byte("{{secret:github_token:1}}"), "guard-docs")
	if err != nil {
		t.Fatal(err)
	}
	secret := string(raw)
	for i, command := range []string{"git status", "echo " + secret, "git diff"} {
		if exit, out := f.hook(t, bin, command, "toolu_docs_1"+strconv.Itoa(i)); exit != 0 {
			t.Fatalf("the hook exited %d:\n%s", exit, out)
		}
	}
	for path := range f.files(t) {
		if info, err := os.Stat(path); err != nil || info.IsDir() {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, raw) {
			t.Errorf("%s holds the secret of the tool call", path)
		}
	}
	verify("intact", 0, "chain intact · 3 records · head ")

	logs, err := filepath.Glob(filepath.Join(f.user, ".secruna", "events", "*.jsonl"))
	if err != nil || len(logs) == 0 {
		t.Fatalf("no daily files (%v)", err)
	}
	var lines []string
	for _, path := range logs { // two files when the test runs over midnight UTC
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, strings.SplitAfter(strings.TrimSuffix(string(data), "\n"), "\n")...)
	}
	if !strings.Contains(strings.Join(lines, ""), `"pattern":"github_token"`) {
		t.Errorf("the log does not name the pattern of the secret:\n%s", strings.Join(lines, ""))
	}
	if len(logs) != 1 {
		return // the records below are changed in one file
	}
	for _, tc := range []struct{ name, log string }{
		{"changed record", lines[0] + strings.Replace(lines[1], `"claude-code"`, `"cursor"`, 1) + lines[2]},
		{"removed record", lines[0] + lines[2]},
	} {
		if err := os.WriteFile(logs[0], []byte(tc.log+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		verify(tc.name, 1, "chain broken at seq 2")
	}
}

// TestDoctorPageMatchesDoctor: doctor.md names every check of the doctor package, and guard doctor prints each finding
// it quotes: the one on the state directory for an installation whose directory others can read, the others for a home
// without an installation.
func TestDoctorPageMatchesDoctor(t *testing.T) {
	data, err := os.ReadFile("doctor.md")
	if err != nil {
		t.Fatal(err)
	}
	page := string(data)
	file, err := parser.ParseFile(token.NewFileSet(), "../../internal/guard/doctor/doctor.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	checks := 0
	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok || len(spec.Values) != 1 || !strings.HasPrefix(spec.Names[0].Name, "Check") {
			return true
		}
		if lit, ok := spec.Values[0].(*ast.BasicLit); ok {
			checks++
			if name, err := strconv.Unquote(lit.Value); err != nil || !strings.Contains(page, "| `"+name+"` |") {
				t.Errorf("doctor.md has no row for the check %s", lit.Value)
			}
		}
		return true
	})
	if checks < 12 {
		t.Errorf("found %d checks in the doctor package, want at least 12", checks)
	}

	bin := build(t)
	exit, out := newFixture(t).run(t, bin, "guard", "doctor")
	if exit != 1 {
		t.Errorf("guard doctor without an installation exited %d, want 1", exit)
	}
	exposed := exposedDoctor(t, bin)
	findings := regexp.MustCompile("(?m)^\\| `(\\w+)` fail, \"([^\"]+)\"").FindAllStringSubmatch(page, -1)
	if len(findings) == 0 {
		t.Error("doctor.md quotes no finding")
	}
	for _, m := range findings {
		client, out := "all", out
		if m[1] == "registration_home" {
			client, out = "claude-code", exposed
		}
		if !regexp.MustCompile(`(?m)^fail +` + client + ` +` + m[1] + ` .*` + regexp.QuoteMeta(m[2])).MatchString(out) {
			t.Errorf("guard doctor does not print %s fail %q:\n%s", m[1], m[2], out)
		}
	}
}

// exposedDoctor writes an installation with one Claude Code registration, checks that doctor accepts its state
// directory, lets other users read that directory and returns what doctor prints then.
func exposedDoctor(t *testing.T, bin string) string {
	t.Helper()
	f := newFixture(t)
	f.initPolicy(t, bin)
	home, settings := filepath.Join(f.user, ".secruna"), filepath.Join(f.user, ".claude", "settings.json")
	for path, text := range map[string]string{
		settings: fmt.Sprintf(`{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":%q,`+
			`"args":["guard","hook","--client","claude-code","--event","PreToolUse","--home",%q]}]}]}}`, bin, home),
		filepath.Join(home, "state", "applied.json"): fmt.Sprintf(`{"schema":"secruna.applied/v1","state_home":%q,`+
			`"installs":[{"client":"claude-code","mode":"observe","files":[{"path":%q,"format":"json"}]}]}`, home, settings),
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, out := f.run(t, bin, "guard", "doctor"); !regexp.MustCompile(`(?m)^ok +claude-code +registration_home `).MatchString(out) {
		t.Fatalf("guard doctor does not accept a private state directory:\n%s", out)
	}
	if err := os.Chmod(home, 0o755); err != nil {
		t.Fatal(err)
	}
	exit, out := f.run(t, bin, "guard", "doctor")
	if exit != 1 {
		t.Errorf("guard doctor with a state directory others can read exited %d, want 1", exit)
	}
	return out
}
