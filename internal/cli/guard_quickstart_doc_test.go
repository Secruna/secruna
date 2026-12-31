// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || linux

package cli_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/guard/apply"
)

// TestGuardQuickstartApplyChild is guard apply as the child process of
// TestGuardQuickstartSteps: a copy of this test binary named secruna, so that the hook it
// registers names a binary called secruna, as an installed one does. The caller check sees a
// person at a terminal who types the code back (typist). In the test binary under its own
// name it does nothing. Arguments after "--" are passed on to guard apply.
func TestGuardQuickstartApplyChild(t *testing.T) {
	self, err := os.Executable()
	if err != nil || filepath.Base(self) != "secruna" {
		return
	}
	args := append([]string{"guard", "apply"}, flag.Args()...)
	ctx := cli.WithCaller(t.Context(), typist(&codeTerm{}), false)
	// guard apply registers and verifies the built binary that its caller names beside this copy, as an installed
	// binary registers itself: this test binary cannot answer the round trip that guard apply records.
	if built, err := os.ReadFile(filepath.Join(filepath.Dir(self), "registered-binary")); err == nil {
		ctx = cli.WithExecutable(ctx, string(built))
	}
	code := cli.Run(ctx, args, os.Stdout, os.Stderr, cli.Build{Version: "0.1.0"})
	os.Exit(code)
}

// TestGuardQuickstartSteps runs every step of docs/guard/quickstart.md, in document order, on
// a fixture home with a stand-in claude, and requires exit 0 from each; guard status may exit 1
// when a slow round trip of guard apply is all that failed (onlySlowTripFailed). It needs no
// pseudo-terminal:guard apply confirms through the caller seam of the package's tests. The
// docs test of the quick start (docs/guard/quickstart_test.go) runs the same steps with guard
// apply on a real pseudo-terminal.
func TestGuardQuickstartSteps(t *testing.T) {
	f := newQuickstart(t)
	policy := filepath.Join(f.user, ".secruna", "policy.yaml")
	for _, s := range quickstartSteps(t) {
		var exit int
		var out string
		switch {
		case s.marker == "set mode enforce":
			data, err := os.ReadFile(policy)
			if err != nil {
				t.Fatal(err)
			}
			const expect = "expect: { decision: blocked, rule: default/shell.outbound, enforced: false }"
			if !bytes.Contains(data, []byte("\nmode: observe\n")) || !bytes.Contains(data, []byte(expect)) {
				t.Fatal("the policy written by guard init lacks the line mode: observe or the observe-mode test")
			}
			data = bytes.Replace(data, []byte("\nmode: observe\n"), []byte("\nmode: enforce\n"), 1)
			data = bytes.Replace(data, []byte(expect), []byte(strings.Replace(expect, "false", "true", 1)), 1)
			if err := os.WriteFile(policy, data, 0o600); err != nil { //nolint:gosec // G703: the fixture policy under t.TempDir
				t.Fatal(err)
			}
			continue
		case s.marker == "agent tool call":
			exit, out = f.toolCall()
		case slices.Equal(s.args, []string{"guard", "apply"}):
			exit, out = f.apply()
			for retry := 0; retry < slowApplyRetries && exit == 0 && len(slowApply(f.user)) > 0; retry++ {
				t.Logf("quickstart.md:%d: a round trip exceeded the budget; guard apply again", s.line)
				exit, out = f.apply()
			}
		case slices.Equal(s.args, []string{"guard", "status"}):
			exit, out = f.run(f.bin, "", s.args...)
			if exit == cli.ExitFindings && f.onlySlowTripFailed() {
				t.Logf("quickstart.md:%d: %s: exit 1 only because every guard apply had a slow round trip: %q", s.line, s.String(), slowApply(f.user))
				continue
			}
		default:
			exit, out = f.run(f.bin, "", s.args...)
		}
		if exit != 0 {
			manifest, err := os.ReadFile(f.manifest())
			t.Fatalf("quickstart.md:%d: %s exited %d:\n%s\nmanifest (%v):\n%s", s.line, s.String(), exit, out, err, manifest)
		}
		t.Logf("quickstart.md:%d: %s: exit 0", s.line, s.String())
	}
	applied, err := os.ReadFile(f.manifest())
	if err != nil || !bytes.Contains(applied, []byte(`"mode":"enforce"`)) && !bytes.Contains(applied, []byte(`"mode": "enforce"`)) {
		t.Fatalf("after the quick start the manifest does not record enforce (%v):\n%s", err, applied)
	}
}

// quickstart is the fixture of the quick start: a home, a repository and a PATH with a stand-in claude.
type quickstart struct {
	bin, applyBin, user, repo string
	env                       []string
	t                         *testing.T
}

func newQuickstart(t *testing.T) quickstart {
	t.Helper()
	f := quickstart{t: t, bin: buildBinary(t), applyBin: copyTestBinary(t)}
	f.register(f.bin)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path, tmp := filepath.Join(dir, "bin"), filepath.Join(dir, "tmp")
	f.user, f.repo = filepath.Join(dir, "user"), filepath.Join(dir, "repo")
	for _, d := range []string{f.user, filepath.Join(f.repo, ".git"), path, tmp} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(f.repo, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	script(t, filepath.Join(path, "claude"), "echo '2.1.330 (Claude Code)'\n")
	// The round trip of guard apply works in a temporary directory; without TMPDIR it would need a writable /tmp.
	f.env = []string{"HOME=" + f.user, "PATH=" + path, "TMPDIR=" + tmp}
	return f
}

// register names the binary that guard apply registers as the hook.
func (f quickstart) register(bin string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(filepath.Dir(f.applyBin), "registered-binary"), []byte(bin), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

// slowHook is a program that becomes the built binary after more than the doctor's 150 ms budget. It is compiled because
// the doctor refuses a registration of a script.
const slowHook = `package main

import (
	"os"
	"syscall"
	"time"
)

func main() {
	time.Sleep(200 * time.Millisecond)
	if err := syscall.Exec(%[1]q, append([]string{%[1]q}, os.Args[1:]...), os.Environ()); err != nil {
		panic(err)
	}
}
`

// registerSlow makes guard apply register slowHook, so that every round trip exceeds the budget.
func (f quickstart) registerSlow() {
	f.t.Helper()
	dir := f.t.TempDir()
	source, slow := filepath.Join(dir, "main.go"), filepath.Join(dir, "secruna")
	if err := os.WriteFile(source, fmt.Appendf(nil, slowHook, f.bin), 0o600); err != nil {
		f.t.Fatal(err)
	}
	if out, err := exec.CommandContext(f.t.Context(), "go", "build", "-o", slow, source).CombinedOutput(); err != nil {
		f.t.Fatalf("go build: %v\n%s", err, out)
	}
	f.register(slow)
}

func (f quickstart) run(name, stdin string, args ...string) (int, string) {
	f.t.Helper()
	cmd := exec.CommandContext(f.t.Context(), name, args...)
	cmd.Dir, cmd.Env = f.repo, f.env
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		f.t.Fatal(err)
	}
	return cmd.ProcessState.ExitCode(), string(out)
}

func (f quickstart) apply() (int, string) {
	f.t.Helper()
	return f.run(f.applyBin, "", "-test.run=^TestGuardQuickstartApplyChild$")
}

func (f quickstart) toolCall() (int, string) {
	f.t.Helper()
	payload := `{"session_id":"docs-quickstart","transcript_path":null,"cwd":` + strconv.Quote(f.repo) +
		`,"permission_mode":"default","hook_event_name":"PreToolUse","tool_name":"Bash",` +
		`"tool_input":{"command":"git status","description":"quick start"},"tool_use_id":"toolu_docs_01"}`
	return f.run(f.bin, payload, "guard", "hook", "--client", "claude-code", "--event", "PreToolUse", "--home", filepath.Join(f.user, ".secruna"))
}

func (f quickstart) manifest() string {
	return filepath.Join(f.user, ".secruna", "state", "applied.json")
}

func (f quickstart) writeManifest(data []byte) {
	f.t.Helper()
	if err := os.WriteFile(f.manifest(), data, 0o600); err != nil {
		f.t.Fatal(err)
	}
}

// setVerification records status and notes as the verification of every install and returns the manifest as it was.
func (f quickstart) setVerification(status string, notes ...string) []byte {
	f.t.Helper()
	before, err := os.ReadFile(f.manifest())
	if err != nil {
		f.t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(before, &m); err != nil {
		f.t.Fatal(err)
	}
	installs, _ := m["installs"].([]any)
	if len(installs) == 0 {
		f.t.Fatal("the manifest has no installs")
	}
	for _, in := range installs {
		install, _ := in.(map[string]any)
		v, ok := install["verification"].(map[string]any)
		if !ok {
			f.t.Fatal("an install of the manifest has no verification")
		}
		v["status"], v["notes"] = status, notes
	}
	after, err := json.Marshal(m)
	if err != nil {
		f.t.Fatal(err)
	}
	f.writeManifest(after)
	return before
}

// onlySlowTripFailed reports whether a slow round trip is the sole reason why guard status fails: the manifest records
// no other failed verification, and with that verification recorded as ok guard status exits 0. A busy machine can
// exceed the budget in every guard apply; the quick start checks the steps, not the speed of one call.
func (f quickstart) onlySlowTripFailed() bool {
	f.t.Helper()
	if len(slowApply(f.user)) == 0 {
		return false
	}
	before := f.setVerification("ok")
	defer f.writeManifest(before)
	exit, _ := f.run(f.bin, "", "guard", "status")
	return exit == cli.ExitOK
}

// TestGuardQuickstartSlowStatus is the control of onlySlowTripFailed: it accepts a slow round trip and nothing else.
func TestGuardQuickstartSlowStatus(t *testing.T) {
	const (
		failed = "round_trip_failed"
		wrong  = "round_trip: PreToolUse: wrong answer to the self-test; re-run secruna guard apply"
		path   = "failure_path: PreToolUse: an internal error in observe does not allow; re-run secruna guard apply"
	)
	f := newQuickstart(t)
	f.registerSlow()
	for _, step := range []func() (int, string){
		func() (int, string) { return f.run(f.bin, "", "guard", "init") }, f.apply, f.toolCall,
	} {
		if exit, out := step(); exit != cli.ExitOK {
			t.Fatalf("exit %d:\n%s", exit, out)
		}
	}
	// The note as the doctor words it. A busy machine can add another one, so only this one is taken.
	recorded := verifications(f.user)
	if len(recorded) != 1 || !slices.ContainsFunc(recorded[0].Notes, slowNote.MatchString) {
		t.Fatalf("verifications %+v, want one with the note of a slow round trip", recorded)
	}
	slow := recorded[0].Notes[slices.IndexFunc(recorded[0].Notes, slowNote.MatchString)]
	settings := filepath.Join(f.user, ".claude", "settings.json")
	for _, tc := range []struct {
		name         string
		status       string
		notes        []string
		unregistered bool
		want         bool
	}{
		{name: "slow round trip", status: failed, notes: []string{slow}, want: true},
		{name: "wrong answer", status: failed, notes: []string{wrong}},
		{name: "slow round trip and failure path", status: failed, notes: []string{slow, path}},
		{name: "no notes", status: failed},
		{name: "slow note under another status", status: "managed_precedence_discards", notes: []string{slow}},
		// Last: the hook stays removed.
		{name: "slow round trip and hook removed", status: failed, notes: []string{slow}, unregistered: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := f
			f.t = t
			f.setVerification(tc.status, tc.notes...)
			if tc.unregistered {
				if err := os.WriteFile(settings, []byte("{}\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.ReadFile(f.manifest())
			if err != nil {
				t.Fatal(err)
			}
			if exit, out := f.run(f.bin, "", "guard", "status"); exit != cli.ExitFindings {
				t.Fatalf("guard status exited %d, want 1:\n%s", exit, out)
			}
			if got := f.onlySlowTripFailed(); got != tc.want {
				t.Errorf("accepted = %t, want %t", got, tc.want)
			}
			if after, err := os.ReadFile(f.manifest()); err != nil || !bytes.Equal(before, after) {
				t.Errorf("the manifest was not put back (%v)", err)
			}
		})
	}
}

// TestGuardQuickstartApplyAccount backs what step 4 of the quick start says about guard apply: a
// file it changes has a byte-exact backup that the manifest names, a file it creates has none, and
// when a later write fails the files already changed are put back, no manifest is written and the
// command exits 2.
func TestGuardQuickstartApplyAccount(t *testing.T) {
	page, err := os.ReadFile(filepath.Join("..", "..", "docs", "guard", "quickstart.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(string(page)), " ")
	for _, want := range []string{
		"keeps a byte-exact backup of every existing file it changes",
		"If a write fails, it restores the files it had already changed, removes the files it had created and exits 2",
		"If a file cannot be restored, the error names the file and its backup",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("quickstart.md lacks %q", want)
		}
	}
	bin := copyTestBinary(t)
	run := func(t *testing.T) (int, string) {
		cmd := exec.CommandContext(t.Context(), bin, "-test.run=^TestGuardQuickstartApplyChild$", "--", "--client", "claude-code,cursor")
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if err != nil && !errors.As(err, &exit) {
			t.Fatal(err)
		}
		return cmd.ProcessState.ExitCode(), string(out)
	}
	setup := func(t *testing.T) (settings, hooks, state string, original []byte) {
		dir, settings := guardHome(t, "observe", "2.1.330")
		original, err := os.ReadFile(settings)
		if err != nil {
			t.Fatal(err)
		}
		programs := t.TempDir()
		script(t, filepath.Join(programs, "claude"), "echo '2.1.330 (Claude Code)'\n")
		script(t, filepath.Join(programs, "cursor"), "echo 3.21.18\n")
		t.Setenv("PATH", programs)
		return settings, filepath.Join(dir, "home", ".cursor", "hooks.json"), filepath.Join(dir, "home", ".secruna", "state"), original
	}
	t.Run("backup", func(t *testing.T) {
		settings, hooks, state, original := setup(t)
		if code, out := run(t); code != cli.ExitOK {
			t.Fatalf("exit %d:\n%s", code, out)
		}
		data, err := os.ReadFile(filepath.Join(state, "applied.json"))
		if err != nil {
			t.Fatal(err)
		}
		var manifest struct {
			Installs []struct {
				Files []struct {
					Path       string `json:"path"`
					BackupPath string `json:"backup_path"`
				} `json:"files"`
			} `json:"installs"`
		}
		if err := json.Unmarshal(data, &manifest); err != nil {
			t.Fatal(err)
		}
		backups := map[string]string{}
		for _, in := range manifest.Installs {
			for _, f := range in.Files {
				backups[f.Path] = f.BackupPath
			}
		}
		if got, err := os.ReadFile(backups[settings]); err != nil || !bytes.Equal(got, original) {
			t.Errorf("backup of the changed file (%v):\n%s\nwant:\n%s", err, got, original)
		}
		if b, ok := backups[hooks]; !ok || b != "" {
			t.Errorf("created file %s: in the manifest %t, backup %q; want an entry without a backup", hooks, ok, b)
		}
	})
	t.Run("failed write", func(t *testing.T) {
		settings, hooks, state, original := setup(t)
		// Claude Code is written first; the directory of Cursor's file then refuses the write.
		cursor := filepath.Dir(hooks)
		if err := os.Mkdir(cursor, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(cursor, 0o700) })
		code, out := run(t)
		if code != cli.ExitUsage || !strings.Contains(out, apply.ErrRolledBack.Error()) {
			t.Fatalf("exit %d, output %q; want exit 2 and the restore message", code, out)
		}
		if got, err := os.ReadFile(settings); err != nil || !bytes.Equal(got, original) {
			t.Errorf("settings not restored (%v):\n%s", err, got)
		}
		// The backup shows that the write of the first file had begun before the failure.
		if found, err := filepath.Glob(filepath.Join(state, "backups", "*", "*.orig")); err != nil || len(found) != 1 {
			t.Errorf("backups %v (%v), want the one of settings.json", found, err)
		}
		for _, p := range []string{hooks, filepath.Join(state, "applied.json")} {
			if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("%s exists after a failed apply (%v)", p, err)
			}
		}
	})
}

// notOffered matches a sentence of the guide about something this build lacks.
var notOffered = regexp.MustCompile(`[^.]*\b(?:not\s+yet|does\s+not)\s+(?:be\s+)?(?:offer(?:ed)?|list)\b[^.]*`)

// TestGuardGuideCommandsNotOffered: a guard command that a page of the guide or the README calls
// not yet offered is one that the command line does not have.
func TestGuardGuideCommandsNotOffered(t *testing.T) {
	pages, err := filepath.Glob(filepath.Join("..", "..", "docs", "guard", "*.md"))
	if err != nil || len(pages) == 0 {
		t.Fatalf("no pages found (%v)", err)
	}
	for _, p := range append(pages, filepath.Join("..", "..", "README.md")) {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, sentence := range notOffered.FindAllString(string(data), -1) {
			for _, name := range []string{"init", "validate", "log", "approve", "except", "pause", "trust", "remove"} {
				if !regexp.MustCompile("`(?:secruna )?(?:guard )?" + name + "`").MatchString(sentence) {
					continue
				}
				var out bytes.Buffer
				cli.Run(t.Context(), []string{"guard", name, "--help"}, &out, &out, cli.Build{Version: "0.1.0"})
				if strings.Contains(out.String(), "secruna guard "+name) {
					t.Errorf("%s says that guard %s is not offered or listed, but this build has it", filepath.Base(p), name)
				}
			}
		}
	}
}

// quickstartStep is one "$ secruna …" line of a console block of quickstart.md (args, after
// "secruna"), or one docs-test marker outside them.
type quickstartStep struct {
	line   int
	args   []string
	marker string
}

func (s quickstartStep) String() string {
	if s.marker != "" {
		return s.marker
	}
	return "secruna " + strings.Join(s.args, " ")
}

func quickstartSteps(t *testing.T) []quickstartStep {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "guard", "quickstart.md"))
	if err != nil {
		t.Fatal(err)
	}
	var out []quickstartStep
	inConsole := false
	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "```"):
			inConsole = !inConsole && trimmed == "```console"
		case inConsole && strings.HasPrefix(trimmed, "$ secruna "):
			out = append(out, quickstartStep{line: i + 1, args: strings.Fields(strings.TrimPrefix(trimmed, "$ secruna "))})
		case inConsole && strings.HasPrefix(trimmed, "$ "):
			t.Fatalf("quickstart.md:%d: a console line runs a program other than secruna", i+1)
		case !inConsole && strings.HasPrefix(trimmed, "<!-- docs-test: ") && strings.HasSuffix(trimmed, " -->"):
			m := strings.TrimSuffix(strings.TrimPrefix(trimmed, "<!-- docs-test: "), " -->")
			if m != "set mode enforce" && m != "agent tool call" {
				t.Fatalf("quickstart.md:%d: unknown docs-test marker %q", i+1, m)
			}
			out = append(out, quickstartStep{line: i + 1, marker: m})
		}
	}
	if len(out) < 13 {
		t.Fatalf("quickstart.md has %d steps, want at least 13", len(out))
	}
	return out
}

// copyTestBinary copies this test binary to a new directory under the name secruna.
func copyTestBinary(t *testing.T) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "secruna")
	if err := os.WriteFile(bin, data, 0o700); err != nil { //nolint:gosec // G306: an executable under t.TempDir
		t.Fatal(err)
	}
	return bin
}

// slowApplyRetries is how often the quick start applies again after a round trip over the 150 ms budget. A busy
// check machine ran three slow round trips in a row; the steps, not the speed of one call, are what this test checks.
const slowApplyRetries = 6

// slowApply returns the notes of a verification, recorded in the manifest under home, that failed only because a round
// trip took longer than the doctor's budget, and none for any other result. One hook start can exceed it on a loaded CI
// host although nothing is wrong, as in the doctor's own timed tests; the quick start's remedy is to run guard apply again.
func slowApply(home string) []string {
	var slow []string
	for _, v := range verifications(home) {
		if v.Status == "ok" {
			continue
		}
		if v.Status != "round_trip_failed" || len(v.Notes) == 0 {
			return nil
		}
		for _, n := range v.Notes {
			if !slowNote.MatchString(n) {
				return nil
			}
		}
		slow = append(slow, v.Notes...)
	}
	return slow
}

// verification is the result of one install as the manifest records it.
type verification struct {
	Status string   `json:"status"`
	Notes  []string `json:"notes"`
}

// verifications are those of the manifest under home, none when it cannot be read.
func verifications(home string) []verification {
	data, err := os.ReadFile(filepath.Join(home, ".secruna", "state", "applied.json"))
	if err != nil {
		return nil
	}
	var m struct {
		Installs []struct {
			Verification verification `json:"verification"`
		} `json:"installs"`
	}
	if json.Unmarshal(data, &m) != nil {
		return nil
	}
	var out []verification
	for _, in := range m.Installs {
		out = append(out, in.Verification)
	}
	return out
}

var slowNote = regexp.MustCompile(`^round_trip: \w+: \d+ ms, more than \d+ ms;`)
