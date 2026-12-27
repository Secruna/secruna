// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/platform/tty"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/policies"
)

// initClock is the injected clock of the .bak-<UTC timestamp> name.
func initClock() time.Time { return time.Date(2026, 11, 28, 10, 15, 0, 0, time.UTC) }

// initFixture is a home for guard apply --dry-run (guardHome of guard_apply_test.go) without a
// policy, and a repository with a subdirectory to run --scope project from.
type initFixture struct{ state, repo, sub string }

func newInitFixture(t *testing.T) initFixture {
	t.Helper()
	dir, _ := guardHome(t, "observe", "2.1.327")
	f := initFixture{state: filepath.Join(dir, "home", ".secruna"), repo: filepath.Join(dir, "repo")}
	f.sub = filepath.Join(f.repo, "src", "pkg")
	if err := os.Remove(filepath.Join(f.state, "policy.yaml")); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{filepath.Join(f.repo, ".git"), f.sub} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f initFixture) target(scope string) string {
	if scope == "project" {
		return filepath.Join(f.repo, ".secruna", "policy.yaml")
	}
	return filepath.Join(f.state, "policy.yaml")
}

func (f initFixture) run(t *testing.T, opts cli.GuardInitOptions) (int, string, string) {
	t.Helper()
	opts.Home, opts.Dir, opts.Now = f.state, f.sub, initClock
	var stdout, stderr bytes.Buffer
	code := cli.GuardInit(t.Context(), opts, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

// TestGuardInitTemplatesScopes: acceptance 1 (guard-runtime §11.4 test, US-3.1 row 1). For
// each template and scope the written file is the embedded template, validates, is in observe
// mode, has the mode of its scope, and guard apply --dry-run compiles it.
func TestGuardInitTemplatesScopes(t *testing.T) {
	for _, template := range []string{"baseline", "strict", "unattended"} {
		for _, scope := range []string{"user", "project"} {
			t.Run(template+"/"+scope, func(t *testing.T) {
				f := newInitFixture(t)
				code, out, errs := f.run(t, cli.GuardInitOptions{Template: template, Scope: scope})
				if code != cli.ExitOK {
					t.Fatalf("exit %d; stdout:\n%s\nstderr:\n%s", code, out, errs)
				}
				path := f.target(scope)
				written, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				embedded, err := policies.Files.ReadFile(template + ".yaml")
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(written, embedded) {
					t.Fatal("the written file is not the embedded template")
				}
				doc, err := policy.Parse(written, policy.Options{File: "policy.yaml", Layer: policy.LayerUser})
				if err != nil || doc.Mode != policy.ModeObserve {
					t.Fatalf("mode %q, err %v; want observe", doc.Mode, err)
				}
				// The catalogue keys: every rule carries a title and a description.
				rules := doc.Rules
				if doc.Unattended != nil {
					rules = append(rules, doc.Unattended.Rules...)
				}
				for _, r := range rules {
					if r.Title == "" || r.Description == "" {
						t.Errorf("rule %s: title %q, description %q; want both", r.ID, r.Title, r.Description)
					}
				}
				want := fs.FileMode(0o600)
				if scope == "project" {
					want = 0o644
				}
				if info, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != want {
					t.Fatalf("mode %v, err %v; want %v", info.Mode().Perm(), err, want)
				}
				for _, line := range []string{"schema   ok", "tests    ", "result   valid", "secruna guard apply", "secruna guard status"} {
					if !strings.Contains(out, line) {
						t.Errorf("stdout lacks %q:\n%s", line, out)
					}
				}
				code, out, errs = validate(t, cli.GuardValidateOptions{
					File: path, Compile: true, Home: f.state, BinaryPath: filepath.Join(f.state, "bin", "secruna"), Now: initClock,
				})
				if code != cli.ExitOK || !strings.Contains(out, "Compile report — policy "+template) {
					t.Fatalf("guard validate --compile: exit %d; stdout:\n%s\nstderr:\n%s", code, out, errs)
				}
				// Round trip through the real command (project decision: guard apply validates
				// with the built-in layer). guard apply (user scope only in this build) reads
				// $SECRUNA_HOME/policy.yaml, so the project file is copied there.
				if scope == "project" {
					if err := os.WriteFile(f.target("user"), written, 0o600); err != nil { //nolint:gosec // G703: a path of the test's own temporary tree.
						t.Fatal(err)
					}
				}
				if code, out, errs := guardApply(t, "--client", "claude-code", "--dry-run"); code != cli.ExitOK || !strings.Contains(out, "Nothing written (dry run)") {
					t.Fatalf("guard apply --dry-run: exit %d; stdout:\n%s\nstderr:\n%s", code, out, errs)
				}
			})
		}
	}
}

// TestGuardInitRefusesExisting: acceptance 2. Without --force an existing file is left as it is,
// the command exits 2 and names the path.
func TestGuardInitRefusesExisting(t *testing.T) {
	for _, scope := range []string{"user", "project"} {
		t.Run(scope, func(t *testing.T) {
			f := newInitFixture(t)
			path := f.target(scope)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("version: 1\nname: mine\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			code, out, errs := f.run(t, cli.GuardInitOptions{Template: "baseline", Scope: scope, Caller: person("")})
			if code != cli.ExitUsage || out != "" || !strings.Contains(errs, path) {
				t.Fatalf("exit %d, stdout %q, stderr %q; want exit 2 naming %s", code, out, errs, path)
			}
			if got, _ := os.ReadFile(path); string(got) != "version: 1\nname: mine\n" {
				t.Fatal("the existing file was changed")
			}
			if matches, _ := filepath.Glob(path + ".bak-*"); len(matches) != 0 {
				t.Fatalf("backup written without --force: %v", matches)
			}
		})
	}
}

// TestGuardInitForce: --force passes the §12.5 caller check, copies the existing file to
// <name>.bak-<UTC timestamp> and writes the template; a failed caller check refuses with exit 2
// and changes nothing.
func TestGuardInitForce(t *testing.T) {
	old := []byte("version: 1\nname: mine\nmode: enforce\n")
	t.Run("person", func(t *testing.T) {
		f := newInitFixture(t)
		path := f.target("user")
		if err := os.WriteFile(path, old, 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errs := f.run(t, cli.GuardInitOptions{Template: "strict", Scope: "user", Force: true, Caller: person("")})
		if code != cli.ExitOK {
			t.Fatalf("exit %d; stdout:\n%s\nstderr:\n%s", code, out, errs)
		}
		backup := path + ".bak-20261128T101500Z"
		if got, err := os.ReadFile(backup); err != nil || !bytes.Equal(got, old) {
			t.Fatalf("backup %s: %q, %v", backup, got, err)
		}
		embedded, _ := policies.Files.ReadFile("strict.yaml")
		if got, _ := os.ReadFile(path); !bytes.Equal(got, embedded) {
			t.Fatal("the template was not written")
		}
		if !strings.Contains(out, backup) {
			t.Errorf("stdout does not name the backup:\n%s", out)
		}
	})
	// The caller check of --force comes first, also when there is nothing to replace.
	t.Run("agent, no file", func(t *testing.T) {
		f := newInitFixture(t)
		code, out, errs := f.run(t, cli.GuardInitOptions{Template: "strict", Scope: "user", Force: true, Caller: agentCaller()})
		if code != cli.ExitUsage || out != "" || !strings.Contains(errs, "interactive terminal") {
			t.Fatalf("exit %d, stdout %q, stderr %q; want the §12.5 refusal", code, out, errs)
		}
		if _, err := os.Lstat(f.target("user")); err == nil {
			t.Fatal("a policy was written on refusal")
		}
	})
	t.Run("agent", func(t *testing.T) {
		f := newInitFixture(t)
		path := f.target("user")
		if err := os.WriteFile(path, old, 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errs := f.run(t, cli.GuardInitOptions{Template: "strict", Scope: "user", Force: true, Caller: agentCaller()})
		if code != cli.ExitUsage || out != "" || !strings.Contains(errs, "interactive terminal") {
			t.Fatalf("exit %d, stdout %q, stderr %q; want the §12.5 refusal", code, out, errs)
		}
		if got, _ := os.ReadFile(path); !bytes.Equal(got, old) {
			t.Fatal("the existing file was changed")
		}
		if matches, _ := filepath.Glob(path + ".bak-*"); len(matches) != 0 {
			t.Fatalf("backup written on refusal: %v", matches)
		}
	})
}

// agentCaller is a caller that the §12.5 check refuses: it runs inside an agent's session.
func agentCaller() tty.Inputs {
	agent := person("")
	agent.Getenv = func(name string) string {
		if name == "CLAUDE_CODE_CHILD_SESSION" {
			return "1"
		}
		return ""
	}
	return agent
}

// TestGuardInitNoReplace: the write without --force never replaces a file, also one created after
// the existence check: the final step fails, the file keeps its content and no temporary is left.
func TestGuardInitNoReplace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	mine, template := []byte("version: 1\nname: mine\n"), []byte("version: 1\nname: template\n")
	if err := os.WriteFile(path, mine, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cli.WritePolicyNew(path, template, 0o600); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("err %v; want fs.ErrExist", err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, mine) {
		t.Fatalf("the existing file was replaced: %q", got)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("left behind: %v", entries)
	}
	fresh := filepath.Join(dir, "new", "policy.yaml")
	if err := cli.WritePolicyNew(fresh, template, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(fresh); !bytes.Equal(got, template) {
		t.Fatalf("written %q", got)
	}
}

// TestGuardInitCreatedMeanwhile: a policy that appears after the existence check, while the
// template is being written, is kept: guard init without --force exits 2, names the path and leaves
// no temporary file.
func TestGuardInitCreatedMeanwhile(t *testing.T) {
	f := newInitFixture(t)
	path, mine := f.target("user"), []byte("version: 1\nname: mine\n")
	fill := func(tmp *os.File, data []byte) error {
		_, err := tmp.Write(data)
		return errors.Join(err, tmp.Close(), os.WriteFile(path, mine, 0o600))
	}
	code, out, errs := f.run(t, cli.GuardInitOptions{Template: "baseline", Scope: "user", Fill: fill})
	if code != cli.ExitUsage || out != "" || !strings.Contains(errs, path+" exists") {
		t.Fatalf("exit %d, stdout %q, stderr %q; want exit 2 naming %s", code, out, errs, path)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, mine) {
		t.Fatalf("the policy created meanwhile was replaced: %q, %v", got, err)
	}
	if got := names(t, f.state); len(got) != 1 {
		t.Fatalf("left behind: %v", got)
	}
}

// TestGuardInitFromTheTree: guard init runs through the command tree of the binary: it writes the
// policy, refuses an existing one, and with --force refuses an agent also when there is no file.
func TestGuardInitFromTheTree(t *testing.T) {
	f := newInitFixture(t)
	for _, tc := range []struct {
		args           []string
		code           int
		stdout, stderr string // a part of the stream; "" is an empty stream
	}{
		{[]string{"--force"}, cli.ExitUsage, "", "interactive terminal"},
		{[]string{"--template", "strict"}, cli.ExitOK, "(template strict, mode observe)", ""},
		{nil, cli.ExitUsage, "", f.target("user") + " exists"},
	} {
		var stdout, stderr bytes.Buffer
		ctx := cli.WithCaller(t.Context(), agentCaller(), false)
		code := cli.Run(ctx, append([]string{"guard", "init"}, tc.args...), &stdout, &stderr, cli.Build{Version: "0.1.0"})
		if code != tc.code || !strings.Contains(stdout.String(), tc.stdout) || !strings.Contains(stderr.String(), tc.stderr) ||
			tc.stdout == "" && stdout.Len() != 0 || tc.stderr == "" && stderr.Len() != 0 {
			t.Fatalf("guard init %v: exit %d, stdout %q, stderr %q; want %d, %q, %q", tc.args, code, stdout.String(), stderr.String(), tc.code, tc.stdout, tc.stderr)
		}
	}
}

// TestGuardInitUsage: an unknown template or scope, and --scope project outside a repository,
// exit 2 and write nothing.
func TestGuardInitUsage(t *testing.T) {
	for name, opts := range map[string]cli.GuardInitOptions{
		"template": {Template: "lenient", Scope: "user"},
		// The manifest and the add-on are catalogue files, not starter policies.
		"catalogue":          {Template: "catalogue", Scope: "user"},
		"protected-branches": {Template: "protected-branches", Scope: "user"},
		"scope":              {Template: "baseline", Scope: "system"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newInitFixture(t)
			if code, out, _ := f.run(t, opts); code != cli.ExitUsage || out != "" {
				t.Fatalf("exit %d, stdout %q; want 2", code, out)
			}
			if _, err := os.Stat(f.target("user")); err == nil {
				t.Fatal("a policy was written")
			}
		})
	}
	t.Run("no repository", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := cli.GuardInit(t.Context(), cli.GuardInitOptions{Template: "baseline", Scope: "project", Home: t.TempDir(), Dir: t.TempDir(), Now: initClock}, &stdout, &stderr)
		if code != cli.ExitUsage || stdout.Len() != 0 {
			t.Fatalf("exit %d, stdout %q; want 2", code, stdout.String())
		}
	})
}
