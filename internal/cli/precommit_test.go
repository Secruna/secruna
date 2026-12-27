// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
)

func precommitEntry(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../../.pre-commit-hooks.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var hooks []map[string]any
	if err := yaml.Unmarshal(data, &hooks); err != nil {
		t.Fatal(err)
	}
	if len(hooks) != 1 {
		t.Fatal("want one hook")
	}
	want := map[string]any{"id": "secruna-scan", "entry": "secruna scan --staged", "language": "system", "pass_filenames": false, "always_run": true}
	for key, value := range want {
		if diff := cmp.Diff(value, hooks[0][key]); diff != "" {
			t.Fatalf("hook %s (-want +got): %s", key, diff)
		}
	}
	return hooks[0]["entry"].(string)
}

func TestPrecommitDefinition(t *testing.T) {
	precommitEntry(t)
}

// precommitGit uses only a temporary repository, home, hooks and fixed identity
// and dates. It neither reads the developer's git configuration nor signs.
func precommitGit(t *testing.T, repo, bin string, args ...string) (string, error) {
	t.Helper()
	out, err := precommitCommand(t, repo, bin, args...).CombinedOutput()
	return string(out), err
}

func precommitCommand(t *testing.T, repo, bin string, args ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", append([]string{
		"-c", "core.hooksPath=" + filepath.Join(repo, ".git", "hooks"),
		"-c", "commit.gpgsign=false", "-c", "user.name=Alice", "-c", "user.email=alice@example.com",
	}, args...)...)
	cmd.Dir = repo
	cmd.Env = []string{
		"HOME=" + filepath.Join(repo, "home"), "USERPROFILE=" + filepath.Join(repo, "home"), "PATH=" + filepath.Dir(bin) + ":/usr/bin:/bin",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_AUTHOR_DATE=2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE=2026-01-01T00:00:00Z",
		"LC_ALL=C",
	}
	return cmd
}

func mustPrecommitGit(t *testing.T, repo, bin string, args ...string) {
	t.Helper()
	out, err := precommitGit(t, repo, bin, args...)
	if err != nil {
		t.Fatalf("git %s failed: %v\n%s", args[0], err, out)
	}
}

func precommitRepo(t *testing.T, bin string) string {
	t.Helper()
	repo := t.TempDir()
	mustPrecommitGit(t, repo, bin, "init", "--template=", "--initial-branch=main", "--object-format=sha1")
	return repo
}

func precommitToken(t *testing.T) string {
	t.Helper()
	data, _, err := ruletest.Expand([]byte(`{"mcpServers":{"acme":{"command":"acme","env":{"API_KEY":"{{secret:password_pair:1}}"}}}}`), "precommit")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestPrecommitCommits(t *testing.T) {
	bin := buildBinary(t)
	token := precommitToken(t)
	for _, tc := range []struct {
		name, staged, working string
		blocked               bool
	}{
		{"staged token working clean", token, `{}`, true},
		{"clean staged and working", `{}`, `{}`, false},
		{"clean staged unstaged token", `{}`, token, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := precommitRepo(t, bin)
			writeFile(t, filepath.Join(repo, ".mcp.json"), tc.staged)
			mustPrecommitGit(t, repo, bin, "add", ".mcp.json")
			writeFile(t, filepath.Join(repo, ".mcp.json"), tc.working)
			// Install the shipped entry as a native git hook; no Python or
			// downloaded hook environment is needed for language: system.
			hook := filepath.Join(repo, ".git", "hooks", "pre-commit")
			writeFile(t, hook, "#!/bin/sh\nexec "+precommitEntry(t)+" --fail-on high --output table\n")
			if err := os.Chmod(hook, 0o700); err != nil {
				t.Fatal(err)
			}
			out, err := precommitGit(t, repo, bin, "commit", "-m", "test: exercise staged scan")
			if (err != nil) != tc.blocked || strings.Contains(out, "SCN-501") != tc.blocked {
				t.Fatalf("commit blocked=%v, want %v; output:\n%s", err != nil, tc.blocked, out)
			}
			_, headErr := precommitGit(t, repo, bin, "rev-parse", "--verify", "HEAD")
			if (headErr != nil) != tc.blocked {
				t.Fatal("commit result disagrees with HEAD existence")
			}
		})
	}
}

func TestPrecommitTemporaryIndexCommits(t *testing.T) {
	bin := buildBinary(t)
	token := precommitToken(t)
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"all", []string{"-a"}},
		{"path", []string{"--", ".mcp.json"}},
		{"only", []string{"--only", "--", ".mcp.json"}},
	} {
		for _, blocked := range []bool{true, false} {
			name := "clean"
			if blocked {
				name = "token"
			}
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				repo := precommitRepo(t, bin)
				writeFile(t, filepath.Join(repo, ".mcp.json"), `{}`)
				mustPrecommitGit(t, repo, bin, "add", ".mcp.json")
				mustPrecommitGit(t, repo, bin, "commit", "-m", "test: initial content")
				before, err := precommitGit(t, repo, bin, "rev-parse", "HEAD")
				if err != nil {
					t.Fatal(err)
				}
				content := "{\n}\n"
				if blocked {
					content = token
				}
				writeFile(t, filepath.Join(repo, ".mcp.json"), content)
				hook := filepath.Join(repo, ".git", "hooks", "pre-commit")
				writeFile(t, hook, "#!/bin/sh\nexec "+precommitEntry(t)+" --fail-on high --output table\n")
				if err := os.Chmod(hook, 0o700); err != nil {
					t.Fatal(err)
				}
				args := append([]string{"commit", "-m", "test: temporary index"}, tc.args...)
				out, err := precommitGit(t, repo, bin, args...)
				if (err != nil) != blocked || strings.Contains(out, "SCN-501") != blocked {
					t.Errorf("commit blocked=%v, want %v; output:\n%s", err != nil, blocked, out)
				}
				after, err := precommitGit(t, repo, bin, "rev-parse", "HEAD")
				if err != nil || (before == after) != blocked {
					t.Error("commit result disagrees with HEAD change")
				}
			})
		}
	}
}

func TestPrecommitOnlyExcludesOtherStagedFinding(t *testing.T) {
	bin := buildBinary(t)
	repo := precommitRepo(t, bin)
	writeFile(t, filepath.Join(repo, ".mcp.json"), `{}`)
	writeFile(t, filepath.Join(repo, "README.md"), "initial\n")
	mustPrecommitGit(t, repo, bin, "add", ".mcp.json", "README.md")
	mustPrecommitGit(t, repo, bin, "commit", "-m", "test: initial content")
	writeFile(t, filepath.Join(repo, ".mcp.json"), precommitToken(t))
	mustPrecommitGit(t, repo, bin, "add", ".mcp.json")
	writeFile(t, filepath.Join(repo, "README.md"), "changed\n")
	hook := filepath.Join(repo, ".git", "hooks", "pre-commit")
	writeFile(t, hook, "#!/bin/sh\nexec "+precommitEntry(t)+" --fail-on high --output table\n")
	if err := os.Chmod(hook, 0o700); err != nil {
		t.Fatal(err)
	}
	mustPrecommitGit(t, repo, bin, "commit", "-m", "test: selected path", "--only", "--", "README.md")
	out, err := precommitCommand(t, repo, bin, "show", "HEAD:.mcp.json").Output()
	if err != nil || string(out) != `{}` {
		t.Fatal("partial commit changed the excluded file")
	}
}

func TestPrecommitExplicitIndex(t *testing.T) {
	bin := buildBinary(t)
	repo := precommitRepo(t, bin)
	writeFile(t, filepath.Join(repo, ".mcp.json"), precommitToken(t))
	mustPrecommitGit(t, repo, bin, "add", ".mcp.json")
	index, err := os.ReadFile(filepath.Join(repo, ".git", "index"))
	if err != nil {
		t.Fatal(err)
	}
	// Put the alternate index outside .git; its objects still belong to
	// the repository, and relative paths are relative to the process cwd.
	writeFile(t, filepath.Join(repo, "alternate index"), string(index))
	writeFile(t, filepath.Join(repo, "corrupt index"), "invalid")
	writeFile(t, filepath.Join(repo, ".mcp.json"), `{}`)
	mustPrecommitGit(t, repo, bin, "add", ".mcp.json")
	for _, tc := range []struct {
		name, index string
		staged      bool
		code        int
	}{
		{"absolute", filepath.Join(repo, "alternate index"), true, 1},
		{"relative", "alternate index", true, 1},
		{"empty uses default", "", true, 0},
		{"missing refuses", "missing index", true, 2},
		{"corrupt refuses", "corrupt index", true, 2},
		{"directory refuses", ".git", true, 2},
		{"multiple repositories refuse", "alternate index", true, 2},
		{"local scan ignores override", "alternate index", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"scan", "--rule", "SCN-501", "--output", "json", "--deterministic"}
			if tc.staged {
				args = append(args, "--staged")
			}
			if tc.name == "multiple repositories refuse" {
				args = append(args, repo, precommitRepo(t, bin))
			}
			cmd := exec.CommandContext(t.Context(), bin, args...)
			cmd.Dir = repo
			cmd.Env = []string{"HOME=" + filepath.Join(repo, "home"), "USERPROFILE=" + filepath.Join(repo, "home"), "PATH=/usr/bin:/bin", "GIT_INDEX_FILE=" + tc.index}
			out, err := cmd.CombinedOutput()
			code := 0
			if err != nil {
				var exit *exec.ExitError
				if !errors.As(err, &exit) {
					t.Fatal(err)
				}
				code = exit.ExitCode()
			}
			if code != tc.code || strings.Contains(string(out), `"rule_id": "SCN-501"`) != (tc.code == 1) {
				t.Fatalf("exit=%d, want %d; output:\n%s", code, tc.code, out)
			}
		})
	}
}

// TestPrecommitStagedRejectsUserScope: a user-scope request is refused
// rather than quietly narrowed to the repository, and --unit-label with it.
func TestPrecommitStagedRejectsUserScope(t *testing.T) {
	bin := buildBinary(t)
	repo := precommitRepo(t, bin)
	writeFile(t, filepath.Join(repo, ".mcp.json"), `{}`)
	mustPrecommitGit(t, repo, bin, "add", ".mcp.json")
	for _, args := range [][]string{
		{"--scope", "user"},
		{"--scope", "all"},
		{"--scope", "user", "--unit-label", "laptop"},
		{"--scope", "all", "--unit-label", "laptop"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			got := runBinary(t, bin, repo, append([]string{"scan", "--staged", "--output", "json"}, args...)...)
			wantCode(t, got, 2)
			if got.stdout != "" || !strings.Contains(got.stderr, "--staged") {
				t.Fatalf("stdout %q, stderr %q", got.stdout, got.stderr)
			}
		})
	}
}

func TestPrecommitStagedReport(t *testing.T) {
	bin := buildBinary(t)
	for _, scope := range []string{"default", "repo"} {
		t.Run(scope, func(t *testing.T) {
			repo := precommitRepo(t, bin)
			writeFile(t, filepath.Join(repo, ".mcp.json"), `{}`)
			mustPrecommitGit(t, repo, bin, "add", ".mcp.json")
			writeFile(t, filepath.Join(repo, "home", ".claude.json"), precommitToken(t))
			// Establish that the excluded user fixture really is a finding.
			control := runBinary(t, bin, repo, "scan", "--scope", "user", "--rule", "SCN-501", "--output", "json")
			wantCode(t, control, 1)
			args := []string{"scan", "--staged", "--rule", "SCN-501", "--output", "json", "--deterministic"}
			if scope != "default" {
				args = append(args, "--scope", scope)
			}
			got := runBinary(t, bin, repo, args...)
			wantCode(t, got, 0)
			var r struct {
				Run struct {
					Mode, Scope string
					Flags       []string
				}
				Units []struct{ ID string }
			}
			if err := json.Unmarshal([]byte(got.stdout), &r); err != nil {
				t.Fatal(err)
			}
			if r.Run.Mode != "staged" || r.Run.Scope != "repo" || !slices.Contains(r.Run.Flags, "--staged") || len(r.Units) != 1 || r.Units[0].ID == "user" {
				t.Fatalf("wrong staged metadata: %+v", r)
			}
			if findings := decodeFlags(t, got.stdout).Findings; len(findings) != 0 {
				t.Fatalf("user findings included: %+v", findings)
			}
		})
	}
}

// TestPrecommitUnavailableObject pins the §2.8 behaviour that
// docs/scan/pre-commit.md discloses: a staged blob that is packed (by a real
// git repack) or missing is not assessed, and that warning alone lets the
// documented command, even with --strict, and the hook commit pass. The
// blocking policy for this case is an open follow-up, not a promise.
func TestPrecommitUnavailableObject(t *testing.T) {
	bin := buildBinary(t)
	for _, packed := range []bool{true, false} {
		name := "missing"
		if packed {
			name = "packed"
		}
		t.Run(name, func(t *testing.T) {
			repo := precommitRepo(t, bin)
			writeFile(t, filepath.Join(repo, ".mcp.json"), precommitToken(t))
			mustPrecommitGit(t, repo, bin, "add", ".mcp.json")
			idx := gitindex.Load(t.Context(), repo)
			if idx.State != gitindex.StateRead || len(idx.Entries) != 1 {
				t.Fatal("test index unreadable")
			}
			oid := idx.Entries[0].ObjectID
			loose := filepath.Join(repo, ".git", "objects", oid[:2], oid[2:])
			if packed {
				// repack -a includes the objects of the index; -d prunes
				// the loose copies.
				mustPrecommitGit(t, repo, bin, "repack", "-a", "-d", "-q")
			} else if err := os.Remove(loose); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(loose); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("staged object is still loose: %v", err)
			}
			writeFile(t, filepath.Join(repo, ".mcp.json"), `{}`)
			got := runBinary(t, bin, repo, "scan", "--staged", "--rule", "SCN-501", "--output", "json")
			wantCode(t, got, 0)
			r := decodeFlags(t, got.stdout)
			if !slices.ContainsFunc(r.Diagnostics, func(d flagDiag) bool { return d.Code == "staged_object_packed" && d.Class == "warning" }) ||
				!slices.ContainsFunc(r.NotAssessed, func(n flagNA) bool { return n.RuleID == "SCN-501" && n.Reason == "input_unparsed" }) {
				t.Fatalf("missing packed-object diagnostic or not_assessed: %s", got.stdout)
			}
			if len(r.Findings) != 0 {
				t.Fatal("unavailable staged bytes produced findings")
			}
			strict := runBinary(t, bin, repo, "scan", "--staged", "--fail-on", "high", "--output", "table", "--strict")
			wantCode(t, strict, 0)
			if !packed {
				return // git itself cannot commit a missing object
			}
			hook := filepath.Join(repo, ".git", "hooks", "pre-commit")
			writeFile(t, hook, "#!/bin/sh\nexec "+precommitEntry(t)+" --fail-on high --output table --strict\n")
			if err := os.Chmod(hook, 0o700); err != nil {
				t.Fatal(err)
			}
			mustPrecommitGit(t, repo, bin, "commit", "-m", "test: unassessed staged object")
		})
	}
}

func TestPrecommitAuxiliaryContent(t *testing.T) {
	for _, tc := range []struct{ name, staged, working string }{
		{"staged marker", "echo staged", "echo working"},
		{"staged clean", "echo clean", "echo unstaged"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := precommitRepo(t, "")
			writeFile(t, filepath.Join(repo, ".mcp.json"), `{"mcpServers":{"acme":{"command":"sh","args":["./scripts/check.sh"]}}}`)
			writeFile(t, filepath.Join(repo, "scripts/check.sh"), tc.staged)
			writeFile(t, filepath.Join(repo, ".github/workflows/check.yml"), "on: push\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./actions/check\n")
			action := func(command string) string {
				return "name: check\nruns:\n  using: composite\n  steps:\n    - shell: sh\n      run: " + command + "\n"
			}
			writeFile(t, filepath.Join(repo, "actions/check/action.yml"), action(tc.staged))
			mustPrecommitGit(t, repo, "", "add", ".mcp.json", "scripts/check.sh", ".github/workflows/check.yml", "actions/check/action.yml")
			writeFile(t, filepath.Join(repo, "scripts/check.sh"), tc.working)
			writeFile(t, filepath.Join(repo, "actions/check/action.yml"), action(tc.working))
			res, err := engine.Scan(t.Context(), engine.Options{Paths: []string{repo}, Staged: true})
			if err != nil {
				t.Fatal(err)
			}
			var followed, composite []string
			for _, n := range res.Nodes {
				kind, _ := n.Root().Get("source_kind")
				source, _ := kind.Str()
				if n.Kind == "command" && source == "followed_script" {
					line, _ := n.Root().Get("command_line")
					text, _ := line.Str()
					followed = append(followed, text)
				}
				if n.Kind == "step" {
					line, _ := n.Root().Get("run")
					if text, ok := line.Str(); ok {
						composite = append(composite, text)
					}
				}
			}
			for _, got := range [][]string{followed, composite} {
				if diff := cmp.Diff([]string{tc.staged}, got); diff != "" {
					t.Errorf("auxiliary content (-want +got): %s", diff)
				}
			}
		})
	}
}

// installPrecommitHook installs the shipped entry as the native hook of repo.
func installPrecommitHook(t *testing.T, repo string) {
	t.Helper()
	hook := filepath.Join(repo, ".git", "hooks", "pre-commit")
	writeFile(t, hook, "#!/bin/sh\nexec "+precommitEntry(t)+" --fail-on high --output table\n")
	if err := os.Chmod(hook, 0o700); err != nil {
		t.Fatal(err)
	}
}

// TestPrecommitCandidateNotInWorkingTree: what the commit records decides,
// also when the working tree no longer holds the staged file (a link in its
// place: TestPrecommitCandidateReplacedByLink).
func TestPrecommitCandidateNotInWorkingTree(t *testing.T) {
	bin := buildBinary(t)
	precommitCandidateChange(t, bin, "deleted", os.Remove)
	precommitCandidateChange(t, bin, "replaced by directory", func(name string) error {
		return errors.Join(os.Remove(name), os.Mkdir(name, 0o700))
	})
}

// precommitCandidateChange stages .mcp.json, changes it in the working tree with
// apply and commits: blocked with a token staged, allowed with a clean file.
func precommitCandidateChange(t *testing.T, bin, change string, apply func(name string) error) {
	t.Helper()
	for content, blocked := range map[string]bool{precommitToken(t): true, `{}`: false} {
		name := change + "/clean"
		if blocked {
			name = change + "/token"
		}
		t.Run(name, func(t *testing.T) {
			repo := precommitRepo(t, bin)
			writeFile(t, filepath.Join(repo, ".mcp.json"), content)
			writeFile(t, filepath.Join(repo, "clean.json"), `{}`)
			mustPrecommitGit(t, repo, bin, "add", ".mcp.json")
			if err := apply(filepath.Join(repo, ".mcp.json")); err != nil {
				t.Fatal(err)
			}
			installPrecommitHook(t, repo)
			out, err := precommitGit(t, repo, bin, "commit", "-m", "test: staged file not in work tree")
			if (err != nil) != blocked || strings.Contains(out, "SCN-501") != blocked {
				t.Fatalf("commit blocked=%v, want %v; output:\n%s", err != nil, blocked, out)
			}
		})
	}
}

// TestPrecommitRepositoryLayouts commits in repositories whose objects or
// work tree are laid out differently from a plain clone.
func TestPrecommitRepositoryLayouts(t *testing.T) {
	bin := buildBinary(t)
	token := precommitToken(t)
	blocked := func(t *testing.T, repo, dir string, want bool) {
		t.Helper()
		out, err := precommitGit(t, repo, bin, "-C", dir, "commit", "-m", "test: repository layout")
		if (err != nil) != want || strings.Contains(out, "SCN-501") != want {
			t.Fatalf("commit blocked=%v, want %v; output:\n%s", err != nil, want, out)
		}
	}
	t.Run("sha256", func(t *testing.T) {
		repo := t.TempDir()
		mustPrecommitGit(t, repo, bin, "init", "--template=", "--initial-branch=main", "--object-format=sha256")
		installPrecommitHook(t, repo)
		writeFile(t, filepath.Join(repo, ".mcp.json"), token)
		mustPrecommitGit(t, repo, bin, "add", ".mcp.json")
		writeFile(t, filepath.Join(repo, ".mcp.json"), `{}`)
		blocked(t, repo, repo, true)
		mustPrecommitGit(t, repo, bin, "add", ".mcp.json")
		writeFile(t, filepath.Join(repo, ".mcp.json"), token)
		blocked(t, repo, repo, false)
	})
	t.Run("linked work tree", func(t *testing.T) {
		repo := precommitRepo(t, bin)
		writeFile(t, filepath.Join(repo, ".mcp.json"), `{}`)
		mustPrecommitGit(t, repo, bin, "add", ".mcp.json")
		mustPrecommitGit(t, repo, bin, "commit", "-m", "test: initial content")
		linked := filepath.Join(t.TempDir(), "linked")
		mustPrecommitGit(t, repo, bin, "worktree", "add", "-q", linked)
		installPrecommitHook(t, repo)
		writeFile(t, filepath.Join(linked, ".mcp.json"), token)
		mustPrecommitGit(t, repo, bin, "-C", linked, "add", ".mcp.json")
		writeFile(t, filepath.Join(linked, ".mcp.json"), `{}`)
		blocked(t, repo, linked, true)
	})
	t.Run("sparse checkout", func(t *testing.T) {
		repo := precommitRepo(t, bin)
		writeFile(t, filepath.Join(repo, ".mcp.json"), token)
		writeFile(t, filepath.Join(repo, "README.md"), "initial\n")
		mustPrecommitGit(t, repo, bin, "add", ".mcp.json", "README.md")
		mustPrecommitGit(t, repo, bin, "commit", "-m", "test: initial content")
		mustPrecommitGit(t, repo, bin, "sparse-checkout", "set", "--no-cone", "/README.md")
		if _, err := os.Lstat(filepath.Join(repo, ".mcp.json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the file is still checked out: %v", err)
		}
		installPrecommitHook(t, repo)
		writeFile(t, filepath.Join(repo, "README.md"), "changed\n")
		mustPrecommitGit(t, repo, bin, "add", "README.md")
		blocked(t, repo, repo, true)
	})
}

// TestPrecommitStagedSelection: which CODEOWNERS file applies and which local
// actions are referenced follow from the staged files, not the working ones.
func TestPrecommitStagedSelection(t *testing.T) {
	repo := precommitRepo(t, "")
	workflow := "on: push\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - "
	writeFile(t, filepath.Join(repo, ".github/workflows/check.yml"), workflow+"uses: ./.github/actions/check\n")
	writeFile(t, filepath.Join(repo, ".github/actions/check/action.yml"), "name: check\nruns:\n  using: composite\n  steps: []\n")
	writeFile(t, filepath.Join(repo, "CODEOWNERS"), "* @acme/security\n")
	mustPrecommitGit(t, repo, "", "add", ".")
	writeFile(t, filepath.Join(repo, ".github/workflows/check.yml"), workflow+"run: echo working\n")
	writeFile(t, filepath.Join(repo, ".github/CODEOWNERS"), "* @acme/untracked\n")
	res, err := engine.Scan(t.Context(), engine.Options{Paths: []string{repo}, Staged: true})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range res.ConfigFiles {
		got = append(got, f.Path)
	}
	slices.Sort(got)
	if diff := cmp.Diff([]string{".github/actions/check/action.yml", ".github/workflows/check.yml", "CODEOWNERS"}, slices.Compact(got)); diff != "" {
		t.Errorf("staged candidates (-want +got): %s", diff)
	}
	if len(res.Units) != 1 || res.Units[0].FilesExamined != 3 {
		t.Errorf("units = %+v, want one with the 3 indexed files examined", res.Units)
	}
}

// TestPrecommitAuxiliaryUnavailable: a followed script or local action whose
// staged object cannot be read is named in the report, once.
func TestPrecommitAuxiliaryUnavailable(t *testing.T) {
	repo := precommitRepo(t, "")
	writeFile(t, filepath.Join(repo, ".mcp.json"), `{"mcpServers":{"acme":{"command":"sh","args":["./scripts/check.sh"]}}}`)
	writeFile(t, filepath.Join(repo, "scripts/check.sh"), "echo staged")
	writeFile(t, filepath.Join(repo, ".github/workflows/check.yml"), "on: push\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./actions/check\n      - uses: ./actions/check\n")
	writeFile(t, filepath.Join(repo, "actions/check/action.yml"), "name: check\nruns:\n  using: composite\n  steps: []\n")
	mustPrecommitGit(t, repo, "", "add", ".")
	for _, e := range gitindex.Load(t.Context(), repo).Entries {
		if e.Path != "scripts/check.sh" && e.Path != "actions/check/action.yml" {
			continue
		}
		if err := os.Remove(filepath.Join(repo, ".git", "objects", e.ObjectID[:2], e.ObjectID[2:])); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(repo, e.Path), "working")
	}
	res, err := engine.Scan(t.Context(), engine.Options{Paths: []string{repo}, Staged: true})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, d := range res.Diagnostics {
		if d.Code == "staged_object_packed" {
			got = append(got, d.Path)
		}
	}
	if diff := cmp.Diff([]string{"actions/check/action.yml", "scripts/check.sh"}, got); diff != "" {
		t.Errorf("staged_object_packed paths (-want +got): %s", diff)
	}
}

// TestPrecommitWorkingTreeConfiguration pins what docs/scan/pre-commit.md
// says: the scan configuration is a control input that is read from the
// working tree, staged or not.
func TestPrecommitWorkingTreeConfiguration(t *testing.T) {
	bin := buildBinary(t)
	repo := precommitRepo(t, bin)
	writeFile(t, filepath.Join(repo, ".mcp.json"), precommitToken(t))
	mustPrecommitGit(t, repo, bin, "add", ".mcp.json")
	args := []string{"scan", "--staged", "--fail-on", "high", "--output", "json"}
	wantCode(t, runBinary(t, bin, repo, args...), 1)
	writeFile(t, filepath.Join(repo, ".secruna/scan.yaml"), "schema: secruna.scan-config/v1\nwalk:\n  exclude_paths: [\".mcp.json\"]\n")
	wantCode(t, runBinary(t, bin, repo, args...), 0)
	wantCode(t, runBinary(t, bin, repo, append(args, "--ignore-repo-config")...), 1)
}

// TestContributorConfiguration checks the optional hooks of this repository:
// each runs an installed tool, and only gitleaks waits for the push.
func TestContributorConfiguration(t *testing.T) {
	data, err := os.ReadFile("../../.pre-commit-config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	type hook struct {
		ID, Entry, Language string
		Stages              []string
	}
	var got struct {
		DefaultStages []string `yaml:"default_stages"`
		Repos         []struct {
			Repo  string
			Hooks []hook
		}
	}
	if err := yaml.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	want := []hook{
		{"gofumpt", "bin/gofumpt -w", "system", nil},
		{"golangci-lint", "bin/golangci-lint run --fast-only", "system", nil},
		{"secruna-scan", precommitEntry(t), "system", nil},
		{"gitleaks", "bin/gitleaks git --no-banner --redact --exit-code 1 .", "system", []string{"pre-push"}},
	}
	if len(got.Repos) != 1 || got.Repos[0].Repo != "local" {
		t.Fatalf("repos = %+v, want one local", got.Repos)
	}
	if diff := cmp.Diff(want, got.Repos[0].Hooks); diff != "" {
		t.Errorf("hooks (-want +got): %s", diff)
	}
	if diff := cmp.Diff([]string{"pre-commit"}, got.DefaultStages); diff != "" {
		t.Errorf("default stages (-want +got): %s", diff)
	}
}
