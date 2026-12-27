// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
	"github.com/secruna/secruna/policies"
)

const explainTestdata = "testdata/explain"

// explainFixture is a device for guard explain: a Guard home, a home directory and a repository
// whose remote is github.com/acme/payments-api, all under one temporary directory.
type explainFixture struct {
	dev  explainDevice
	repo string
}

// explainRoot is a new temporary directory whose path the display redaction leaves as it is.
// The trace shows cwd and repo.root in display form (guard-runtime §8, R7), and a path with a
// run of 32 or more characters without a dot, such as that of t.TempDir, is redacted as a
// high-entropy value, which secruna.action/v1 then refuses. The short "e." name keeps every run
// short below the temporary directory; /tmp is the second choice.
func explainRoot(t *testing.T) string {
	t.Helper()
	for _, parent := range []string{os.TempDir(), "/tmp"} {
		root, err := os.MkdirTemp(parent, "e.")
		if err != nil {
			continue
		}
		// On macOS /tmp is a link to /private/tmp, and the repository root is reported resolved: the
		// fixture's paths are the resolved ones, as the cwd of a shell in that directory would be.
		if resolved, err := filepath.EvalSymlinks(root); err == nil {
			root = resolved
		}
		t.Cleanup(func() { _ = os.RemoveAll(root) })
		if probe := filepath.Join(root, "home", "payments-api"); secrets.Default().Redact(probe, secrets.FormDisplay) == probe {
			return root
		}
	}
	t.Fatal("no temporary directory whose path the display redaction keeps; set TMPDIR to a short path such as /tmp")
	return ""
}

// newExplainFixture writes userPolicy (if not empty) as $SECRUNA_HOME/policy.yaml.
func newExplainFixture(t *testing.T, userPolicy []byte) explainFixture {
	t.Helper()
	root := explainRoot(t)
	home, userHome, repo := filepath.Join(root, "secruna"), filepath.Join(root, "home"), filepath.Join(root, "home", "payments-api")
	for _, dir := range []string{home, filepath.Join(repo, ".git")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		filepath.Join(repo, ".git", "HEAD"):   "ref: refs/heads/main\n",
		filepath.Join(repo, ".git", "config"): "[remote \"origin\"]\n\turl = git@github.com:acme/payments-api.git\n",
	}
	if len(userPolicy) > 0 {
		files[filepath.Join(home, "policy.yaml")] = string(userPolicy)
	}
	for path, text := range files {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return explainFixture{repo: repo, dev: explainDevice{
		Home: home, UserHome: userHome, Cwd: repo, SystemPath: filepath.Join(root, "etc", "policy.yaml"), OS: "linux", Version: "0.0.0-test",
		Now: func() time.Time { return time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC) },
	}}
}

// a55 is the device of policy-language A.5.5: the organisation and team documents of a
// Control bundle, the user document in the Guard home, membership of the team payments.
func a55(t *testing.T) explainFixture {
	t.Helper()
	f := newExplainFixture(t, readTestdata(t, "a55-user.yaml"))
	f.dev.Control = []policy.Input{
		{Data: readTestdata(t, "a55-org.yaml"), File: "org", Layer: policy.LayerOrg},
		{Data: readTestdata(t, "a55-team-payments.yaml"), File: "team-payments", Layer: policy.LayerTeam, Team: "payments"},
	}
	f.dev.Identity = &schema.Identity{Teams: []string{"payments"}}
	return f
}

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(explainTestdata, name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func baselineTemplate(t *testing.T) []byte {
	t.Helper()
	data, err := fs.ReadFile(policies.Files, "baseline.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// explain runs guard explain on the device with args and returns the exit code and both streams.
func explain(t *testing.T, f explainFixture, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := ExitOK
	cmd := guardExplainCommand(context.Background(), &stdout, &stderr, &code, func() (explainDevice, error) { return f.dev, nil })
	cmd.SetArgs(append([]string{"--repo", f.repo}, args...))
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	if err := cmd.ExecuteContext(context.Background()); err != nil {
		return ExitUsage, stdout.String(), stderr.String()
	}
	return code, stdout.String(), stderr.String()
}

// tree maps every file under dir to the SHA-256 of its content and every directory to "dir".
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	fsys := os.DirFS(dir)
	err := fs.WalkDir(fsys, ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			out[rel] = "dir"
			return nil
		}
		data, err := fs.ReadFile(fsys, rel)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		out[rel] = hex.EncodeToString(sum[:])
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestExplainWritesNothing is acceptance criterion 1 (PRD §11.4 criterion 8, guard-runtime
// §22 row "explain writes nothing"): under the baseline template the trace shows the action, the
// deciding default or matching rule and the decision, and no file or directory under
// SECRUNA_HOME changes. The baseline uses its publish default for terraform apply;
// brew install exercises an explicit rule in the same template.
func TestExplainWritesNothing(t *testing.T) {
	f := newExplainFixture(t, baselineTemplate(t))
	before := tree(t, f.dev.Home)
	for _, args := range [][]string{
		{"--shell", "terraform apply"},
		{"--shell", "terraform apply", "--format", "json"},
		{"--shell", "brew install jq"},
		{"--read", "~/.aws/credentials"},
		{"--write", "src/main.go", "--mode", "unattended"},
		{"--mcp", "acme.create_issue", "--args", `{"title":"x"}`},
		{"--fetch", "https://example.com/"},
	} {
		code, stdout, stderr := explain(t, f, args...)
		if code != ExitOK {
			t.Fatalf("%v: exit %d, stderr %q", args, code, stderr)
		}
		if args[len(args)-1] == "json" {
			var doc struct{ Decision schema.Decision }
			if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
				t.Fatal(err)
			}
			d := doc.Decision
			if d.RuleID != "default/shell.publish" || d.Decision != "ask" || d.Enforced || len(d.MatchedRules) != 0 {
				t.Errorf("baseline terraform decision: got %+v; want observe ask by default/shell.publish with no matched rules", d)
			}
			continue
		}
		for _, want := range []string{"action     ", "matched    ", "decision   ", "decided by ", "(no log entry written)\n"} {
			if !strings.Contains(stdout, want) {
				t.Errorf("%v: trace has no %q line:\n%s", args, want, stdout)
			}
		}
		if strings.Contains(stdout, "decided by (none)") {
			t.Errorf("%v: trace names no deciding rule (NFR-0.11):\n%s", args, stdout)
		}
		for input, rule := range map[string]string{
			"brew install jq":    "user/installs-ask",
			"~/.aws/credentials": "builtin/secrets-read",
		} {
			if args[1] == input && !strings.Contains(stdout, "matched    "+rule+" ") {
				t.Errorf("%v: trace omits the matching rule %s:\n%s", args, rule, stdout)
			}
		}
	}
	code, stdout, _ := explain(t, f, "--shell", "terraform apply")
	assertTerraformTrace(t, code, stdout)
	if diff := cmp.Diff(before, tree(t, f.dev.Home)); diff != "" {
		t.Errorf("SECRUNA_HOME changed (-before +after):\n%s", diff)
	}
}

// repoTerraformRule is a repository document whose rule matches terraform apply.
const repoTerraformRule = "version: 1\nname: payments-api\nrules:\n  - id: terraform-blocked\n    when: { kind: shell, program: terraform }\n    then: blocked\n    reason: \"Infrastructure changes go through the pipeline.\"\n"

// TestExplainRepoLayerWritesNothing: with a repository policy under the baseline template the
// trust store is consulted. A trusted document takes part and its rule is shown as the matching
// and deciding rule of terraform apply; an untrusted one (a changed file) takes no part. In
// neither case does any file under SECRUNA_HOME change, the trust store included.
func TestExplainRepoLayerWritesNothing(t *testing.T) {
	for _, tc := range []struct {
		name, onDisk, want string
	}{
		{"trusted", repoTerraformRule, "decided by repo/terraform-blocked\n"},
		{"changed since trusted", repoTerraformRule + "# edited\n", "decided by Publishing or pushing · default/shell.publish\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newExplainFixture(t, baselineTemplate(t))
			path := state.PolicyPath(f.repo)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(tc.onDisk), 0o600); err != nil {
				t.Fatal(err)
			}
			store := state.TrustStore{Home: f.dev.Home, Now: f.dev.Now, Log: func(context.Context, string, string, string) error { return nil }}
			if _, err := store.Trust(context.Background(), f.repo, "", []byte(repoTerraformRule), state.TrustLint{}); err != nil {
				t.Fatal(err)
			}
			before := tree(t, f.dev.Home)
			code, stdout, stderr := explain(t, f, "--shell", "terraform apply")
			if code != ExitOK || !strings.Contains(stdout, tc.want) {
				t.Errorf("exit %d, stderr %q; trace lacks %q:\n%s", code, stderr, tc.want, stdout)
			}
			if tc.name == "trusted" && !strings.Contains(stdout, "matched    repo/terraform-blocked ") {
				t.Errorf("trace does not show the matching repository rule:\n%s", stdout)
			}
			if diff := cmp.Diff(before, tree(t, f.dev.Home)); diff != "" {
				t.Errorf("SECRUNA_HOME changed (-before +after):\n%s", diff)
			}
		})
	}
}

// assertTerraformTrace checks the baseline trace of terraform apply: the normalised action, no
// matching rule (the baseline has none for it), the publish default as the deciding element.
// A rule that does match terraform is shown by TestExplainRepoLayerWritesNothing.
func assertTerraformTrace(t *testing.T, code int, stdout string) {
	t.Helper()
	if code != ExitOK || !strings.HasPrefix(stdout, "action     shell · class ") || !strings.Contains(stdout, "program terraform · subcommand apply") {
		t.Errorf("trace does not show the normalised action:\n%s", stdout)
	}
	for _, want := range []string{
		"action     shell · class publish · program terraform · subcommand apply",
		"matched    (none)\n",
		"decision   ASK → self · observe mode: not enforced\n",
		"decided by Publishing or pushing · default/shell.publish\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("baseline terraform trace lacks %q:\n%s", want, stdout)
		}
	}
}

// TestExplainA55Golden is acceptance criterion 2 (US-3.10 row 1): with the layers of
// policy-language A.5.5 the trace is that of A.5.5 byte for byte.
func TestExplainA55Golden(t *testing.T) {
	code, stdout, stderr := explain(t, a55(t), "--shell", "git push origin main")
	if code != ExitOK {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if diff := cmp.Diff(string(readTestdata(t, "a55-git-push.txt")), stdout); diff != "" {
		t.Errorf("trace differs from %s/a55-git-push.txt (-want +got):\n%s", explainTestdata, diff)
	}
}

// TestExplainShellPathSources covers schema labels for operands, redirections, cd and options.
func TestExplainShellPathSources(t *testing.T) {
	f := newExplainFixture(t, baselineTemplate(t))
	before := tree(t, f.dev.Home)
	for _, tc := range []struct {
		command, source string
	}{
		{"git push origin feature/login", "argument"},
		{"cat a/b", "argument"},
		{"echo x > out/y", "redirection"},
		{"ls /tmp", "argument"},
		{"cd /tmp", "cd"},
		{"curl --output out/y https://example.com", "option"},
	} {
		for _, client := range []string{"claude-code", "cursor", "codex"} {
			for _, output := range []string{"text", "json"} {
				t.Run(tc.command+"/"+client+"/"+output, func(t *testing.T) {
					code, stdout, stderr := explain(t, f, "--shell", tc.command, "--client", client, "--format", output)
					if code != ExitOK || stderr != "" {
						t.Fatalf("exit %d, stderr %q", code, stderr)
					}
					if output == "text" {
						for _, want := range []string{"action     shell", "decision   ", "decided by ", "per client " + client + ":"} {
							if !strings.Contains(stdout, want) {
								t.Errorf("trace missing %q:\n%s", want, stdout)
							}
						}
						return
					}
					var doc struct{ Action, Decision json.RawMessage }
					if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
						t.Fatal(err)
					}
					for name, data := range map[string]json.RawMessage{"action-v1": doc.Action, "decision-v1": doc.Decision} {
						if err := schema.Validate(name, data); err != nil {
							t.Errorf("%s: %v", name, err)
						}
					}
					var a schema.Action
					if err := json.Unmarshal(doc.Action, &a); err != nil {
						t.Fatal(err)
					}
					if len(a.Paths) != 1 || a.Paths[0].Source != tc.source {
						t.Errorf("action paths: got %+v, want one %s path", a.Paths, tc.source)
					}
					if a.Shell == nil || len(a.Shell.Segments) != 1 {
						t.Fatalf("want one shell segment, got %+v", a.Shell)
					}
					if diff := cmp.Diff(a.Paths, a.Shell.Segments[0].Paths); diff != "" {
						t.Errorf("action and segment paths differ (-action +segment):\n%s", diff)
					}
				})
			}
		}
	}
	if diff := cmp.Diff(before, tree(t, f.dev.Home)); diff != "" {
		t.Errorf("SECRUNA_HOME changed (-before +after):\n%s", diff)
	}
}

// TestExplainJSONSchema is acceptance criterion 3: --format json is {action, decision,
// per_client}, valid against secruna.action/v1 and secruna.decision/v1, for every action flag.
func TestExplainJSONSchema(t *testing.T) {
	for name, args := range map[string][]string{
		"a55":   {"--shell", "git push origin main"},
		"read":  {"--read", "README.md"},
		"write": {"--write", "/etc/hosts"},
		"mcp":   {"--mcp", "acme.create_issue", "--args", `{"title":"x"}`},
		"fetch": {"--fetch", "https://example.com/"},
	} {
		t.Run(name, func(t *testing.T) {
			code, stdout, stderr := explain(t, a55(t), append(args, "--format", "json")...)
			if code != ExitOK {
				t.Fatalf("exit %d, stderr %q", code, stderr)
			}
			var doc struct {
				Action, Decision json.RawMessage
				PerClient        []policy.ClientNote `json:"per_client"`
			}
			if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
				t.Fatalf("not JSON: %v\n%s", err, stdout)
			}
			if err := schema.Validate("action-v1", doc.Action); err != nil {
				t.Errorf("action: %v", err)
			}
			if err := schema.Validate("decision-v1", doc.Decision); err != nil {
				t.Errorf("decision: %v", err)
			}
			if len(doc.PerClient) != 3 {
				t.Errorf("per_client has %d entries, want 3", len(doc.PerClient))
			}
			var d schema.Decision
			if json.Unmarshal(doc.Decision, &d) != nil || d.RuleID == "" {
				t.Errorf("decision names no rule (NFR-0.11): %s", doc.Decision)
			}
		})
	}
}

// perClient returns the per client line of a trace.
func perClient(stdout string) string {
	for _, line := range strings.Split(stdout, "\n") {
		if strings.HasPrefix(line, "per client ") {
			return line
		}
	}
	return ""
}

// TestExplainPerClient: without --client every client has its note; with --client only that
// client's; a client without a tool for the action says so and is not evaluated.
func TestExplainPerClient(t *testing.T) {
	f := a55(t)
	_, stdout, _ := explain(t, f, "--client", "cursor", "--shell", "git push origin main")
	if got, want := perClient(stdout), "per client cursor: hook (waits for Control)"; got != want {
		t.Errorf("--client cursor: %q, want %q", got, want)
	}
	if !strings.Contains(stdout, "session    interactive · client cursor · ") {
		t.Errorf("--client cursor: session line does not name the client:\n%s", stdout)
	}
	code, stdout, _ := explain(t, f, "--read", "README.md")
	line := perClient(stdout)
	if code != ExitOK || !strings.Contains(line, "claude-code: ") || !strings.Contains(line, "cursor: ") || !strings.Contains(line, "codex: no tool for this action (not evaluated)") {
		t.Errorf("--read: per client line %q", line)
	}
	code, stdout, stderr := explain(t, f, "--client", "codex", "--fetch", "https://example.com/")
	if code != ExitUsage || stdout != "" || stderr == "" {
		t.Errorf("--client codex --fetch: exit %d, stdout %q, stderr %q; want exit 2, nothing on stdout", code, stdout, stderr)
	}
}

// TestExplainFlags: exactly one action flag; --args only with --mcp; every enumerated flag
// refuses an unknown value; no positional arguments. A refusal prints nothing on stdout.
func TestExplainFlags(t *testing.T) {
	f := a55(t)
	policyFile := filepath.Join(t.TempDir(), "new.yaml")
	if err := os.WriteFile(policyFile, readTestdata(t, "a55-user.yaml"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		code int
	}{
		{nil, ExitUsage},
		{[]string{"--shell", ""}, ExitUsage},
		{[]string{"--shell", "ls", "--read", "a"}, ExitUsage},
		{[]string{"--read", "a", "--args", "{}"}, ExitUsage},
		{[]string{"--mcp", "acme.create_issue", "--args", "[1]"}, ExitUsage},
		{[]string{"--mcp", "acme.create_issue", "--args", "{"}, ExitUsage},
		{[]string{"--mcp", "acme"}, ExitUsage},
		{[]string{"--mcp", ".tool"}, ExitUsage},
		{[]string{"--shell", "ls", "--mode", "batch"}, ExitUsage},
		{[]string{"--shell", "ls", "--client", "vim"}, ExitUsage},
		{[]string{"--shell", "ls", "--format", "xml"}, ExitUsage},
		{[]string{"--shell", "ls", "--at", "tomorrow"}, ExitUsage},
		{[]string{"--shell", "ls", "extra"}, ExitUsage},
		{[]string{"--shell", "ls", "--policy", filepath.Join(t.TempDir(), "absent.yaml")}, ExitUsage},
		{[]string{"--shell", "ls"}, ExitOK},
		{[]string{"--shell", "ls", "--mode", "unattended", "--client", "codex"}, ExitOK},
		{[]string{"--shell", "ls", "--at", "2026-11-28T18:30:00Z"}, ExitOK},
		{[]string{"--read", "README.md", "--client", "claude-code"}, ExitOK},
		{[]string{"--write", "src/main.go", "--client", "codex"}, ExitOK},
		{[]string{"--mcp", "acme.create_issue"}, ExitOK},
		{[]string{"--fetch", "https://example.com/", "--client", "cursor"}, ExitOK},
		{[]string{"--shell", "git push origin main", "--policy", policyFile}, ExitOK},
	} {
		code, stdout, _ := explain(t, f, tc.args...)
		if code != tc.code {
			t.Errorf("%q: exit %d, want %d\n%s", tc.args, code, tc.code, stdout)
		}
		if code != ExitOK && stdout != "" {
			t.Errorf("%q: a refusal printed on stdout: %q", tc.args, stdout)
		}
	}
	// --policy FILE stands in for the user documents only: the organisation and team layers of
	// the device still apply, so the candidate cannot show auto where the hook would ask.
	_, stdout, _ := explain(t, f, "--shell", "git push origin main", "--policy", policyFile)
	if !strings.Contains(stdout, "decided by team:payments/push-to-main-needs-lead\n") || !strings.Contains(stdout, "user/my-pushes-are-fine ") {
		t.Errorf("--policy FILE dropped the higher layers or is not the user layer:\n%s", stdout)
	}
	_, stdout, _ = explain(t, newExplainFixture(t, nil), "--shell", "git push origin main", "--policy", policyFile)
	if !strings.Contains(stdout, "decided by user/my-pushes-are-fine\n") {
		t.Errorf("--policy FILE is not the evaluated policy on a device without other layers:\n%s", stdout)
	}
}

// TestExplainAtIsDeviceLocal: --at is an instant; the action's local time and weekday are those
// of the device's clock zone, as the hook stamps them, not of the offset written in the flag.
func TestExplainAtIsDeviceLocal(t *testing.T) {
	f := newExplainFixture(t, baselineTemplate(t))
	zone := time.FixedZone("device", -10*3600)
	f.dev.Now = func() time.Time { return time.Date(2026, 11, 23, 10, 0, 0, 0, zone) }
	code, stdout, stderr := explain(t, f, "--shell", "ls", "--client", "claude-code", "--at", "2026-11-28T08:30:00Z", "--format", "json")
	var doc struct {
		Action struct{ Time schema.ActionTime }
	}
	if code != ExitOK || json.Unmarshal([]byte(stdout), &doc) != nil {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if got, want := doc.Action.Time, (schema.ActionTime{Local: "2026-11-27T22:30:00", Weekday: "fri"}); got != want {
		t.Errorf("action time %+v, want %+v (device zone UTC-10)", got, want)
	}
}

// TestExplainPublishDefaultGolden: under the baseline template terraform apply is decided by
// default/shell.publish, and the trace prints that rule's catalogue name before its
// identifier (FR-4.22); every other line is as before.
func TestExplainPublishDefaultGolden(t *testing.T) {
	code, stdout, stderr := explain(t, newExplainFixture(t, baselineTemplate(t)), "--client", "claude-code", "--shell", "terraform apply")
	if code != ExitOK {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if diff := cmp.Diff(string(readTestdata(t, "baseline-terraform-apply.txt")), stdout); diff != "" {
		t.Errorf("trace differs from %s/baseline-terraform-apply.txt (-want +got):\n%s", explainTestdata, diff)
	}
}

// TestExplainGoldenIsThePolicyGolden: the A.5.5 golden of this package is the one pkg/policy
// renders and checks byte for byte, so the two cannot diverge.
func TestExplainGoldenIsThePolicyGolden(t *testing.T) {
	want, err := os.ReadFile(filepath.Join("..", "..", "pkg", "policy", "testdata", "explain", "a55-git-push.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(want), string(readTestdata(t, "a55-git-push.txt"))); diff != "" {
		t.Errorf("golden differs from pkg/policy's (-pkg/policy +cli):\n%s", diff)
	}
}

// TestExplainNoteWithoutReport: when the compile report cannot be built, the per-client note
// says so instead of naming an enforcement that no report backs.
func TestExplainNoteWithoutReport(t *testing.T) {
	d := schema.Decision{Decision: "ask", Route: "self", RuleID: "default/shell.publish"}
	if got, want := explainNote(nil, explained{client: "cursor", d: d}, d), "compile report unavailable"; got != want {
		t.Errorf("note %q, want %q", got, want)
	}
}

// TestExplainClassifyIsTheHooks: the hook, guard explain and guard replay classify a shell
// action with policy.ClassifyAction and none of them calls the classifier itself, so the three
// cannot drift.
func TestExplainClassifyIsTheHooks(t *testing.T) {
	for _, path := range []string{filepath.Join("..", "guard", "hook", "pipeline.go"), "guard_explain.go", "guard_replay.go"} {
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		uses := map[string]int{}
		ast.Inspect(file, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if x, ok := sel.X.(*ast.Ident); ok {
					uses[x.Name+"."+sel.Sel.Name]++
				}
			}
			return true
		})
		if uses["policy.ClassifyAction"] == 0 || uses["classify.Classify"] != 0 || uses["classify.Unwrap"] != 0 {
			t.Errorf("%s uses policy.ClassifyAction %d times, classify.Classify %d times and classify.Unwrap %d times; want the first only",
				path, uses["policy.ClassifyAction"], uses["classify.Classify"], uses["classify.Unwrap"])
		}
	}
}

// TestExplainFailsClosed: without a policy, or with one that does not parse, no decision is
// shown (the hook answers policy_missing or policy_invalid there).
func TestExplainFailsClosed(t *testing.T) {
	for name, text := range map[string][]byte{"no policy": nil, "invalid policy": []byte("version: 1\nrules: [")} {
		t.Run(name, func(t *testing.T) {
			code, stdout, stderr := explain(t, newExplainFixture(t, text), "--shell", "ls")
			if code != ExitUsage || stdout != "" || stderr == "" {
				t.Errorf("exit %d, stdout %q, stderr %q; want exit 2 and a message on stderr only", code, stdout, stderr)
			}
		})
	}
}

// TestExplainBuiltinIsTheHooks: explain takes the built-in layer and the protected set from
// internal/guard/selfprotect, as the hook does. It reads the rows of the hook's
// testdata/selfprotect-rows.json, which the hook's TestSelfProtectionWired asserts against the
// real hook: a row without "explain" is blocked here by the same built-in rule, so explain and
// the hook agree on it. The row marked "explain": "refused" is decided through the operand
// pass (selfprotect.MarkOperands), whose operand role "program" is not in the action schema's
// enum: explain refuses it today (exit 3, no decision shown), so equality is not asserted
// there, but an explain without the operand pass decides it and fails the test. Once the
// refusal is fixed the test fails too, and the row is then turned into an equality row. The
// --write and --read rows check explain's Guard home and protected set on its file paths.
func TestExplainBuiltinIsTheHooks(t *testing.T) {
	f := newExplainFixture(t, baselineTemplate(t))
	raw, err := os.ReadFile(filepath.Join("..", "guard", "hook", "testdata", "selfprotect-rows.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct{ Command, Rule, Explain string }
	if err := json.Unmarshal(raw, &rows); err != nil || len(rows) == 0 {
		t.Fatalf("the hook's selfprotect-rows.json: %v, %d rows", err, len(rows))
	}
	type row struct {
		args    []string
		rule    string
		refused bool
	}
	cases := []row{
		{[]string{"--write", filepath.Join(f.dev.Home, "policy.yaml")}, "builtin/guard-files-write", false},
		{[]string{"--write", filepath.Join(f.repo, ".secruna", "policy.yaml")}, "builtin/guard-files-write", false},
		{[]string{"--read", filepath.Join(f.dev.Home, "state", "grants", "acme.json")}, "builtin/guard-files-read-state", false},
	}
	equal := 0
	for _, r := range rows {
		cases = append(cases, row{[]string{"--shell", strings.ReplaceAll(r.Command, "@HOME@", f.dev.Home)}, r.Rule, r.Explain == "refused"})
		if r.Explain == "" {
			equal++
		}
	}
	if equal == 0 {
		t.Fatal("no row of selfprotect-rows.json is compared with explain")
	}
	for _, tc := range cases {
		code, stdout, stderr := explain(t, f, append(tc.args, "--client", "claude-code", "--format", "json")...)
		if tc.refused {
			if code != ExitInternal || stdout != "" || !strings.Contains(stderr, "is not a valid secruna.action/v1") {
				t.Errorf("%v: exit %d, stdout %q, stderr %q; want the known refusal (or remove \"explain\": \"refused\" from the row)", tc.args, code, stdout, stderr)
			}
			continue
		}
		var doc struct{ Decision schema.Decision }
		if code != ExitOK || json.Unmarshal([]byte(stdout), &doc) != nil {
			t.Fatalf("%v: exit %d, stderr %q", tc.args, code, stderr)
		}
		if doc.Decision.Decision != "blocked" || doc.Decision.RuleID != tc.rule {
			t.Errorf("%v: %s by %s, want blocked by %s", tc.args, doc.Decision.Decision, doc.Decision.RuleID, tc.rule)
		}
	}
}

// TestNewGuardExplain: the command as the binary builds it refuses an unknown flag value with
// exit 2 and prints nothing on stdout.
func TestNewGuardExplain(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := ExitOK
	cmd := newGuardExplain(context.Background(), &stdout, &stderr, Build{Version: "0.0.0-test"}, &code)
	cmd.SetArgs([]string{"--shell", "ls", "--mode", "batch"})
	if err := cmd.Execute(); err != nil || code != ExitUsage || stdout.Len() != 0 || !strings.Contains(stderr.String(), "--mode") {
		t.Errorf("err %v, exit %d, stdout %q, stderr %q", err, code, stdout.String(), stderr.String())
	}
}

// explainOrg is the organisation document of a held Control bundle with one ask rule.
const explainOrg = "version: 1\nname: acme\nmode: enforce\nrules:\n" +
	"  - {id: installs-ask, when: {kind: shell, program: [brew, git, echo]}, then: ask, reason: \"Needs a confirmation.\"}\n"

// TestExplainOrdinaryProjectPath: on a device that holds a bundle with an organisation rule,
// a shell action in a repository at an ordinary project path (a run of 32 or more characters
// without a dot, which the unkeyed high-entropy pattern matches) is explained, in text and
// JSON, with the path shown as it is and the organisation rule deciding. A high-entropy value
// in the command is still display-redacted in both forms.
func TestExplainOrdinaryProjectPath(t *testing.T) {
	const token = "u8Xq3Lr9Vb2Nw7Tk5Hj1" + "Pz6Mf4Gd0Sa8Ye3Rc" // synthetic high-entropy value, split so it is not read as a credential
	if secrets.Default().Redact(token, secrets.FormDisplay) == token {
		t.Fatal("precondition: the built-in set does not redact the test token")
	}
	for _, line := range []string{"brew install jq", "git push origin main", "echo x", "echo " + token} {
		t.Run(line, func(t *testing.T) {
			f := newExplainFixture(t, baselineTemplate(t))
			f.dev.Control = []policy.Input{{Data: []byte(explainOrg), File: "org", Layer: policy.LayerOrg}}
			f.repo = filepath.Join(f.dev.UserHome, "Projects", "GitHub", "acme-payments-api")
			if secrets.Default().Redact(f.repo, secrets.FormDisplay) == f.repo {
				t.Fatalf("precondition: the built-in set keeps the path %q", f.repo)
			}
			if err := os.MkdirAll(filepath.Join(f.repo, ".git"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(f.repo, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			code, text, stderr := explain(t, f, "--shell", line)
			if code != ExitOK || !strings.Contains(text, "org/installs-ask") || strings.Contains(text, token) {
				t.Fatalf("text: exit %d, stderr %q\n%s", code, stderr, text)
			}
			code, stdout, stderr := explain(t, f, "--shell", line, "--format", "json")
			if code != ExitOK || strings.Contains(stdout, token) {
				t.Fatalf("json: exit %d, stderr %q\n%s", code, stderr, stdout)
			}
			var doc struct{ Action, Decision json.RawMessage }
			if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
				t.Fatal(err)
			}
			var a struct {
				CWD  string `json:"cwd"`
				Repo struct {
					Root string `json:"root"`
				} `json:"repo"`
			}
			var d schema.Decision
			if schema.Validate("action-v1", doc.Action) != nil || schema.Validate("decision-v1", doc.Decision) != nil ||
				json.Unmarshal(doc.Action, &a) != nil || json.Unmarshal(doc.Decision, &d) != nil {
				t.Fatalf("not valid against the schemas:\n%s", stdout)
			}
			if a.CWD != filepath.ToSlash(f.repo) || a.Repo.Root != filepath.ToSlash(f.repo) || d.RuleID != "org/installs-ask" {
				t.Errorf("cwd %q, root %q, rule %q; want %q and org/installs-ask", a.CWD, a.Repo.Root, d.RuleID, f.repo)
			}
		})
	}
}

// heldExplainFixture is a device enrolled with the shared conformance organisation that holds
// the signed bundle vector bundleID and the membership in the team payments; no organisation
// document is injected, so guard explain reads the held bundle as the hook does.
func heldExplainFixture(t *testing.T, bundleID string) explainFixture {
	t.Helper()
	keys, envelopes := syncVectorEnvelopes(t)
	f := newExplainFixture(t, baselineTemplate(t))
	f.dev.Version = "0.1.0"
	dev := loginDeviceFixture(t)
	dev.Keyset, dev.OrgID, dev.DeviceID = keys, "org_01jcz8p4m2n6q8r0s2t4v6w8x0", "dev_01jd3m9x7k2q4w8e6r5t1y0v9z"
	if err := controlclient.SaveDevice(t.Context(), f.dev.Home, dev); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"bundle.dsse.json": envelopes[bundleID], "membership.dsse.json": envelopes["BV-04"]} {
		if len(data) == 0 {
			t.Fatal("missing vector")
		}
		if err := os.WriteFile(filepath.Join(f.dev.Home, "control", name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// TestExplainHeldBundle: on an enrolled device that holds a verified bundle, guard explain
// evaluates a shell action with the organisation and team layers of the device's stage, in
// text and JSON, the JSON is valid against the action and decision schemas, the organisation
// rule decides git push to main, and no file under the Guard home changes.
func TestExplainHeldBundle(t *testing.T) {
	f := heldExplainFixture(t, "BV-01")
	before := tree(t, f.dev.Home)
	for _, line := range []string{"brew install jq", "git push origin main", "echo x"} {
		// One client keeps the race run short; the held layers are the same for every client.
		code, text, stderr := explain(t, f, "--shell", line, "--client", "claude-code")
		if code != ExitOK || text == "" {
			t.Fatalf("%s: text: exit %d, stderr %q", line, code, stderr)
		}
		code, stdout, stderr := explain(t, f, "--shell", line, "--client", "claude-code", "--format", "json")
		var doc struct{ Action, Decision json.RawMessage }
		if code != ExitOK || json.Unmarshal([]byte(stdout), &doc) != nil {
			t.Fatalf("%s: json: exit %d, stderr %q", line, code, stderr)
		}
		var d schema.Decision
		if schema.Validate("action-v1", doc.Action) != nil || schema.Validate("decision-v1", doc.Decision) != nil || json.Unmarshal(doc.Decision, &d) != nil {
			t.Fatalf("%s: not valid against the schemas:\n%s", line, stdout)
		}
		if line == "git push origin main" && (d.RuleID != "org/push-protected-branch" || !strings.Contains(text, "org/push-protected-branch")) {
			t.Errorf("%s: decided by %q, want org/push-protected-branch\n%s", line, d.RuleID, text)
		}
	}
	if diff := cmp.Diff(before, tree(t, f.dev.Home)); diff != "" {
		t.Errorf("the Guard home changed (-before +after):\n%s", diff)
	}
}

// TestExplainHeldBundleUnverified: a held bundle that does not verify against the pinned keys is
// a refusal, as the hook has no policy then; the local layers alone do not decide.
func TestExplainHeldBundleUnverified(t *testing.T) {
	code, stdout, stderr := explain(t, heldExplainFixture(t, "BV-13"), "--shell", "echo x")
	if code != ExitUsage || stdout != "" || !strings.Contains(stderr, "policy_invalid") {
		t.Errorf("exit %d, stdout %q, stderr %q; want exit 2 and policy_invalid on stderr", code, stdout, stderr)
	}
}

// explainDecision runs guard explain in the JSON form and returns the decision record.
func explainDecision(t *testing.T, f explainFixture, args ...string) schema.Decision {
	t.Helper()
	code, stdout, stderr := explain(t, f, append(args, "--client", "claude-code", "--format", "json")...)
	var doc struct{ Decision schema.Decision }
	if code != ExitOK || json.Unmarshal([]byte(stdout), &doc) != nil {
		t.Fatalf("%q: exit %d, stderr %q", args, code, stderr)
	}
	return doc.Decision
}

// TestExplainCustomSecretPattern: the trace is redacted with the custom patterns of the
// effective policy (secrets.custom), not only with the built-in set, in text and JSON and for
// every kind of action, a path included.
func TestExplainCustomSecretPattern(t *testing.T) {
	const value = "acmetk-ab12cd34"
	if secrets.Default().Redact("echo "+value, secrets.FormDisplay) != "echo "+value {
		t.Fatal("precondition: the built-in set redacts the test value")
	}
	f := newExplainFixture(t, []byte("version: 1\nname: acme-test\nmode: enforce\nsecrets:\n  custom:\n"+
		"    - { name: acme_ticket, regex: \"acmetk-[a-z0-9]{8}\", min_length: 15, entropy_min: 250 }\n"))
	for _, format := range []string{"text", "json"} {
		for _, args := range [][]string{
			{"--shell", "echo " + value},
			{"--mcp", "acme.create_issue", "--args", `{"title":"` + value + `"}`},
			{"--fetch", "https://example.com/?q=" + value},
			{"--read", "/tmp/" + value},
		} {
			code, stdout, stderr := explain(t, f, append(args, "--format", format)...)
			if code != ExitOK || strings.Contains(stdout, value) || !strings.Contains(stdout, "[REDACTED:custom:acme_ticket ") {
				t.Errorf("%s %s: exit %d, stderr %q; want the value redacted as custom:acme_ticket:\n%s", args[0], format, code, stderr, stdout)
			}
		}
	}
}

// TestExplainNoteFollowsActionKind: the per-client note of a rule that covers several kinds, or
// names none, describes how the client enforces it for the kind of the explained action.
func TestExplainNoteFollowsActionKind(t *testing.T) {
	const several, none = "kind: [shell, mcp_call, file_read]", "session: { mode: interactive }, path_not_in: [guard]"
	for _, tc := range []struct {
		when string
		args []string
		want string
	}{
		{several, []string{"--shell", "ls"}, "native prompt on beforeShellExecution only"},
		{several, []string{"--mcp", "acme.create_issue"}, "native prompt on beforeMCPExecution only"},
		{several, []string{"--read", "README.md"}, "beforeReadFile has no ask"},
		{none, []string{"--read", "README.md"}, "beforeReadFile has no ask"},
		{none, []string{"--write", "src/main.go"}, "preToolUse does not enforce ask"},
	} {
		f := newExplainFixture(t, []byte("version: 1\nname: acme-test\nmode: enforce\nrules:\n"+
			"  - { id: confirm, when: { "+tc.when+" }, then: ask, reason: \"Needs a confirmation.\" }\n"))
		code, stdout, stderr := explain(t, f, append(tc.args, "--client", "cursor")...)
		if code != ExitOK || !strings.Contains(stdout, "decided by user/confirm\n") || !strings.Contains(perClient(stdout), tc.want) {
			t.Errorf("%s with %s: exit %d, stderr %q; want a note with %q:\n%s", tc.args[0], tc.when, code, stderr, tc.want, stdout)
		}
	}
}

// TestExplainAtTimeConditions: --at moves the evaluation into and out of a named window and a
// freeze, whose start is inside and whose end is outside.
func TestExplainAtTimeConditions(t *testing.T) {
	f := newExplainFixture(t, []byte(`version: 1
name: acme-test
mode: enforce
time:
  windows:
    working_hours: { weekdays: [mon, tue, wed, thu, fri], hours: "08:00-18:00" }
  freezes:
    - { name: year_end, from: "2026-12-20T00:00", to: "2027-01-04T00:00" }
rules:
  - { id: freeze, when: { kind: shell, program: terraform, time: { in_freeze: year_end } }, then: blocked, reason: "Change freeze." }
  - { id: off-hours, when: { kind: shell, program: terraform, time: { outside: working_hours } }, then: ask, reason: "Outside working hours." }
`))
	for at, want := range map[string]string{
		"2026-11-25T10:00:00Z": "default/shell.publish", // a Wednesday inside the window
		"2026-11-25T20:00:00Z": "user/off-hours",
		"2026-11-28T10:00:00Z": "user/off-hours", // a Saturday
		"2026-12-19T23:59:59Z": "user/off-hours",
		"2026-12-20T00:00:00Z": "user/freeze",
		"2027-01-03T23:59:59Z": "user/freeze",
		"2027-01-04T10:00:00Z": "default/shell.publish",
	} {
		if d := explainDecision(t, f, "--shell", "terraform apply", "--at", at); d.RuleID != want {
			t.Errorf("--at %s: decided by %q, want %q", at, d.RuleID, want)
		}
	}
}

// TestExplainSystemPolicyAndExceptions: the system document and exceptions.yaml take part as they
// do in the hook. The exception relaxes the system rule until it expires, and --policy, which
// stands in for the user documents, leaves it out while the system layer stays.
func TestExplainSystemPolicyAndExceptions(t *testing.T) {
	f := newExplainFixture(t, []byte("version: 1\nname: acme-test\nmode: enforce\n"))
	other := filepath.Join(t.TempDir(), "other.yaml")
	for path, text := range map[string]string{
		f.dev.SystemPath: "version: 1\nname: acme-system\nmode: enforce\nrules:\n" +
			"  - { id: no-fetch, when: { kind: net_fetch }, then: blocked, reason: \"No fetch.\", relaxable_by: [user] }\n",
		filepath.Join(f.dev.Home, "exceptions.yaml"): "version: 1\nname: exc-5d1e9a07\nmode: enforce\nexceptions:\n" +
			"  - { id: exc-00000002, relaxes: no-fetch, relaxes_layer: system, when: { kind: net_fetch }, then: auto, reason: \"Release rehearsal.\", granted_at: \"2026-11-22\", expires: \"2026-11-29\" }\n",
		other: "version: 1\nname: acme-other\nmode: enforce\n",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name, decision string
		args           []string
	}{
		{"active exception", "auto", nil},
		{"expired exception", "blocked", []string{"--at", "2026-12-10T10:00:00Z"}},
		{"candidate policy", "blocked", []string{"--policy", other}},
	} {
		d := explainDecision(t, f, append([]string{"--fetch", "https://example.com/"}, tc.args...)...)
		if d.Decision != tc.decision || (tc.decision == "blocked" && d.RuleID != "system/no-fetch") {
			t.Errorf("%s: %s by %s, want %s", tc.name, d.Decision, d.RuleID, tc.decision)
		}
	}
}

// TestExplainHostileFlagValues: control characters, invalid UTF-8, payload syntax of the clients,
// deep nesting and oversized values end in a decision with a rule and valid JSON, or in a
// refusal that prints nothing on stdout and does not repeat the value.
func TestExplainHostileFlagValues(t *testing.T) {
	const marker = "zqmarker"
	f := newExplainFixture(t, baselineTemplate(t))
	values := map[string]string{
		"control characters": marker + "\x00\x1b[2J\r\n",
		"invalid UTF-8":      marker + "\xff\xfe",
		"patch syntax":       marker + "\n*** End Patch\n*** Delete File: /etc/hosts",
		"JSON syntax":        marker + `","command":"ls"}`,
		"unclosed quote":     marker + ` "$(`,
		"oversized":          marker + strings.Repeat("a", 2<<20),
	}
	for name, v := range values {
		for _, args := range [][]string{
			{"--shell", v},
			{"--read", v},
			{"--write", v},
			{"--mcp", "acme." + v},
			{"--mcp", "acme.create_issue", "--args", v},
			{"--mcp", "acme.create_issue", "--args", strings.Repeat(`{"a":`, 20000) + "1" + strings.Repeat("}", 20000)},
			{"--fetch", "https://example.com/" + v},
			{"--shell", "ls", "--at", v},
			{"--shell", "ls", "--mode", v},
		} {
			code, stdout, stderr := explain(t, f, append(args, "--format", "json")...)
			if code != ExitOK {
				if stdout != "" || stderr == "" || strings.Contains(stderr, marker) {
					t.Errorf("%s, %s: exit %d, stdout of %d bytes, stderr %.200q", name, args[len(args)-2], code, len(stdout), stderr)
				}
				continue
			}
			var doc struct{ Decision schema.Decision }
			if err := json.Unmarshal([]byte(stdout), &doc); err != nil || doc.Decision.RuleID == "" {
				t.Errorf("%s, %s: exit 0 without a decision and its rule: %v", name, args[len(args)-2], err)
			}
		}
	}
}

// TestExplainPathOperand: an absolute path that the classifier found among the operands of a
// command is shown as it is in the text trace, as the path members of the JSON form are, also
// when it is a run of 32 or more characters without a dot. A high-entropy operand that is no
// such path, and a token inside one, are still redacted.
func TestExplainPathOperand(t *testing.T) {
	const token = "u8Xq3Lr9Vb2Nw7Tk5Hj1" + "Pz6Mf4Gd0Sa8Ye3Rc" // synthetic high-entropy value, split so it is not read as a credential
	f := newExplainFixture(t, baselineTemplate(t))
	path := filepath.ToSlash(f.repo) + "/Projects/GitHub/acme-payments-api/README"
	if secrets.Default().Redact(path, secrets.FormDisplay) == path {
		t.Fatalf("precondition: the built-in set keeps the path %q", path)
	}
	code, stdout, stderr := explain(t, f, "--shell", "cat "+path+" "+token)
	if code != ExitOK || !strings.Contains(stdout, "args ["+path+", ") || strings.Contains(stdout, token) {
		t.Errorf("exit %d, stderr %q; want the path shown and the token redacted:\n%s", code, stderr, stdout)
	}
	inPath := "gh" + "p_" + "Ab3dEf6hIj9kLm2nOp5qRs8tUvWxYz1aBc4d" // synthetic, split so it is not read as a credential
	code, stdout, stderr = explain(t, f, "--shell", "cat "+filepath.ToSlash(f.repo)+"/"+inPath)
	if code != ExitOK || strings.Contains(stdout, inPath) || !strings.Contains(stdout, "[REDACTED:") {
		t.Errorf("exit %d, stderr %q; want the token in the path redacted:\n%s", code, stderr, stdout)
	}
}

// TestExplainPowerShell: PowerShell invocations and cmdlets are of class unknown, for every
// client and in both session modes, and the baseline never decides auto for them.
func TestExplainPowerShell(t *testing.T) {
	f := newExplainFixture(t, baselineTemplate(t))
	for _, line := range []string{
		`pwsh -Command "git push origin main"`,
		`powershell -EncodedCommand ZwBpAHQA`,
		`powershell.exe -Command "Get-Content a.txt | Remove-Item"`,
		`pwsh -File build.ps1`,
		`Remove-Item -Recurse out`,
	} {
		for _, client := range []string{"claude-code", "cursor", "codex"} {
			for _, mode := range []string{"interactive", "unattended"} {
				code, stdout, stderr := explain(t, f, "--shell", line, "--client", client, "--mode", mode, "--format", "json")
				var doc struct {
					Action   schema.Action
					Decision schema.Decision
				}
				if code != ExitOK || json.Unmarshal([]byte(stdout), &doc) != nil || doc.Action.Shell == nil {
					t.Fatalf("%s, %s, %s: exit %d, stderr %q", line, client, mode, code, stderr)
				}
				if d := doc.Decision; doc.Action.Shell.Class != "unknown" || d.Decision == "auto" || d.RuleID == "" {
					t.Errorf("%s, %s, %s: class %s, %s by %q; want class unknown and no auto", line, client, mode, doc.Action.Shell.Class, d.Decision, d.RuleID)
				}
			}
		}
	}
}

// TestExplainCursorServerIdentity: Cursor sends the launch command or URL of an MCP server with
// a real call, which explain does not have. Where the policy pins the identity of the server, the
// Cursor note says that the pin was not checked. The other clients send neither, so the hook has
// no identity there and decides as explain does; a server without a pin needs no note.
func TestExplainCursorServerIdentity(t *testing.T) {
	f := newExplainFixture(t, []byte("version: 1\nname: acme-test\nmode: enforce\nmcp:\n  unlisted: blocked\n  servers:\n"+
		"    pinned: { identity: \"sl1:de4cghcb09mbxbdtw94n8dgr1g\", default: auto }\n    named: { default: auto }\n"))
	for _, tc := range []struct {
		client, server string
		note           bool
	}{
		{"cursor", "pinned", true},
		{"cursor", "named", false},
		{"claude-code", "pinned", false},
		{"codex", "pinned", false},
	} {
		code, stdout, stderr := explain(t, f, "--mcp", tc.server+".list_items", "--client", tc.client)
		if code != ExitOK || strings.Contains(perClient(stdout), "server identity not checked") != tc.note {
			t.Errorf("%s, %s: exit %d, stderr %q; want the note: %v\n%s", tc.client, tc.server, code, stderr, tc.note, stdout)
		}
	}
}
