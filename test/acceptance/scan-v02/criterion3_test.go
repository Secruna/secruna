// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package scanv02

// PRD §10.3 criterion 3: the starter policy of --emit-policy for each repository of the
// multi-repository scan passes "secruna guard validate" of the built binary, and the actions of
// the hook payload corpus evaluated against it in observe mode give zero Blocked decisions.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

const (
	hookCorpusDir = "../../../testdata/fixtures/hook-payloads"
	minReplayed   = 150          // the least number of corpus payloads that must reach a policy
	scanDate      = "2026-12-19" // the scan date of the emitted policies: a constant, never the clock
	corpusHome    = "/home/alice"
)

// emitPolicies writes the starter policy of each repository unit of the scan with
// report.WriteEmitPolicy and returns the files, in unit order. The inventory is the scan's
// mcp_servers; the publish tooling is that of the repository's shell scripts.
func emitPolicies(t *testing.T, fx fixture, res scanResult) []string {
	t.Helper()
	var inv struct {
		MCPServers []report.MCPServerRecord `json:"mcp_servers"`
	}
	if err := json.Unmarshal(res.Inventory, &inv); err != nil {
		t.Fatalf("inventory: %v", err)
	}
	dir := t.TempDir()
	var files []string
	for _, u := range res.Units {
		if u.Kind != "repository" {
			continue
		}
		in := report.EmitPolicyInput{Unit: u.ID, Version: res.Tool.Version, ScanDate: scanDate}
		for _, s := range inv.MCPServers {
			if s.Unit == u.ID {
				in.Servers = append(in.Servers, s)
			}
		}
		repo := filepath.Join(fx.root, path.Base(u.ID))
		scripts, _ := filepath.Glob(filepath.Join(repo, "scripts", "*.sh"))
		for _, s := range scripts {
			data, err := os.ReadFile(s)
			if err != nil {
				t.Fatal(err)
			}
			in.Publish = append(in.Publish, report.ScriptPublishTooling(u.ID, "scripts/"+filepath.Base(s), data)...)
		}
		if len(in.Servers) == 0 {
			t.Fatalf("unit %s: the scan lists no MCP server: the policy would have no registry to check", u.ID)
		}
		file := filepath.Join(dir, path.Base(u.ID)+".policy.yaml")
		if err := report.WriteEmitPolicy(t.Context(), report.EmitTarget{Path: file, UnitRoots: []string{repo}}, in); err != nil {
			t.Fatalf("unit %s: %v", u.ID, err)
		}
		files = append(files, file)
	}
	return files
}

// emitPoliciesBinary runs secruna scan --emit-policy over the fixture: the path once the flag is wired.
func emitPoliciesBinary(t *testing.T, bin string, fx fixture) []string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "starter.policy.yaml")
	if r := run(t, fx.root, fx.home, nil, bin, "scan", fx.root, "--scope", "repo", "--fail-on", "none", "--quiet", "--emit-policy", file); r.exit != 0 {
		t.Fatalf("secruna scan --emit-policy: %s", r)
	}
	return []string{file}
}

// replayed is one corpus payload, as the client sends it and normalised to an action.
type replayed struct {
	name string // <client>/<event>/<file>
	data []byte
	a    action.Action
}

// hookCorpus normalises every payload of the hook corpus in a session of mode, as the hook does
// on a Linux device. Payloads that pkg/action refuses never reach a policy (the hook fails closed
// before it); the rest must reach minReplayed.
func hookCorpus(t *testing.T, mode string) []replayed {
	t.Helper()
	var out []replayed
	err := fs.WalkDir(os.DirFS(hookCorpusDir), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || path.Ext(name) != ".json" {
			return err
		}
		parts := strings.Split(name, "/")
		raw, err := os.ReadFile(filepath.Join(hookCorpusDir, filepath.FromSlash(name)))
		if err != nil {
			return err
		}
		data, _, err := ruletest.Expand(raw, "scan-v02/hook")
		if err != nil {
			return err
		}
		a, nerr := action.Normalise(parts[0], parts[1], data, action.Env{
			OS: "linux", Home: corpusHome, Vars: map[string]string{"HOME": corpusHome},
			Mode: mode, ModeSource: "env_explicit", Time: &schema.ActionTime{Local: "2026-12-19T10:00:00", Weekday: "sat"},
		})
		if nerr == nil {
			out = append(out, replayed{name: name, data: data, a: a})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) < minReplayed {
		t.Fatalf("%d payloads replayed, want at least %d", len(out), minReplayed)
	}
	return out
}

// compile merges the documents (highest first) and compiles them for a device whose workspace is
// the corpus repository.
func compile(t *testing.T, docs ...*policy.Document) *policy.Policy {
	t.Helper()
	var src []policy.Source
	for _, d := range docs {
		src = append(src, policy.Source{Doc: d})
	}
	e := policy.Merge(src, policy.MergeOptions{RepoTrusted: true})
	ctx := action.PathContext{OS: "linux", Home: corpusHome}
	roots := []string{corpusHome + "/src/acme-app"}
	scopes, err := action.NewScopes(ctx, roots, []string{"~/.secruna/**", "**/.secruna/**"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.NewPolicy(e, policy.Sets{Builtin: scopes, Paths: ctx, WorkspaceRoots: roots})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return p
}

// blockedCount evaluates the corpus against the policy document and returns the Blocked
// decisions, each as "<payload>: <rule>", and the number of evaluations. Blocked is: the emitted
// layer alone decides blocked in an interactive session, now or in enforce mode (would); or,
// on top of the built-in layer of the binary, an action is enforced as blocked in an
// interactive or an unattended session.
func blockedCount(t *testing.T, doc *policy.Document) (blocked []string, evaluations int) {
	t.Helper()
	builtin, err := selfprotect.Builtin(selfprotect.Host{OS: "linux", Home: corpusHome, GuardHome: corpusHome + "/.secruna"})
	if err != nil {
		t.Fatalf("built-in layer: %v", err)
	}
	alone, layered := compile(t, doc), compile(t, builtin, doc)
	for _, mode := range []string{"interactive", "unattended"} {
		for _, r := range hookCorpus(t, mode) {
			if mode == "interactive" {
				rec := policy.Evaluate(policy.Subject{Action: &r.a}, alone)
				evaluations++
				if rec.Decision == string(policy.DecisionBlocked) || (rec.Would != nil && rec.Would.Decision == string(policy.DecisionBlocked)) {
					blocked = append(blocked, fmt.Sprintf("%s: %s (emitted layer)", r.name, rec.RuleID))
				}
			}
			rec := policy.Evaluate(policy.Subject{Action: &r.a}, layered)
			evaluations++
			if rec.Decision == string(policy.DecisionBlocked) && rec.Enforced {
				blocked = append(blocked, fmt.Sprintf("%s %s: %s (enforced)", mode, r.name, rec.RuleID))
			}
		}
	}
	return blocked, evaluations
}

// criterion3 validates each policy file with the built binary and counts the Blocked decisions
// of the corpus against it.
func criterion3(t *testing.T, bin string, files []string) (problems, lines []string) {
	t.Helper()
	total := 0
	for _, file := range files {
		name := filepath.Base(file)
		r := run(t, filepath.Dir(file), t.TempDir(), nil, bin, "guard", "validate", file)
		lines = append(lines, fmt.Sprintf("%s: secruna guard validate exit %d", name, r.exit))
		if r.exit != 0 {
			problems = append(problems, fmt.Sprintf("%s: guard validate: %s", name, r))
		}
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := policy.Parse(data, policy.Options{File: name, Layer: policy.LayerUser})
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: does not parse: %v", name, err))
			continue
		}
		if doc.Mode != policy.ModeObserve {
			problems = append(problems, fmt.Sprintf("%s: mode %q, want observe", name, doc.Mode))
		}
		blocked, n := blockedCount(t, doc)
		total += len(blocked)
		lines = append(lines, fmt.Sprintf("%s: %d evaluations of the hook corpus, %d Blocked", name, n, len(blocked)))
		for _, b := range blocked {
			problems = append(problems, name+": Blocked: "+b)
		}
	}
	if len(files) == 0 {
		problems = append(problems, "no policy was emitted")
	}
	lines = append(lines, fmt.Sprintf("Blocked decisions: %d", total))
	return problems, lines
}

// withBlocked returns the policy file with the defaults shell.outbound, shell.unknown and
// net_fetch turned into blocked, as a generator that kept the product defaults would write: the
// negative control of the Blocked count.
func withBlocked(t *testing.T, file string) string {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	broken := data
	for _, key := range []string{"outbound", "unknown", "net_fetch"} {
		next := bytes.Replace(broken, []byte(key+": ask"), []byte(key+": blocked"), 1)
		if bytes.Equal(next, broken) {
			t.Fatalf("the emitted policy has no default %s: ask to break", key)
		}
		broken = next
	}
	out := filepath.Join(t.TempDir(), "blocked."+filepath.Base(file))
	writeFile(t, out, broken)
	return out
}
