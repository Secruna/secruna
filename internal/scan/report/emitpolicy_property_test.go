// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"cmp"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/pkg/policy"
)

// minEmitChecks is the default and the least number of random inputs of each property.
// Each check runs the whole validation with its embedded tests, so the number is kept small
// enough for the -race run of the package.
const minEmitChecks = 50

// emitChecks raises that number for a longer local run, for example with the arguments
// -run Property -emitpolicy.checks 1000. Check i draws from a generator seeded with i, so a
// failure names the check that reproduces it.
var emitChecks = flag.Int("emitpolicy.checks", minEmitChecks, "random inputs of each property of the starter policy") //nolint:gochecknoglobals // test flag

// yamlStrings matches double-quoted scalars and comments, so that what is left after
// removing them are the keys and keywords the generator writes itself.
var yamlStrings = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|#[^\n]*`)

func pick[T any](r *rand.Rand, xs ...T) T { return xs[r.IntN(len(xs))] }

// launchAlphabet is the alphabet of a launch_id (pkg/mcpid).
const launchAlphabet = "0123456789abcdefghjkmnpqrstvwxyz"

func randomLaunch(r *rand.Rand) string {
	if r.IntN(8) == 0 {
		return pick(r, "", "sl1:short", "sl2:0000000000000000000000000a")
	}
	b := []byte("sl1:")
	for range 26 {
		b = append(b, launchAlphabet[r.IntN(len(launchAlphabet))])
	}
	return string(b)
}

// randomName draws a server, tool or program name, ordinary or hostile: YAML
// keywords, dots, spaces, line breaks, quotes, globs, non-ASCII, overlong, a
// secret-shaped value, the word blocked and random bytes.
func randomName(r *rand.Rand) string {
	if r.IntN(8) == 0 {
		return randomBytes(r, 12)
	}
	return pick(r, "github", "tracker", "files", "a.b", "true", "null", "1e3", "blocked", "x y", "line\nbreak",
		`quo"te`, "get_*", "a?b", "名前", "-lead", "", strings.Repeat("n", 70), "ghp_"+strings.Repeat("Ab1", 12),
		"ok_tool", "terraform", "npm", "Mixed.Case-1", "#comment", "{flow}", "x: y")
}

func randomBool(r *rand.Rand) *bool {
	switch r.IntN(3) {
	case 0:
		return nil
	case 1:
		return ptr(true)
	}
	return ptr(false)
}

// randomBytes draws at most n bytes, half of them with a meaning in YAML or a shell.
func randomBytes(r *rand.Rand, n int) string {
	const special = "\n\r\t \"'\\#:{}[]()<>|&;$`*?!%@,-=~\x00\x85"
	b := make([]byte, r.IntN(n+1))
	for i := range b {
		if b[i] = byte(r.Uint32() & 0xff); r.IntN(2) == 0 {
			b[i] = special[r.IntN(len(special))]
		}
	}
	return string(b)
}

// randomInventory draws an inventory for EmitPolicy.
func randomInventory(r *rand.Rand) report.EmitPolicyInput {
	in := report.EmitPolicyInput{
		Unit:    pick(r, "", "user", "github.com/acme/app", "UPPER/Case", "..", strings.Repeat("u", 80), "a\nb"),
		Version: pick(r, "0.2.0", "v1.0.0-rc.1+build.5"), ScanDate: "2026-12-07",
	}
	launches := []string{}
	for range r.IntN(12) {
		rec := report.MCPServerRecord{
			Name: randomName(r), Client: pick(r, "claude-code", "cursor", "codex", "vscode", "x\ny"),
			Scope: pick(r, "local", "project", "user", "managed", ""), Unit: in.Unit, LaunchID: randomLaunch(r), Pinned: randomBool(r),
		}
		launches = append(launches, rec.LaunchID)
		in.Servers = append(in.Servers, rec)
	}
	for range r.IntN(10) {
		t := report.IntrospectedTool{Server: randomName(r), LaunchID: randomLaunch(r), Name: randomName(r), ReadOnlyHint: randomBool(r), DestructiveHint: randomBool(r)}
		if len(in.Servers) > 0 && r.IntN(2) == 0 {
			s := in.Servers[r.IntN(len(in.Servers))]
			t.Server, t.LaunchID = s.Name, launches[r.IntN(len(launches))]
		}
		in.Tools = append(in.Tools, t)
	}
	for range r.IntN(6) {
		in.Publish = append(in.Publish, report.PublishTool{
			Unit: in.Unit, Program: pick(r, "terraform", "npm", "git", "kubectl", "gh", "blocked", "rm -rf", "a\nb", "", "x*", "Ünï"),
			Subcommand: pick(r, "apply", "publish", "push", "", "release create", "state rm", "*", `a"b`, "blocked"),
			Sources:    []string{pick(r, "scripts/deploy.sh", "Makefile", "a b/c\nd", "")},
		})
	}
	return in
}

// TestEmitPolicyProperty is criterion 2: for random inventories the emitted policy
// never holds a blocked decision and always validates (with the built-in layer).
func TestEmitPolicyProperty(t *testing.T) {
	t.Parallel()
	if *emitChecks < minEmitChecks {
		t.Fatalf("-emitpolicy.checks %d, want at least %d", *emitChecks, minEmitChecks)
	}
	raw, err := os.ReadFile(builtinFixture)
	if err != nil {
		t.Fatal(err)
	}
	builtin, err := policy.Parse(raw, policy.Options{Layer: policy.LayerBuiltin})
	if err != nil {
		t.Fatal(err)
	}
	servers, rules := 0, 0
	for i := range *emitChecks {
		r := rand.New(rand.NewPCG(uint64(i), 0x5eed)) //nolint:gosec // G404: deterministic test input, not a secret
		in := randomInventory(r)
		out, err := report.EmitPolicy(in)
		if err != nil {
			t.Fatalf("check %d: %v", i, err)
		}
		if problems := emitProblems(out, builtin); len(problems) > 0 {
			t.Fatalf("check %d: %s\n%s", i, strings.Join(problems, "; "), out)
		}
		doc, _ := policy.Parse(out, policy.Options{Layer: policy.LayerUser})
		if doc.MCP != nil {
			servers += len(doc.MCP.Servers)
		}
		rules += len(doc.Rules)
	}
	if servers == 0 || rules == 0 {
		t.Fatalf("%d servers and %d rules over all checks: the generator reaches nothing", servers, rules)
	}
}

// randomScript draws a script of whole commands, of constructs whose opening and closing
// words need not match, and of random bytes.
func randomScript(r *rand.Rand) string {
	var b strings.Builder
	for range r.IntN(40) {
		b.WriteString(pick(r, "npm publish", "terraform \\\n apply", "kubectl apply -f - <<EOF", "EOF", "cat <<'E'", "E",
			"if x; then", "fi", "for i in a; do", "done", "f() {", "}", "case $x in", "a)", ";;", "esac", "x=$(", ")", "'", `"`,
			"git push origin main", "echo ok", "bash -c 'gh release create v1'", "# npm publish \\", "sudo -E", "&&", "|",
			"ghp_"+strings.Repeat("Ab1", 12), randomBytes(r, 20)))
		b.WriteString(pick(r, "\n", "\n", "\n", " ", "\r\n", " \\\n"))
	}
	return b.String()
}

// scriptProblems is the property of the records of one script: they are sorted and distinct,
// hold the unit and the source, and are the same on a second read.
func scriptProblems(script string) (recs []report.PublishTool, problems []string) {
	const unit, source = "user", "scripts/x.sh"
	recs = report.ScriptPublishTooling(unit, source, []byte(script))
	if again := report.ScriptPublishTooling(unit, source, []byte(script)); !reflect.DeepEqual(recs, again) {
		problems = append(problems, fmt.Sprintf("second read %+v", again))
	}
	for i, p := range recs {
		if p.Unit != unit || p.Program == "" || !slices.Equal(p.Sources, []string{source}) {
			problems = append(problems, fmt.Sprintf("record %+v", p))
		}
		if i > 0 && cmp.Or(strings.Compare(recs[i-1].Program, p.Program), strings.Compare(recs[i-1].Subcommand, p.Subcommand)) >= 0 {
			problems = append(problems, fmt.Sprintf("%+v is not after %+v", p, recs[i-1]))
		}
	}
	return recs, problems
}

// TestScriptPublishToolingProperty: scriptProblems finds nothing for random scripts, and the
// policy of all their records has no emitProblems.
func TestScriptPublishToolingProperty(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(builtinFixture)
	if err != nil {
		t.Fatal(err)
	}
	builtin, err := policy.Parse(raw, policy.Options{Layer: policy.LayerBuiltin})
	if err != nil {
		t.Fatal(err)
	}
	var all []report.PublishTool
	for i := range *emitChecks {
		r := rand.New(rand.NewPCG(uint64(i), 0x5c1)) //nolint:gosec // G404: deterministic test input, not a secret
		script := randomScript(r)
		recs, problems := scriptProblems(script)
		if len(problems) > 0 {
			t.Fatalf("check %d: %s\n%q", i, strings.Join(problems, "; "), script)
		}
		all = append(all, recs...)
	}
	if len(all) == 0 {
		t.Fatal("no record over all checks: the generator reaches nothing")
	}
	out, err := report.EmitPolicy(report.EmitPolicyInput{Version: "0.2.0", ScanDate: "2026-12-07", Publish: all})
	if err != nil {
		t.Fatal(err)
	}
	if problems := emitProblems(out, builtin); len(problems) > 0 {
		t.Fatalf("%s\n%s", strings.Join(problems, "; "), out)
	}
}

// emitProblems is the property for one output:it validates, it is in observe mode, and
// no decision anywhere, nor any word outside quoted names and comments, is blocked.
func emitProblems(out []byte, builtin *policy.Document) []string {
	var p []string
	res := policy.Validate([]policy.Input{{Data: out, File: "starter.yaml", Layer: policy.LayerUser}},
		policy.CheckOptions{Builtin: builtin, Merge: policy.MergeOptions{RepoTrusted: true}})
	if !res.Valid {
		for _, d := range res.Diagnostics {
			p = append(p, d.String())
		}
		return append(p, "not valid")
	}
	if strings.Contains(yamlStrings.ReplaceAllString(string(out), `""`), "blocked") {
		p = append(p, "blocked outside a quoted name")
	}
	doc, err := policy.Parse(out, policy.Options{Layer: policy.LayerUser})
	if err != nil {
		return append(p, err.Error())
	}
	if doc.Mode != policy.ModeObserve {
		p = append(p, "mode "+string(doc.Mode))
	}
	var thens []policy.Then
	if doc.MCP != nil {
		thens = append(thens, policy.Then{Decision: doc.MCP.Unlisted})
		for _, s := range doc.MCP.Servers {
			if s.Default != nil {
				thens = append(thens, *s.Default)
			}
			for _, v := range s.Tools {
				thens = append(thens, v)
			}
		}
	}
	for _, rl := range doc.Rules {
		thens = append(thens, rl.Then)
	}
	if d := doc.Defaults; d != nil && d.Shell != nil {
		thens = append(thens, policy.Then{Decision: d.Shell.Outbound}, policy.Then{Decision: d.Shell.Publish})
	}
	for _, th := range thens {
		if th.Decision == policy.DecisionBlocked {
			p = append(p, fmt.Sprintf("decision %+v", th))
		}
	}
	return p
}

// TestEmitPolicyPropertyNegativeControl: the property rejects a policy with a blocked
// rule, one with a blocked default, one in enforce mode and one that does not validate.
func TestEmitPolicyPropertyNegativeControl(t *testing.T) {
	raw, err := os.ReadFile(builtinFixture)
	if err != nil {
		t.Fatal(err)
	}
	builtin, err := policy.Parse(raw, policy.Options{Layer: policy.LayerBuiltin})
	if err != nil {
		t.Fatal(err)
	}
	base := "version: 1\nname: starter-x\nmode: observe\n"
	for name, doc := range map[string]string{
		"rule":    base + "rules:\n  - {id: r, when: {kind: shell}, then: blocked, reason: \"x\"}\n",
		"default": base + "defaults:\n  shell: {outbound: blocked}\n",
		"enforce": "version: 1\nname: starter-x\nmode: enforce\n",
		"invalid": base + "unknown_key: 1\n",
	} {
		if len(emitProblems([]byte(doc), builtin)) == 0 {
			t.Errorf("%s: a broken policy passed the property", name)
		}
	}
	if p := emitProblems([]byte(base+"mcp:\n  servers:\n    \"blocked\": {default: ask}\n"), builtin); len(p) > 0 {
		t.Errorf("a server named blocked is not a blocked decision: %v", p)
	}
}
