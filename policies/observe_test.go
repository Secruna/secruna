// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policies

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/schema/conformance"
)

// TestObserveShellDecide covers every non-auto vector under every valid compiled
// template. Non-auto means the decision of the same template compiled in enforce
// mode, not the legacy policy stored in the vector and not the observe result, so
// an observe run that rewrites ask or blocked into auto is caught. Observe must
// report the enforce decision and rule (FR-3.8) with enforced=false (A.7: auto has
// enforced=true). SD vectors of the template must also give their stored decision
// in enforce mode. Example 3 row 10 deliberately has no compiled policy; it is
// excluded here and tested as fail closed in TestShellDecideEvaluatorFault.
func TestObserveShellDecide(t *testing.T) {
	f, err := conformance.Load(os.DirFS("../testdata/conformance"), "shell-decide.jsonl", conformance.Placeholders{})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Vectors) != 272 { // 267 and SD-KC-01 to SD-KC-05
		t.Fatalf("got %d vectors, want 272", len(f.Vectors))
	}
	builtinRaw, err := os.ReadFile(builtinFixture)
	if err != nil {
		t.Fatal(err)
	}
	if err := builtinMatchesShipped(builtinRaw, readShippedSource(t)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"baseline", "strict", "unattended"} {
		t.Run(name, func(t *testing.T) {
			raw, err := Files.ReadFile(name + ".yaml")
			if err != nil {
				t.Fatal(err)
			}
			compile := func(mode policy.Mode) (*policy.Policy, *policy.Effective) {
				doc, err := policy.Parse(raw, policy.Options{Layer: policy.LayerUser})
				if err != nil {
					t.Fatal(err)
				}
				if doc.Mode != policy.ModeObserve {
					t.Fatal("template is not observe")
				}
				doc.Mode = mode
				builtin, err := policy.Parse(builtinRaw, policy.Options{Layer: policy.LayerBuiltin})
				if err != nil {
					t.Fatal(err)
				}
				e := policy.Merge([]policy.Source{{Doc: builtin}, {Doc: doc}}, policy.MergeOptions{RepoTrusted: true})
				p, err := policy.NewPolicy(e, unattendedDevice(t))
				if err != nil {
					t.Fatal(err)
				}
				return p, e
			}
			observe, eo := compile(policy.ModeObserve)
			enforce, ee := compile(policy.ModeEnforce)
			count, pinned := 0, 0
			for _, line := range f.Vectors {
				var v struct {
					ID, Cmd, Policy, Decision string
					Mode                      policy.Mode
					Session                   string `json:"session_mode"`
					Native                    *struct {
						Tool  string
						Input json.RawMessage
					} `json:"native_action"`
				}
				if err := line.Decode(&v); err != nil {
					t.Fatal(err)
				}
				t.Run(v.ID, func(t *testing.T) {
					tool := "Bash"
					input, err := json.Marshal(map[string]string{"command": v.Cmd})
					if err != nil {
						t.Fatal(err)
					}
					if v.Native != nil {
						tool = v.Native.Tool
						input = v.Native.Input
					}
					obs := observeShellRecord(t, observe, eo, tool, input, v.Session)
					enf := observeShellRecord(t, enforce, ee, tool, input, v.Session)
					if err := observePairErr(obs, enf); err != nil {
						t.Fatal(err)
					}
					if enf.Decision != "auto" {
						count++
					}
					if v.Policy == name && v.Mode == policy.ModeEnforce {
						pinned++
						if enf.Decision != v.Decision {
							t.Errorf("enforce decision %s, vector says %s", enf.Decision, v.Decision)
						}
					}
				})
			}
			if count == 0 || pinned == 0 {
				t.Fatal("no non-auto or no template vectors")
			}
			t.Logf("%d non-auto vectors: enforced=false, decision as in enforce; %d SD vectors match", count, pinned)
		})
	}
}

// observePairErr checks an observe record against the record of the same action
// under the same template in enforce mode.
func observePairErr(obs, enf schema.Decision) error {
	switch {
	case enf.Decision != "auto" && enf.Decision != "ask" && enf.Decision != "blocked":
		return fmt.Errorf("unknown enforce decision %q", enf.Decision)
	case obs.Decision != enf.Decision || obs.RuleID != enf.RuleID:
		return fmt.Errorf("observe reports %s %s, enforce decides %s %s", obs.Decision, obs.RuleID, enf.Decision, enf.RuleID)
	case obs.Mode != "observe":
		return fmt.Errorf("observe record has mode %q", obs.Mode)
	case obs.Decision != "auto" && obs.Enforced:
		return fmt.Errorf("observe record enforces %s", obs.Decision)
	}
	return nil
}

func TestObserveShellDecideNegativeControl(t *testing.T) {
	enf := schema.Decision{Decision: "ask", RuleID: "default/shell.publish", Mode: "enforce", Enforced: true}
	good := schema.Decision{Decision: "ask", RuleID: "default/shell.publish", Mode: "observe"}
	if err := observePairErr(good, enf); err != nil {
		t.Fatal(err)
	}
	for name, pair := range map[string][2]schema.Decision{
		"enforced":   {{Decision: "ask", RuleID: enf.RuleID, Mode: "observe", Enforced: true}, enf},
		"ask-auto":   {{Decision: "auto", RuleID: enf.RuleID, Mode: "observe", Enforced: true}, enf},
		"rule":       {{Decision: "ask", RuleID: "default/shell.unknown", Mode: "observe"}, enf},
		"mode":       {{Decision: "ask", RuleID: enf.RuleID, Mode: "enforce"}, enf},
		"absent":     {{}, {}},
		"no-enforce": {good, {}},
	} {
		if observePairErr(pair[0], pair[1]) == nil {
			t.Errorf("%s: broken pair passed", name)
		}
	}
}

const builtinFixture = "../pkg/policy/testdata/selftest/builtin.yaml"

// shippedBuiltinFile holds the built-in layer that the secruna binary embeds
// (internal/guard/selfprotect builtinText, built by selfprotect.Builtin). It is
// read as text, not imported.
const shippedBuiltinFile = "../internal/guard/selfprotect/builtin.go"

// builtinNotInFixture returns, sorted, the shipped built-in rules that the fixture
// leaves out because no shell-decide vector reaches them: Guard home paths, Guard
// and login commands (also under the binary's package path), uninstalling Guard,
// unresolved operands (tagged only by the operand pass, which these vectors do not
// run) and starting an unguarded agent. A
// shipped rule in neither the fixture nor this list fails the test, so a new
// built-in rule is added to the fixture or named here on purpose.
func builtinNotInFixture() []string {
	return []string{
		"guard-commands", "guard-commands-binary", "guard-commands-login", "guard-files-read-state",
		"guard-introspect", "guard-introspect-commands", "guard-state", "guard-uninstall",
		"guard-unresolved-operand", "unguarded-agent",
	}
}

// readShippedSource reads the Go source that holds the shipped built-in layer.
func readShippedSource(t *testing.T) []byte {
	t.Helper()
	src, err := os.ReadFile(shippedBuiltinFile)
	if err != nil {
		t.Fatal(err)
	}
	return src
}

// builtinMatchesShipped reports whether every rule of the test fixture equals the
// rule of the same id in the built-in layer that the binary embeds, and every other
// shipped rule is one of builtinNotInFixture(), so decisions proven with the fixture
// hold for the shipped built-in rules that the vectors reach.
func builtinMatchesShipped(fixture, source []byte) error {
	_, shipped, start := bytes.Cut(source, []byte("const builtinText = `"))
	shipped, _, end := bytes.Cut(shipped, []byte("`"))
	if !start || !end {
		return fmt.Errorf("shipped built-in layer not found")
	}
	// selfprotect.Builtin inserts the unguarded-agent lists before the parse; any
	// list parses here, because that rule is compared by id only.
	placeholder := []byte(`["unguarded"]`)
	shipped = bytes.ReplaceAll(shipped, []byte("{{unguarded.programs}}"), placeholder)
	shipped = bytes.ReplaceAll(shipped, []byte("{{unguarded.args}}"), placeholder)
	want, err := policy.Parse(shipped, policy.Options{Layer: policy.LayerBuiltin})
	if err != nil {
		return err
	}
	got, err := policy.Parse(fixture, policy.Options{Layer: policy.LayerBuiltin})
	if err != nil {
		return err
	}
	if len(got.Rules) == 0 || want.Version != got.Version || want.Name != got.Name {
		return fmt.Errorf("built-in fixture header or rules differ from the shipped built-in layer")
	}
	byID := map[string]policy.Rule{}
	for _, r := range want.Rules {
		byID[r.ID] = r
	}
	for _, r := range got.Rules {
		s, ok := byID[r.ID]
		if !ok {
			return fmt.Errorf("built-in fixture rule %s is not shipped", r.ID)
		}
		a, aerr := json.Marshal(r)
		b, berr := json.Marshal(s)
		if aerr != nil || berr != nil || !bytes.Equal(a, b) {
			return fmt.Errorf("built-in fixture rule %s differs from the shipped rule", r.ID)
		}
		delete(byID, r.ID)
	}
	rest := make([]string, 0, len(byID))
	for id := range byID {
		rest = append(rest, id)
	}
	sort.Strings(rest)
	if want := builtinNotInFixture(); strings.Join(rest, ",") != strings.Join(want, ",") {
		return fmt.Errorf("shipped built-in rules outside the fixture are %v, want %v", rest, want)
	}
	return nil
}

func TestBuiltinFixtureNegativeControl(t *testing.T) {
	fixture, err := os.ReadFile(builtinFixture)
	if err != nil {
		t.Fatal(err)
	}
	source := readShippedSource(t)
	if err := builtinMatchesShipped(fixture, source); err != nil {
		t.Fatal(err)
	}
	for name, broken := range map[string][]byte{
		"absent": nil,
		// a fixture rule whose shipped decision changes
		"decision": bytes.Replace(source, []byte("path_any_in: secrets}\n    then: blocked"), []byte("path_any_in: secrets}\n    then: ask"), 1),
		// a fixture rule that is no longer shipped
		"removed": bytes.Replace(source, []byte("  - id: secrets-in-args\n"), []byte("  - id: secrets-in-values\n"), 1),
		// a new shipped rule that is neither in the fixture nor named as left out
		"added": bytes.Replace(source, []byte("  - id: guard-uninstall\n"), []byte("  - id: guard-uninstall-new\n"), 1),
		// a shipped rule named as left out of the fixture disappears
		"dropped": bytes.Replace(source, []byte("  - id: guard-state\n"), []byte("  - id: guard-state-renamed\n"), 1),
	} {
		if bytes.Equal(broken, source) {
			t.Fatalf("%s: mutation did not apply", name)
		}
		if builtinMatchesShipped(fixture, broken) == nil {
			t.Errorf("%s: altered built-in layer passed", name)
		}
	}
}

func observeShellRecord(t *testing.T, p *policy.Policy, e *policy.Effective, tool string, input json.RawMessage, session string) schema.Decision {
	t.Helper()
	payload, err := json.Marshal(map[string]any{"tool_name": tool, "tool_input": input, "cwd": unattendedWorkspace})
	if err != nil {
		t.Fatal(err)
	}
	a, err := action.Normalise("claude-code", "PreToolUse", payload, action.Env{OS: "linux", Home: unattendedHome, Mode: session, ModeSource: "env_explicit", Time: &schema.ActionTime{Local: "2026-11-26T12:00:00", Weekday: "thu"}})
	if err != nil {
		t.Fatal(err)
	}
	s := policy.Subject{Action: &a}
	if a.Shell != nil {
		s.Args, s.Written = classifyShell(t, &a, e)
	}
	return policy.Evaluate(s, p)
}
