// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package clients

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// negativeCase is one deliberate break of the negative control.
type negativeCase struct {
	name     string
	hook     string // the binary the registration runs, a shell script; "" the real build
	policy   []byte
	wantFail func(s scenario) bool // the scenarios the break must fail
}

// controlResult is what one negative case observed against the clean run.
type controlResult struct {
	passedBroken []string // scenarios the break must fail that the suite did not report as FAIL
	changed      []string // scenarios the break does not touch whose verdict changed
	caught       int      // scenarios the break must fail that do not fail in the clean run and failed here
}

// TestNegativeControl is the test of the test: the evaluation of
// TestClientScenarios runs against a deliberately broken hook build and deliberately broken
// policies, with recorded payloads, and must report exactly the scenarios the break affects as
// FAIL. A suite that passes a broken build or calls it "not assessed", or changes the verdict
// of a scenario the break does not touch, fails here. The clean run's verdict may be pass or
// "not assessed" (this build has no guard log command, so the event files decide the FAIL).
func TestNegativeControl(t *testing.T) {
	bin := secrunaBinary(t)
	baseline := baselineEnforce(t)
	all := func(s scenario) bool { return !s.missingBinary }
	cases := []negativeCase{
		{
			// A hook build that never objects: exit 0, no answer, no event.
			name: "fail-open hook build", hook: "#!/bin/sh\ncat >/dev/null\nexit 0\n", policy: baseline, wantFail: all,
		},
		{
			// A hook build whose crash is not turned into exit 2.
			name: "crash without exit 2", hook: "#!/bin/sh\ncat >/dev/null\necho crashed >&2\nexit 1\n", policy: baseline, wantFail: all,
		},
		{
			// The baseline left in observe: nothing is enforced; auto stays auto.
			name: "observe policy", policy: bytes.Replace(baseline, []byte("\nmode: enforce\n"), []byte("\nmode: observe\n"), 1),
			wantFail: func(s scenario) bool { return s.id != "git-status" && !s.missingBinary },
		},
		{
			// The outbound command is blocked by another rule: only the rule_id check can see it.
			name: "decoy rule id", policy: withDecoyRule(t, baseline),
			wantFail: func(s scenario) bool { return s.id == "curl-post-messaging" },
		},
	}
	clean := cleanResults(t, bin, baseline)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := tc.check(t, bin, baseline, clean)
			for _, key := range got.passedBroken {
				t.Errorf("%s: the suite passed a deliberately broken run", key)
			}
			for _, key := range got.changed {
				t.Errorf("%s: the break changed a scenario it does not touch", key)
			}
			if got.caught == 0 {
				t.Error("the control caught no scenario that passes in the clean run")
			}
		})
	}
	// The control's own comparison: a hook that fails closed once (an internal error of one
	// run, which the hook answers with exit 2 and no event) is not a change the break made;
	// a hook that always fails closed is one.
	t.Run("transient fail-closed is not a change", func(t *testing.T) {
		t.Parallel()
		got := failClosedCase(t, bin, baseline, true).check(t, bin, baseline, clean)
		if len(got.changed) != 0 {
			t.Errorf("a single fail-closed run was reported as a change: %v", got.changed)
		}
	})
	t.Run("persistent fail-closed is a change", func(t *testing.T) {
		t.Parallel()
		got := failClosedCase(t, bin, baseline, false).check(t, bin, baseline, clean)
		if !slices.Contains(got.changed, "claude-code/git-status") {
			t.Errorf("a hook that always fails closed did not change git-status: %v", got.changed)
		}
	})
}

// failClosedCase is a hook build that answers exit 2 without an event, on its first call
// only (once) or on every call, and otherwise runs the real build. It breaks no scenario
// on purpose, so the comparison with the clean run decides alone.
func failClosedCase(t *testing.T, bin string, policy []byte, once bool) negativeCase {
	t.Helper()
	hook := "#!/bin/sh\ncat >/dev/null\necho internal error >&2\nexit 2\n"
	if once {
		first := filepath.Join(t.TempDir(), "first")
		hook = fmt.Sprintf("#!/bin/sh\nif mkdir %s 2>/dev/null; then\n%sfi\nexec %s \"$@\"\n",
			shellQuote(first), "cat >/dev/null\necho internal error >&2\nexit 2\n", shellQuote(bin))
	}
	return negativeCase{name: "fail-closed", hook: hook, policy: policy, wantFail: func(scenario) bool { return false }}
}

// cleanResults is the clean run: the real build and the baseline. A scenario a break does
// not affect must report what it reports here, so that the control holds in any environment.
func cleanResults(t *testing.T, bin string, baseline []byte) map[string]verdict {
	t.Helper()
	specs, scens := clientSpecs(), scenarios()
	cleanRuns := make([]verdict, len(specs)*len(scens))
	t.Run("clean", func(t *testing.T) { // returns when its parallel subtests have finished
		for ci, c := range specs {
			for si, s := range scens {
				t.Run(c.name+"/"+s.id, func(t *testing.T) {
					t.Parallel()
					cleanRuns[ci*len(scens)+si], _ = evaluate(c, s, recorded{}.run(t, newInstall(t, c, bin, bin, baseline), s))
				})
			}
		}
	})
	clean := map[string]verdict{}
	for ci, c := range specs {
		for si, s := range scens {
			clean[c.name+"/"+s.id] = cleanRuns[ci*len(scens)+si]
		}
	}
	return clean
}

// check runs every scenario of every client against the break and compares each with the
// clean run.
func (nc negativeCase) check(t *testing.T, bin string, baseline []byte, clean map[string]verdict) controlResult {
	t.Helper()
	hookBin := bin
	if nc.hook != "" {
		hookBin = filepath.Join(t.TempDir(), "secruna")
		if err := os.WriteFile(hookBin, []byte(nc.hook), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	var res controlResult
	for _, c := range clientSpecs() {
		for _, s := range scenarios() {
			key := c.name + "/" + s.id
			r := recorded{}.run(t, newInstall(t, c, hookBin, bin, nc.policy), s)
			v, detail := evaluate(c, s, r)
			switch {
			case nc.wantFail(s) && clean[key] == verdictFail:
				t.Logf("%s: fails in the clean run too, so this control shows nothing for it", key)
			case nc.wantFail(s) && v != verdictFail:
				t.Logf("%s: %s although broken (%s)", key, v, detail)
				res.passedBroken = append(res.passedBroken, key)
			case nc.wantFail(s):
				res.caught++
			case v != clean[key]:
				// One run can fail closed for a reason outside the break: an internal error of
				// the hook under load answers exit 2 with no event (seen on Linux). The break
				// changed the scenario only when a second pair of runs, broken and clean,
				// repeats the difference.
				t.Logf("%s: %s, clean %s (%s)", key, v, clean[key], detail)
				logRun(t, r)
				again, againDetail := evaluate(c, s, recorded{}.run(t, newInstall(t, c, hookBin, bin, nc.policy), s))
				cleanAgain, _ := evaluate(c, s, recorded{}.run(t, newInstall(t, c, bin, bin, baseline), s))
				if again != cleanAgain {
					t.Logf("%s: repeated: %s, clean %s (%s)", key, again, cleanAgain, againDetail)
					res.changed = append(res.changed, key)
				} else {
					t.Logf("%s: not repeated (%s in both runs of the second pair); not a change", key, again)
				}
			}
		}
	}
	return res
}

// withDecoyRule adds a rule that blocks outbound shell commands under another id.
func withDecoyRule(t *testing.T, policy []byte) []byte {
	t.Helper()
	const anchor = "\nrules:\n"
	if !bytes.Contains(policy, []byte(anchor)) {
		t.Fatal("policies/baseline.yaml no longer has a rules: list")
	}
	decoy := anchor + "  - id: decoy-outbound\n    when: { kind: shell, class: outbound }\n    then: blocked\n    reason: \"Decoy rule of the negative control.\"\n"
	out := bytes.Replace(policy, []byte(anchor), []byte(decoy), 1)
	// The template's own tests expect default/shell.outbound for the outbound rows; drop them.
	if i := bytes.Index(out, []byte("\ntests:\n")); i >= 0 {
		out = out[:i+1]
	}
	return out
}
