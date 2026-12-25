// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// planRuns is the condition of the jobs and steps that run whenever the job plan says so.
const planRuns = "needs.plan.outputs.run == 'true'"

// hidesFailure matches the shell forms that end a step with success after a failed command. The
// Scan step's "|| status=$?" is not one of them: the step exits 1 on that status.
var hidesFailure = regexp.MustCompile(`\|\|\s*(true|:|exit 0)|set \+e|(?m:^\s*exit 0)`)

type gateStep struct {
	Name            string
	If              string
	Run             string
	Env             map[string]string
	ContinueOnError any `yaml:"continue-on-error"`
}

type gateJob struct {
	If              string
	Uses            string
	Needs           any // one job name or a list of them
	Steps           []gateStep
	ContinueOnError any `yaml:"continue-on-error"`
}

// needs reports whether the job lists name among several needs.
func (j gateJob) needs(name string) bool {
	list, _ := j.Needs.([]any)
	return slices.Contains(list, any(name))
}

// step returns the only step whose name starts with prefix.
func (j gateJob) step(prefix string) (gateStep, bool) {
	var found []gateStep
	for _, s := range j.Steps {
		if strings.HasPrefix(s.Name, prefix) {
			found = append(found, s)
		}
	}
	if len(found) != 1 {
		return gateStep{}, false
	}
	return found[0], true
}

// TestWindowsReleaseGate keeps the Windows Scan suites (tier 1 for Scan) and the Credential Manager
// round trip required for a release, and proves that each way to make them non-blocking is reported.
// Runtime evidence comes from the Windows jobs themselves; this checks their CI wiring.
func TestWindowsReleaseGate(t *testing.T) {
	read := func(name string) string {
		raw, err := os.ReadFile("../../.github/workflows/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	platforms, release := read("platforms.yml"), read("release.yml")
	for _, problem := range windowsGateProblems(t, platforms, release) {
		t.Error(problem)
	}

	const (
		scanStep     = "      - name: \"Scan: rule-fixture and end-to-end suites (tier 1, required)\"\n"
		scanExit     = `if [ "$status" != 0 ]; then echo "The Scan suites failed on Windows (tier 1)."; exit 1; fi`
		smokeStep    = "      - name: \"Scan: end-to-end smoke test (required)\"\n"
		keychainJob  = "    name: keychain (windows)\n"
		keychainStep = "      - name: \"Keychain: round trip through the Credential Manager\"\n"
		keychainGo   = `          go test -tags keychain_os -count=1 -v -run '^TestOSRoundTrip$' ./internal/platform/keychain 2>&1 | tee "$log"`
		keychainTest = `          test "$KEYCHAIN_WINDOWS" = success`
		resultStep   = "      - name: The Guard and keychain jobs passed whenever the macOS and Windows jobs ran\n"
		platformStep = "      - name: Platform gate (G28)\n"
		tolerated    = "continue-on-error: true\n"
	)
	for _, tc := range []struct{ name, old, replacement string }{
		{"Windows job tolerated", "    name: test (windows)\n", "    name: test (windows)\n    " + tolerated},
		{"Windows job tolerated by an expression", "    name: test (windows)\n", "    name: test (windows)\n    continue-on-error: ${{ true }}\n"},
		{"Scan step tolerated", scanStep, scanStep + "        " + tolerated},
		{"Scan step switched off", scanStep, scanStep + "        if: github.event_name == 'schedule'\n"},
		{"Scan status swallowed", scanExit, scanExit + " || true"},
		{"Scan status dropped", scanExit, ""},
		{"smoke step tolerated", smokeStep, smokeStep + "        " + tolerated},
		{"keychain job tolerated", keychainJob, keychainJob + "    " + tolerated},
		{"keychain step tolerated", keychainStep, keychainStep + "        " + tolerated},
		{"keychain step switched off", keychainStep, keychainStep + "        if: github.event_name == 'schedule'\n"},
		{"keychain test swallowed", keychainGo, keychainGo + " || true"},
		{"keychain test swallowed by a no-op", keychainGo, keychainGo + " || :"},
		{"keychain errors ignored", keychainGo, "          set +e\n" + keychainGo},
		{"keychain test skipped", keychainGo, "          exit 0\n" + keychainGo},
		{"keychain test not selected", keychainGo, strings.Replace(keychainGo, "TestOSRoundTrip", "TestNone", 1)},
		{"keychain absent from gate needs", "keychain_macos, keychain_windows]", "keychain_macos]"},
		{"keychain result swallowed", keychainTest, keychainTest + " || true"},
		{"keychain result dropped", keychainTest + "\n", ""},
		{"result step tolerated", resultStep, resultStep + "        " + tolerated},
		{"platform gate step tolerated", platformStep, platformStep + "        " + tolerated},
		{"platform gate step switched off", platformStep, platformStep + "        if: github.event_name == 'schedule'\n"},
		{"gate job tolerated", "    name: gate\n", "    name: gate\n    " + tolerated},
		{"gate job skipped after a failure", "    if: always()\n    runs-on: ubuntu-24.04\n    timeout-minutes: 10\n    permissions:\n      contents: read\n      pull-requests: read", "    runs-on: ubuntu-24.04\n    timeout-minutes: 10\n    permissions:\n      contents: read\n      pull-requests: read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The macOS and Windows keychain jobs share their script, so the text must name one place.
			if n := strings.Count(platforms, tc.old); n != 1 {
				t.Fatalf("platforms.yml holds %q %d times, want once", tc.old, n)
			}
			if len(windowsGateProblems(t, strings.Replace(platforms, tc.old, tc.replacement, 1), release)) == 0 {
				t.Error("the change is not reported")
			}
		})
	}
}

// windowsGateProblems lists what keeps a failure on Windows from blocking a release.
func windowsGateProblems(t *testing.T, platforms, release string) []string {
	t.Helper()
	jobs := func(text string) map[string]gateJob {
		var document struct{ Jobs map[string]gateJob }
		if err := yaml.Unmarshal([]byte(text), &document); err != nil {
			t.Fatal(err)
		}
		return document.Jobs
	}
	var problems []string
	report := func(ok bool, problem string) {
		if !ok {
			problems = append(problems, problem)
		}
	}
	p, r := jobs(platforms), jobs(release)

	// required reports a step that is absent, conditional, tolerated or able to hide a failing command.
	required := func(job, prefix, condition string) gateStep {
		s, ok := p[job].step(prefix)
		name := job + ": " + prefix
		report(ok, name+": not exactly one such step")
		report(s.If == condition, name+": runs on the condition "+s.If)
		report(s.ContinueOnError == nil, name+": continues on error")
		report(!hidesFailure.MatchString(s.Run), name+": hides a failing command")
		return s
	}
	contains := func(s gateStep, wants ...string) {
		for _, want := range wants {
			report(strings.Contains(s.Run, want), s.Name+": lacks "+want)
		}
	}

	for name, condition := range map[string]string{"windows": planRuns, "keychain_windows": planRuns, "gate": "always()"} {
		report(p[name].If == condition, name+": runs on the condition "+p[name].If)
		report(p[name].ContinueOnError == nil, name+": continues on error")
	}
	contains(required("windows", "Scan: rule-fixture and end-to-end suites", ""),
		`go test -count=1 -timeout=30m -json ./internal/scan/... > "$out/scan.json" 2> "$out/stderr.log" || status=$?`,
		`go test -count=1 -timeout=30m -json -run '^(TestScan|TestCorpus|TestRedactionCorpus|`,
		`if [ "$status" != 0 ]; then echo "The Scan suites failed on Windows (tier 1)."; exit 1; fi`)
	contains(required("windows", "Scan: end-to-end smoke test (required)", ""), "set -euo pipefail\n", "TestWindowsSmoke")
	// A run that matches no test exits 0, so the step also requires the reported pass.
	contains(required("keychain_windows", "Keychain: round trip through the Credential Manager", ""),
		"set -euo pipefail\n",
		"go test -tags keychain_os -count=1 -v -run '^TestOSRoundTrip$' ./internal/platform/keychain",
		`if ! grep -qE '^--- PASS: TestOSRoundTrip \(' "$log"; then`,
		"  exit 1\nfi")

	gate := p["gate"]
	report(gate.needs("windows"), "the Windows job is absent from gate needs")
	report(gate.needs("keychain_windows"), "the Windows keychain job is absent from gate needs")
	keychain := required("gate", "The Guard and keychain jobs passed", planRuns)
	report(keychain.Env["KEYCHAIN_WINDOWS"] == "${{ needs.keychain_windows.result }}", "the gate does not read the result of the Windows keychain job")
	contains(keychain, "set -eu\n", `test "$KEYCHAIN_WINDOWS" = success`)
	platform := required("gate", "Platform gate (G28)", "")
	report(platform.Env["WINDOWS"] == "${{ needs.windows.result }}", "the platform gate does not read the result of the Windows job")
	contains(platform, `-windows "$WINDOWS"`)

	report(r["platforms"].ContinueOnError == nil, "the release job platforms continues on error")
	report(strings.HasPrefix(r["platforms"].Uses, "./.github/workflows/platforms.yml"), "the release job platforms does not call platforms.yml")
	report(r["build-sign"].needs("platforms"), "build-sign does not need the job platforms")
	return problems
}
