// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

type gateJob struct {
	If              string   `yaml:"if"`
	Needs           []string `yaml:"needs"`
	ContinueOnError any      `yaml:"continue-on-error"`
	Steps           []struct {
		If              string `yaml:"if"`
		Run             string `yaml:"run"`
		Shell           string `yaml:"shell"`
		ContinueOnError any    `yaml:"continue-on-error"`
	} `yaml:"steps"`
}

// gateCommands are the jobs of release.yml that check the binaries and the
// security gates of the release commit before the signing workflow is called,
// with the command that each must run.
func gateCommands() map[string]string {
	return map[string]string{
		"binaries":       "make snapshot SNAPSHOT_SKIP=docker",
		"security-gates": "actions/workflows/security.yml/runs?branch=main&head_sha=$commit",
	}
}

func gateJobs(t *testing.T, content string) map[string]gateJob {
	t.Helper()

	var workflow struct {
		Jobs map[string]gateJob `yaml:"jobs"`
	}

	if err := yaml.Unmarshal([]byte(content), &workflow); err != nil {
		t.Fatal(err)
	}

	return workflow.Jobs
}

// gateProblems lists what lets the signing workflow start on a tag although a
// gate did not run or did not pass.
func gateProblems(jobs map[string]gateJob) []string {
	var problems []string

	signing := jobs["build-sign"]
	if signing.If != "" {
		problems = append(problems, "build-sign has a condition that can run it after a failed gate")
	}

	for id, command := range gateCommands() {
		job, found := jobs[id]
		if !found {
			problems = append(problems, "no job "+id)

			continue
		}

		if !slices.Contains(signing.Needs, id) {
			problems = append(problems, "build-sign does not need "+id)
		}

		if job.If != "github.event_name == 'push'" {
			problems = append(problems, id+" does not run on every tag push")
		}

		runs, tolerant := false, job.ContinueOnError != nil

		for _, step := range job.Steps {
			tolerant = tolerant || step.ContinueOnError != nil || step.Shell != ""
			runs = runs || step.If == "" && strings.Contains(step.Run, command)
		}

		if !runs {
			problems = append(problems, id+" does not run its check")
		}

		if tolerant {
			problems = append(problems, id+" can pass although a step failed")
		}
	}

	slices.Sort(problems)

	return problems
}

func TestSigningWaitsForTheBinaryAndSecurityGates(t *testing.T) {
	t.Parallel()

	release := readRepositoryFile(t, ".github/workflows/release.yml")

	if got := gateProblems(gateJobs(t, release)); len(got) != 0 {
		t.Fatalf("release.yml: %q, want no problem", got)
	}

	const snapshot = "        run: make snapshot SNAPSHOT_SKIP=docker\n"

	for name, tc := range map[string]struct{ old, replacement, want string }{
		"binaries not needed":       {", binaries, security-gates,", ", security-gates,", "build-sign does not need binaries"},
		"security gates not needed": {", binaries, security-gates,", ", binaries,", "build-sign does not need security-gates"},
		"no binaries job":           {"\n  binaries:\n", "\n  other:\n", "no job binaries"},
		"another make target":       {snapshot, "        run: make release-sums\n", "binaries does not run its check"},
		"step condition":            {snapshot, "        if: false\n" + snapshot, "binaries does not run its check"},
		"tolerated failure":         {snapshot, "        continue-on-error: true\n" + snapshot, "binaries can pass although a step failed"},
		"job condition": {
			"  security-gates:\n    if: github.event_name == 'push'\n",
			"  security-gates:\n    if: vars.RELEASE_MODE == 'public'\n",
			"security-gates does not run on every tag push",
		},
		"signing after a failure": {
			"    name: build-sign\n", "    name: build-sign\n    if: always()\n",
			"build-sign has a condition that can run it after a failed gate",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if !strings.Contains(release, tc.old) {
				t.Fatalf("release.yml does not contain %q", tc.old)
			}

			got := gateProblems(gateJobs(t, strings.Replace(release, tc.old, tc.replacement, 1)))
			if !slices.Equal(got, []string{tc.want}) {
				t.Errorf("problems = %q, want %q", got, tc.want)
			}
		})
	}
}

// The step of job security-gates runs with doubles of git and gh. gh answers
// after its --jq filter: one line per run of security.yml on the commit.
func TestSecurityGatesRefuseACommitWithoutAGreenRun(t *testing.T) {
	t.Parallel()

	const (
		commit = "0123456789abcdef0123456789abcdef01234567"
		early  = "2026-01-05T10:00:00Z "
		late   = "2026-01-06T10:00:00Z "
	)

	var script string

	for _, step := range gateJobs(t, readRepositoryFile(t, ".github/workflows/release.yml"))["security-gates"].Steps {
		if strings.Contains(step.Run, "gh api") {
			script = step.Run
		}
	}

	if script == "" {
		t.Fatal("job security-gates reads no run")
	}

	for name, tc := range map[string]struct {
		runs   string
		ghExit int
		pass   bool
	}{
		"green":                      {runs: early + "completed/success x\n", pass: true},
		"green after a failure":      {runs: late + "completed/success x\n" + early + "completed/failure x\n", pass: true},
		"no run of the commit":       {},
		"failed":                     {runs: late + "completed/failure x\n"},
		"cancelled":                  {runs: late + "completed/cancelled x\n"},
		"skipped":                    {runs: late + "completed/skipped x\n"},
		"still running":              {runs: late + "in_progress/null x\n"},
		"a later run failed":         {runs: early + "completed/success x\n" + late + "completed/failure x\n"},
		"a later run is in progress": {runs: late + "in_progress/null x\n" + early + "completed/success x\n"},
		"unknown answer":             {runs: "null\n"},
		"the API call fails":         {runs: early + "completed/success x\n", ghExit: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()

			for file, content := range map[string]string{
				"answer": tc.runs,
				"git":    "#!/bin/sh\n[ \"$*\" = 'rev-parse --verify HEAD^{commit}' ] || exit 2\necho " + commit + "\n",
				"gh": "#!/bin/sh\n" +
					"[ \"$1 $2\" = \"api repos/acme/acme/actions/workflows/security.yml/runs?branch=main&head_sha=" + commit + "&per_page=100\" ] || exit 2\n" +
					"case \"$4\" in *'select(.event == \"push\" or .event == \"schedule\")'*) ;; *) exit 2 ;; esac\n" +
					fmt.Sprintf("cat \"$RUNNER_TEMP/answer\"\nexit %d\n", tc.ghExit),
			} {
				if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o700); err != nil {
					t.Fatal(err)
				}
			}

			cmd := exec.CommandContext(t.Context(), "bash", "-ec", script)
			cmd.Dir = dir
			cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin", "RUNNER_TEMP=" + dir, "GITHUB_REPOSITORY=acme/acme"}

			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.pass {
				t.Fatalf("passed = %v, want %v; output: %s", err == nil, tc.pass, out)
			}
		})
	}
}
