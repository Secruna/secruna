// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// RuleRehearsal keeps the release rehearsal from publishing anything (owner decision 2026-12-08).
const RuleRehearsal = "W16 release rehearsal"

// RehearsalFile is the one workflow that runs the signing workflow with dry-run: true.
const RehearsalFile = "release-rehearsal.yml"

var (
	// rehearsalTarget is the signing workflow as the rehearsal calls it: build-sign.yml on a
	// commit of the branch release-workflows of this repository, whose root is tools/release-workflows.
	rehearsalTarget = regexp.MustCompile(`^Secruna/secruna/\.github/workflows/build-sign\.yml@[0-9a-f]{40}$`)
	// rehearsalWrite is what writes outside the runner: a release, a tag or branch, an image or its
	// signature in a registry, a package, an attestation stored by GitHub, a write call of the API.
	// A keyless sign-blob is not here: its only trace is the transparency-log entry, which the
	// rehearsal exists to exercise.
	rehearsalWrite = regexp.MustCompile(`\bgh\s+release\b|\bgh\s+attestation\s+(sign|create)\b|` +
		`\bgh\s+api\b.*(-X|--method)\s*(POST|PUT|PATCH|DELETE)\b|\bgh\s+(workflow|run)\s+|` +
		`\bnpm\s+publish\b|\bgit\s+push\b|\bdocker\s+login\b|` +
		`\bcosign["'}]*\s+(sign|attest|copy|upload|attach)(\s|$)|actions/attest@`)
	// dryRunOff is the if: of a step or job that never runs in a rehearsal: a conjunction that ends
	// in !inputs.dry-run, with no || that could bypass it.
	dryRunOff = regexp.MustCompile(`^\$\{\{ (?:[^{}|]+ && )?!inputs\.dry-run \}\}$`)
	// selfCall is any use of a workflow or action of this repository by owner and name.
	selfCall = regexp.MustCompile(`(?i)^\s*(-\s+)?uses:\s*Secruna/secruna/`)
	// The branch filter of the rehearsal's push trigger.
	rehearsalBranch = regexp.MustCompile(`^rehearsal/[A-Za-z0-9*_./-]+$`)
)

// writesOutside reports whether a step's text writes outside the runner.
func writesOutside(text string) bool {
	return rehearsalWrite.MatchString(text) || publishesImage(text)
}

// checkDryRun applies W16 to the signing workflow: when it takes the input dry-run, the input is
// a boolean that is false unless set, job tag refuses a tag ref in a rehearsal and a branch in a
// release, and every step that writes outside the runner, and every job that does, is skipped
// when it is set.
func checkDryRun(content string, report func(int, string, string)) {
	var workflow struct {
		On struct {
			WorkflowCall struct {
				Inputs map[string]struct {
					Type    string `yaml:"type"`
					Default any    `yaml:"default"`
				} `yaml:"inputs"`
			} `yaml:"workflow_call"`
		} `yaml:"on"`
		Jobs map[string]yaml.Node `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(content), &workflow); err != nil {
		return // W13 reports invalid YAML.
	}

	input, ok := workflow.On.WorkflowCall.Inputs["dry-run"]
	if !ok {
		if strings.Contains(content, "inputs.dry-run") {
			report(1, RuleRehearsal, "inputs.dry-run is read but not declared as a workflow_call input")
		}

		return
	}

	if input.Type != "boolean" || input.Default != false {
		report(1, RuleRehearsal, "the input dry-run is a boolean whose default is false: a caller that does not set it releases")
	}

	for _, id := range slices.Sorted(maps.Keys(workflow.Jobs)) {
		node := workflow.Jobs[id]

		var job struct {
			If    string      `yaml:"if"`
			Steps []yaml.Node `yaml:"steps"`
		}
		if node.Decode(&job) != nil {
			continue
		}

		if id == "tag" {
			checkRehearsalRef(node, report)
		}

		jobOff := dryRunOff.MatchString(strings.TrimSpace(job.If))

		for _, stepNode := range job.Steps {
			var step struct {
				If string `yaml:"if"`
			}
			if stepNode.Decode(&step) != nil {
				continue
			}

			// A private-mode step never runs in a rehearsal: job tag refuses private mode there.
			skipped := dryRunOff.MatchString(strings.TrimSpace(step.If)) || privateOnly(step.If)
			if !jobOff && !skipped && writesOutside(nodeText(stepNode)) {
				report(stepNode.Line, RuleRehearsal, "a step that writes outside the runner (release, tag, image, registry signature, attestation, package) needs an if: that ends in && !inputs.dry-run")
			}
		}
	}
}

// checkRehearsalRef requires the ref check of job tag, in its step mode: a release on a tag, a
// rehearsal on a branch and in public mode.
func checkRehearsalRef(node yaml.Node, report func(int, string, string)) {
	var job struct {
		Steps []struct {
			ID, If, Run string
			Env         map[string]string
		}
	}

	_ = node.Decode(&job)

	for _, step := range job.Steps {
		if step.ID != "mode" {
			continue
		}

		lines := map[string]bool{}
		for _, line := range strings.Split(step.Run, "\n") {
			lines[strings.TrimSpace(line)] = true
		}

		ok := strings.TrimSpace(step.If) == "" && step.Env["DRY_RUN"] == "${{ inputs.dry-run }}"
		for _, want := range []string{
			`case "$DRY_RUN/$GITHUB_REF" in`, "false/refs/tags/*) ;;",
			`true/refs/heads/*) test "$RELEASE_MODE" = public || { echo "::error::a rehearsal needs RELEASE_MODE public"; exit 1; } ;;`,
			`*) echo "::error::a release runs on a tag and a rehearsal on a branch: $GITHUB_REF"; exit 1 ;;`,
		} {
			ok = ok && lines[want]
		}

		if ok {
			return
		}
	}

	report(node.Line, RuleRehearsal, "job tag has a step mode, without if:, that refuses a rehearsal on a tag or outside public mode and a release on a branch")
}

// rehearsalSecrets are the secret names that the signing workflow declares, without the action
// mirror token, which only release.yml names; the caller passes each one under its own name.
func rehearsalSecrets() []string {
	return []string{
		"COSIGN_PRIVATE_KEY", "COSIGN_PASSWORD", "MACOS_SIGN_P12", "MACOS_SIGN_PASSWORD", "MACOS_NOTARY_ISSUER_ID",
		"MACOS_NOTARY_KEY_ID", "MACOS_NOTARY_KEY", "HOMEBREW_TAP_TOKEN",
	}
}

// checkRehearsalSecrets: no secrets: inherit and no other value. GitHub hands a called job that
// names an environment the environment's secret of a name only when the caller passes that name.
func checkRehearsalSecrets(node yaml.Node, report func(int, string, string)) {
	if node.Kind == 0 {
		return
	}

	var secrets map[string]string
	if node.Kind != yaml.MappingNode || node.Decode(&secrets) != nil {
		report(node.Line, RuleRehearsal, "the rehearsal passes the secret names of the signing workflow one by one, never secrets: inherit")

		return
	}

	for name, value := range secrets {
		if !slices.Contains(rehearsalSecrets(), name) || value != "${{ secrets."+name+" }}" {
			report(node.Line, RuleRehearsal, "the rehearsal passes each secret of the signing workflow under its own name only, not "+name)
		}
	}
}

// checkRehearsal applies W16 to a workflow of the product repository. Only RehearsalFile calls the
// rehearsal signer, and it: starts on a push to rehearsal/** branches and on workflow_dispatch
// only; names no environment; calls the signer at a commit once, with dry-run: true and the
// secret names of release.yml;
// grants write permissions to that call only; and runs no step that writes outside the runner.
func checkRehearsal(base, content string, report func(int, string, string)) {
	lines := strings.Split(content, "\n")
	calls := 0

	for index, raw := range lines {
		line := stripComment(raw)
		if !selfCall.MatchString(line) {
			continue
		}

		match := jobCall.FindStringSubmatch(line)
		if base != RehearsalFile || match == nil || !rehearsalTarget.MatchString(match[1]) {
			report(index+1, RuleRehearsal, "Secruna/secruna is used by owner and name only where "+RehearsalFile+" calls the rehearsal signer")

			continue
		}

		calls++
	}

	if base == "release.yml" && regexp.MustCompile(`(?m)^\s+dry-run\s*:`).MatchString(content) {
		report(1, RuleRehearsal, "release.yml never passes dry-run: a release publishes")
	}

	if base != RehearsalFile {
		return
	}

	if calls != 1 {
		report(1, RuleRehearsal, RehearsalFile+" calls Secruna/secruna/.github/workflows/build-sign.yml at a commit in exactly one job")
	}

	var workflow struct {
		On   yaml.Node            `yaml:"on"`
		Jobs map[string]yaml.Node `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(content), &workflow); err != nil {
		report(1, RuleRehearsal, "the rehearsal cannot be checked: invalid workflow")

		return
	}

	checkRehearsalTriggers(workflow.On, report)

	for _, id := range slices.Sorted(maps.Keys(workflow.Jobs)) {
		checkRehearsalJob(workflow.Jobs[id], report)
	}
}

func checkRehearsalTriggers(on yaml.Node, report func(int, string, string)) {
	var triggers struct {
		Push *struct {
			Branches []string       `yaml:"branches"`
			Rest     map[string]any `yaml:",inline"`
		} `yaml:"push"`
		Dispatch *yaml.Node     `yaml:"workflow_dispatch"`
		Rest     map[string]any `yaml:",inline"`
	}

	if on.Kind != yaml.MappingNode || on.Decode(&triggers) != nil || len(triggers.Rest) > 0 {
		report(on.Line, RuleRehearsal, "the rehearsal starts only on a push to rehearsal/** branches and on workflow_dispatch")

		return
	}

	if triggers.Push == nil {
		return
	}

	if len(triggers.Push.Rest) > 0 || len(triggers.Push.Branches) == 0 {
		report(on.Line, RuleRehearsal, "the push trigger of the rehearsal is limited by branches: only: no tags, paths or other filter")
	}

	for _, branch := range triggers.Push.Branches {
		if !rehearsalBranch.MatchString(branch) {
			report(on.Line, RuleRehearsal, "the rehearsal starts on branches under rehearsal/ only, not "+branch)
		}
	}
}

func checkRehearsalJob(node yaml.Node, report func(int, string, string)) {
	var job struct {
		Uses        string            `yaml:"uses"`
		Environment yaml.Node         `yaml:"environment"`
		Permissions map[string]string `yaml:"permissions"`
		With        map[string]any    `yaml:"with"`
		Secrets     yaml.Node         `yaml:"secrets"`
		Steps       []yaml.Node       `yaml:"steps"`
	}
	if err := node.Decode(&job); err != nil {
		report(node.Line, RuleRehearsal, "the rehearsal cannot be checked: invalid job (permissions are a mapping)")

		return
	}

	if job.Environment.Kind != 0 {
		report(job.Environment.Line, RuleRehearsal, "no job of the rehearsal names an environment; the signing workflow names release itself")
	}

	if rehearsalTarget.MatchString(job.Uses) {
		if job.With["dry-run"] != true {
			report(node.Line, RuleRehearsal, "the rehearsal calls the signer with dry-run: true")
		}

		checkRehearsalSecrets(job.Secrets, report)

		return
	}

	for scope, level := range job.Permissions {
		if level == "write" {
			report(node.Line, RuleRehearsal, "only the call of the signer is granted write permissions, not "+scope)
		}
	}

	for _, step := range job.Steps {
		text := nodeText(step)
		if writesOutside(text) || signingStep.MatchString(text) || releaseBuild.MatchString(text) || strings.Contains(text, "git tag") {
			report(step.Line, RuleRehearsal, "a step of the rehearsal builds, signs or writes outside the runner: the signing workflow does the work, with dry-run")
		}
	}
}
