// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows

import (
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

var npmPublication = regexp.MustCompile(`\b(?:p?npm|yarn(?:\s+npm)?|bun)\s+publish\b`)

// checkNPMDispatch enforces the supported command contract of the npm channel.
// A channels-only dispatch has no build to compare, so it must verify the
// published archives before publication. Verification commands are matched
// literally after normalizing whitespace; arbitrary shell is not evaluated.
func checkNPMDispatch(node yaml.Node, report func(int, string, string)) {
	var job struct{ Steps []yaml.Node }
	if err := node.Decode(&job); err != nil {
		report(node.Line, RuleEnvironment, "npm dispatch verification cannot be checked: invalid job")
		return
	}

	const signatureCommand = `bin/cosign verify-blob --bundle "$RUNNER_TEMP/npm-release/checksums.txt.sigstore.json" ` +
		`--certificate-identity-regexp '^https://github\.com/Secruna/release-workflows/\.github/workflows/build-sign\.yml@[0-9a-f]{40}$' ` +
		`--certificate-github-workflow-repository Secruna/secruna ` +
		`--certificate-github-workflow-ref "refs/tags/$TAG" ` +
		`--certificate-oidc-issuer https://token.actions.githubusercontent.com ` +
		`"$RUNNER_TEMP/npm-release/checksums.txt"`

	signature, checksums, publishes := false, false, false
	for _, node := range job.Steps {
		var step struct {
			If, Run          string
			WorkingDirectory string    `yaml:"working-directory"`
			ContinueOnError  yaml.Node `yaml:"continue-on-error"`
		}
		if err := node.Decode(&step); err != nil {
			report(node.Line, RuleEnvironment, "npm dispatch verification cannot be checked: invalid step")
			continue
		}
		// Check publication before crediting this step with verification:
		// a mixed script does not prove which command runs first.
		if npmPublication.MatchString(step.Run) {
			publishes = true
			if !signature || !checksums {
				report(node.Line, RuleEnvironment, "npm publication requires preceding signature and dispatch checksum verification")
			}
		}
		if step.ContinueOnError.Kind != 0 && step.ContinueOnError.Value != "false" {
			continue
		}
		command := strings.Join(strings.Fields(strings.ReplaceAll(step.Run, "\\\n", " ")), " ")
		if step.If == "" && step.WorkingDirectory == "" && command == signatureCommand {
			signature = true
		}
		if signature && step.WorkingDirectory == "${{ runner.temp }}/npm-release" &&
			step.If == "github.event_name == 'workflow_dispatch'" &&
			strings.TrimSpace(step.Run) == "sha256sum --check --strict --ignore-missing checksums.txt" {
			checksums = true
		}
	}
	if !signature || !checksums || !publishes {
		report(node.Line, RuleEnvironment, "npm dispatch requires the signing identity, archive checksums and a supported publication command")
	}
}
