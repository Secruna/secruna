// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows

import (
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

var (
	// A go command whose package the text does not spell out: a variable or a pattern as its first
	// argument or in a relative path.
	composedPackage = regexp.MustCompile("\\bgo\\s+(?:-C[\\s=]*\\S+\\s+)?(?:run|build|install)\\s+(?:[$*?`{\\[]|(?:[^\\n;&|]*\\s)?\\.\\.?/[^\\s;&|]*[$*?`{\\[])")
	// The files through which a step changes the environment of the steps after it.
	environmentFile = regexp.MustCompile(`\bGITHUB_(ENV|PATH)\b`)
)

// installerStepKey reports the only keys of a step that renders the installer.
func installerStepKey(key string) bool {
	switch key {
	case "id", "name", "if", "run", "timeout-minutes":
		return true
	}
	return false
}

// installerSetting reports the only environment names of the job that renders the installer.
func installerSetting(name string) bool {
	switch name {
	case "GOTOOLCHAIN", "GORELEASER_CURRENT_TAG", "SYFT_CHECK_FOR_APP_UPDATE":
		return true
	}
	return false
}

// namesInstaller reports shell text that runs or builds the installer generator, or a Go package
// that the text does not spell out and that could be the generator.
func namesInstaller(text string) bool {
	// The shell removes these before it runs a word: install""ci is installci.
	text = strings.NewReplacer("\\\n", "", "\\", "", `"`, "", "'", "").Replace(text)
	return strings.Contains(text, "installci") || composedPackage.MatchString(text)
}

// checkInstallerStep refuses a step that runs the generator with anything beside the fixed command:
// a setting or an earlier command changes what the command's relative paths and tools/go resolve to.
func checkInstallerStep(node yaml.Node, run string, report func(int, string, string)) {
	if run = strings.TrimSpace(run); run != publicInstaller && run != privateInstaller {
		report(node.Line, RulePrivate, "the step that renders the installer runs only the fixed command")
	}
	var keys map[string]yaml.Node
	if err := node.Decode(&keys); err != nil {
		report(node.Line, RulePrivate, "the step that renders the installer cannot be checked")
		return
	}
	for key := range keys {
		if !installerStepKey(key) {
			report(node.Line, RulePrivate, "the step that renders the installer sets no env, working-directory, shell or other option")
			return
		}
	}
}

// checkInstallerJob refuses the same changes made outside the step: by the workflow, by the job or
// by another step through an environment file.
func checkInstallerJob(workflow, job yaml.Node, report func(int, string, string)) {
	for _, node := range []yaml.Node{workflow, job} {
		var scope struct {
			Env       map[string]string `yaml:"env"`
			Defaults  yaml.Node         `yaml:"defaults"`
			Container yaml.Node         `yaml:"container"`
		}
		if err := node.Decode(&scope); err != nil {
			report(job.Line, RulePrivate, "the job that renders the installer cannot be checked")
			continue
		}
		if scope.Defaults.Kind != 0 || scope.Container.Kind != 0 {
			report(job.Line, RulePrivate, "the job that renders the installer has no defaults and no container")
		}
		for name := range scope.Env {
			if !installerSetting(name) {
				report(job.Line, RulePrivate, "the job that renders the installer sets only the known release settings")
				break
			}
		}
	}
	if environmentFile.MatchString(nodeText(job)) {
		report(job.Line, RulePrivate, "no step of the job that renders the installer changes the environment of later steps")
	}
}
