// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package platformgate

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"

	"go.yaml.in/yaml/v3"
)

// linuxRunnerSwitch is the one runs-on expression besides a matrix key that
// ci.yml may use. Rule W7 of the package workflows holds the same text: its
// alternatives are ubuntu-24.04 and the ephemeral Linux runner.
const linuxRunnerSwitch = `${{ fromJSON(github.event.pull_request.head.repo.fork && '"ubuntu-24.04"' || vars.LINUX_RUNNER || '"ubuntu-24.04"') }}`

var (
	linuxLabel = regexp.MustCompile(`^(?:ubuntu-(?:latest|\d{2}\.\d{2})(?:-arm)?|self-hosted|linux|x64|secruna-ephemeral)$`)
	matrixKey  = regexp.MustCompile(`^\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}$`)

	errNoRunner   = errors.New("no runs-on; the runner of a called workflow is not visible here")
	errUnresolved = errors.New("the runner cannot be resolved; write runs-on as image labels, a key of a literal matrix or the LINUX_RUNNER switch")
)

type workflowJob struct {
	RunsOn   any `yaml:"runs-on"`
	Strategy struct {
		Matrix any `yaml:"matrix"`
	} `yaml:"strategy"`
}

// checkResolved applies the runner placement to the parsed workflow, where an
// alias, an escaped key and a value over several lines are what GitHub reads.
// It complements the line rules, which also see text outside runs-on. A runner
// that cannot be resolved is a problem.
func checkResolved(name, content string, check func(workflowJob) error) []string {
	file := ".github/workflows/" + name + ": "

	var workflow struct {
		Jobs map[string]workflowJob `yaml:"jobs"`
	}

	if err := yaml.Unmarshal([]byte(content), &workflow); err != nil {
		return []string{file + "the jobs cannot be read as YAML, so their runners are unknown"}
	}

	if len(workflow.Jobs) == 0 {
		return []string{file + "no jobs, so no runner was checked"}
	}

	var problems []string

	for _, id := range slices.Sorted(maps.Keys(workflow.Jobs)) {
		if err := check(workflow.Jobs[id]); err != nil {
			problems = append(problems, fmt.Sprintf("%sjob %s: %v (ADR 0026 item 6)", file, id, err))
		}
	}

	return problems
}

// linuxOnly accepts a job of ci.yml whose every possible label is a Linux one.
func linuxOnly(job workflowJob) error {
	if job.RunsOn == nil {
		return errNoRunner
	}

	if job.RunsOn == linuxRunnerSwitch {
		return nil
	}

	values := []any{job.RunsOn}

	if text, ok := job.RunsOn.(string); ok {
		if match := matrixKey.FindStringSubmatch(text); match != nil {
			var err error
			if values, err = matrixValues(job.Strategy.Matrix, match[1]); err != nil {
				return err
			}
		}
	}

	for _, value := range values {
		labels, ok := value.([]any)
		if !ok {
			labels = []any{value}
		}

		if len(labels) == 0 {
			return errUnresolved
		}

		for _, label := range labels {
			text, ok := label.(string)
			if !ok {
				return errUnresolved
			}

			if !linuxLabel.MatchString(text) {
				return fmt.Errorf("the label %q is not a known Linux runner", text)
			}
		}
	}

	return nil
}

// matrixValues returns every value the matrix gives the key, from its list and
// from include. A part that is computed, or no value at all, is an error.
func matrixValues(matrix any, key string) ([]any, error) {
	keys, ok := matrix.(map[string]any)
	if !ok {
		return nil, errUnresolved
	}

	var values []any

	if list, found := keys[key]; found {
		if values, ok = list.([]any); !ok {
			return nil, errUnresolved
		}
	}

	if include, found := keys["include"]; found {
		entries, ok := include.([]any)
		if !ok {
			return nil, errUnresolved
		}

		for _, entry := range entries {
			fields, ok := entry.(map[string]any)
			if !ok {
				return nil, errUnresolved
			}

			if value, found := fields[key]; found {
				values = append(values, value)
			}
		}
	}

	if len(values) == 0 {
		return nil, errUnresolved
	}

	return values, nil
}

// hostedOnly accepts a job of platforms.yml on one GitHub-hosted image label.
func hostedOnly(job workflowJob) error {
	if job.RunsOn == nil {
		return errNoRunner
	}

	if label, ok := job.RunsOn.(string); !ok || !hostedImage.MatchString(label) {
		return errors.New("runs-on is not a GitHub-hosted image label")
	}

	return nil
}
