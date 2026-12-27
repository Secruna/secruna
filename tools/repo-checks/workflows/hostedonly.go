// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows

import (
	"strings"

	"go.yaml.in/yaml/v3"
)

// hostedOnly returns, by job id, why a job counts as a release, signing,
// publishing or deployment job whatever it is called (rule W7): what starts
// its workflow, its environment, its write permissions, its commands. It
// reads decoded values, so no notation hides one. Content that does not parse
// yields nothing here; checkLayout reports it.
func hostedOnly(content, base string) map[string]string {
	reasons := make(map[string]string)

	var document yaml.Node
	if err := yaml.Unmarshal([]byte(content), &document); err != nil || len(document.Content) == 0 {
		return reasons
	}

	top := pairs(document.Content[0])
	started := ""

	for _, entry := range top {
		// A YAML 1.1 reader takes the key on for the boolean true (see onKey).
		if started == "" && (entry.key.Value == "on" || entry.key.Value == "true") {
			started = startReason(entry.value)
		}
	}

	for _, entry := range top {
		if entry.key.Value != "jobs" {
			continue
		}

		for _, job := range pairs(entry.value) {
			reason := started
			for _, field := range pairs(job.value) {
				if reason == "" {
					reason = fieldReason(field, base)
				}
			}

			if reason != "" {
				reasons[job.key.Value] = reason
			}
		}
	}

	return reasons
}

// startReason names the trigger that makes every job of the workflow a
// possible release job. A called workflow is one because a single file does
// not show its callers, and a release workflow can be among them.
func startReason(on *yaml.Node) string {
	events := pairs(on)

	for _, name := range append([]*yaml.Node{on}, on.Content...) {
		if name.Kind == yaml.ScalarNode {
			events = append(events, pair{key: name, value: &yaml.Node{}})
		}
	}

	for _, event := range events {
		switch event.key.Value {
		case "workflow_call":
			return "the workflow can be called by a release workflow (workflow_call)"
		case "release", "deployment":
			return "the workflow starts on the event " + event.key.Value
		case "push":
			for _, filter := range pairs(event.value) {
				if filter.key.Value == "tags" {
					return "the workflow starts on a tag"
				}
			}
		}
	}

	return ""
}

// fieldReason names what one key of a job lets the job release or deploy.
func fieldReason(field pair, base string) string {
	switch field.key.Value {
	case "environment":
		// The three pull_request_target workflows keep the secret they read
		// in an environment; ADR 0026 item 7 lets them use the label.
		if !contains(privilegedWorkflows(), base) {
			return "the job names a deployment environment"
		}
	case "permissions":
		if field.value.Value == "write-all" {
			return "the job has every write permission"
		}

		for _, scope := range pairs(field.value) {
			if scope.value.Value == "write" && !contains(reportingScopes(), scope.key.Value) {
				return "the job has the permission " + scope.key.Value + ": write"
			}
		}
	case "steps":
		for _, step := range field.value.Content {
			for _, part := range pairs(step) {
				if text := commandText(part.value.Value); (part.key.Value == "run" || part.key.Value == "uses") &&
					(publishCommand.MatchString(text) || signingStep.MatchString(text)) {
					return "a step signs or publishes"
				}
			}
		}
	}

	return ""
}

// reportingScopes are the write permissions that only report a result. Every
// other one, a scope that is unknown here included, can release or deploy.
func reportingScopes() []string {
	return []string{"checks", "issues", "pull-requests", "security-events", "statuses"}
}

// commandText joins the lines of a script, without comments, so that a
// command split over lines reads as one.
func commandText(script string) string {
	lines := strings.Split(strings.ReplaceAll(script, "\\\n", " "), "\n")
	for index, line := range lines {
		lines[index] = stripComment(line)
	}

	return strings.Join(strings.Fields(strings.Join(lines, " ")), " ")
}
