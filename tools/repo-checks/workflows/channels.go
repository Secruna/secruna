// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows

import (
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	// pushOnlyIf is the condition of every release.yml job that runs before the
	// channels: on a channels-only dispatch it is skipped.
	pushOnlyIf = "github.event_name == 'push'"
	// channelTag is the release tag a channel job works on.
	channelTag = "${{ github.event_name == 'workflow_dispatch' && inputs.tag || github.ref_name }}"
	// channelTagCheck is the first line of the refusal step of a channel job.
	channelTagCheck = `if ! [[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then echo "::error::not a release tag: $TAG"; exit 1; fi`
	channelRefCheck = `if [ "$EVENT" = workflow_dispatch ]; then test "$REF" = refs/heads/main; else test "$REF" = "refs/tags/$TAG"; fi`
	channelDraft    = `test "$(gh release view "$TAG" --json isDraft --jq .isDraft)" = false`
)

// ChannelGuard returns the only condition on which a channel job of
// release.yml may run although jobs it needs were skipped: public mode, and
// either a tag push on which every job it needs succeeded, or a dispatch on
// main that selected the channel and on which every job it needs was skipped
// (they run on a tag push only).
// Decode the optional inputs object before reading channels: tag-only
// workflows declare no inputs, while dispatch workflows supply this field.
func ChannelGuard(id string, needs []string) string {
	push := make([]string, 0, len(needs))
	skip := make([]string, 0, len(needs))

	for _, need := range needs {
		push = append(push, "needs."+need+".result == 'success'")
		skip = append(skip, "needs."+need+".result == 'skipped'")
	}

	return "${{ !cancelled() && vars.RELEASE_MODE == 'public' && (github.event_name == 'push' && " +
		strings.Join(push, " && ") +
		" || github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main' && contains(format(',{0},', fromJSON(toJSON(inputs)).channels), '," +
		id + ",') && " + strings.Join(skip, " && ") + ") }}"
}

// channelGuarded reports whether a job condition is the channel guard of the job.
func channelGuarded(id, value string, needs []string) bool {
	return len(needs) > 0 && strings.TrimSpace(value) == ChannelGuard(id, needs)
}

// checkDispatch applies the dispatch part of rule W12 to release.yml: when it
// starts on workflow_dispatch, every job runs on a tag push only, or is a
// channel job under ChannelGuard that reads its tag from TAG and refuses
// anything but a published vX.Y.Z release (a dispatch only on main), or
// needs such jobs without a status function in its condition (it is skipped
// with them). A dispatch never reaches the tag check, the build or the draft.
// A release.yml that starts on workflow_dispatch only is not a channels-only
// re-run and is not checked here.
func checkDispatch(content string, report func(int, string, string)) {
	var workflow struct {
		On   yaml.Node            `yaml:"on"`
		Jobs map[string]yaml.Node `yaml:"jobs"`
	}

	if err := yaml.Unmarshal([]byte(content), &workflow); err != nil || mappingValue(workflow.On, "workflow_dispatch") == nil {
		return
	}

	// The dispatch part belongs to the channels-only re-run beside a tag release. A release that starts by hand
	// only (no tag push) is another design: its jobs have no push to be limited to.
	if mappingValue(workflow.On, "push") == nil {
		return
	}

	for id, node := range workflow.Jobs {
		var job struct {
			If    string
			Needs yaml.Node
			Env   map[string]string
			Steps []struct{ Run string }
		}

		if err := node.Decode(&job); err != nil {
			report(node.Line, RuleEnvironment, "release.yml jobs cannot be checked for the dispatch: invalid job")

			continue
		}

		needs := needList(job.Needs)

		switch {
		case strings.TrimSpace(job.If) == pushOnlyIf:
		case channelGuarded(id, job.If, needs):
			if id == "npm-publish" {
				checkNPMDispatch(node, report)
			}
			if job.Env["TAG"] != channelTag {
				report(node.Line, RuleEnvironment, "a channel job reads its tag from TAG: "+channelTag)
			}

			if !channelRefusal(job.Steps) {
				report(node.Line, RuleEnvironment, "a channel job refuses anything but a published vX.Y.Z release, and a dispatch other than on main, in one step")
			}
		case len(needs) > 0 && !statusFunction.MatchString(job.If):
		default:
			report(node.Line, RuleEnvironment, "with workflow_dispatch, a release.yml job runs on a tag push only ("+pushOnlyIf+") or is a channel job under its guard")
		}
	}
}

func channelRefusal(steps []struct{ Run string }) bool {
	for _, step := range steps {
		if strings.Contains(step.Run, channelTagCheck) && strings.Contains(step.Run, channelRefCheck) && strings.Contains(step.Run, channelDraft) {
			return true
		}
	}

	return false
}

// needList reads needs: as a name or a flow or block list.
func needList(node yaml.Node) []string {
	switch node.Kind {
	case yaml.ScalarNode:
		return []string{node.Value}
	case yaml.SequenceNode:
		out := make([]string, 0, len(node.Content))
		for _, item := range node.Content {
			out = append(out, item.Value)
		}

		return out
	case yaml.DocumentNode, yaml.MappingNode, yaml.AliasNode:
		return nil
	default:
		return nil
	}
}
