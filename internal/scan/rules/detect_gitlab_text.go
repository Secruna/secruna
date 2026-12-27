// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"context"
	"slices"

	"github.com/secruna/secruna/internal/scan/model"
)

// gitlabContributorVariables are the predefined variables whose value a
// merge request author, a branch or tag author, a commit author or a fork
// owner writes. TRIGGER_PAYLOAD and the AI_FLOW_* variables are relayed text
// (gitlabRelayed). CI_COMMIT_REF_SLUG is derived and safe as a shell word;
// labels, milestones, assignees, reviewers and GITLAB_USER_* are left out
// because who can set them in a fork merge request is not established.
var gitlabContributorVariables = []string{ //nolint:gochecknoglobals // immutable table
	"CI_MERGE_REQUEST_TITLE", "CI_MERGE_REQUEST_DESCRIPTION", "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME",
	"CI_COMMIT_REF_NAME", "CI_COMMIT_BRANCH", "CI_COMMIT_TAG", "CI_COMMIT_MESSAGE", "CI_COMMIT_TITLE",
	"CI_COMMIT_DESCRIPTION", "CI_COMMIT_TAG_MESSAGE", "CI_COMMIT_AUTHOR",
	"CI_MERGE_REQUEST_SOURCE_PROJECT_PATH", "CI_MERGE_REQUEST_SOURCE_PROJECT_URL",
	"CI_EXTERNAL_PULL_REQUEST_SOURCE_BRANCH_NAME", "CI_EXTERNAL_PULL_REQUEST_TARGET_BRANCH_NAME",
}

// GitLabUntrustedText is the detector gitlab_untrusted_text of SCN-624: in
// a GitLab CI job that calls an agent CLI, a contributor-controlled
// variable, or a job variable whose value references one, that reaches the
// prompt or an argument of the agent (directly, through a shell variable or
// a file written from it), or that eval, a sh -c or bash -c string, an
// unquoted expansion or a here-document fed to a shell or an interpreter
// uses as code. It walks the lines with the walker of
// bitbucket_untrusted_text; before_script and script share one shell.
type GitLabUntrustedText struct{ gitlabDetector }

// Name is the detector name used in rule files.
func (GitLabUntrustedText) Name() string { return "gitlab_untrusted_text" }

// Detect walks the lines of each GitLab job in model order. A job that
// calls no agent yields no hit; a line the model does not hold, or a script
// file that the job runs, leaves the job not assessed.
func (d GitLabUntrustedText) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	return d.detect(ctx, in, func(g gitlabJob, nodes []model.Node, clis []agentCLI, out *DetectOutput) {
		s := &textStep{job: g.root, files: map[string]string{}, p: gitlabText(g)}
		s.walk(nodes, g.steps, clis)
		if s.unparsed != "" {
			out.Unassessed = append(out.Unassessed, Unassessed{Path: g.file, Reason: s.unparsed, Detail: detailGitLabLine})
		}
		// The file may hold the agent call as well as the sink.
		if s.script {
			out.Unassessed = append(out.Unassessed, Unassessed{Path: g.file, Reason: reasonUnsupported, Detail: detailGitLabScriptFile})
		}
		if s.agent {
			out.Hits = append(out.Hits, s.hits...)
			// A variable the model does not hold may reference contributor
			// text: the agent job is not assessed, never clean.
			if v, ok := g.unreadVar(); ok {
				out.Unassessed = append(out.Unassessed, Unassessed{Path: g.file, Reason: unjudged(v), Detail: detailGitLabVars})
			}
		}
	})
}

// gitlabText is the platform of gitlab_untrusted_text: the source of a
// variable is the name of the contributor variable it holds, directly or
// through the job's variables; an unquoted expansion is a sink.
func gitlabText(g gitlabJob) textPlatform {
	direct := func(name string) string {
		if slices.Contains(gitlabContributorVariables, name) || gitlabRelayed(name) {
			return name
		}
		return ""
	}
	held := map[string]string{}
	for _, kv := range g.env() {
		for _, m := range shell().varRef.FindAllStringSubmatch(kv[1], -1) {
			if src := direct(cmp.Or(m[1], m[2])); src != "" {
				held[kv[0]] = src
				break
			}
		}
	}
	return textPlatform{
		named:    func(name string) string { return cmp.Or(direct(name), held[name]) },
		shellOf:  func(phase string) string { return cmp.Or(map[string]string{"before_script": "script"}[phase], phase) },
		unquoted: true,
		// GitLab writes the webhook body to a file and sets the variable to
		// its path. An agent call that names the path stays a hit: the agent
		// can read the file.
		paths: []string{"$TRIGGER_PAYLOAD", "${TRIGGER_PAYLOAD}"},
		hit: func(s *textStep, n model.Node, i int, sink, src, seg string) DetectHit {
			return DetectHit{
				Subject:  i,
				Location: lineLocation(n),
				Evidence: map[string]model.Value{
					"file":     ghaString(n.File),
					"job":      ghaString(stringAt(s.job, "id")),
					"variable": ghaString(src),
					"sink":     ghaString(sink),
					"line":     ghaString(seg),
				},
			}
		},
	}
}
