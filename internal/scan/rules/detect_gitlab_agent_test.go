// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"testing"

	"github.com/secruna/secruna/internal/scan/rules"
)

// glNotAssessed is the record of a pipeline with an include Scan does not
// read.
var glNotAssessed = []rules.Unassessed{{Path: glPath, Reason: "rule_skipped", Detail: "an include of the pipeline is not resolved"}} //nolint:gochecknoglobals // read-only test oracle

// glDigest is a well-formed image digest.
const glDigest = "@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// TestGitLabBypassCases: a script line of a GitLab job that starts an agent
// CLI with a bypass flag of the GitHub rule's list, or claude with bare Bash
// allowed, is a hit at that line with exactly the catalogue's evidence; the
// flag outside an agent call, a narrow allow-list and a constrained sandbox
// are not; an unread include or line is not assessed, never clean
// (scan-rules-catalogue SCN-625, mirror of SCN-605; FR-2.20).
func TestGitLabBypassCases(t *testing.T) {
	t.Parallel()
	keys := []string{"file", "job", "agent", "flag_or_input", "sources"}
	runGitLabCases(t, rules.GitLabAgentBypass{}, "SCN-625", keys, []gitlabCase{
		{
			name: "skip permissions in a merge request job",
			file: `review:
  only: [merge_requests]
  script:
    - echo start
    - claude -p "Review" --dangerously-skip-permissions
`,
			want: []string{glPath + `:5 file=.gitlab-ci.yml job=review agent=claude flag_or_input=claude -p "Review" --dangerously-skip-permissions sources=["merge_request_event"]`},
		},
		{
			name: "permission mode with an equals sign",
			file: `review:
  script:
    - claude -p "Review" --permission-mode=bypassPermissions
`,
			want: []string{glPath + `:3 file=.gitlab-ci.yml job=review agent=claude flag_or_input=claude -p "Review" --permission-mode=bypassPermissions sources=not_assessed`},
		},
		{
			name: "codex yolo in default before_script reaches every job",
			file: `default:
  before_script:
    - codex exec --yolo "fix"
a:
  script: [make a]
b:
  script: [make b]
`,
			want: []string{
				glPath + `:3 file=.gitlab-ci.yml job=a agent=codex flag_or_input=codex exec --yolo "fix" sources=not_assessed`,
				glPath + `:3 file=.gitlab-ci.yml job=b agent=codex flag_or_input=codex exec --yolo "fix" sources=not_assessed`,
			},
		},
		{
			name: "bare Bash and Bash(*) in the allowed tools",
			file: `a:
  script:
    - claude -p "x" --allowedTools Bash
b:
  script:
    - claude -p "x" --allowed-tools "Read,Bash(*)"
`,
			want: []string{
				glPath + `:3 file=.gitlab-ci.yml job=a agent=claude flag_or_input=claude -p "x" --allowedTools Bash sources=not_assessed`,
				glPath + `:6 file=.gitlab-ci.yml job=b agent=claude flag_or_input=claude -p "x" --allowed-tools "Read,Bash(*)" sources=not_assessed`,
			},
		},
		{
			name: "one hit per line in a multi-line block",
			file: `a:
  script:
    - |
      cursor-agent -p "x" --force
      claude -p "y" --dangerously-skip-permissions
`,
			want: []string{glPath + ":3 file=.gitlab-ci.yml job=a agent=cursor-agent flag_or_input=cursor-agent -p \"x\" --force\nclaude -p \"y\" --dangerously-skip-permissions\n sources=not_assessed"},
		},
		{
			name: "narrow tools, accept edits, constrained sandbox, flag in an echo",
			file: `a:
  script:
    - claude -p "x" --permission-mode acceptEdits --allowedTools "Read,Bash(npm test)"
    - codex exec --sandbox workspace-write "y"
    - echo "--dangerously-skip-permissions"
`,
		},
		{
			name: "a hidden template no job extends",
			file: `.tpl:
  script:
    - claude -p "x" --dangerously-skip-permissions
a:
  script: [make]
`,
		},
		{
			name: "an unresolved include is not assessed",
			file: `include:
  - project: acme/pipelines
    file: /agent.yml
a:
  script: [make]
`,
			unassessed: glNotAssessed,
		},
	})
}

// TestGitLabUnpinnedCases: for a GitLab job that calls an agent CLI, an
// image without a digest and a project, remote or component include without
// a commit or integrity pin is a hit at the job with exactly the
// catalogue's evidence; a digest, a commit, an integrity digest, a template
// and a job without an agent are not; an agent job on the runner's default
// image and a pipeline with an include are not assessed, never clean
// (scan-rules-catalogue SCN-626, mirror of SCN-606; FR-2.20).
func TestGitLabUnpinnedCases(t *testing.T) {
	t.Parallel()
	keys := []string{"file", "job", "kind", "reference", "ref", "pin"}
	runGitLabCases(t, rules.GitLabAgentUnpinned{}, "SCN-626", keys, []gitlabCase{
		{
			name: "tag, no tag and latest on agent jobs",
			file: `a:
  image: node:20
  script: [claude -p "x"]
b:
  image: {name: "node"}
  script: [claude -p "x"]
c:
  image: node:latest
  script: [codex exec "x"]
`,
			want: []string{
				glPath + `:1 file=.gitlab-ci.yml job=a kind=image reference=node:20 ref=null pin=exact_version`,
				glPath + `:4 file=.gitlab-ci.yml job=b kind=image reference=node ref=null pin=none`,
				glPath + `:7 file=.gitlab-ci.yml job=c kind=image reference=node:latest ref=null pin=none`,
			},
		},
		{
			name: "an image built from a variable has an unknown pin",
			file: `a:
  image: $CI_REGISTRY_IMAGE:$TAG
  script: [claude -p "x"]
`,
			want: []string{glPath + `:1 file=.gitlab-ci.yml job=a kind=image reference=$CI_REGISTRY_IMAGE:$TAG ref=null pin=unknown`},
		},
		{
			name: "includes pinned and unpinned",
			file: `include:
  - project: acme/pinned
    ref: 0123456789abcdef0123456789abcdef01234567
    file: /a.yml
  - project: acme/branch
    ref: main
    file: [/a.yml, /b.yml]
  - project: acme/tagged
    ref: v1.2.3
    file: /a.yml
  - remote: https://ci.example.com/a.yml
    integrity: sha256-AAAA
  - https://ci.example.com/b.yml
  - component: gitlab.example.com/acme/c/review@1.2
  - component: gitlab.example.com/acme/c/sha@0123456789abcdef0123456789abcdef01234567
  - template: Jobs/SAST.gitlab-ci.yml
review:
  image: node:20` + glDigest + `
  script: [claude -p "x"]
`,
			want: []string{
				glPath + `:17 file=.gitlab-ci.yml job=review kind=component reference=gitlab.example.com/acme/c/review@1.2 ref=1.2 pin=range`,
				glPath + `:17 file=.gitlab-ci.yml job=review kind=project reference=acme/tagged ref=v1.2.3 pin=exact_version`,
				glPath + `:17 file=.gitlab-ci.yml job=review kind=project reference=acme/branch ref=main pin=none`,
				glPath + `:17 file=.gitlab-ci.yml job=review kind=remote reference=https://ci.example.com/b.yml ref=null pin=none`,
			},
			unassessed: glNotAssessed,
		},
		{
			name: "digest image, and a mutable image on a job without an agent",
			file: `review:
  image: registry.example.com/acme/agent` + glDigest + `
  script: [claude -p "x"]
test:
  image: node:latest
  script: [claude --version]
`,
		},
		{
			name: "an agent job on the runner's default image is not assessed",
			file: `review:
  script: [claude -p "x"]
test:
  script: [npm test]
`,
			unassessed: []rules.Unassessed{{Path: glPath, Reason: "rule_skipped", Detail: "the image of an agent job is the runner's default, which is not in the file"}},
		},
	})
}
