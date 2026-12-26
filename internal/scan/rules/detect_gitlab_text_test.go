// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
)

// TestGitLabTextEvidenceKeys: a hit carries exactly the evidence fields of
// the catalogue entry of SCN-624 and the file and line of the script line,
// through the shared detector harness.
func TestGitLabTextEvidenceKeys(t *testing.T) {
	t.Parallel()
	out := dettest.Run(t, rules.GitLabUntrustedText{}, gitlabInput(t, "SCN-624", `review:
  script:
    - echo start
    - claude -p "Review $CI_MERGE_REQUEST_TITLE"
`))
	if len(out.Hits) != 1 {
		t.Fatalf("got %d hits, want 1", len(out.Hits))
	}
	h := out.Hits[0]
	var keys []string
	for k := range h.Evidence {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if diff := cmp.Diff([]string{"file", "job", "line", "sink", "variable"}, keys); diff != "" {
		t.Errorf("evidence keys (-want +got):\n%s", diff)
	}
	if h.Location.Path != glPath || h.Location.Line != 4 {
		t.Errorf("location = %+v, want %s:4", h.Location, glPath)
	}
}

// TestGitLabTextCases: in a GitLab job that calls an agent CLI, a
// contributor-controlled variable, or a job variable that references one,
// that reaches the agent's prompt or arguments, eval, a sh -c string, an
// unquoted expansion or a here-document fed to an interpreter is a hit; a
// quoted use outside the agent call, a derived or unlisted variable and a job
// without an agent are not; a line the model does not hold is not assessed,
// never clean (scan-rules-catalogue SCN-624; FR-2.20).
func TestGitLabTextCases(t *testing.T) {
	t.Parallel()
	keys := []string{"job", "variable", "sink", "line"}
	mr := "  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n"
	runGitLabCases(t, rules.GitLabUntrustedText{}, "SCN-624", keys, []gitlabCase{
		{
			name: "the title in the prompt",
			file: "review:\n" + mr + `  script:
    - claude -p "Review $CI_MERGE_REQUEST_TITLE"
`,
			want: []string{glPath + `:5 job=review variable=CI_MERGE_REQUEST_TITLE sink=prompt line=claude -p "Review $CI_MERGE_REQUEST_TITLE"`},
		},
		{
			name: "the commit message in an option of the agent",
			file: "review:\n" + mr + `  script:
    - claude -p "Review" --append-system-prompt=$CI_COMMIT_MESSAGE
`,
			want: []string{glPath + `:5 job=review variable=CI_COMMIT_MESSAGE sink=args line=claude -p "Review" --append-system-prompt=$CI_COMMIT_MESSAGE`},
		},
		{
			name: "a global variable that references the description",
			file: `variables:
  ABOUT: "MR text: $CI_MERGE_REQUEST_DESCRIPTION"
review:
  script:
    - codex exec "$ABOUT"
`,
			want: []string{glPath + `:5 job=review variable=CI_MERGE_REQUEST_DESCRIPTION sink=prompt line=codex exec "$ABOUT"`},
		},
		{
			name: "a shell variable set in before_script reaches the prompt in script",
			file: `review:
  before_script:
    - T="$CI_MERGE_REQUEST_TITLE"
  script:
    - claude -p "Review $T"
`,
			want: []string{glPath + `:5 job=review variable=CI_MERGE_REQUEST_TITLE sink=prompt line=claude -p "Review $T"`},
		},
		{
			name: "a shell variable of script does not reach after_script",
			file: `review:
  script:
    - T="$CI_MERGE_REQUEST_TITLE"
  after_script:
    - claude -p "Summarise $T"
`,
		},
		{
			name: "a file written from the trigger payload is read into the prompt",
			file: `mention:
  script:
    - jq -r .object_attributes.note "$TRIGGER_PAYLOAD" > note.txt
    - claude -p "$(cat note.txt)"
`,
			want: []string{glPath + `:4 job=mention variable=TRIGGER_PAYLOAD sink=prompt line=claude -p "$(cat note.txt)"`},
		},
		{
			name: "eval and sh -c of contributor text in an agent job",
			file: `review:
  script:
    - eval "echo $CI_COMMIT_TAG_MESSAGE"
    - sh -c "echo $CI_COMMIT_AUTHOR"
    - claude -p "Review"
`,
			want: []string{
				glPath + `:3 job=review variable=CI_COMMIT_TAG_MESSAGE sink=eval line=eval "echo $CI_COMMIT_TAG_MESSAGE"`,
				glPath + `:4 job=review variable=CI_COMMIT_AUTHOR sink=shell_string line=sh -c "echo $CI_COMMIT_AUTHOR"`,
			},
		},
		{
			name: "an unquoted expansion in an agent job",
			file: `review:
  script:
    - git checkout $CI_COMMIT_BRANCH
    - claude -p "Review"
`,
			want: []string{glPath + `:3 job=review variable=CI_COMMIT_BRANCH sink=unquoted line=git checkout $CI_COMMIT_BRANCH`},
		},
		{
			name: "a here-document that expands the commit title into python",
			file: `review:
  script:
    - |
      python3 <<EOF
      print("$CI_COMMIT_TITLE")
      EOF
    - claude -p "Review"
`,
			want: []string{glPath + `:3 job=review variable=CI_COMMIT_TITLE sink=heredoc line=python3 <<EOF`},
		},
		{
			name: "agent prompt inside a quoted shell here-document",
			file: `review:
  script:
    - |
      bash <<'EOF'
      claude -p "$CI_MERGE_REQUEST_TITLE"
      EOF
`,
			want: []string{glPath + `:3 job=review variable=CI_MERGE_REQUEST_TITLE sink=prompt line=claude -p "$CI_MERGE_REQUEST_TITLE"`},
		},
		{
			name: "quoted uses, prefix assignments, single quotes and unlisted variables are not matched",
			file: `review:
  script:
    - echo "Reviewing $CI_MERGE_REQUEST_TITLE on $CI_COMMIT_REF_NAME"
    - TITLE=$CI_MERGE_REQUEST_TITLE make check
    - claude -p 'Literal $CI_MERGE_REQUEST_TITLE'
    - claude -p "Review $CI_COMMIT_REF_SLUG for $GITLAB_USER_NAME, labels $CI_MERGE_REQUEST_LABELS"
`,
		},
		{
			name: "contributor text in a job without an agent",
			file: `notes:
  script:
    - eval "$CI_COMMIT_MESSAGE"
`,
		},
		{
			name: "a script line the model does not hold is not assessed",
			file: `.tpl:
  script: [claude -p "$CI_MERGE_REQUEST_TITLE"]
review:
  script:
    - !reference [.tpl, script]
`,
			unassessed: []rules.Unassessed{{Path: glPath, Reason: "rule_skipped", Detail: "a script line of the job cannot be read"}},
		},
		{
			name: "an unresolved include is not assessed",
			file: `include:
  - remote: https://ci.example.com/agent.yml
review:
  script: [claude -p "Review"]
`,
			unassessed: []rules.Unassessed{{Path: glPath, Reason: "rule_skipped", Detail: "an include of the pipeline is not resolved"}},
		},
		{
			name: "a long-form job variable that references the title",
			file: `review:
  variables:
    ABOUT: {value: "$CI_MERGE_REQUEST_TITLE", description: the title}
  script:
    - claude -p "$ABOUT"
`,
			want: []string{glPath + `:5 job=review variable=CI_MERGE_REQUEST_TITLE sink=prompt line=claude -p "$ABOUT"`},
		},
		{
			name: "a job variable the model does not hold is not assessed",
			file: `review:
  variables:
    ABOUT: {value: [a, b]}
  script:
    - claude -p "$ABOUT"
`,
			unassessed: []rules.Unassessed{{Path: glPath, Reason: "input_unparsed", Detail: "a variable of the agent job cannot be read"}},
		},
		{
			name: "a test, a case word and an assignment do not split their words",
			file: `review:
  script:
    - if [[ $CI_COMMIT_BRANCH == main && -n $CI_COMMIT_TAG ]]; then echo main; fi
    - '[[ $CI_COMMIT_TITLE =~ wip|draft ]] && exit 0'
    - case $CI_COMMIT_REF_NAME in main) echo main ;; esac
    - if true; then T=$CI_COMMIT_TITLE; fi
    - claude -p "Review"
`,
		},
		{
			name: "a command after a test or a case word splits its words",
			file: `review:
  script:
    - '[[ -n $CI_COMMIT_TAG ]] && git checkout $CI_COMMIT_TAG'
    - case $CI_COMMIT_REF_NAME in main) mkdir $CI_COMMIT_BRANCH ;; esac
    - '[[ -n $(git branch --list $CI_COMMIT_TITLE) ]]'
    - echo [[ $CI_COMMIT_MESSAGE ]]
    - claude -p "Review"
`,
			want: []string{
				glPath + `:3 job=review variable=CI_COMMIT_TAG sink=unquoted line=git checkout $CI_COMMIT_TAG`,
				glPath + `:4 job=review variable=CI_COMMIT_BRANCH sink=unquoted line=case $CI_COMMIT_REF_NAME in main) mkdir $CI_COMMIT_BRANCH`,
				glPath + `:5 job=review variable=CI_COMMIT_TITLE sink=unquoted line=[[ -n $(git branch --list $CI_COMMIT_TITLE) ]]`,
				glPath + `:6 job=review variable=CI_COMMIT_MESSAGE sink=unquoted line=echo [[ $CI_COMMIT_MESSAGE ]]`,
			},
		},
		{
			name: "a test that is not closed exempts nothing",
			file: `review:
  script:
    - |
      [[ -n $CI_COMMIT_TAG
      claude -p "$CI_COMMIT_TITLE"
`,
			want: []string{
				glPath + `:3 job=review variable=CI_COMMIT_TAG sink=unquoted line=[[ -n $CI_COMMIT_TAG`,
				glPath + `:3 job=review variable=CI_COMMIT_TITLE sink=prompt line=claude -p "$CI_COMMIT_TITLE"`,
			},
		},
		{
			name: "an unquoted use in a quoted command substitution",
			file: `review:
  script:
    - echo "log $(git log $CI_COMMIT_BRANCH)"
    - LOG="$(git log "$(basename $CI_COMMIT_TAG)")"
    - 'echo "log ` + "`git log $CI_COMMIT_TITLE`" + `"'
    - claude -p "Review"
`,
			want: []string{
				glPath + `:3 job=review variable=CI_COMMIT_BRANCH sink=unquoted line=echo "log $(git log $CI_COMMIT_BRANCH)"`,
				glPath + `:4 job=review variable=CI_COMMIT_TAG sink=unquoted line=LOG="$(git log "$(basename $CI_COMMIT_TAG)")"`,
				glPath + `:5 job=review variable=CI_COMMIT_TITLE sink=unquoted line=echo "log ` + "`git log $CI_COMMIT_TITLE`" + `"`,
			},
		},
		{
			name: "a quoted use in a quoted command substitution",
			file: `review:
  script:
    - echo "log $(git log "$CI_COMMIT_BRANCH")"
    - jq -r .note "$TRIGGER_PAYLOAD" > note.txt
    - echo "note $(cat note.txt)"
    - claude -p "Review"
`,
		},
		{
			name: "quoted command substitutions nested too deeply are not assessed",
			file: `review:
  script:
    - echo "$(a "$(b "$(c "$(d "$(e $CI_COMMIT_TITLE)")")")")"
    - claude -p "Review"
`,
			unassessed: []rules.Unassessed{{Path: glPath, Reason: "rule_skipped", Detail: "a script line of the job cannot be read"}},
		},
		{
			name: "the payload path as a word is not text, what is read from it is",
			file: `mention:
  script:
    - cat $TRIGGER_PAYLOAD
    - mkdir $(jq -r .title ${TRIGGER_PAYLOAD})
    - claude -p "Answer the note in $TRIGGER_PAYLOAD"
`,
			want: []string{
				glPath + `:4 job=mention variable=TRIGGER_PAYLOAD sink=unquoted line=mkdir $(jq -r .title ${TRIGGER_PAYLOAD})`,
				glPath + `:5 job=mention variable=TRIGGER_PAYLOAD sink=prompt line=claude -p "Answer the note in $TRIGGER_PAYLOAD"`,
			},
		},
		{
			name: "an agent call in an if block",
			file: `review:
  script:
    - |
      if [ -n "$CI_COMMIT_TAG" ]; then
        T="$CI_COMMIT_TITLE"
      else T="$CI_COMMIT_MESSAGE"
      fi
      if true; then claude -p "$T"; fi
`,
			want: []string{glPath + `:3 job=review variable=CI_COMMIT_MESSAGE sink=prompt line=then claude -p "$T"`},
		},
		{
			name: "an unreadable variable in a job without an agent",
			file: `notes:
  variables:
    ABOUT: [a, b]
  script:
    - echo "$ABOUT"
`,
		},
	})
}

// TestGitLabTextRepositoryScript: a script file that a job runs may hold the
// agent call or the sink, so the job is not assessed, with or without an
// agent call in its own lines; an installed program or an inline script is
// read or judged as before.
func TestGitLabTextRepositoryScript(t *testing.T) {
	t.Parallel()
	unread := []rules.Unassessed{{Path: glPath, Reason: "rule_skipped", Detail: "a script file that the job runs is not read"}}
	for _, tc := range []struct {
		line string
		want []rules.Unassessed
	}{
		{"./ci/review.sh", unread},
		{"ci/review", unread},
		{"review.sh --all", unread},
		{"$CI_PROJECT_DIR/ci/review.sh", unread},
		{"MODE=fast bash -e ci/review.sh", unread},
		{"sh < ci/review.sh", unread},
		{"source ci/env.sh", unread},
		{". ci/env.sh", unread},
		{"if true; then ./ci/review.sh; fi", unread},
		{"/usr/bin/make check", nil},
		{"$HOME/.local/bin/claude -p Review", nil},
		{"~/bin/tool check", nil},
		{"bash -c 'echo done'", nil},
		{"bash --version", nil},
		{"cat ci/review.sh", nil},
	} {
		for _, agent := range []string{"", "    - claude -p Review\n"} {
			t.Run(tc.line+agent, func(t *testing.T) {
				t.Parallel()
				out := dettest.Run(t, rules.GitLabUntrustedText{}, gitlabInput(t, "SCN-624", "review:\n  script:\n    - "+tc.line+"\n"+agent))
				if len(out.Hits) != 0 {
					t.Errorf("got %d hits, want none", len(out.Hits))
				}
				if diff := cmp.Diff(tc.want, out.Unassessed); diff != "" {
					t.Errorf("unassessed (-want +got):\n%s", diff)
				}
			})
		}
	}
}

// TestGitLabTextIgnoresOtherPlatforms: the GitLab text detector reads only
// nodes of the GitLab parser, and the Bitbucket text detector reads none of
// them.
func TestGitLabTextIgnoresOtherPlatforms(t *testing.T) {
	t.Parallel()
	in := gitlabInput(t, "SCN-644", `review:
  script:
    - claude -p "Review $CI_MERGE_REQUEST_TITLE"
`)
	out, err := rules.BitbucketUntrustedText{}.Detect(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Hits) != 0 || len(out.Unassessed) != 0 {
		t.Errorf("bitbucket_untrusted_text on GitLab nodes: %d hits, %v", len(out.Hits), out.Unassessed)
	}
}

// TestGitLabTextUnknownVariableMap distinguishes an unreadable environment
// from a known empty environment in a job that calls an agent.
func TestGitLabTextUnknownVariableMap(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		env  model.Value
		want []rules.Unassessed
	}{
		{"empty", model.NewMap(nil, model.Loc{}), nil},
		{"unknown", model.NewUnknown("input_unparsed", model.Loc{}), []rules.Unassessed{{Path: glPath, Reason: "input_unparsed", Detail: "a variable of the agent job cannot be read"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := gitlabInput(t, "SCN-624", "review:\n  script: [claude -p \"$ABOUT\"]\n")
			nodes := in.Nodes.Nodes()
			for i := range nodes {
				if nodes[i].Kind != model.KindCIJob {
					continue
				}
				for j := range nodes[i].Fields {
					if nodes[i].Fields[j].Key == "reachable_variables" {
						nodes[i].Fields[j].Value = model.NewMap([]model.Member{{Key: "env", Value: tc.env}}, model.Loc{})
					}
				}
			}
			in.Nodes = model.NewIndex(nodes...)
			out := dettest.Run(t, rules.GitLabUntrustedText{}, in)
			if len(out.Hits) != 0 {
				t.Errorf("got %d hits without a known contributor variable", len(out.Hits))
			}
			if diff := cmp.Diff(tc.want, out.Unassessed); diff != "" {
				t.Errorf("unassessed (-want +got):\n%s", diff)
			}
		})
	}
}
