// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/parse/cibitbucket"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
)

// FuzzBitbucketText: any script text of a custom-pipeline step, read as a
// block scalar, is walked by the text and the fetch detector without a
// panic, with the same output twice and with no more hits, and no longer
// evidence, than the script has bytes.
func FuzzBitbucketText(f *testing.F) {
	for _, s := range []string{
		`claude -p "$X"`, "python3 <<EOF\n$X\nEOF\n", "cat <<< x <<'A'\nA\n", `eval "$(git log -1)"`,
		`a | claude -p 'x' < f > g`, `$($($(`, `X=$(curl /pullrequests) && bash -c "$X"`, "\\'\"$(')",
		"(cd a && git fetch origin $X) > f\nclaude -p x", "((((git fetch $X", "a) git checkout $X ;; b) popd",
		`sh -c 'eval "git fetch $X"; claude -p x'`, "f() { git fetch $1; }\nf $X | read -r Y <f", "timeout env sudo -u",
		"pushd a; for y in $X; do git clone $y; done",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, script string) {
		if len(script) > 4096 || strings.ContainsAny(script, "\r\t") {
			return
		}
		var b strings.Builder
		b.WriteString("pipelines:\n  custom:\n    p:\n      - variables:\n          - name: X\n      - step:\n          script:\n            - |\n")
		for _, l := range strings.Split(script, "\n") {
			b.WriteString("              " + l + "\n")
		}
		in := textInputOrSkip(t, b.String())
		if in == nil {
			return
		}
		for _, d := range []rules.Detector{rules.BitbucketUntrustedText{}, rules.BitbucketUntrustedFetch{}} {
			a, errA := d.Detect(t.Context(), *in)
			c, errC := d.Detect(t.Context(), *in)
			if (errA == nil) != (errC == nil) || len(a.Hits) != len(c.Hits) || !slices.Equal(a.Unassessed, c.Unassessed) {
				t.Fatalf("%s: two runs differ: %v %v", d.Name(), errA, errC)
			}
			if len(a.Hits) > len(script) {
				t.Fatalf("%s: %d hits from %d bytes", d.Name(), len(a.Hits), len(script))
			}
			for _, h := range a.Hits {
				for _, k := range []string{"line", "fetch_command", "ref_expression"} {
					if v, _ := h.Evidence[k].Str(); len(v) > len(script) {
						t.Fatalf("%s: %s is longer than the script", d.Name(), k)
					}
				}
			}
		}
	})
}

// textInputOrSkip is textInput for fuzzing: nil when the file does not
// parse, which is the parser's concern.
func textInputOrSkip(t *testing.T, file string) *rules.DetectInput {
	t.Helper()
	p := cibitbucket.Parse(t.Context(), cibitbucket.Input{Unit: "local/acme-app", Path: bbPath, Data: []byte(file)})
	if len(p.Nodes) == 0 {
		return nil
	}
	in := textInput(t, file)
	return &in
}

// textInput models one bitbucket-pipelines.yml with the Bitbucket parser
// and the params of rules/SCN-644.yaml.
func textInput(t *testing.T, file string) rules.DetectInput {
	t.Helper()
	in := fetchInput(t, file)
	in.Rule = rules.RuleRef{ID: "SCN-644", Version: 1}
	return in
}

// textView is the part of a hit the tests compare.
func textView(h rules.DetectHit) string {
	ev := func(k string) string {
		v, ok := h.Evidence[k]
		if !ok {
			return "<none>"
		}
		if s, isStr := v.Str(); isStr {
			return s
		}
		return v.String()
	}
	return fmt.Sprintf("%s:%d pipeline=%s step=%s source=%s sink=%s line=%s",
		h.Location.Path, h.Location.Line, ev("pipeline"), ev("step"), ev("source"), ev("sink"), ev("line"))
}

// TestBitbucketTextCases: contributor-controlled text (custom-pipeline
// variables, the pull-request API, git log, the merge commit message) that
// reaches the prompt or an argument of an agent CLI, or eval, sh -c or a
// here-document, in an agent step of Bitbucket Pipelines
// (scan-rules-catalogue SCN-644; FR-2.20).
func TestBitbucketTextCases(t *testing.T) {
	t.Parallel()
	const custom = `pipelines:
  custom:
    ai-triage:
      - variables:
          - name: PR_TITLE
      - step:
          name: triage
          script:
`
	const push = `pipelines:
  branches:
    main:
      - step:
          name: triage
          script:
`
	const pr = `pipelines:
  pull-requests:
    '**':
      - step:
          name: triage
          script:
`
	const api = `https://api.bitbucket.org/2.0/repositories/acme/app/pullrequests/$BITBUCKET_PR_ID`
	cases := []struct {
		name, file string
		want       []string
		unassessed []rules.Unassessed
	}{
		{
			name: "custom variable in the prompt",
			file: custom + `            - claude -p "Triage this request, $PR_TITLE"
`,
			want: []string{bbPath + ":9 pipeline=custom/ai-triage step=triage source=custom_variable sink=prompt line=claude -p \"Triage this request, $PR_TITLE\""},
		},
		{
			name: "pull-request API through a shell variable",
			file: pr + `            - TITLE=$(curl -s "` + api + `" | jq -r .title)
            - codex exec "Review the change titled $TITLE"
`,
			want: []string{bbPath + ":8 pipeline=pull-requests/** step=triage source=pr_api sink=prompt line=codex exec \"Review the change titled $TITLE\""},
		},
		{
			name: "git log in a command substitution",
			file: push + `            - claude -p "Write release notes for $(git log -20 --format=%s)"
`,
			want: []string{bbPath + ":7 pipeline=branches/main step=triage source=git_log sink=prompt line=claude -p \"Write release notes for $(git log -20 --format=%s)\""},
		},
		{
			name: "merge commit message in a pull-requests run",
			file: pr + `            - MSG=$(git log -1 --format=%B)
            - claude -p "Check the merge, ${MSG}"
`,
			want: []string{bbPath + ":8 pipeline=pull-requests/** step=triage source=merge_message sink=prompt line=claude -p \"Check the merge, ${MSG}\""},
		},
		{
			name: "file written from the pull-request API, read into the prompt",
			file: pr + `            - curl -s "` + api + `/comments" > comments.json
            - claude -p "$(cat comments.json)"
`,
			want: []string{bbPath + ":8 pipeline=pull-requests/** step=triage source=pr_api sink=prompt line=claude -p \"$(cat comments.json)\""},
		},
		{
			name: "file fed to the agent on standard input",
			file: push + `            - git log -10 > log.txt
            - claude -p "Summarise these commits" < log.txt
`,
			want: []string{bbPath + ":8 pipeline=branches/main step=triage source=git_log sink=prompt line=claude -p \"Summarise these commits\" < log.txt"},
		},
		{
			name: "git log piped into the agent",
			file: push + `            - git log -10 --format=%B | claude -p "Summarise these commits"
`,
			want: []string{bbPath + ":7 pipeline=branches/main step=triage source=git_log sink=prompt line=claude -p \"Summarise these commits\""},
		},
		{
			name: "custom variable in an option of the agent",
			file: custom + `            - claude -p "Triage" --append-system-prompt="$PR_TITLE"
`,
			want: []string{bbPath + ":9 pipeline=custom/ai-triage step=triage source=custom_variable sink=args line=claude -p \"Triage\" --append-system-prompt=\"$PR_TITLE\""},
		},
		{
			name: "eval in an agent step",
			file: custom + `            - eval "echo $PR_TITLE"
            - claude -p "Triage"
`,
			want: []string{bbPath + ":9 pipeline=custom/ai-triage step=triage source=custom_variable sink=eval line=eval \"echo $PR_TITLE\""},
		},
		{
			name: "bash -c string in an agent step",
			file: custom + `            - bash -c "echo $PR_TITLE > title.txt"
            - claude -p "Triage"
`,
			want: []string{bbPath + ":9 pipeline=custom/ai-triage step=triage source=custom_variable sink=shell_string line=bash -c \"echo $PR_TITLE > title.txt\""},
		},
		{
			name: "here-document fed to an interpreter",
			file: custom + `            - |
              python3 <<EOF
              print("$PR_TITLE")
              EOF
            - claude -p "Triage"
`,
			want: []string{bbPath + ":9 pipeline=custom/ai-triage step=triage source=custom_variable sink=heredoc line=python3 <<EOF"},
		},
		{
			name: "here-document fed to a shell",
			file: custom + `            - |
              bash <<EOF
              echo "$PR_TITLE"
              EOF
            - claude -p "x"
`,
			want: []string{bbPath + ":9 pipeline=custom/ai-triage step=triage source=custom_variable sink=heredoc line=bash <<EOF"},
		},
		{
			name: "here-document fed to a shell reading commands from stdin",
			file: custom + `            - |
              sh -s -- x <<-EOF
              echo "$PR_TITLE"
              EOF
            - claude -p "x"
`,
			want: []string{bbPath + ":9 pipeline=custom/ai-triage step=triage source=custom_variable sink=heredoc line=sh -s -- x <<-EOF"},
		},
		{
			name: "here-document is input of the -c command, not code",
			file: custom + `            - |
              sh -c "cat > title.txt" <<EOF
              $PR_TITLE
              EOF
            - claude -p "x"
`,
		},
		{
			name: "quoted here-document delimiter fed to a shell",
			file: custom + `            - |
              bash <<'EOF'
              echo "$PR_TITLE"
              EOF
            - claude -p "x"
`,
		},
		{
			name: "here-document fed to the agent",
			file: custom + `            - |
              claude -p <<EOF
              Triage this request, $PR_TITLE
              EOF
`,
			want: []string{bbPath + ":9 pipeline=custom/ai-triage step=triage source=custom_variable sink=prompt line=claude -p <<EOF"},
		},
		{
			name: "agent in after-script, variable set in script is gone",
			file: pr + `            - TITLE=$(curl -s "` + api + `" | jq -r .title)
          after-script:
            - claude -p "Summarise $TITLE"
`,
		},
		{
			name: "built-in branch variable is not contributor text",
			file: push + `            - claude -p "Review the branch $BITBUCKET_BRANCH"
`,
		},
		{
			name: "single-quoted text is not expanded",
			file: custom + `            - claude -p 'Triage the request named in $PR_TITLE'
            - bash -c 'echo "$PR_TITLE"'
`,
		},
		{
			name: "quoted here-document delimiter",
			file: custom + `            - |
              python3 <<'EOF'
              print("$PR_TITLE")
              EOF
            - claude -p "Triage"
`,
		},
		{
			name: "eval of contributor text in a step without an agent",
			file: custom + `            - eval "echo $PR_TITLE"
`,
		},
		{
			name: "unquoted expansion outside a sink",
			file: custom + `            - echo $PR_TITLE
            - claude -p "Triage"
`,
		},
		{
			name: "variable overwritten with a literal before the agent",
			file: pr + `            - TITLE=$(curl -s "` + api + `" | jq -r .title)
            - TITLE=fixed
            - claude -p "Review $TITLE"
`,
		},
		{
			name: "custom variable overwritten with a literal before the agent",
			file: custom + `            - PR_TITLE=fixed
            - claude -p "Triage $PR_TITLE"
`,
		},
		{
			name: "custom variable overwritten in script, used in after-script",
			file: custom + `            - PR_TITLE=fixed
          after-script:
            - claude -p "Triage $PR_TITLE"
`,
			want: []string{bbPath + ":11 pipeline=custom/ai-triage step=triage source=custom_variable sink=prompt line=claude -p \"Triage $PR_TITLE\""},
		},
		{
			name: "git log of a pull-request run without -1 is the log",
			file: pr + `            - claude -p "Summarise $(git log --format=%B -5)"
`,
			want: []string{bbPath + ":7 pipeline=pull-requests/** step=triage source=git_log sink=prompt line=claude -p \"Summarise $(git log --format=%B -5)\""},
		},
		{
			name: "unparsed script line in an agent step",
			file: custom + `            - {weird: value}
            - claude -p "Triage"
`,
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "input_unparsed", Detail: "a script line of the step cannot be judged"}},
		},
		{
			name: "agent call that YAML reads as a mapping",
			file: custom + `            - claude -p "Triage: $PR_TITLE"
`,
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "input_unparsed", Detail: "a script line of the step cannot be judged"}},
		},
		{
			name: "pipe in a step that reads contributor text",
			file: pr + `            - curl -s "` + api + `" > pr.json
            - pipe: acme/review-pipe:1.0.0
`,
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "rule_skipped", Detail: "a pipe in a step that reads contributor text may run an agent"}},
		},
		{
			name: "custom-pipeline variables that cannot be read",
			file: `pipelines:
  custom:
    ai-triage:
      - variables: weird
      - step:
          script:
            - claude -p "Triage $PR_TITLE"
`,
			unassessed: []rules.Unassessed{{Path: bbPath, Reason: "input_unparsed", Detail: "the custom-pipeline variables of the agent step cannot be read"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out := dettest.Run(t, rules.BitbucketUntrustedText{}, textInput(t, tc.file))
			var got []string
			for _, h := range out.Hits {
				got = append(got, textView(h))
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("hits (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.unassessed, out.Unassessed); diff != "" {
				t.Errorf("unassessed (-want +got):\n%s", diff)
			}
		})
	}
}

// TestBitbucketTextEvidenceKeys checks the declared evidence fields and
// current command-text and location representation of SCN-644, with the
// caller of the API reported as not assessed.
func TestBitbucketTextEvidenceKeys(t *testing.T) {
	t.Parallel()
	out := dettest.Run(t, rules.BitbucketUntrustedText{}, textInput(t, `pipelines:
  custom:
    ai-triage:
      - variables:
          - name: PR_TITLE
      - step:
          script:
            - echo start
            - claude -p "Triage $PR_TITLE"
`))
	if len(out.Hits) != 1 {
		t.Fatalf("got %d hits, want 1", len(out.Hits))
	}
	h := out.Hits[0]
	want := []string{"api_caller", "file", "line", "pipeline", "sink", "source", "step"}
	if diff := cmp.Diff(want, slices.Sorted(maps.Keys(h.Evidence))); diff != "" {
		t.Errorf("evidence keys (-want +got):\n%s", diff)
	}
	var cat rules.Catalogue
	set, err := cat.All()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(set, func(r *rules.Rule) bool { return r.ID == "SCN-644" })
	if i < 0 {
		t.Fatal("SCN-644 is not a built-in rule")
	}
	if diff := cmp.Diff(want, slices.Sorted(maps.Keys(set[i].Report.Evidence))); diff != "" {
		t.Errorf("evidence fields of the rule file (-want +got):\n%s", diff)
	}
	// line is the text of the matched command; its number is in the location.
	if s, _ := h.Evidence["line"].Str(); s != `claude -p "Triage $PR_TITLE"` {
		t.Errorf("line = %q, want the command text", s)
	}
	if s, _ := h.Evidence["api_caller"].Str(); s != "not_assessed" {
		t.Errorf("api_caller = %v, want not_assessed", h.Evidence["api_caller"])
	}
	if s, _ := h.Evidence["step"].Str(); s != "custom/ai-triage/0" {
		t.Errorf("step of an unnamed step = %q, want its id", s)
	}
	if h.Location.Path != bbPath || h.Location.Line != 9 {
		t.Errorf("location = %+v, want the agent line %s:9", h.Location, bbPath)
	}
}

// TestBitbucketTextShellDocuments checks shell bodies, data-only documents,
// source propagation and isolation of child-shell assignments.
func TestBitbucketTextShellDocuments(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, script string
		want         []string
	}{
		{"quoted prompt", "bash <<'EOF'\nclaude -p \"$PR_TITLE\"\nEOF", []string{"prompt"}},
		{"double quoted delimiter", "bash <<\"EOF\"\nclaude -p \"$PR_TITLE\"\nEOF", []string{"prompt"}},
		{"expanded prompt", "bash <<EOF\nclaude -p \"$PR_TITLE\"\nEOF", []string{"heredoc", "prompt"}},
		{"eval and agent inside", "sh -s -- x <<'EOF'\neval \"$PR_TITLE\"\nclaude -p fixed\nEOF", []string{"eval"}},
		{"local source", "bash <<'EOF'\nTITLE=$(git log -5 --format=%s)\nclaude -p \"$TITLE\"\nEOF", []string{"prompt"}},
		{"nested shells", "bash <<'OUTER'\nsh <<'INNER'\nclaude -p \"$PR_TITLE\"\nINNER\nOUTER", []string{"prompt"}},
		{"literal prompt", "bash <<'EOF'\nclaude -p '$PR_TITLE'\nEOF", nil},
		{"quoted echo", "bash <<'EOF'\necho \"$PR_TITLE\"\nEOF\nclaude -p fixed", nil},
		{"no agent", "bash <<'EOF'\neval \"$PR_TITLE\"\nEOF", nil},
		{"data for cat", "cat <<'EOF'\nclaude -p \"$PR_TITLE\"\nEOF", nil},
		{"data for python", "python3 <<'EOF'\nclaude -p \"$PR_TITLE\"\nEOF", nil},
		{"data for command string", "sh -c cat <<'EOF'\nclaude -p \"$PR_TITLE\"\nEOF", nil},
		{"data for script file", "bash script.sh <<'EOF'\nclaude -p \"$PR_TITLE\"\nEOF", nil},
		{"assignment of two lines before the agent", "P=\"a\nb\" claude -p \"$PR_TITLE\"", []string{"prompt"}},
		{"value of two lines", "TITLE=\"Review:\n$PR_TITLE\"\nclaude -p \"$TITLE\"", []string{"prompt"}},
		{"expanded document of a shell after a keyword", "if true; then bash <<EOF\necho $PR_TITLE\nEOF\nfi\nclaude -p fixed", []string{"heredoc"}},
		{"option with an argument", "bash -euo pipefail <<'EOF'\nclaude -p \"$PR_TITLE\"\nEOF", []string{"prompt"}},
		{"plus option with an argument", "bash +o posix <<'EOF'\nclaude -p \"$PR_TITLE\"\nEOF", []string{"prompt"}},
		{"long options", "bash --norc --rcfile x <<'EOF'\nclaude -p \"$PR_TITLE\"\nEOF", []string{"prompt"}},
		{"end of options", "bash -- <<'EOF'\nclaude -p \"$PR_TITLE\"\nEOF", []string{"prompt"}},
		{"arguments after end of options", "sh -s -- -c x <<'EOF'\nclaude -p \"$PR_TITLE\"\nEOF", []string{"prompt"}},
		{"redirected output", "bash > log.txt 2>err.txt <<'EOF'\nclaude -p \"$PR_TITLE\"\nEOF", []string{"prompt"}},
		{"detached delimiter", "bash <<- 'EOF'\nclaude -p \"$PR_TITLE\"\nEOF", []string{"prompt"}},
		{"quoted document piped by cat", "cat <<'EOF' | bash -e\nclaude -p \"$PR_TITLE\"\nEOF", []string{"prompt"}},
		{"expanded document piped by cat", "cat <<EOF | sh\necho $PR_TITLE\nEOF\nclaude -p fixed", []string{"heredoc"}},
		{"piped data for script file", "cat <<EOF | bash script.sh\nclaude -p \"$PR_TITLE\"\nEOF", nil},
		{"piped data for python script", "cat <<EOF | python3 s.py\n$PR_TITLE\nEOF\nclaude -p fixed", nil},
		{"unpiped shell after cat", "cat <<'EOF'; bash -e\nclaude -p \"$PR_TITLE\"\nEOF", nil},
		{"data for script file after long option", "bash --posix script.sh <<'EOF'\nclaude -p \"$PR_TITLE\"\nEOF", nil},
		{"expanded data for script with agent", "bash script.sh <<EOF\n$PR_TITLE\nEOF\nclaude -p fixed", nil},
		{"expanded data for command cluster with agent", "bash -ec cat <<EOF\n$PR_TITLE\nEOF\nclaude -p fixed", nil},
		{"data for command string in a cluster", "bash -ec cat <<'EOF'\nclaude -p \"$PR_TITLE\"\nEOF", nil},
		{"here-string before data", "bash <<< \"date\"\ncat <<'EOF'\nclaude -p \"$PR_TITLE\"\nEOF", nil},
		{"child assignment stays local", "bash <<'EOF'\nTITLE=$PR_TITLE\nEOF\nclaude -p \"$TITLE\"", nil},
		{"child overwrite stays local", "TITLE=$PR_TITLE\nbash <<'EOF'\nTITLE=fixed\nEOF\nclaude -p \"$TITLE\"", []string{"prompt"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := dettest.Run(t, rules.BitbucketUntrustedText{}, textInput(t, shellDocumentFile(tc.script)))
			var got []string
			for _, h := range out.Hits {
				sink, _ := h.Evidence["sink"].Str()
				got = append(got, sink)
				if h.Location.Path != bbPath || h.Location.Line != 8 {
					t.Errorf("location = %+v, want the script item %s:8", h.Location, bbPath)
				}
			}
			slices.Sort(got)
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("sinks (-want +got):\n%s", diff)
			}
			if len(out.Unassessed) != 0 {
				t.Errorf("unexpected unassessed: %+v", out.Unassessed)
			}
		})
	}
}

// TestBitbucketTextShellDocumentDepth checks that excessive nesting is
// reported as unassessed even when the agent call is beyond the limit.
func TestBitbucketTextShellDocumentDepth(t *testing.T) {
	var script strings.Builder
	for i := range 32 {
		fmt.Fprintf(&script, "bash <<'EOF%d'\n", i)
	}
	script.WriteString("claude -p \"$PR_TITLE\"\n")
	for i := 31; i >= 0; i-- {
		fmt.Fprintf(&script, "EOF%d\n", i)
	}
	out := dettest.Run(t, rules.BitbucketUntrustedText{}, textInput(t, shellDocumentFile(script.String())))
	want := []rules.Unassessed{{Path: bbPath, Reason: "rule_skipped", Detail: "a script line of the step cannot be judged"}}
	if diff := cmp.Diff(want, out.Unassessed); diff != "" {
		t.Errorf("unassessed (-want +got):\n%s", diff)
	}
}

func shellDocumentFile(script string) string {
	return "pipelines:\n  custom:\n    review:\n      - variables:\n          - name: PR_TITLE\n      - step:\n          script:\n            - |\n              " + strings.ReplaceAll(script, "\n", "\n              ") + "\n"
}

// TestBitbucketTextParams: the params name a data list that exists; any
// other key is refused.
func TestBitbucketTextParams(t *testing.T) {
	t.Parallel()
	lists := rules.NewDataLists(map[string][]string{"gha_agent_clis": rules.BuiltinListValues("gha_agent_clis")})
	d := rules.BitbucketUntrustedText{}
	if err := d.CheckParams(map[string]any{"agent_clis": "gha_agent_clis"}, lists); err != nil {
		t.Errorf("valid params refused: %v", err)
	}
	for _, p := range []map[string]any{{}, {"agent_clis": "no_such_list"}, {"agent_clis": "gha_agent_clis", "extra": true}} {
		if err := d.CheckParams(p, lists); err == nil {
			t.Errorf("params %v accepted", p)
		}
	}
}
