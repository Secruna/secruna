// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
)

func circleTextDetector(t *testing.T) rules.Detector {
	t.Helper()
	d, ok := rules.BuiltinDetectors().Lookup("circleci_untrusted_text")
	if !ok {
		t.Fatal("circleci_untrusted_text is not registered")
	}
	return d
}

// TestCircleCITextFixtures fails even before TestRules can enumerate the new rule.
func TestCircleCITextFixtures(t *testing.T) {
	var cat rules.Catalogue
	set, err := cat.All()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(set, func(r *rules.Rule) bool { return r.ID == "SCN-654" })
	if i < 0 {
		t.Fatal("SCN-654 is missing")
	}
	r := set[i]
	if r.Release != "scan-0.2" || r.Status != "experimental" || r.Confidence != "low" {
		t.Fatalf("unexpected release metadata: %+v", r)
	}
	active, err := rules.InBuild(r.Release, "scan-0.1")
	if err != nil || active {
		t.Fatalf("scan-0.1 inclusion: %v, %v", active, err)
	}
	selected, err := rules.Select(set, rules.Selection{})
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(selected.Run, func(r *rules.Rule) bool { return r.ID == "SCN-654" }) {
		t.Fatal("experimental rule selected by default")
	}
	selected, err = rules.Select(set, rules.Selection{Experimental: true, Rules: []string{"SCN-654"}})
	if err != nil || len(selected.Run) != 1 {
		t.Fatalf("explicit experimental selection: %v, %v", selected, err)
	}
	if slices.ContainsFunc(set, func(r *rules.Rule) bool { return r.ID == "SCN-653" }) {
		t.Fatal("unused rule is implemented")
	}
	for _, tc := range r.Tests {
		t.Run(tc.Case, func(t *testing.T) {
			if _, err := ruletest.Verify(t.Context(), set, ruletest.NewCase(rulesDir, r, tc), t.TempDir()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// UNVERIFIED reference rows C2, C3, C6, C14, C16 and C22: source/sink behavior and exclusions.
func TestCircleCITextCases(t *testing.T) {
	d := circleTextDetector(t)
	for _, tc := range []struct{ name, script, source, sink string }{
		{"substitution", `claude -p "$(git log -1 --format=%B)"`, "git_log", "prompt"},
		{"argument", `claude -p --context="$(git log -1 --format=%an)"`, "git_log", "args"},
		{"eval", "TEXT=$(git log -1 --format=%B)\neval \"$TEXT\"\nclaude -p review", "git_log", "eval"},
		{"shell string", "TEXT=$(git log -1 --format=%B)\nbash -c \"$TEXT\"\nclaude -p review", "git_log", "shell_string"},
		{"heredoc", "TEXT=$(git log -1 --format=%B)\npython3 <<END\n$TEXT\nEND\nclaude -p review", "git_log", "heredoc"},
		{"api", `claude -p "$(gh pr view 7 --json title)"`, "pr_api", "prompt"},
		{"api comments", `claude -p "$(curl https://github.example.com/api/v3/repos/acme/app/issues/7/comments)"`, "pr_api", "prompt"},
		{"oneline", `claude -p "$(git log -1 --pretty=oneline)"`, "git_log", "prompt"},
		{"template", `claude -p '<< pipeline.trigger_parameters.webhook.body >>'`, "webhook_body", "template"},
		{"mixed template", `claude -p "$(git log -1)" --context='<< pipeline.trigger_parameters.webhook.body >>'`, "webhook_body", "template"},
		{"committer name", `claude -p "$(git log -1 --format=%cn)"`, "git_log", "prompt"},
		{"committer mailmap name", `claude -p "$(git log -1 --format=%cN)"`, "git_log", "prompt"},
		{"committer email", `claude -p "$(git log -1 --format=%ce)"`, "git_log", "prompt"},
		{"committer mailmap email", `claude -p "$(git log -1 --format=%cE)"`, "git_log", "prompt"},
		{"subject filename", `claude -p "$(git log -1 --format=%f)"`, "git_log", "prompt"},
		{"notes", `claude -p "$(git log -1 --format=%N)"`, "git_log", "prompt"},
		{"trailers", `claude -p "$(git log -1 --format='%(trailers)')"`, "git_log", "prompt"},
		{"unknown format", `claude -p "$(git log -1 --format=%Q)"`, "git_log", "prompt"},
		{"later format", `claude -p "$(git log -1 --format=%H --format=%cn)"`, "git_log", "prompt"},
		{"show", `claude -p "$(git show -s --format=%B)"`, "git_log", "prompt"},
		{"no pager", `claude -p "$(git --no-pager log -1)"`, "git_log", "prompt"},
		{"global options", `claude -p "$(git --git-dir .git --work-tree=. -C . -c color.ui=false --no-pager log -1)"`, "git_log", "prompt"},
		{"show patch", `claude -p "$(git show --format=%H)"`, "git_log", "prompt"},
		{"log patch", `claude -p "$(git log -1 -p --format=%H)"`, "git_log", "prompt"},
		{"oneline after hash", `claude -p "$(git log -1 --format=%H --oneline)"`, "git_log", "prompt"},
		{"oneline without patch", `claude -p "$(git log -1 --format=%H --oneline -s)"`, "git_log", "prompt"},
		{"bare pretty after hash", `claude -p "$(git log -1 --format=%H --pretty)"`, "git_log", "prompt"},
		{"combined patch", `claude -p "$(git log -1 --format=%H --cc)"`, "git_log", "prompt"},
		{"file names", `claude -p "$(git log -1 --format=%H --name-only)"`, "git_log", "prompt"},
		{"body of a path", `claude -p "$(git log -1 --format=%B -- go.mod)"`, "git_log", "prompt"},
		{"many templates", "echo << pipeline.git.branch >>\necho << pipeline.trigger_parameters.webhook.body >>\n" + strings.Repeat("echo << pipeline.git.branch >>\n", 8) + "claude -p << pipeline.parameters.message >>", "webhook_body", "template"},
		{"single quoted", "TEXT=$(git log -1 --format=%B)\nclaude -p '$TEXT'", "", ""},
		{"hash only", `claude -p "$(git log -1 --format=%H)"`, "", ""},
		{"hash and dates", `claude -p "$(git log -1 --format='%H %h %at %ct %aI %cI %% %n')"`, "", ""},
		{"hash of a path", `claude -p "$(git log -1 --format=%H -- go.mod)"`, "", ""},
		{"hash of a range", `claude -p "$(git log -n 1 --no-merges --date=short --format='%H %cd' origin/main..HEAD)"`, "", ""},
		{"excluded variables", `claude -p "$CIRCLE_BRANCH $CIRCLE_TAG $CIRCLE_PR_USERNAME $CIRCLE_PR_REPONAME"`, "", ""},
		{"posix shebang", "#!/usr/bin/env bash\nclaude -p review", "", ""},
		{"show hash only", `claude -p "$(git show -s --format=%H)"`, "", ""},
		{"literal percent", `claude -p "$(git log -1 --format=%%cn)"`, "", ""},
		{"data expansion", "TEXT=$(git log -1 --format=%B)\necho $TEXT\nclaude -p review", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := ccHead + "      - run: |\n          " + strings.ReplaceAll(tc.script, "\n", "\n          ") + "\n"
			out := dettest.Run(t, d, circleInput(t, file))
			count := 0
			if tc.source != "" {
				count = 1
			}
			if len(out.Hits) != count || len(out.Unassessed) != 0 {
				t.Fatalf("hits=%v unassessed=%v", out.Hits, out.Unassessed)
			}
			if count == 0 {
				return
			}
			h := out.Hits[0]
			if tc.name == "many templates" {
				if got, _ := h.Evidence["line"].Str(); got != "echo << pipeline.trigger_parameters.webhook.body >>" {
					t.Errorf("template evidence = %q", got)
				}
			}
			if got, _ := h.Evidence["source"].Str(); got != tc.source {
				t.Errorf("source=%s", got)
			}
			if got, _ := h.Evidence["sink"].Str(); got != tc.sink {
				t.Errorf("sink=%s", got)
			}
			want := []string{"file", "generated_config", "job", "line", "sink", "source", "step", "workflow"}
			if diff := cmp.Diff(want, slices.Sorted(maps.Keys(h.Evidence))); diff != "" {
				t.Error(diff)
			}
			if h.Location.Path != ccPath || h.Location.Line != 17 {
				t.Errorf("location=%+v", h.Location)
			}
			if got, _ := h.Evidence["generated_config"].Str(); got != "not_assessed" {
				t.Errorf("generated_config=%s", got)
			}
		})
	}
}

func TestCircleCITextUnknown(t *testing.T) {
	d := circleTextDetector(t)
	for _, tc := range []struct{ name, file string }{
		{"generated", strings.Replace(ccHead, "version: 2.1", "version: 2.1\nsetup: true", 1) + "      - run: claude -p review\n"},
		{"unresolved", ccHead + "      - acme/review\n"},
		{"parameter", ccHead + "      - run: claude -p '<< parameters.text >>'\n"},
		{"unverified trigger namespace", ccHead + "      - run: claude -p '<< pipeline.trigger_parameters.github_app >>'\n"},
		{"incomplete template", ccHead + "      - run: claude -p '<< pipeline.trigger_parameters.webhook.body'\n"},
		{"unparsed", ccHead + "      - run: [invalid]\n"},
		{"workspace", ccHead + "      - attach_workspace: {at: .}\n      - run: claude -p review\n"},
		{"unknown bash env", ccHead + "      - run: cat generated.sh >> \"$BASH_ENV\"\n      - run: claude -p review\n"},
		{"python shebang", ccHead + "      - run: |\n          #!/usr/bin/env python3\n          print('claude')\n"},
		{"powershell shebang", ccHead + "      - run: |\n          #!/usr/bin/pwsh -File\n          claude -p review\n"},
		{"windows resource class", strings.Replace(ccHead, "    docker:\n      - image: cimg/node:20.11.1\n", "    machine: true\n    resource_class: windows.medium\n", 1) + "      - run: claude -p review\n"},
		{"windows image", strings.Replace(ccHead, "    docker:\n      - image: cimg/node:20.11.1\n", "    machine:\n      image: windows-server-2022-gui:current\n", 1) + "      - run: claude -p review\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := dettest.Run(t, d, circleInput(t, tc.file))
			if len(out.Unassessed) == 0 || len(out.Hits) != 0 {
				t.Fatalf("hits=%v unassessed=%v", out.Hits, out.Unassessed)
			}
		})
	}
}

// UNVERIFIED reference rows C3 and C22: only recognized template exclusions
// can be assessed; unknown names are not evidence of trusted text.
func TestCircleCITextPipelineTemplates(t *testing.T) {
	d := circleTextDetector(t)
	for _, tc := range []struct {
		name       string
		unresolved bool
	}{
		{"pipeline.git.branch", false},
		{"pipeline.git.tag", false},
		{"pipeline.git.revision", false},
		{"pipeline.git.base_revision", false},
		{"pipeline.id", false},
		{"pipeline.parameters.pr-ref", false},
		{"pipeline.git.commit.subject", true},
		{"pipeline.git.commit.body", true},
		{"pipeline.unknown", true},
		{"pipeline.git.branch.extra", true},
		{"pipeline.id.extra", true},
		{"pipeline.parameters", true},
		{"pipeline.parameters.", true},
		{"pipeline.", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := "<< " + tc.name + " >>"
			for _, input := range []struct{ name, file string }{
				{"command", ccHead + "      - run: claude -p '" + value + "'\n"},
				{"job environment", strings.Replace(ccHead, "    steps:", "    environment:\n      TEXT: '"+value+"'\n    steps:", 1) + "      - run: claude -p \"$TEXT\"\n"},
				{"step environment", ccHead + "      - run:\n          environment:\n            TEXT: '" + value + "'\n          command: claude -p \"$TEXT\"\n"},
			} {
				t.Run(input.name, func(t *testing.T) {
					out := dettest.Run(t, d, circleInput(t, input.file))
					var want []rules.Unassessed
					if tc.unresolved {
						want = []rules.Unassessed{{Path: ccPath, Reason: "rule_skipped", Detail: "CircleCI text flow or generated configuration cannot be judged"}}
					}
					if len(out.Hits) != 0 {
						t.Fatalf("unexpected hits: %v", out.Hits)
					}
					if diff := cmp.Diff(want, out.Unassessed); diff != "" {
						t.Errorf("unassessed (-want +got):\n%s", diff)
					}
				})
			}
		})
	}
}

func TestCircleCITextIsolation(t *testing.T) {
	d := circleTextDetector(t)
	for _, file := range []string{
		ccHead + "      - run: TEXT=$(git log -1 --format=%B)\n      - run: claude -p \"$TEXT\"\n",
		ccHead + "      - run: git log -1 --format=%B > text.txt\n  other:\n    steps:\n      - run: claude -p \"$(cat text.txt)\"\n",
	} {
		out := dettest.Run(t, d, circleInput(t, file))
		if len(out.Hits) != 0 || len(out.Unassessed) != 0 {
			t.Fatalf("hits=%v unassessed=%v", out.Hits, out.Unassessed)
		}
	}
	out := dettest.Run(t, d, textInput(t, "pipelines:\n  default:\n    - step:\n        script:\n          - claude -p \"$(git log -1 --format=%B)\"\n"))
	if len(out.Hits) != 0 || len(out.Unassessed) != 0 {
		t.Fatal("other platform was evaluated")
	}
}

// TestCircleCITextBoundedScripts runs malformed templates, nesting and an
// oversized repetition through the CI model without invoking a shell. It is a
// fixed corpus, not a fuzz function: registering a fuzz target needs the
// nightly fuzz matrix, which this change does not own.
func TestCircleCITextBoundedScripts(t *testing.T) {
	for _, script := range []string{
		`claude -p "$(git log -1 --format=%B)"`,
		`echo '<< pipeline.trigger_parameters.webhook.body >>'`,
		`echo 'export TEXT="$(git log -1)"' >> "$BASH_ENV"`,
		strings.Repeat("<< pipeline.git.branch >>", 40),
		strings.Repeat("$(", 100),
		strings.Repeat("`", 4096),
		"bash <<EOF\nclaude -p review\nEOF\n", "<< pipeline.", "", "\x00<<>>$(",
	} {
		in := circleInput(t, ccHead+"      - run: claude -p review\n")
		nodes := in.Nodes.Nodes()
		for i := range nodes {
			if nodes[i].Kind != model.KindCIStep {
				continue
			}
			for j := range nodes[i].Fields {
				if nodes[i].Fields[j].Key == "run" {
					nodes[i].Fields[j].Value = model.NewString(script, "", model.Loc{Line: 17})
				}
			}
		}
		in.Nodes = model.NewIndex(nodes...)
		if err := dettest.Check(t.Context(), circleTextDetector(t), in); err != nil {
			t.Fatalf("script %.40q: %v", script, err)
		}
	}
}
