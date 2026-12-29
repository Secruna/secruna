// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/dettest"
)

// TestBitbucketFetchScopes keeps unsupported shell scopes unassessed instead
// of interpreting function definitions or here-document data as executed code.
// The custom variable source rests on UNVERIFIED reference rows §1.2, §1.3, §4.
func TestBitbucketFetchScopes(t *testing.T) {
	t.Parallel()
	const scopeDetail = "shell scopes in the step cannot be judged"
	const functionDetail = "a script or function called with an untrusted value cannot be judged"
	for _, tc := range []struct {
		name, script, detail string
		hits                 int
	}{
		{"substitution overwrites tainted variable", `REF=$BRANCH
REF=$(REF=main; printf '%s' "$REF")
git checkout "$REF"
claude -p review`, scopeDetail, 0},
		{"substitution introduces tainted variable", `REF=$(VALUE=$BRANCH; printf '%s' "$VALUE")
git checkout "$REF"
claude -p review`, scopeDetail, 0},
		{"inline substitution assignment", `git checkout "$(REF=$BRANCH; printf '%s' "$REF")"
claude -p review`, scopeDetail, 0},
		{"nested substitution assignment", `REF=$(printf '%s' "$(VALUE=$BRANCH; echo "$VALUE")")
git checkout "$REF"
claude -p review`, scopeDetail, 0},
		{"backtick substitution assignment", "REF=`VALUE=$BRANCH; echo \"$VALUE\"`\ngit checkout \"$REF\"\nclaude -p review", scopeDetail, 0},
		{"uncalled function does not overwrite parent", `REF=$BRANCH
clear_ref() { REF=main; }
git checkout "$REF"
claude -p review`, functionDetail, 0},
		{"function return used as ref", `read_ref() { REF=$BRANCH; echo "$REF"; }
REF=$(read_ref)
git checkout "$REF"
claude -p review`, functionDetail, 0},
		{"function body does not run at definition", `fetch_ref() { git checkout "$BRANCH"; }
claude -p review`, functionDetail, 0},
		{"multiline function", "function fetch_ref\n{\n git checkout \"$BRANCH\"\n}\nfetch_ref\nclaude -p review", functionDetail, 0},
		{"compact function", "fetch_ref(){ git checkout \"$BRANCH\"; }\nclaude -p review", functionDetail, 0},
		{"data here-document", "cat <<'EOF'\ngit checkout \"$BRANCH\"\nEOF\nclaude -p review", scopeDetail, 0},
		{"shell here-document", "sh <<'EOF'\ngit checkout \"$BRANCH\"\nEOF\nclaude -p review", scopeDetail, 0},
		{"here-document expansion", "cat <<EOF\n$(git checkout \"$BRANCH\")\nEOF\nclaude -p review", scopeDetail, 0},
		{"incomplete here-document", "cat <<EOF\ngit checkout \"$BRANCH\"\nclaude -p review", scopeDetail, 0},
		{"multiline ordinary commands", "git checkout \"$BRANCH\"\nclaude -p review", "", 1},
		{"literal scope text", "echo '<<EOF REF=$(VALUE=main)'\nclaude -p review", "", 0},
		{"scope text in comment", "# f() { REF=$(VALUE=main); cat <<EOF\nclaude -p review", "", 0},
		{"inline comment after command", "echo done # cat <<EOF\nclaude -p review", "", 0},
		{"quoted comment marker", "echo '#'; git checkout \"$BRANCH\"\nclaude -p review", "", 1},
		{"simple substitution", `REF=$(printf '%s' "$BRANCH")
git checkout "$REF"
claude -p review`, "", 1},
		{"eval remains supported", "eval 'git checkout \"$BRANCH\"'\nclaude -p review", "", 1},
		{"shell command remains supported", "sh -c 'git checkout \"$BRANCH\"'\nclaude -p review", "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			file := "pipelines:\n  custom:\n    review:\n      - variables:\n          - name: BRANCH\n      - step:\n          script:\n            - |\n              " + strings.ReplaceAll(tc.script, "\n", "\n              ") + "\n"
			out := dettest.Run(t, rules.BitbucketUntrustedFetch{}, fetchInput(t, file))
			if len(out.Hits) != tc.hits {
				t.Errorf("got %d hits, want %d", len(out.Hits), tc.hits)
			}
			var want []rules.Unassessed
			if tc.detail != "" {
				want = []rules.Unassessed{{Path: bbPath, Reason: "rule_skipped", Detail: tc.detail}}
			}
			if diff := cmp.Diff(want, out.Unassessed); diff != "" {
				t.Errorf("unassessed (-want +got):\n%s", diff)
			}
		})
	}
}

// TestBitbucketFetchScopePersists checks that a later YAML item or phase does
// not resume detection from variables left uncertain by an unsupported scope.
func TestBitbucketFetchScopePersists(t *testing.T) {
	t.Parallel()
	out := dettest.Run(t, rules.BitbucketUntrustedFetch{}, fetchInput(t, `pipelines:
  custom:
    review:
      - variables:
          - name: BRANCH
      - step:
          script:
            - REF=$(REF=$BRANCH; echo "$REF")
            - git checkout "$BRANCH"
            - claude -p review
          after-script:
            - claude -p review
`))
	if len(out.Hits) != 0 || len(out.Unassessed) != 1 || out.Unassessed[0].Reason != "rule_skipped" {
		t.Fatalf("got %d hits and %v, want no hits and unassessed input", len(out.Hits), out.Unassessed)
	}
}

// TestBitbucketFetchAlias checks the expanded step, including its multiline
// script, through the parser rather than constructing model nodes by hand.
func TestBitbucketFetchAlias(t *testing.T) {
	t.Parallel()
	out := dettest.Run(t, rules.BitbucketUntrustedFetch{}, fetchInput(t, `definitions:
  steps:
    - step: &review
        script:
          - |
            git checkout "$BRANCH"
            claude -p review
pipelines:
  custom:
    review:
      - variables:
          - name: BRANCH
      - step:
          <<: *review
`))
	if len(out.Hits) != 1 || len(out.Unassessed) != 0 {
		t.Fatalf("got %d hits and %v, want one hit and no unassessed input", len(out.Hits), out.Unassessed)
	}
	if h := out.Hits[0]; h.Location.Path != bbPath || h.Location.Line != 5 {
		t.Errorf("location = %+v, want %s:5", h.Location, bbPath)
	}
}
