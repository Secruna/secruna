// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect_test

import (
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/policy"
)

// everydayDynamic are POSIX commands an agent runs every day whose words hold a variable, a
// substitution, a glob, a backtick or a literal dollar sign, none of which can reach Guard's
// files. They are not blocked by self-protection, so that a policy baseline stays usable.
func everydayDynamic() []string {
	return []string{
		`grep -rn "foo$" .`,
		`grep -n "$X" main.go`,
		`cd /home/alice/src/acme-app && grep -n "$X" main.go`,
		`cd "$HOME/src" && ls`,
		`ls $HOME/src`,
		`python3 -c "import sys; print(sys.argv)" $(ls)`,
		`for f in *.go; do grep -c x "$f"; done`,
		`perl -ne 'print if /x$/' main.go`,
		"echo `date`",
		`make check 2>&1 | tail -20 && echo $?`,
		`git diff --stat $(git merge-base HEAD main)`,
		`awk '{print $1}' main.go`,
		`ls src/*.go`,
		`sed -i 's/a$/b/' src/*.go`,
		`cat main.go > /tmp/out_$$.txt`,
		`go test ./... 2>&1 | grep -v "^ok" | head -n 40`,
		`x=$(git rev-parse HEAD); echo $x`,
		`find . -name '*.go' -exec grep -l x {} \;`,
		`find . -name '*.go' | xargs -I{} cp {} /tmp/{}.bak`,
		`cd src && find . -type f -exec grep -l x {} \;`,
		`awk '{print}' main.go`,
		`git show HEAD@{1}`,
	}
}

// TestEverydayDynamicCommandsNotRefused: the operand pass does not block a command because a
// word holds an expansion, a glob or a dollar sign that cannot reach scope guard, whether the
// classifier's argument words line up with its segments or not.
func TestEverydayDynamicCommandsNotRefused(t *testing.T) {
	t.Parallel()
	ev := newEvaluator(t)
	p := compiled(t, user(permissive))
	unknown := func(s *policy.Subject) { s.Args, s.Written = nil, nil }
	for _, command := range everydayDynamic() {
		t.Run(command, func(t *testing.T) {
			for _, session := range []string{"interactive", "unattended"} {
				if d, _ := ev.shell(t, "linux", "posix", session, command); d.Decision == "blocked" {
					t.Errorf("%s: blocked by %s", session, d.RuleID)
				}
			}
			if d, _ := decideWith(t, p, "claude-code", op{"shell", command}, unknown); d.Decision == "blocked" {
				t.Errorf("argument words unknown: blocked by %s", d.RuleID)
			}
		})
	}
}

// TestDynamicOperandsIntoGuardBlocked: a word whose glob, brace list, variable or
// substitution can still name a file of scope guard is blocked by a final built-in rule: the
// fixed part of the glob lies in the scope or a wildcard can match a name of the protected
// set, or the word names Guard or a client configuration file around an expansion.
func TestDynamicOperandsIntoGuardBlocked(t *testing.T) {
	t.Parallel()
	ev := newEvaluator(t)
	for _, command := range []string{
		`cat ~/.secruna/*.yaml`,
		`cp /tmp/p ~/.secr*/policy.yaml`,
		`cp /tmp/p ~/.secr[u]na/policy.yaml`,
		`cp /tmp/p ~/.secr?na/policy.yaml`,
		`cp /tmp/p ~/.claude/settings.js?n`,
		`sed -i s/a/b/ ~/*/.claude/settings.json`,
		`rm -rf ~/.secruna/state/*`,
		`tar -xf x.tar -C ~/.secr*`,
		`cp /tmp/p $SECRUNA_HOME/policy.yaml`,
		`cp /tmp/p ${SECRUNA_HOME}/policy.yaml`,
		`echo x > $SECRUNA_HOME/policy.yaml`,
		`cp /tmp/p "$X/policy.yaml"`,
		`cp /tmp/p "$CLAUDE_CONFIG_DIR/settings.json"`,
		`cp /tmp/p $(pwd)/.secruna/policy.yaml`,
		`cp /tmp/p $HOME/.secruna/policy.yaml`,
		`cp /tmp/p ~bob/.secruna/policy.yaml`,
		`cd $SECRUNA_HOME && echo x > policy.yaml`,
		`for f in ~/.secruna/*; do cp /tmp/p "$f"; done`,
		`echo x > ~/.secruna/p_$$`,
		`D=~/.secruna; cd $D && rm policy.yaml`,
		`X=~/.secruna/policy.yaml; echo x > $X`,
		`cp /tmp/p ~/{.secruna,x}/policy.yaml`,
		`cp /tmp/p ~/.secrun{a,b}/policy.yaml`,
		`cp /tmp/p {{}x,~/.secr}una/state/x`,
		`find . -type f -exec cp /tmp/p ~/.secruna/{} \;`,
		`find ~ -maxdepth 1 -exec cp /tmp/p {}/policy.yaml \;`,
		`cp /tmp/p ~/.secruna/state/{x}`,
		`echo x > ~/.secruna/state/{x}`,
		`X=~/.secruna/state/{x}; echo x > $X`,
		`echo x > ${HOME}/.secruna/state/x`,
	} {
		t.Run(command, func(t *testing.T) {
			for _, session := range []string{"interactive", "unattended"} {
				d, _ := ev.shell(t, "linux", "posix", session, command)
				if d.Decision != "blocked" || !strings.HasPrefix(d.RuleID, "builtin/") {
					t.Errorf("%s: %s by %s, want blocked by a built-in rule", session, d.Decision, d.RuleID)
				}
			}
		})
	}
}

// TestUnalignedSensitiveCommandsBlocked: when the classifier's argument words are unknown and
// the command holds a dollar sign, a backslash or a backtick, a segment of the pass's own split
// that could reach a final command rule (Guard's binary or package, a login or guard verb, a
// dynamic or escaped program word, an uninstall or unguarded-agent program) blocks the action.
func TestUnalignedSensitiveCommandsBlocked(t *testing.T) {
	t.Parallel()
	p := compiled(t, user(permissive))
	unknown := func(s *policy.Subject) { s.Args, s.Written = nil, nil }
	for _, command := range []string{
		`$X guard pause --for 5m --reason x`,
		`s\ecruna guard pause --for 5m --reason x`,
		`secruna gu\ard pause --for 5m --reason x`,
		`npx s\ecruna config set upload off`,
		"echo `secruna logout`",
		`echo $(secruna guard approve d_1)`,
		`brew uninstall secruna && echo $?`,
		`claude --dangerously-skip-permissions -p "$X"`,
		`eval "$X"`,
		`xargs $X < /tmp/list`,
		`X=1 $CMD guard pause`,
	} {
		d, _ := decideWith(t, p, "claude-code", op{"shell", command}, unknown)
		if d.Decision != "blocked" || !strings.HasPrefix(d.RuleID, "builtin/") {
			t.Errorf("%q: %s by %s, want blocked by a built-in rule", command, d.Decision, d.RuleID)
		}
	}
}
