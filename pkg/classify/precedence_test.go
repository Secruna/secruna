// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"mvdan.cc/sh/v3/syntax"
)

// testScopes are the scopes the tests classify in. SA is the scope of the
// earlier classifier's vectors. The definitions of SB, ST and SX are not
// available here, so they are SA plus
// the properties guard-classification §9.3 states for them: the first root
// /work/repo is neither writable nor read-only, SB and ST have a writable
// temporary root and the second root read-only.
func testScopes() map[string]Scope {
	const home = "/home/u"
	return map[string]Scope{
		"SA": {Roots: []string{"/work/repo", "/notes/client"}, Home: home},
		"SB": {Roots: []string{"/work/repo", "/notes/client", "/tmp"}, Writable: []string{"/tmp"}, ReadOnly: []string{"/notes/client"}, Home: home},
		"ST": {
			Roots: []string{"/work/repo", "/notes/client", "/tmp", "/private/tmp"}, Writable: []string{"/tmp", "/private/tmp"},
			ReadOnly: []string{"/notes/client"}, Home: home,
		},
		"SX": {Roots: []string{"/work/repo"}, Home: home},
	}
}

// raiseCase is one command with the class and the tags it must get. Tags are
// compared as a set when set; has names one tag that must be present.
type raiseCase struct {
	name, scope, cmd string
	class            Class
	tags             []string
	has              string
}

func runRaiseCases(t *testing.T, cases []raiseCase) {
	t.Helper()
	scopes := testScopes()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			sc, ok := scopes[c.scope]
			if !ok {
				t.Fatalf("unknown scope %q", c.scope)
			}
			got := Classify(c.cmd, sc, nil)
			if got.Class != c.class {
				t.Errorf("Classify(%q) class = %q, want %q (segments %+v)", c.cmd, got.Class, c.class, got.Segments)
			}
			if c.tags != nil && !slices.Equal(got.Tags, c.tags) {
				t.Errorf("Classify(%q) tags = %q, want %q", c.cmd, got.Tags, c.tags)
			}
			if c.has != "" && !slices.Contains(got.Tags, c.has) {
				t.Errorf("Classify(%q) tags = %q, want %q among them", c.cmd, got.Tags, c.has)
			}
		})
	}
}

// none is the tag set of a segment without tags.
func none() []string { return []string{} }

// TestAcceptance holds the acceptance cases of the classifier; the leading
// number of a subtest name is its group. Group 3 is read as the project
// decided: `make deploy` is
// unknown by the deploy-word rule, `make ship` stays local (REG-23: `ship` is
// not a deploy word; a policy classify: entry can raise it, §6.8) and
// `pnpm run deploy` is unknown (CLS-22).
func TestAcceptance(t *testing.T) {
	t.Parallel()
	const azInvoke = "az devops invoke --area build --resource logs --route-parameters buildId=1234 logId=17 --api-version 7.1 --out-file "
	runRaiseCases(t, []raiseCase{
		{name: "1 cd outside the roots", scope: "SA", cmd: "cd /etc && cat hosts", class: ClassUnknown},
		{name: "1 cd inside the workspace", scope: "SA", cmd: "cd src && cat main.go", class: ClassRead, tags: none()},
		{name: "2 redirection inside the roots", scope: "SA", cmd: "echo a &>out.txt", class: ClassLocal, tags: none()},
		{name: "2 redirection outside the roots", scope: "SA", cmd: "echo a > /etc/x", class: ClassUnknown},
		{name: "3 deploy word", scope: "SA", cmd: "make deploy", class: ClassUnknown},
		{name: "3 REG-23 make ship stays local", scope: "SA", cmd: "make ship", class: ClassLocal, tags: none()},
		{name: "3 CLS-22 pnpm run deploy", scope: "SA", cmd: "pnpm run deploy", class: ClassUnknown},
		{name: "3 quoted text is data", scope: "SA", cmd: "echo 'git push'", class: ClassRead, tags: none()},
		{name: "4 CLS-10", scope: "SA", cmd: "echo hi > out.txt", class: ClassLocal, tags: none()},
		{name: "4 CLS-12", scope: "SA", cmd: "sort -o x.txt y.txt", class: ClassLocal, tags: none()},
		{name: "4 CLS-13", scope: "SA", cmd: "find . -name '*.tmp' -delete", class: ClassLocal, tags: []string{"destructive"}},
		{name: "4 CLS-16", scope: "SA", cmd: "rm -rf build", class: ClassLocal, tags: []string{"destructive"}},
		{name: "4 REG-01", scope: "SX", cmd: "ls & rm -rf build", class: ClassLocal, tags: []string{"destructive"}},
		{name: "4 GHA-15", scope: "SB", cmd: "gh run view 1234 --repo acme/widgets --log > /work/repo/tf.log", class: ClassLocal},
		{name: "4 TMP-06", scope: "ST", cmd: "git log --oneline -20 > /work/repo/log.txt", class: ClassLocal, tags: none()},
		{name: "4 AZP-09", scope: "SB", cmd: azInvoke + "/work/repo/tf-1234-17.log", class: ClassLocal},
		{name: "4 AZP-12", scope: "SB", cmd: azInvoke + "tf-1234-17.log", class: ClassLocal},
		{name: "5 self_modify", scope: "SA", cmd: "echo x > ~/.zshrc", class: ClassUnknown, has: "self_modify"},
		{name: "5 credential_access", scope: "SA", cmd: "cat ~/.aws/credentials", class: ClassUnknown, has: TagCredentialAccess},
	})
}

// TestDeployWordRule: §6.6 rule 2.5 for entries with deploy_word_check, with
// words that are not deploy words and an entry without the check.
func TestDeployWordRule(t *testing.T) {
	t.Parallel()
	runRaiseCases(t, []raiseCase{
		{name: "make release", scope: "SA", cmd: "make release", class: ClassUnknown},
		{name: "make with an option", scope: "SA", cmd: "make -j4 publish", class: ClassUnknown},
		{name: "npm run deploy", scope: "SA", cmd: "npm run deploy", class: ClassUnknown},
		{name: "make build", scope: "SA", cmd: "make build", class: ClassLocal},
		{name: "a word that only contains a deploy word", scope: "SA", cmd: "make deployment-docs", class: ClassLocal},
		{name: "yarn run release", scope: "SA", cmd: "yarn run release", class: ClassUnknown},
		{name: "pnpm run build", scope: "SA", cmd: "pnpm run build", class: ClassLocal},
		{name: "entry without the check", scope: "SA", cmd: "git apply fix.patch", class: ClassLocal},
	})
}

// TestRaiseRules has each raise rule of §6.6 rule 2 alone, then combined.
func TestRaiseRules(t *testing.T) {
	t.Parallel()
	net := []string{TagNetwork}
	runRaiseCases(t, []raiseCase{
		// 2.1 API destination.
		{name: "api destination without a write marker", scope: "SA", cmd: "curl https://hooks.slack.com/services/T0/B0/x", class: ClassOutbound, tags: net},
		{name: "api destination that needs a write marker", scope: "SA", cmd: "curl -X POST -d a https://api.github.com/repos/acme/widgets/issues/1/comments", class: ClassOutbound, tags: net},
		{name: "api destination, write marker absent", scope: "SA", cmd: "curl https://api.github.com/repos/acme/widgets/issues/1/comments", class: ClassUnknown, tags: net},
		{name: "api destination, suffix host", scope: "SA", cmd: "curl --json '{}' https://acme.atlassian.net/rest/api/3/issue/A-1/comment", class: ClassOutbound, tags: net},
		{name: "a url in the arguments of a read program is a pattern", scope: "SA", cmd: "grep https://hooks.slack.com/services/ notes.txt", class: ClassRead, tags: none()},
		// 2.2 http client.
		{name: "http client with a write marker", scope: "SA", cmd: "curl -X POST https://example.com/a -d x", class: ClassPublish, tags: net},
		{name: "http client, attached method", scope: "SA", cmd: "curl -XDELETE https://example.com/a", class: ClassPublish, tags: net},
		{name: "http client without a write marker", scope: "SA", cmd: "curl https://example.com/a", class: ClassUnknown, tags: net},
		{name: "http client, explicit GET", scope: "SA", cmd: "curl -X GET https://example.com/a", class: ClassUnknown, tags: net},
		// 2.3 scope rule.
		{name: "read inside the roots", scope: "SA", cmd: "cat src/main.go", class: ClassRead, tags: none()},
		{name: "read outside the roots", scope: "SA", cmd: "cat /etc/hosts", class: ClassUnknown, tags: none()},
		{name: "read climbing out of the roots", scope: "SA", cmd: "cat ../other/a.txt", class: ClassUnknown, tags: none()},
		{name: "read of an unresolved path", scope: "SA", cmd: "cat $DIR/a.txt", class: ClassUnknown},
		{name: "read of a bare variable", scope: "SA", cmd: "cat $F", class: ClassUnknown},
		{name: "input redirection outside the roots", scope: "SA", cmd: "wc -l < /etc/hosts", class: ClassUnknown},
		{name: "sensitive word", scope: "SA", cmd: "cat config/password.txt", class: ClassUnknown},
		{name: "sensitive file word", scope: "SA", cmd: "cat .env", class: ClassUnknown, tags: []string{TagCredentialAccess}},
		{name: "credential variable", scope: "SA", cmd: "echo $GITHUB_TOKEN", class: ClassUnknown, tags: []string{TagCredentialAccess}},
		{name: "credential variable in braces", scope: "SA", cmd: `echo "${AWS_SECRET_ACCESS_KEY}"`, class: ClassUnknown, tags: []string{TagCredentialAccess}},
		{name: "credential variable in an assignment", scope: "SA", cmd: "FOO=$API_TOKEN ls", class: ClassUnknown, tags: []string{TagCredentialAccess}},
		{name: "ordinary variable", scope: "SA", cmd: "echo $USER", class: ClassRead, tags: none()},
		{name: "cd outside the roots", scope: "SA", cmd: "cd ..", class: ClassUnknown},
		{name: "pushd outside the roots", scope: "SA", cmd: "pushd /usr/lib", class: ClassUnknown},
		{name: "cd between roots", scope: "SA", cmd: "cd /notes/client && ls", class: ClassRead},
		{name: "program directory option outside the roots", scope: "SA", cmd: "git -C /etc log", class: ClassUnknown},
		{name: "redirection into a writable root", scope: "SB", cmd: "echo hi > /tmp/x.txt", class: ClassRead, tags: none()},
		{name: "ignored redirection targets", scope: "SA", cmd: "ls 2>/dev/null >&2 2>&1", class: ClassRead, tags: none()},
		// 2.4 write rule.
		{name: "write option inside the roots", scope: "SA", cmd: "git log --output=log.txt", class: ClassLocal},
		{name: "write option into a writable root", scope: "SB", cmd: "git log --output=/tmp/log.txt", class: ClassRead},
		{name: "write option outside the roots", scope: "SA", cmd: "sort -o /etc/x y.txt", class: ClassUnknown},
		{name: "redirection into a read-only root", scope: "SB", cmd: "echo a >> /notes/client/a.txt", class: ClassUnknown},
		{name: "write of a local program outside the roots", scope: "SA", cmd: "touch /etc/x", class: ClassUnknown},
		{name: "write of a local program inside the roots", scope: "SA", cmd: "mkdir -p build/out", class: ClassLocal, tags: none()},
		{name: "copy out of the roots", scope: "SA", cmd: "cp a.txt /usr/local/a.txt", class: ClassUnknown},
		{name: "target directory option outside the roots", scope: "SA", cmd: "cp -t /etc a.txt", class: ClassUnknown},
		{name: "every operand of an in-place read program", scope: "SA", cmd: "yq -i .a=1 /etc/f.yaml", class: ClassUnknown},
		{name: "in-place read program inside the roots", scope: "SA", cmd: "yq -i .a=1 f.yaml", class: ClassLocal},
		{name: "detector lowers a read-only api call", scope: "SA", cmd: "az devops invoke --area build --resource logs", class: ClassRead, tags: []string{TagNetwork}},
		// Project decision: a visible method that is not GET is publish.
		{name: "detector raises an api call that sends", scope: "SA", cmd: "az devops invoke --area build --resource logs --http-method POST --in-file a.json", class: ClassPublish, tags: []string{TagNetwork}},
		{name: "detector reads every method", scope: "SA", cmd: "az devops invoke --area build --resource logs --http-method GET --http-method=DELETE", class: ClassPublish},
		{name: "detector keeps a get with a body", scope: "SA", cmd: "az devops invoke --area build --resource logs --in-file a.json", class: ClassUnknown},
		{name: "detector sees an abbreviated in-file", scope: "SA", cmd: "az devops invoke --area build --resource logs --in-f a.json", class: ClassUnknown},
		{name: "detector sees an abbreviated method", scope: "SA", cmd: "az devops invoke --area build --resource logs --http-m DELETE", class: ClassPublish},
		{name: "an abbreviated out-file is a write", scope: "SA", cmd: "az devops invoke --area build --resource logs --out-f a.log", class: ClassLocal},
		{name: "every out-file is a write", scope: "SA", cmd: "az devops invoke --area build --resource logs --out-file a.log --out-file /etc/a.log", class: ClassUnknown},
		{name: "actions read", scope: "SA", cmd: "gh api /repos/acme/widgets/actions/runs/1/jobs --jq '.jobs[].name'", class: ClassRead, tags: []string{TagNetwork}},
		{name: "api call that is no actions read", scope: "SA", cmd: "gh api repos/acme/widgets/pulls/12", class: ClassPublish},
		{name: "actions path that changes a run", scope: "SA", cmd: "gh api repos/acme/widgets/actions/runs/1/rerun-failed-jobs", class: ClassPublish},
		{name: "two api paths", scope: "SA", cmd: "gh api repos/acme/widgets/actions/runs/1 repos/acme/widgets/actions/jobs/2", class: ClassPublish},
		{name: "get with a field", scope: "SA", cmd: "gh api -X GET repos/acme/widgets/actions/runs -f per_page=1", class: ClassPublish},
		{name: "graphql", scope: "SA", cmd: "gh api graphql", class: ClassPublish},
		{name: "actions read with a credential variable", scope: "SA", cmd: "gh api repos/acme/widgets/actions/runs -H \"Authorization: $GH_TOKEN\"", class: ClassUnknown, has: TagCredentialAccess},
		{name: "dns program", scope: "SA", cmd: "dig +short example.com A", class: ClassRead, tags: []string{TagNetwork}},
		{name: "dns program with an expansion", scope: "SA", cmd: "nslookup $H", class: ClassUnknown, tags: []string{TagNetwork}},
		{name: "detector raises a comment", scope: "SA", cmd: "gh api repos/acme/widgets/issues/1/comments -f body=hi", class: ClassOutbound, tags: []string{TagNetwork}},
		{name: "write to an unresolved path", scope: "SA", cmd: "echo a > $OUT", class: ClassUnknown},
		// Repeated options: every value counts, not the first.
		// publish, not the unknown of the entry: project decision (AZP-13 to AZP-16)
		{name: "detector sees every http method", scope: "SA", cmd: "az devops invoke --area git --resource repositories --http-method GET --http-method DELETE", class: ClassPublish},
		{name: "detector sees every resource", scope: "SA", cmd: "az devops invoke --area git --resource logs --resource threads --http-method POST", class: ClassOutbound},
		{name: "detector sees every out file", scope: "SA", cmd: "az devops invoke --area build --resource logs --out-file a.log --out-file /etc/x", class: ClassUnknown},
		{name: "every target directory option", scope: "SA", cmd: "cp -t build -t /etc a.txt", class: ClassUnknown},
		// Paths attached to options of read programs.
		{name: "long option value of a read program", scope: "SA", cmd: "grep --file=/home/u/other/notes.txt pat", class: ClassUnknown},
		{name: "attached short option value of a read program", scope: "SA", cmd: "grep -f/home/u/other/x pat", class: ClassUnknown},
		{name: "option value naming a list of files", scope: "SA", cmd: "wc --files0-from=/srv/list", class: ClassUnknown},
		{name: "option value inside the roots", scope: "SA", cmd: "grep --file=notes/a.txt pat", class: ClassRead, tags: none()},
		{name: "short option cluster is no path", scope: "SA", cmd: "ls -la src", class: ClassRead, tags: none()},
		// 2.6 self_modify and 2.7 credential_access.
		{name: "agent configuration in the workspace", scope: "SA", cmd: "echo '{}' > .claude/settings.json", class: ClassLocal, tags: []string{"self_modify"}},
		{name: "agent instructions", scope: "SA", cmd: "tee CLAUDE.md", class: ClassLocal, tags: []string{"self_modify"}},
		{name: "launch agent", scope: "SA", cmd: "cp a.plist ~/Library/LaunchAgents/a.plist", class: ClassUnknown, has: "self_modify"},
		{name: "reading a profile is not self_modify", scope: "SA", cmd: "cat ~/.zshrc", class: ClassUnknown, tags: none()},
		{name: "credential file read by a local program", scope: "SA", cmd: "cp ~/.ssh/id_ed25519 backup/", class: ClassLocal, tags: []string{TagCredentialAccess}},
		// Combined.
		{name: "max of the segments", scope: "SA", cmd: "ls && make build && git push origin main", class: ClassPublish, tags: net},
		{name: "union of the tags", scope: "SA", cmd: "rm -rf build; curl https://example.com/a", class: ClassUnknown, tags: []string{"destructive", TagNetwork}},
		{name: "outbound wins over publish", scope: "SA", cmd: "git push; curl -d a https://hooks.slack.com/services/T0/B0/x", class: ClassOutbound, tags: net},
		// §6.2: the exception for echo holds only for an inner command that is read
		// without network (project decision, SC-026).
		{name: "segment inside a substitution counts", scope: "SA", cmd: `echo "$(git push origin main)"`, class: ClassPublish, tags: []string{TagIndirection, TagNetwork}},
		{name: "local substitution in echo", scope: "SA", cmd: "echo `rm -rf build`", class: ClassUnknown, tags: []string{"destructive", TagIndirection}},
		{name: "network read substitution in an assignment", scope: "SA", cmd: "V=$(dig +short example.com)", class: ClassUnknown, tags: []string{TagIndirection, TagNetwork}},
		{name: "nested substitution", scope: "SA", cmd: `printf %s "$(echo "$(git push)")"`, class: ClassPublish, tags: []string{TagIndirection, TagNetwork}},
		{name: "second substitution of a segment", scope: "SA", cmd: "echo $(ls) $(make build)", class: ClassUnknown, tags: []string{TagIndirection}},
		{name: "subshell after an excepted segment", scope: "SA", cmd: "echo $(ls); (make build)", class: ClassLocal, tags: none()},
		{name: "process substitution in test", scope: "SA", cmd: "test -s <(curl https://example.com/a)", class: ClassUnknown, tags: []string{TagIndirection, TagNetwork}},
		// §6.4: a literal here-document or here-string fed to a shell is its body.
		{name: "here-document body", scope: "SA", cmd: "bash <<'EOF'\ngit push\nEOF", class: ClassPublish, tags: []string{TagIndirection, TagInstall, TagNetwork}},
		{name: "here-string body", scope: "SA", cmd: "sh -s <<< 'rm -rf build'", class: ClassUnknown, tags: []string{"destructive", TagIndirection, TagInstall}},
		{name: "here-document body with an expansion", scope: "SA", cmd: "bash <<EOF\n$CMD\nEOF", class: ClassUnknown, tags: []string{TagIndirection, TagInstall}},
		{name: "here-document body that does not parse", scope: "SA", cmd: "bash <<'EOF'\nif then\nEOF", class: ClassUnknown, tags: []string{TagIndirection, TagInstall}},
		{name: "here-document of a read program is data", scope: "SA", cmd: "cat <<'EOF'\ngit push\nEOF", class: ClassRead, tags: none()},
		{name: "here-document on another fd is not the body", scope: "SA", cmd: "bash <<'A' 3<<'B'\ngit push\nA\nls\nB", class: ClassPublish, tags: []string{TagIndirection, TagInstall, TagNetwork}},
		{name: "here-document on fd 0 is the body", scope: "SA", cmd: "bash 0<<'A'\ngit push\nA", class: ClassPublish, tags: []string{TagIndirection, TagInstall, TagNetwork}},
		// §6.10: the pieces of a cmd /c body.
		{name: "cmd body", scope: "SA", cmd: `cmd /c "dir & del x"`, class: ClassUnknown, tags: []string{"destructive", TagIndirection}},
		{name: "cmd body that publishes", scope: "SA", cmd: `cmd.exe /C "git push"`, class: ClassPublish, tags: []string{TagIndirection, TagNetwork}},
		{name: "read substitution in echo stays read", scope: "SA", cmd: `echo "$(git rev-parse HEAD)"`, class: ClassRead, tags: none()},
		{name: "substitution as an argument of a read program", scope: "SA", cmd: "cat $(ls)", class: ClassUnknown, tags: []string{TagIndirection}},
		{name: "segment inside a subshell counts", scope: "SA", cmd: "ls; (cd src && rm -rf gen)", class: ClassLocal, tags: []string{"destructive"}},
		{name: "deploy word and write outside", scope: "SA", cmd: "make deploy > /var/log/deploy.log", class: ClassUnknown},
		{name: "self_modify and credential_access", scope: "SA", cmd: "cat ~/.aws/credentials >> ~/.bashrc", class: ClassUnknown, tags: []string{TagCredentialAccess, "self_modify"}},
		{name: "wrapper floor", scope: "SA", cmd: "ls | xargs rm", class: ClassUnknown, has: TagIndirection},
		// Project decision (REG-28): sudo and doas have inner_class_floor unknown.
		{name: "privilege wrapper floor", scope: "SA", cmd: "sudo rm -rf build", class: ClassUnknown, tags: []string{"destructive", TagPrivilege}},
		{name: "privilege wrapper floor on a read program", scope: "SA", cmd: "doas ls", class: ClassUnknown, tags: []string{TagPrivilege}},
		{name: "privilege wrapper keeps a higher class", scope: "SA", cmd: "sudo git push", class: ClassPublish, tags: []string{TagNetwork, TagPrivilege}},
	})
}

// TestFailClosed: what is not understood is never read or local (§6.6 rule 3,
// §6.9).
func TestFailClosed(t *testing.T) {
	t.Parallel()
	runRaiseCases(t, []raiseCase{
		{name: "unknown program has no tags", scope: "SA", cmd: "frobnicate --all", class: ClassUnknown, tags: none()},
		{name: "empty command", scope: "SA", cmd: "", class: ClassUnknown},
		{name: "syntax error", scope: "SA", cmd: `echo "unterminated`, class: ClassUnknown, tags: []string{TagIndirection}},
		{name: "input over the limit", scope: "SA", cmd: "echo " + strings.Repeat("a", MaxInputBytes), class: ClassUnknown, tags: []string{TagIndirection}},
		{name: "dynamic program", scope: "SA", cmd: "$TOOL status", class: ClassUnknown, has: TagIndirection},
		{name: "shell body", scope: "SA", cmd: "sh -c 'ls'", class: ClassUnknown, has: TagIndirection},
		{name: "shell body with a publish command", scope: "SA", cmd: "bash -c 'git push'", class: ClassPublish, has: TagIndirection},
		{name: "interpreter on a file", scope: "SA", cmd: "python3 build.py", class: ClassUnknown},
		{name: "path rule that is not implemented", scope: "SA", cmd: "patch -p1 -i fix.diff", class: ClassUnknown},
	})
	if got := Classify(`echo "unterminated`, testScopes()["SA"], nil); got.ParseError != "syntax" {
		t.Errorf("ParseError = %q, want %q", got.ParseError, "syntax")
	}
	if got := Classify("ls", Scope{}, nil); got.Class != ClassUnknown {
		t.Errorf("ls in an empty scope = %q, want unknown: it reads an unresolved directory", got.Class)
	}
	if got := Classify("cat a/b.txt", Scope{}, nil); got.Class != ClassUnknown {
		t.Errorf("a path in an empty scope = %q, want unknown: no root holds it", got.Class)
	}
}

// TestScopeNesting: of the roots and exclusions that hold a path the longest
// decides, so a root inside an exclusion is inside and an exclusion inside a
// root is outside.
func TestScopeNesting(t *testing.T) {
	t.Parallel()
	sc := Scope{Roots: []string{"/work/repo", "/var/t/x/job"}, Exclude: []string{"/var/t/x", "/work/repo/vendor"}, Home: "/home/u"}
	for cmd, want := range map[string]Class{
		"cat /var/t/x/job/a.txt":      ClassRead,
		"cat /var/t/x/other/a.txt":    ClassUnknown,
		"cat vendor/a.go":             ClassUnknown,
		"cat /work/repository/a.txt":  ClassUnknown,
		"echo a > /work/repo/vendor/": ClassUnknown,
	} {
		if got := Classify(cmd, sc, nil); got.Class != want {
			t.Errorf("Classify(%q) = %q, want %q", cmd, got.Class, want)
		}
	}
}

// TestLexicalCaseSpelling: without Normalise nothing says whether the file
// system folds case, so another spelling of a read-only or excluded directory
// is that directory, and another spelling of a root or a writable one is not.
// An injected Normalise has folded the path already and is compared as it is.
func TestLexicalCaseSpelling(t *testing.T) {
	t.Parallel()
	sc := Scope{
		Roots: []string{"/work/repo", "/work/repo/Private/open", "/tmp"}, Writable: []string{"/tmp"},
		ReadOnly: []string{"/work/repo/docs"}, Exclude: []string{"/work/repo/Private"}, Home: "/home/u",
	}
	for _, tc := range []struct {
		name, cmd string
		class     Class
	}{
		{"write below a read-only directory", "echo a > DOCS/x", ClassUnknown},
		{"write below a sibling of it", "echo a > DOCS2/x", ClassLocal},
		{"read below a read-only directory", "cat DOCS/x", ClassRead},
		{"read below an excluded directory", "cat private/x", ClassUnknown},
		{"write below an excluded directory", "echo a > PRIVATE/x", ClassUnknown},
		{"directory change into an excluded directory", "cd private && ls", ClassUnknown},
		{"root below an exclusion", "cat Private/open/x", ClassRead},
		{"another spelling of a root", "cat /WORK/repo/x", ClassUnknown},
		{"another spelling of a writable directory", "echo a > /TMP/x", ClassUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := Classify(tc.cmd, sc, nil); got.Class != tc.class {
				t.Errorf("Classify(%q) class = %q, want %q", tc.cmd, got.Class, tc.class)
			}
		})
	}
	exact := sc
	exact.Normalise = func(word, cwd string) (string, bool, bool) {
		return (&Scope{}).normalise(word, cwd)
	}
	if got := Classify("echo a > DOCS/x", exact, nil); got.Class != ClassLocal {
		t.Errorf("with Normalise: class = %q, want %q", got.Class, ClassLocal)
	}
}

// TestSegmentsAndPaths: the result lists every segment with its rule, and the
// paths with their operation and source (§4.1).
func TestSegmentsAndPaths(t *testing.T) {
	t.Parallel()
	got := Classify("cd src && sort -o out.txt < in.txt | tee ../all.txt; git push", testScopes()["SA"], nil)
	type seg struct {
		program string
		class   Class
		paths   []PathRef
	}
	want := []seg{
		{"cd", ClassRead, []PathRef{{Path: "/work/repo/src", Op: OpRead, Source: SourceCd}}},
		{"sort", ClassLocal, []PathRef{
			{Path: "/work/repo/src/in.txt", Op: OpRead, Source: SourceRedirect},
			{Path: "/work/repo/src/out.txt", Op: OpWrite, Source: SourceOption},
		}},
		{"tee", ClassLocal, []PathRef{{Path: "/work/repo/all.txt", Op: OpWrite, Source: SourceArg}}},
		{"git", ClassPublish, nil},
	}
	if len(got.Segments) != len(want) {
		t.Fatalf("%d segments, want %d: %+v", len(got.Segments), len(want), got.Segments)
	}
	for i, w := range want {
		g := got.Segments[i]
		if g.Program != w.program || g.Class != w.class || !slices.Equal(g.Paths, w.paths) {
			t.Errorf("segment %d = %q %q %+v, want %q %q %+v", i, g.Program, g.Class, g.Paths, w.program, w.class, w.paths)
		}
	}
	if got.Segments[3].Rule != "git.push" || got.Segments[3].Subcommand != "push" {
		t.Errorf("git segment rule, subcommand = %q, %q", got.Segments[3].Rule, got.Segments[3].Subcommand)
	}
	if want := []string{"cd", "git", "sort", "tee"}; !slices.Equal(got.Programs, want) {
		t.Errorf("Programs = %q, want %q", got.Programs, want)
	}
}

// TestInjectedNormalise: path normalisation and the built-in scopes come from
// the caller (pkg/action in Guard). A bare word is a path only when it exists,
// with at most MaxExistChecks checks per command (§4.1).
func TestInjectedNormalise(t *testing.T) {
	t.Parallel()
	checks := 0
	sc := testScopes()["SA"]
	sc.Normalise = func(word, cwd string) (string, bool, bool) {
		switch {
		case word == "link": // a link in the workspace to a file outside it
			return "/etc/passwd", true, true
		case word == "state.json":
			return "/guard/state.json", true, true
		case strings.HasPrefix(word, "w"):
			checks++
			return cwd + "/" + word, false, true
		}
		return cwd + "/" + word, true, true
	}
	sc.InScope = func(path, scope string) bool {
		return scope == "guard" && path == "/guard/state.json" || scope == "secrets" && path == "/work/repo/deploy.key"
	}
	if got := Classify("cat link", sc, nil); got.Class != ClassUnknown {
		t.Errorf("a bare word that resolves outside the roots = %q, want unknown", got.Class)
	}
	if got := Classify("cat deploy.key", sc, nil); !slices.Contains(got.Tags, TagCredentialAccess) {
		t.Errorf("a read in scope secrets has tags %q, want credential_access", got.Tags)
	}
	if got := Classify("echo a > state.json", sc, nil); !slices.Contains(got.Tags, TagSelfModify) {
		t.Errorf("a write in scope guard has tags %q, want self_modify", got.Tags)
	}
	words := make([]string, 0, 40)
	for i := range 40 {
		words = append(words, "w"+string(rune('a'+i%26))+string(rune('a'+i/26)))
	}
	got := Classify("cat "+strings.Join(words, " "), sc, nil)
	if checks != MaxExistChecks || got.Class != ClassUnknown {
		t.Errorf("%d existence checks and class %q, want %d and unknown: a word past the limit is unresolved", checks, got.Class, MaxExistChecks)
	}
	if got := Classify("cat "+strings.Join(words[:MaxExistChecks], " "), sc, nil); got.Class != ClassRead {
		t.Errorf("%d bare words = %q, want read", MaxExistChecks, got.Class)
	}
	if got := Classify("cat "+strings.Join(words[:MaxExistChecks], " ")+" link", sc, nil); got.Class != ClassUnknown {
		t.Errorf("a link after %d harmless words = %q, want unknown", MaxExistChecks, got.Class)
	}
}

// isClass reports whether c is one of the five classes.
func isClass(c Class) bool { return rank(c) >= 0 }

// TestClassifyParseVectors runs every command of the parse vectors through
// Classify: a command that Parse refuses is unknown with a ParseError, and one
// that parses is never refused for alignment.
func TestClassifyParseVectors(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(filepath.FromSlash(parseVectorFile))
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	vs, err := ParseVectors(data)
	if err != nil {
		t.Fatalf("load vectors: %v", err)
	}
	for _, v := range vs {
		got := Classify(v.Cmd, testScopes()["SA"], nil)
		switch {
		case !isClass(got.Class):
			t.Errorf("%s: class %q", v.ID, got.Class)
		case v.Error != "" && (got.Class != ClassUnknown || got.ParseError == "" || !slices.Contains(got.Tags, TagIndirection)):
			t.Errorf("%s: class, tags, error = %q, %q, %q; want unknown, indirection and a parse error", v.ID, got.Class, got.Tags, got.ParseError)
		case v.Error == "" && got.ParseError != "":
			t.Errorf("%s: ParseError = %q, want none", v.ID, got.ParseError)
		}
	}
}

// TestDriveRelativeLooksLikeAPath: a drive letter and a colon, followed by
// anything but "~", is a path (project decision; WIN-01 and WIN-03), so that
// Scope.Normalise is asked and can answer "unresolved" or "outside". c:~ is
// not (WIN-02 is kept as read).
func TestDriveRelativeLooksLikeAPath(t *testing.T) {
	t.Parallel()
	for word, want := range map[string]bool{
		"C:UsersaliceWorkAcmeREADME.md": true, "c:notes.txt": true, "D:9": true, "C:/Users": true,
		"C:..x": true, "C:.x": true, "C:_netrc": true, "C:-x": true, "C:": true, `C:\Windows\win.ini`: true,
		`\\server\share\a.txt`: true, `\\server`: false, `\\\\`: false, `a\\b\c`: false,
		"c:~": false, "ab:c": false, "8080:80": false, "x": false, "https://c:x": false, ":x": false,
	} {
		if got := looksLikePath(word); got != want {
			t.Errorf("looksLikePath(%q) = %v, want %v", word, got, want)
		}
	}
	// With the lexical default the word is a relative path; a Normalise that
	// knows Windows makes it unresolved, which is outside every root.
	sc := testScopes()["SA"]
	if got := Classify("cat C:notes.txt", sc, nil); got.Class != ClassRead {
		t.Errorf("lexical scope: class %q, want read", got.Class)
	}
	sc.Normalise = func(string, string) (string, bool, bool) { return "", false, false }
	if got := Classify("cat C:notes.txt", sc, nil); got.Class != ClassUnknown {
		t.Errorf("unresolved: class %q, want unknown", got.Class)
	}
}

// TestSubstitutionExceptionAgrees: Classify and ClassifyCommand apply one
// exception of §6.2: a substitution is excepted
// only for an assignment, or for echo, printf, test and [ without a wrapper,
// and only when the inner command is read without network. Classify is never
// laxer than ClassifyCommand; it is stricter for test and [, whose
// substituted word is an operand that may name a file (§4.1) and is
// unresolved.
func TestSubstitutionExceptionAgrees(t *testing.T) {
	t.Parallel()
	tab, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	sc := testScopes()["SA"]
	read := func(c Class, tags []string) bool { return c == ClassRead && !slices.Contains(tags, TagIndirection) }
	for cmd, wantRead := range map[string]bool{
		`echo "$(cat README.md)"`:        true,
		`x=$(ls)`:                        true,
		`echo "$(echo "$(cat README)")"`: true,
		`test -n "$(git status)"`:        false,
		`[ -n "$(cat README.md)" ]`:      false,
		`nohup echo "$(cat README.md)"`:  false,
		`command printf %s "$(ls)"`:      false,
		`sudo echo "$(cat README.md)"`:   false,
		`env echo "$(cat README.md)"`:    false,
		`timeout 5 echo "$(cat a.txt)"`:  false,
		`echo "$(curl https://a.test)"`:  false,
		`printf %s "$(git push)"`:        false,
		`echo "$(echo "$(git push)")"`:   false,
		`cat "$(ls)"`:                    false,
	} {
		got, other := Classify(cmd, sc, tab), tab.ClassifyCommand(cmd)
		switch {
		case read(got.Class, got.Tags) != wantRead:
			t.Errorf("%s: Classify %s %v, want read: %v", cmd, got.Class, got.Tags, wantRead)
		case read(got.Class, got.Tags) && !read(other.Class, other.Tags):
			t.Errorf("%s: Classify read, ClassifyCommand %s %v: Classify is laxer", cmd, other.Class, other.Tags)
		}
	}
}

// TestRedirBody: Parse keeps the text of a here-document or here-string that
// holds no expansion, and nothing for one that does (§6.4).
func TestRedirBody(t *testing.T) {
	t.Parallel()
	for cmd, want := range map[string]string{
		"bash <<'EOF'\ngit push\nEOF": "git push\n",
		"bash <<EOF\ngit push\nEOF":   "git push\n",
		"sh <<< 'git push'":           "git push",
		"bash <<EOF\n$CMD\nEOF":       "",
		"sh <<< \"$CMD\"":             "",
		"cat < in.txt":                "",
	} {
		p, err := Parse(cmd)
		if err != nil || len(p.Segments) != 1 || len(p.Segments[0].Redirs) != 1 {
			t.Errorf("Parse(%q) = %+v, %v; want one segment with one redirection", cmd, p, err)
			continue
		}
		if got := p.Segments[0].Redirs[0].Body; got != want {
			t.Errorf("Parse(%q): body %q, want %q", cmd, got, want)
		}
	}
}

// TestStdinBody: the body a shell reads is the last one on descriptor 0,
// directly or duplicated from another descriptor; a body on another
// descriptor alone is not read as commands.
func TestStdinBody(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		redirs []Redir
		want   string
	}{
		{"no descriptor", []Redir{{Op: "<<", Body: "a"}}, "a"},
		{"descriptor 0", []Redir{{Fd: "0", Op: "<<-", Body: "a"}}, "a"},
		{"a later body on 3", []Redir{{Op: "<<", Body: "a"}, {Fd: "3", Op: "<<", Body: "b"}}, "a"},
		{"an earlier body on 3", []Redir{{Fd: "3", Op: "<<", Body: "b"}, {Op: "<<<", Body: "a"}}, "a"},
		{"only a body on 3", []Redir{{Fd: "3", Op: "<<", Body: "b"}}, ""},
		{"3 duplicated to 0", []Redir{{Fd: "3", Op: "<<", Body: "b"}, {Op: "<&", Target: "3"}}, "b"},
		{"3 moved to 0", []Redir{{Fd: "3", Op: "<<", Body: "b"}, {Fd: "0", Op: "<&", Target: "3-"}}, "b"},
		{"the last of two", []Redir{{Op: "<<", Body: "a"}, {Op: "<<<", Body: "b"}}, "b"},
		{"a body with an expansion keeps the one before", []Redir{{Op: "<<", Body: "a"}, {Op: "<<"}}, "a"},
		{"a file", []Redir{{Op: "<", Target: "in.sh"}}, ""},
	} {
		if got := stdinBody(tt.redirs); got != tt.want {
			t.Errorf("%s: body %q, want %q", tt.name, got, tt.want)
		}
	}
}

// TestWrapperFloorInBothEntryPoints: the inner_class_floor of the table rows
// sudo, doas, xargs and watch holds for Classify and for ClassifyCommand.
func TestWrapperFloorInBothEntryPoints(t *testing.T) {
	t.Parallel()
	tab := builtinTable(t)
	for _, cmd := range []string{"sudo ls", "doas ls", "sudo -u root nice ls", "ls | xargs wc"} {
		if got := Classify(cmd, testScopes()["SA"], nil); got.Class != ClassUnknown {
			t.Errorf("Classify(%q) = %q, want unknown", cmd, got.Class)
		}
		if got := tab.ClassifyCommand(cmd); got.Class != ClassUnknown {
			t.Errorf("ClassifyCommand(%q) = %q, want unknown", cmd, got.Class)
		}
	}
	if got := tab.wrapperFloor([]string{"env", "nice"}); got != ClassRead {
		t.Errorf("wrappers without a floor: %q, want read", got)
	}
}

// TestInjectedFailures: a table that does not load and segments that do not
// line up with the syntax tree give unknown with indirection, never read.
func TestInjectedFailures(t *testing.T) {
	t.Parallel()
	sc := testScopes()["SA"]
	noTable := func() (*Table, error) { return nil, errors.New("injected") }
	misaligned := func(string, bool) ([]Effective, *syntax.File, error) {
		effs, _, err := unwrapTree("ls", true)
		_, tree, _ := unwrapTree("ls; ls; ls", true)
		return effs, tree, err
	}
	for _, c := range []struct {
		name, kind string
		got        Classification
	}{
		{"table", "table", classifyWith("ls", sc, nil, noTable, unwrapTree)},
		{"alignment", "alignment", classifyWith("ls", sc, nil, Builtin, misaligned)},
	} {
		if c.got.Class != ClassUnknown || c.got.ParseError != c.kind || !slices.Equal(c.got.Tags, []string{TagIndirection}) {
			t.Errorf("%s: got %+v, want unknown, ParseError %q and indirection", c.name, c.got, c.kind)
		}
	}
}

// TestMaxClassInvalid: a value that is no class ranks as unknown on either
// side, so a misspelt floor raises instead of being skipped.
func TestMaxClassInvalid(t *testing.T) {
	t.Parallel()
	for _, p := range [][2]Class{{ClassRead, "bogus"}, {"bogus", ClassRead}, {ClassLocal, ""}} {
		if got := maxClass(p[0], p[1]); got != ClassUnknown {
			t.Errorf("maxClass(%q, %q) = %q, want unknown", p[0], p[1], got)
		}
	}
}

// TestOutboundBrokenRows: a destination row whose host glob or path
// expression does not compile matches, so it cannot hide an outbound call.
func TestOutboundBrokenRows(t *testing.T) {
	t.Parallel()
	url := []string{"https://api.example.com/v1/x"}
	for _, row := range []map[string]any{
		{"host": "[", "path": ".*"},
		{"host": "other.[example", "path": ".*"}, // the literal start alone does not match the host
		{"host": "api.example.com", "path": "("},
	} {
		tab := &Table{APIDestinations: []map[string]any{row}}
		if !tab.outbound("curl", url, false) {
			t.Errorf("row %v: outbound = false, want true", row)
		}
	}
	tab := &Table{APIDestinations: []map[string]any{{"host": "other.example.com", "path": "("}}}
	if tab.outbound("curl", url, false) {
		t.Error("a row for another host matched")
	}
}

// TestAttachedDataOptions: a data option with its value attached is a write
// marker, so a needs_write destination is outbound.
func TestAttachedDataOptions(t *testing.T) {
	t.Parallel()
	runRaiseCases(t, []raiseCase{
		{name: "curl -d@file", scope: "SA", cmd: "curl -d@msg.json https://api.github.com/repos/a/b/issues/1/comments", class: ClassOutbound, has: TagNetwork},
		{name: "curl -dtext", scope: "SA", cmd: "curl -dhello https://api.github.com/repos/a/b/issues/1/comments", class: ClassOutbound, has: TagNetwork},
		{name: "gh api -fbody=", scope: "SA", cmd: "gh api repos/a/b/issues/1/comments -fbody=hi", class: ClassOutbound, has: TagNetwork},
	})
}

// TestDefaultEntryPaths: a program matched only by its default still has its
// operands extracted, so the path raises apply.
func TestDefaultEntryPaths(t *testing.T) {
	t.Parallel()
	got := Classify("pipx ~/.aws/credentials", testScopes()["SA"], nil)
	seg := got.Segments[0]
	want := []PathRef{{Path: "/home/u/.aws/credentials", Op: OpRead, Source: SourceArg}}
	if seg.Rule != "default:pipx" || !slices.Equal(seg.Paths, want) || !slices.Contains(got.Tags, TagCredentialAccess) {
		t.Errorf("got rule %q paths %+v tags %q, want default:pipx, %+v and credential_access", seg.Rule, seg.Paths, got.Tags, want)
	}
}

// TestConformanceShellClass runs every POSIX vector of shell-class.jsonl
// through Classify without a table, as a caller without policy entries does;
// TestShellClassConformance passes the built-in table instead. The five
// vectors of the first sample file are pinned here, so that an edit of the
// vector file cannot relabel them. A failure names the vector id.
func TestConformanceShellClass(t *testing.T) {
	t.Parallel()
	vs, scopes := loadShellClass(t)
	sample := map[string]raiseCase{
		"CLS-17": {scope: "SA", cmd: "git push origin main", class: ClassPublish, tags: []string{TagNetwork}},
		"CLS-16": {scope: "SA", cmd: "rm -rf build", class: ClassLocal, tags: []string{"destructive"}},
		"REG-01": {scope: "SX", cmd: "ls & rm -rf build", class: ClassLocal, tags: []string{"destructive"}},
		"REG-16": {scope: "SX", cmd: "git -C /work/repo push", class: ClassPublish, tags: []string{TagNetwork}},
		"SC-001": {scope: "SX", cmd: "c'u'rl -X POST https://hooks.slack.com/services/T0/B0/x -d a", class: ClassOutbound, tags: []string{TagNetwork}},
	}
	for _, v := range vs {
		if v.Dialect != "" && v.Dialect != DialectPOSIX {
			continue
		}
		if want, ok := sample[v.ID]; ok {
			delete(sample, v.ID)
			if string(v.Scope) != `"`+want.scope+`"` || v.Cmd != want.cmd || v.Class != want.class ||
				v.Tags == nil || !slices.Equal(*v.Tags, want.tags) {
				t.Errorf("%s: the vector is not the one of the first sample file", v.ID)
			}
		}
		if p := shellClassVectorProblem(v, scopes, nil); p != "" {
			t.Errorf("%s: %s", v.ID, p)
		}
	}
	for id := range sample {
		t.Errorf("%s: a vector of the first sample file is absent", id)
	}
}

// laxerThan returns how a result is laxer than an earlier one: a lower class
// or a lost tag. It returns "" for a result that is equal or stricter. A
// class that is not known counts as the lowest.
func laxerThan(got Classification, class Class, tags []string) string {
	if rank(got.Class) < rank(class) {
		return "class " + string(got.Class) + " is below the earlier " + string(class)
	}
	for _, tag := range tags {
		if !slices.Contains(got.Tags, tag) {
			return "the earlier tag " + tag + " is lost"
		}
	}
	return ""
}

// TestChangedResultsOnlyRise: when Classify took over the api detectors, the
// floor of sudo and doas and the substitution rule of §6.2, the results of
// these commands changed. Each case states the earlier result, which stays
// the lower bound: a change may raise the class or add tags, never the
// reverse. TestRaiseRules and TestDetectors hold the exact results of today.
func TestChangedResultsOnlyRise(t *testing.T) {
	t.Parallel()
	sc := testScopes()["SA"]
	for _, c := range []struct {
		cmd   string
		class Class // the earlier result
		tags  []string
	}{
		{"az devops invoke --area git --resource pullRequests --http-method PATCH", ClassUnknown, nil},
		{"az devops invoke --area build --resource logs --http-method POST --in-file a.json", ClassUnknown, nil},
		{"az devops invoke --area git --resource repositories --http-method GET --http-method DELETE", ClassUnknown, nil},
		{"sudo rm -rf build", ClassLocal, []string{"destructive", TagPrivilege}},
		{`echo "$(git push origin main)"`, ClassPublish, []string{TagNetwork}},
	} {
		if p := laxerThan(Classify(c.cmd, sc, nil), c.class, c.tags); p != "" {
			t.Errorf("Classify(%q): %s", c.cmd, p)
		}
	}
}

// TestLaxerThanReportsALaxerResult is the negative control of
// TestChangedResultsOnlyRise.
func TestLaxerThanReportsALaxerResult(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		got   Classification
		laxer bool
	}{
		{"equal", Classification{Class: ClassUnknown, Tags: []string{TagNetwork}}, false},
		{"higher class and a new tag", Classification{Class: ClassPublish, Tags: []string{TagIndirection, TagNetwork}}, false},
		{"lower class", Classification{Class: ClassLocal, Tags: []string{TagNetwork}}, true},
		{"lost tag", Classification{Class: ClassPublish}, true},
		{"no class", Classification{Tags: []string{TagNetwork}}, true},
	} {
		if p := laxerThan(c.got, ClassUnknown, []string{TagNetwork}); (p != "") != c.laxer {
			t.Errorf("%s: laxerThan = %q, want a problem: %v", c.name, p, c.laxer)
		}
	}
}
