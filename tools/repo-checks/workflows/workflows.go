// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/secruna/secruna/tools/repo-checks/kit"
	"go.yaml.in/yaml/v3"
)

// Rule identifiers, printed with every violation.
const (
	RulePermissions = "W1 top-level permissions"
	RulePinned      = "W2 action pinned by commit"
	RuleAllowed     = "W3 action on the allow-list"
	RuleTrigger     = "W4 privileged trigger"
	RuleUntrusted   = "W5 untrusted input"
	RuleWeakened    = "W6 weakened gate"
	RuleRunner      = "W7 runner"
	RuleForkCode    = "W8 secret with fork code"
	RuleAnchor      = "W10 YAML anchor or alias"
	RuleRelease     = "W11 release gates"
	RuleEnvironment = "W12 release environment"
	RuleSigning     = "W15 signing in the product workflow"
)

// signingRepository holds the reusable workflow that signs a release;
// SigningWorkflow is that workflow as release.yml calls it, before "@<commit>".
const (
	signingRepository = "Secruna/release-workflows/"
	SigningWorkflow   = signingRepository + ".github/workflows/build-sign.yml"
)

// privilegedWorkflows are the only workflow files that may use
// pull_request_target (requirement SEC-127, sdl.md §2.3 "Triggers").
func privilegedWorkflows() []string { return []string{"guard.yml", "names.yml", "review.yml"} }

// EphemeralLabels are the labels of the one self-hosted runner that is permitted (ADR 0026).
func EphemeralLabels() []string {
	return []string{"self-hosted", "linux", "x64", "secruna-ephemeral"}
}

// Violation is one finding in one workflow file.
type Violation struct {
	File string
	Line int
	Rule string
	Text string
}

// String renders a violation as "file:line: rule: text".
func (v Violation) String() string {
	return fmt.Sprintf("%s:%d: %s: %s", v.File, v.Line, v.Rule, v.Text)
}

var (
	permissionsEmpty = regexp.MustCompile(`^permissions:\s*\{\s*\}\s*(#.*)?$`)
	usesLine         = regexp.MustCompile(`^\s*(-\s+)?uses:\s*(\S+)\s*(#\s*\S.*)?$`)
	pinnedAction     = regexp.MustCompile(`^([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}$`)
	envEntry         = regexp.MustCompile(`^\s*[A-Z_][A-Z0-9_]*:\s`)
	untrustedContext = regexp.MustCompile(`github\.(event\.|head_ref)`)
	weakenedGate     = regexp.MustCompile(`continue-on-error:\s*true|\|\|\s*true\b|^\s*if:\s*(false|\$\{\{\s*false\s*\}\})\s*$`)
	allowedEntry     = regexp.MustCompile(`^\s+-\s+([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)\s*(#.*)?$`)

	onKey          = regexp.MustCompile(`^(on|"on"|'on'|true)\s*:`)
	triggerPR      = regexp.MustCompile(`\bpull_request\b`)
	triggerTarget  = regexp.MustCompile(`\bpull_request_target\b`)
	triggerRun     = regexp.MustCompile(`\bworkflow_run\b`)
	otherCodeInput = regexp.MustCompile(`(^\s*(-\s+)?|[{,]\s*)(ref|repository)\s*:`)
	headExpression = regexp.MustCompile(`\$\{\{[^}]*(head|merge)`)
	fetchCommand   = regexp.MustCompile(`\bgit\b.*\b(fetch|checkout|switch|pull|clone|worktree|submodule)\b|\bgh\s+(pr|repo)\s+(checkout|clone)\b|refs/pull/`)
	expression     = regexp.MustCompile(`\$\{\{.*?\}\}`)
	ifValue        = regexp.MustCompile(`^\s*(-\s+)?if:\s*(.*)$`)
	secretsContext = regexp.MustCompile(`\bsecrets\b(\s*\.\s*([A-Za-z0-9_]+))?`)
	secretsInherit = regexp.MustCompile(`^\s*secrets:\s*inherit\b`)
	anchorOrAlias  = regexp.MustCompile(`(:\s+|-\s+|[\[{,]\s*)[&*][A-Za-z0-9_-]`)
	blockKey       = regexp.MustCompile(`^(\s*)(-\s+)?([A-Za-z0-9_-]+):\s*([|>][-+0-9]*)?\s*$`)
	runKey         = regexp.MustCompile(`^\s*(-\s+)?run:\s*(.*)$`)
	jobUses        = regexp.MustCompile(`^    uses:`)
	stepOverride   = regexp.MustCompile(`^\s*(-\s+)?(shell|working-directory)\s*:`)
	envPoison      = regexp.MustCompile(`\b(GITHUB_ENV|GITHUB_PATH|BASH_ENV|LD_PRELOAD|LD_LIBRARY_PATH|PATH|MAKEFILES|MAKEFLAGS|GNUMAKEFLAGS|GOFLAGS)\b`)
	secretEnv      = regexp.MustCompile(`^\s*([A-Za-z_][A-Za-z0-9_]*):\s*\$\{\{\s*secrets\b`)
	matrixRunner   = regexp.MustCompile(`^\$\{\{\s*matrix\.[A-Za-z0-9_-]+\s*\}\}$`)
	jobKey         = regexp.MustCompile(`^  ([A-Za-z0-9_-]+):\s*$`)
	jobName        = regexp.MustCompile(`^    name:\s*(.*)$`)
	jobLine        = regexp.MustCompile(`^ {0,2}["']?([A-Za-z0-9_-]+)`)
	jobRunsOn      = regexp.MustCompile(`^    runs-on:(.*)$`)
	jobStrategy    = regexp.MustCompile(`^    strategy:`)
	runnerLabel    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	hostedCommand  = regexp.MustCompile(`^((exec|time|xargs(\s+-\S+)*)\s+)*(docker|podman|sudo|unshare|nsenter)(\s|$)`)
	jobIsolated    = regexp.MustCompile(`^    (services|container):`)
	releaseFile    = regexp.MustCompile(`^(release|deploy|platforms)`)
	releaseJob     = regexp.MustCompile(`(?i)release|deploy|sign|publish`)
	jobCall        = regexp.MustCompile(`^    uses:\s*(\S+)\s*$`)
	signingTarget  = regexp.MustCompile(`^` + regexp.QuoteMeta(SigningWorkflow) + `@[0-9a-f]{40}$`)
	// What only the signing workflow does: signatures, attestations, the release itself.
	signingStep  = regexp.MustCompile(`\bsign-blob\b|\bcosign["'}]*\s+(sign|attest)\b|\bgh\s+release\s+(create|upload|edit)\b|\bgh\s+attestation\s+sign\b|actions/attest|slsa-framework/`)
	releaseBuild = regexp.MustCompile(`\bgoreleaser(\$\w+|\.exe)?\s+(release|build)\b`)
	// The comparison build of npm-publish: a GoReleaser release that skips publication.
	comparisonBuild = regexp.MustCompile(`\bgoreleaser(\$\w+|\.exe)?\s+release\b.*\s--skip[= ]["']?([a-z-]+,)*publish([,"'\s]|$)`)
)

// PolicyFile is the file, relative to the repository root, that holds the action
// allow-list (and the platform paths of the platform gate).
const PolicyFile = ".github/workflow-policy.yaml"

// AllowedActions reads the key allowed_actions of PolicyFile: a block list of
// "owner/repository" entries.
func AllowedActions(policy string) []string {
	var (
		actions []string
		inList  bool
	)

	for _, line := range strings.Split(policy, "\n") {
		switch {
		case strings.HasPrefix(line, "allowed_actions:"):
			inList = true
		case !inList || strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#"):
		case allowedEntry.MatchString(line):
			actions = append(actions, allowedEntry.FindStringSubmatch(line)[1])
		default:
			inList = false
		}
	}

	sort.Strings(actions)

	return actions
}

// Check returns the violations of one workflow file. The file name decides
// whether pull_request_target is permitted (privilegedWorkflows) and whether
// the workflow is a release or deployment workflow (rule W7). The release
// rules W11, W13 and W14 apply to release.yml and to the workflow that signs
// (signingWorkflow), whatever its file name. Check is the check of a product
// repository: no workflow other than release.yml names the environment
// release there (rule W12); CheckSigning is the check of the signing tree.
func Check(file, content string, allowed []string) []Violation {
	return check(file, content, allowed, false)
}

// CheckSigning is Check for a file of the tree of Secruna/release-workflows,
// whose every workflow starts only when it is called (ReusableTree): there the
// workflow that signs may name the environment release itself (rule W12).
func CheckSigning(file, content string, allowed []string) []Violation {
	return check(file, content, allowed, true)
}

func check(file, content string, allowed []string, signingTree bool) []Violation {
	var (
		violations     []Violation
		hasPermissions bool
	)

	reported := make(map[string]bool)
	report := func(line int, rule, text string) {
		if key := fmt.Sprint(line, rule); !reported[key] {
			reported[key] = true
			violations = append(violations, Violation{File: file, Line: line, Rule: rule, Text: text})
		}
	}

	lines := strings.Split(content, "\n")
	runs, inBlock := scripts(lines)
	base := filepath.Base(file)
	onLines := triggerLines(lines)
	pullRequest, privileged := false, false

	for number := range onLines {
		line := stripComment(lines[number-1])
		pullRequest = pullRequest || triggerPR.MatchString(line)
		privileged = privileged || triggerTarget.MatchString(line)
	}

	if len(onLines) == 0 {
		report(1, RuleTrigger, "no 'on:' block found; the triggers must be readable")
	}

	for index, raw := range lines {
		number := index + 1
		line := stripComment(raw)

		if permissionsEmpty.MatchString(raw) {
			hasPermissions = true
		}

		if strings.Contains(line, "uses:") {
			checkUses(raw, allowed, func(rule, text string) { report(number, rule, text) })

			if strings.Contains(line, signingRepository) && base != "release.yml" {
				report(number, RuleEnvironment, "only release.yml calls a workflow of "+signingRepository+": its jobs read the environment release")
			}
		}

		if onLines[number] {
			checkTrigger(line, base, func(text string) { report(number, RuleTrigger, text) })
		}

		if privileged && reachesHead(line) && !isRunnerSwitch(line) {
			report(number, RuleTrigger, "a pull_request_target workflow never checks out or fetches the head: no ref or repository input, no head or merge expression, no git fetch or checkout (sdl.md §2.3)")
		}

		// The approved runner switch reads one boolean of the event (head.repo.fork), not text a fork controls.
		if untrustedContext.MatchString(line) && !envEntry.MatchString(line) && !isRunnerSwitch(line) {
			report(number, RuleUntrusted, "github.event.* and github.head_ref may appear only as the value of an env entry, never in run: or elsewhere")
		}

		if weakenedGate.MatchString(line) {
			report(number, RuleWeakened, "continue-on-error, '|| true' and 'if: false' switch a gate off")
		}

		if zizmorIgnore.MatchString(raw) && !permittedIgnore(raw, base) {
			report(number, RuleWeakened, "an inline zizmor ignore switches part of gate G13 off; permitted only for dangerous-triggers on the pull_request_target line of "+strings.Join(privilegedWorkflows(), ", ")+" and for self-repository on a local 'uses: ./'")
		}

		if pullRequest && readsSecret(line) {
			report(number, RuleForkCode, "a pull_request workflow runs the code of the change; it must not read a secret other than GITHUB_TOKEN")
		}

		if !inBlock[number] && anchorOrAlias.MatchString(line) {
			report(number, RuleAnchor, "YAML anchors and aliases are not permitted: triggers, jobs and steps must be readable line by line")
		}
	}

	if privileged {
		checkPrivileged(lines, runs, report)
	}

	// checkRunners first: on a line that both report, its text names the job.
	checkRunners(lines, runs, base, hostedOnly(content, base), report)
	checkLayout(lines, content, report)

	if pullRequest && !slices.ContainsFunc(violations, func(v Violation) bool { return v.Rule == RuleForkCode }) {
		checkDecodedSecrets(content, report)
	}

	environments, err := jobEnvironments(content)
	if err != nil {
		report(1, RuleEnvironment, "the workflow is not valid YAML: the environments of its jobs cannot be checked")
	}

	signer := signingWorkflow(lines, runs, onLines, environments)

	if base == "release.yml" || signer {
		checkRelease(lines, runs, signer, report)
		checkDispatch(content, report)
		checkReleaseMode(content, report)
		checkReleaseImages(content, report)
		checkDryRun(content, report)

		if base == "release.yml" {
			checkDispatch(content, report)
			checkReleaseCalls(content, report)
		}
	} else {
		checkTrustAnchor(runs, report)
	}

	checkAnchorSettings(content, report)

	checkRehearsal(base, content, report)

	// Only in the tree of Secruna/release-workflows may the workflow that signs name the
	// environment release; in the product repository a called workflow that names it is refused.
	checkEnvironment(lines, environments, onLines, base, signingTree && signer, report)

	if !hasPermissions {
		report(1, RulePermissions, "the workflow must declare 'permissions: {}' at top level")
	}

	sort.SliceStable(violations, func(i, j int) bool { return violations[i].Line < violations[j].Line })

	return violations
}

// triggerLines returns the line numbers of the top-level 'on:' block.
func triggerLines(lines []string) map[int]bool {
	block := make(map[int]bool)
	inBlock := false

	for index, raw := range lines {
		switch {
		case onKey.MatchString(raw):
			inBlock = true
		case !inBlock:
			continue
		case raw == "" || strings.HasPrefix(raw, " ") || strings.HasPrefix(raw, "#"):
		default:
			inBlock = false
		}

		if inBlock {
			block[index+1] = true
		}
	}

	return block
}

// calledOnly reports whether the workflow starts only when another workflow
// calls it: its triggers are a block mapping whose one key is workflow_call.
func calledOnly(lines []string, onLines map[int]bool) bool {
	called := false

	for index, raw := range lines {
		if !onLines[index+1] {
			continue
		}

		line := strings.TrimRight(stripComment(raw), " \t")

		switch indent := len(line) - len(strings.TrimLeft(line, " ")); {
		case line == "":
		case indent == 0 && !onBlockForm.MatchString(line):
			return false
		case indent == 0:
		case line == "  workflow_call:":
			called = true
		case indent <= 2:
			return false
		}
	}

	return called
}

// signingWorkflow reports whether the workflow is the one that signs a
// release: it starts only when it is called, and it names the environment
// release or runs a signing or publishing command. Such a workflow lives in
// the tree of Secruna/release-workflows, outside the tagged commit (sdl.md §5.2).
func signingWorkflow(lines []string, runs []script, onLines map[int]bool, environments []jobEnvironment) bool {
	if !calledOnly(lines, onLines) {
		return false
	}

	if slices.ContainsFunc(environments, func(environment jobEnvironment) bool {
		return strings.EqualFold(environment.name, "release")
	}) {
		return true
	}

	return slices.ContainsFunc(runs, func(run script) bool {
		return publishCommand.MatchString(run.text) || signingStep.MatchString(run.text)
	})
}

func checkTrigger(line, base string, report func(text string)) {
	if triggerRun.MatchString(line) {
		report("workflow_run is not permitted (sdl.md §2.3)")
	}

	if triggerTarget.MatchString(line) && !contains(privilegedWorkflows(), base) {
		report("pull_request_target is permitted only in " + strings.Join(privilegedWorkflows(), ", ") + " (SEC-127)")
	}
}

var (
	zizmorIgnore   = regexp.MustCompile(`(?i)zizmor\s*:\s*ignore`)
	triggerIgnore  = regexp.MustCompile(`^  pull_request_target:\s*# zizmor: ignore\[dangerous-triggers\]\s*$`)
	selfRepoIgnore = regexp.MustCompile(`^\s*(-\s+)?uses:\s*\./[A-Za-z0-9_./-]+\s+# zizmor: ignore\[self-repository\]( [^\[\]]*)?$`)
)

// permittedIgnore reports whether a line with an inline zizmor ignore is one
// of the two permitted forms: the finding on the trigger that the fork design
// requires (SEC-127), and a local action that is the checked-out commit.
func permittedIgnore(raw, base string) bool {
	return (triggerIgnore.MatchString(raw) && contains(privilegedWorkflows(), base)) || selfRepoIgnore.MatchString(raw)
}

func reachesHead(line string) bool {
	return otherCodeInput.MatchString(line) || headExpression.MatchString(line) || fetchCommand.MatchString(line)
}

// readsSecret reports whether an expression on the line (${{ … }} or the
// value of if:) reads the secrets context, whole or by name, other than
// secrets.GITHUB_TOKEN.
func readsSecret(line string) bool {
	if secretsInherit.MatchString(line) {
		return true
	}

	expressions := expression.FindAllString(line, -1)
	if match := ifValue.FindStringSubmatch(line); match != nil {
		expressions = append(expressions, match[2])
	}

	for _, text := range expressions {
		for _, match := range secretsContext.FindAllStringSubmatch(text, -1) {
			if match[2] != "GITHUB_TOKEN" {
				return true
			}
		}
	}

	return false
}

// checkPrivileged applies the rest of rule W4 to a pull_request_target
// workflow: nothing of the change is executed.
// Every command of every run: step must be on the allow-list
// (allowedCommand); no reusable workflow, shell or working-directory; no
// change of the environment of later steps; a script writes only below the
// runner's temporary directory, so no later command executes what it wrote; no
// step reads the variable that holds a secret, so it can neither print nor
// send it.
func checkPrivileged(lines []string, runs []script, report func(line int, rule, text string)) {
	var secretVars []string

	for index, raw := range lines {
		line := stripComment(raw)

		switch {
		case jobUses.MatchString(line):
			report(index+1, RuleTrigger, "a pull_request_target workflow calls no reusable workflow: it would run unchecked in the privileged context")
		case stepOverride.MatchString(line):
			report(index+1, RuleTrigger, "a pull_request_target workflow sets no shell and no working-directory")
		case envPoison.MatchString(line):
			report(index+1, RuleTrigger, "a pull_request_target workflow does not touch GITHUB_ENV, GITHUB_PATH, BASH_ENV, PATH or the variables of the loader, make and go")
		}

		if directoryEnv.MatchString(line) {
			report(index+1, RuleTrigger, "a pull_request_target workflow does not set RUNNER_TEMP, GITHUB_WORKSPACE or TREE in env:")
		}

		if match := secretEnv.FindStringSubmatch(line); match != nil {
			secretVars = append(secretVars, match[1])
		}
	}

	for _, run := range runs {
		if strings.Contains(run.text, "`") {
			report(run.line, RuleTrigger, "a pull_request_target workflow uses $( ) and no backticks")
		}

		for _, name := range secretVars {
			if strings.Contains(run.text, "$"+name) || strings.Contains(run.text, "${"+name) {
				report(run.line, RuleTrigger, "a run: step never reads the variable that holds a secret; only the check built from the base reads it")
			}
		}

		if redirectsOutside(run.text) {
			report(run.line, RuleTrigger, "a run: step writes only to a quoted path below $RUNNER_TEMP, or $TREE set to a directory in it: a later command could execute the change (sdl.md §2.3)")
		}

		for _, command := range commands(run.text) {
			if !allowedCommand.MatchString(command) {
				report(run.line, RuleTrigger, "a command that is not on the allow-list of pull_request_target workflows: it could execute the change (sdl.md §2.3)")
			}
		}
	}
}

// allowedCommand matches the only commands a run: step of a pull_request_target
// workflow may contain: data utilities, the API client, the build of a check
// from the base branch and the checks so built. A program given by a variable
// or a path, an interpreter, a build tool on another directory and an archive
// tool are refused because none of them is listed.
var (
	allowedCommand = regexp.MustCompile(strings.Join([]string{
		`^$`,
		`^set( [-+][eu]+| -o pipefail)+$`,
		`^(echo|printf|exit|continue|break|read|mkdir|dirname|wc|cat|base64|jq|true|false)(\s|$)`,
		`^(\[|case)\s`,
		`^gh api(\s|$)`,
		`^sed -n [0-9]+p "\$RUNNER_TEMP/[^"]*"$`,
		`^git -C "\$TREE" (init|add|ls-files|hash-object)(\s|$)`,
		`^make [a-z][a-z0-9-]*$`,
		`^go build -trimpath -o \.cache/bin/[a-z-]+ \./tools/[a-z-]+$`,
		`^("\$GITHUB_WORKSPACE/)?\.cache/bin/[a-z-]+"?(\s|$)`,
	}, "|"))
	shellKeyword = regexp.MustCompile(`^(if|then|else|elif|do|while|until|!|fi|done|esac)(\s+|$)`)
	assignment   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=("[^"]*"|'[^']*'|[^\s"'])*(\s+|$)`)
	redirected   = regexp.MustCompile(`^("[^"]*"|'[^']*'|[^\s"'])*`)
	redirection  = regexp.MustCompile(`^[0-9]*(>>|>|<)\s*("[^"]*"|'[^']*'|[^\s"'])+(\s+|$)`)
)

var (
	directoryEnv  = regexp.MustCompile(`(^\s*|[{,]\s*)(RUNNER_TEMP|GITHUB_WORKSPACE|TREE)\s*:`)
	directorySet  = regexp.MustCompile(`\b(RUNNER_TEMP|GITHUB_WORKSPACE|TREE)\+?=`)
	directoryTree = regexp.MustCompile(`(^|\s)TREE="\$RUNNER_TEMP/[a-z]+"(\s|$)`)
	writeTarget   = regexp.MustCompile(`^("\$(RUNNER_TEMP|TREE)/[^"]*"|/dev/null|&[0-9-])$`)
)

// redirectsOutside reports whether a script redirects output to anything but
// /dev/null, a descriptor or a quoted path below the temporary directory, or
// points one of the directory variables somewhere else. A target it cannot
// read counts as outside.
func redirectsOutside(text string) bool {
	if len(directorySet.FindAllString(text, -1)) != len(directoryTree.FindAllString(text, -1)) {
		return true
	}

	for _, part := range split(text) {
		for _, target := range writeTargets(part.text) {
			if !writeTarget.MatchString(target) || strings.Contains(target, "..") {
				return true
			}
		}
	}

	return false
}

// writeTargets returns the word after every unquoted > or >> of a segment.
func writeTargets(text string) []string {
	var (
		targets []string
		quote   byte
	)

	for i := 0; i < len(text); i++ {
		switch ch := text[i]; {
		case ch == '\\' && quote != '\'':
			i++
		case quote != 0:
			if ch == quote {
				quote = 0
			}
		case ch == '"' || ch == '\'':
			quote = ch
		case ch == '>':
			rest := strings.TrimLeft(strings.TrimPrefix(text[i+1:], ">"), " \t")
			targets = append(targets, redirected.FindString(rest))
		}
	}

	return targets
}

type script struct {
	line int
	text string
}

// scripts returns the run: scripts of a workflow (block scalars joined, a
// folded one with spaces) and the line numbers that lie inside any block
// scalar.
func scripts(lines []string) ([]script, map[int]bool) {
	var runs []script

	inBlock := make(map[int]bool)

	for index := 0; index < len(lines); index++ {
		line := stripComment(lines[index])

		match := blockKey.FindStringSubmatch(line)
		if match == nil || match[4] == "" {
			if run := runKey.FindStringSubmatch(line); run != nil {
				runs = append(runs, script{line: index + 1, text: strings.TrimSpace(run[2])})
			}

			continue
		}

		indent := len(match[1]) + len(match[2])

		var body []string

		end := index + 1
		for ; end < len(lines); end++ {
			raw := lines[end]
			if strings.TrimSpace(raw) != "" && len(raw)-len(strings.TrimLeft(raw, " ")) <= indent {
				break
			}

			inBlock[end+1] = true
			body = append(body, strings.TrimSpace(raw))
		}

		if match[3] == "run" {
			separator := "\n"
			if strings.HasPrefix(match[4], ">") {
				separator = " "
			}

			runs = append(runs, script{line: index + 1, text: strings.Join(body, separator)})
		}

		index = end - 1
	}

	return runs, inBlock
}

type segment struct {
	text string
	end  byte // the separator after it; 'C' is ";;"
}

// commands splits a shell script into its simple commands, without leading
// keywords, assignments and redirections. It understands quotes, $( ), ${ },
// line continuations, comments and the patterns of a case statement; it is
// not a shell parser, so an unusual form yields a command that is not on the
// allow-list, and the check fails.
func commands(text string) []string {
	var (
		result    []string
		inPattern bool // after "case … in" or ";;": the next words are patterns
	)

	for _, part := range split(text) {
		if inPattern && (part.end == '|' || part.end == ')') {
			inPattern = part.end == '|'

			continue
		}

		command := part.text
		for before := ""; before != command; {
			before = command
			command = strings.TrimSpace(shellKeyword.ReplaceAllString(command, ""))
			command = strings.TrimSpace(assignment.ReplaceAllString(command, ""))
			command = strings.TrimSpace(redirection.ReplaceAllString(command, ""))
		}

		inPattern = (inPattern && part.text != "esac") || strings.HasPrefix(command, "case ") || part.end == 'C'
		result = append(result, command)
	}

	return result
}

// split cuts a script at the shell's command separators outside quotes; the
// text of a command substitution becomes a segment of its own.
func split(text string) []segment {
	type frame struct {
		buf   []byte
		quote byte
	}

	var out []segment

	stack := []*frame{{}}
	flush := func(f *frame, end byte) {
		out = append(out, segment{text: strings.TrimSpace(string(f.buf)), end: end})
		f.buf = f.buf[:0]
	}

	for i := 0; i < len(text); i++ {
		f := stack[len(stack)-1]
		ch, next := text[i], byte(0)

		if i+1 < len(text) {
			next = text[i+1]
		}

		switch {
		case f.quote == '\'':
			if ch == '\'' {
				f.quote = 0
			}

			f.buf = append(f.buf, ch)
		case ch == '\\' && next == '\n':
			i++
		case ch == '\\':
			f.buf = append(f.buf, ch, next)
			i++
		case ch == '$' && next == '(':
			stack = append(stack, &frame{})
			i++
		case ch == '$' && next == '{':
			end := strings.IndexByte(text[i:], '}')
			if end < 0 {
				end = len(text) - i - 1
			}

			f.buf = append(f.buf, text[i:i+end+1]...)
			i += end
		case f.quote == '"':
			if ch == '"' {
				f.quote = 0
			}

			f.buf = append(f.buf, ch)
		case ch == '\'' || ch == '"':
			f.quote = ch
			f.buf = append(f.buf, ch)
		case ch == '#' && (len(f.buf) == 0 || f.buf[len(f.buf)-1] == ' '):
			for i+1 < len(text) && text[i+1] != '\n' {
				i++
			}
		case ch == ')' && len(stack) > 1:
			flush(f, ')')
			stack = stack[:len(stack)-1]
			stack[len(stack)-1].buf = append(stack[len(stack)-1].buf, 'X')
		case ch == '&' && (next == '>' || (len(f.buf) > 0 && f.buf[len(f.buf)-1] == '>')):
			f.buf = append(f.buf, ch) // 2>&1 and &> are redirections
		case ch == ';' && next == ';':
			flush(f, 'C')
			i++
		case strings.IndexByte(";&|(){}`\n", ch) >= 0:
			flush(f, ch)
		default:
			f.buf = append(f.buf, ch)
		}
	}

	for index := len(stack) - 1; index >= 0; index-- {
		flush(stack[index], '\n')
	}

	return out
}

type job struct {
	id, name   string
	line       int // of the job key, then of runs-on once it is read
	runsOn     string
	calls      bool // calls a reusable workflow, which names its own runners
	strategy   bool
	expression bool // the strategy block holds an expression
	isolated   bool
	privileged bool // a step starts Docker, sudo or a new namespace
	releases   bool // a step releases, publishes or signs
}

// checkRunners applies rule W7 (ADR 0026 item 7): every job names its runner
// in a readable runs-on of one line; a self-hosted label appears only there;
// the only self-hosted runner is the ephemeral one; it is refused in release,
// signing and deployment jobs, in jobs with services: or container:, and in
// jobs whose own run: steps start Docker, sudo or a new namespace. A release
// job is known by the name of its file or of the job, or by what it does (its
// commands, and hosted, see hostedOnly). checkLayout refuses the job forms
// that these lines do not show. What a script or a make target called by a
// step starts is not visible to this rule.
func checkRunners(lines []string, runs []script, base string, hosted map[string]string, report func(line int, rule, text string)) {
	var (
		current    *job
		jobs       []*job
		starts     []int
		inJobs     bool
		inStrategy bool
	)

	for index, raw := range lines {
		number := index + 1
		line := stripComment(raw)

		if raw != "" && !strings.HasPrefix(raw, " ") && !strings.HasPrefix(raw, "#") {
			inJobs = strings.HasPrefix(raw, "jobs:")
			current = nil

			if inJobs {
				continue
			}
		}

		indent := len(line) - len(strings.TrimLeft(line, " "))

		if inJobs && strings.TrimSpace(line) != "" && (indent <= 2 || current == nil) {
			id := ""
			if match := jobLine.FindStringSubmatch(line); match != nil {
				id = match[1]
			}

			if jobKey.MatchString(line) {
				current, inStrategy = &job{id: id, line: number}, false
				jobs, starts = append(jobs, current), append(starts, number)
			} else {
				report(number, RuleRunner, "job "+id+": a job is a plain key at column 2 with its fields below it; its runner is not readable")
			}

			continue
		}

		if current != nil && strings.TrimSpace(line) != "" {
			if indent <= 4 {
				inStrategy = jobStrategy.MatchString(line)
				current.strategy = current.strategy || inStrategy
			}

			current.expression = current.expression || inStrategy && strings.Contains(line, "${{")
			current.calls = current.calls || jobUses.MatchString(line)
			current.releases = current.releases || signingStep.MatchString(line)
		}

		switch match := jobRunsOn.FindStringSubmatch(line); {
		case current != nil && match != nil:
			current.line, current.runsOn = number, strings.TrimSpace(match[1])
		case strings.Contains(line, "self-hosted") || strings.Contains(line, "secruna-ephemeral"):
			report(number, RuleRunner, "a self-hosted label may appear only in the runs-on line of a job")
		case current != nil && jobName.MatchString(line):
			current.name = jobName.FindStringSubmatch(line)[1]
		case current != nil && jobIsolated.MatchString(line):
			current.isolated = true
		}
	}

	for _, run := range runs {
		after := sort.SearchInts(starts, run.line)
		if after == 0 {
			continue
		}

		current := jobs[after-1]
		current.privileged = current.privileged || slices.ContainsFunc(commands(run.text), hostedCommand.MatchString)
		current.releases = current.releases || publishCommand.MatchString(run.text) || releaseBuild.MatchString(run.text)
	}

	for _, current := range jobs {
		if text := runnerProblem(current, base, hosted[current.id]); text != "" {
			report(current.line, RuleRunner, "job "+current.id+": "+text)
		}
	}
}

// isRunnerSwitch reports whether line is a job's runs-on line holding exactly LinuxRunnerSwitch.
func isRunnerSwitch(line string) bool {
	return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "runs-on:")) == LinuxRunnerSwitch
}

// LinuxRunnerSwitch is the only runs-on expression permitted besides matrix keys. It resolves to ubuntu-24.04 for a
// pull request from a fork and while LINUX_RUNNER is unset, else to the owner's value (EphemeralLabels).
const LinuxRunnerSwitch = `${{ fromJSON(github.event.pull_request.head.repo.fork && '"ubuntu-24.04"' || vars.LINUX_RUNNER || '"ubuntu-24.04"') }}`

func runnerProblem(current *job, base, hosted string) string {
	// The switch sends a pull request from a fork to the hosted runner whatever LINUX_RUNNER says: the
	// repository is public and the self-hosted runner never runs code from a fork (ADR 0026 amendment).
	linuxSwitch, matrix := current.runsOn == LinuxRunnerSwitch, matrixRunner.MatchString(current.runsOn)

	switch {
	case current.runsOn == "" && current.calls:
		return ""
	case current.runsOn == "":
		return "runs-on must be one label or a flow list on one line; runner groups are not permitted"
	case matrix && (!current.strategy || current.expression):
		return "a runner from the matrix needs a strategy: block of literal values, without expressions"
	case strings.Contains(current.runsOn, "${{") && !matrix && !linuxSwitch:
		return "runs-on takes literal labels, ${{ matrix.<key> }} or the approved LINUX_RUNNER switch; other expressions are refused (ADR 0026)"
	}

	labels := lineLabels(current.runsOn)
	if linuxSwitch {
		// Check the self-hosted alternative even when the hosted fallback
		// would be used: hosted-only jobs must never accept this switch.
		labels = EphemeralLabels()
	}

	selfHosted, ephemeral, other := false, false, false

	for _, label := range labels {
		if !matrix && !runnerLabel.MatchString(label) {
			return "runs-on must be one label or a flow list of plain labels on one line"
		}

		selfHosted = selfHosted || label == "self-hosted" || label == "secruna-ephemeral"
		ephemeral = ephemeral || label == "secruna-ephemeral"
		other = other || !contains(EphemeralLabels(), label)
	}

	switch {
	case !selfHosted:
		return ""
	case !ephemeral || other:
		return "the only permitted self-hosted runner is [" + strings.Join(EphemeralLabels(), ", ") + "] (ADR 0026)"
	case releaseFile.MatchString(base) || releaseJob.MatchString(current.id) || releaseJob.MatchString(current.name) || current.releases:
		return "release, signing, publishing and deployment jobs run on GitHub-hosted runners (ADR 0026 item 7)"
	case hosted != "":
		return hosted + "; release, signing, publishing and deployment jobs run on GitHub-hosted runners (ADR 0026 item 7)"
	case current.isolated:
		return "a job with services: or container: runs on a GitHub-hosted runner (ADR 0026 item 7)"
	case current.privileged:
		return "a job that starts Docker, sudo or a new namespace runs on a GitHub-hosted runner (ADR 0026 item 7)"
	default:
		return ""
	}
}

func checkUses(raw string, allowed []string, report func(rule, text string)) {
	match := usesLine.FindStringSubmatch(raw)
	if match == nil {
		report(RulePinned, "unrecognised form of 'uses:'; write it on its own line as 'uses: owner/repository@<40 hex> # vX.Y.Z'")

		return
	}

	target := match[2]
	if strings.HasPrefix(target, "./") {
		return
	}

	pinned := pinnedAction.FindStringSubmatch(target)
	if pinned == nil {
		report(RulePinned, "the action is not pinned by a 40-character commit hash")

		return
	}

	if match[3] == "" {
		report(RulePinned, "the pinned action lacks the version comment ('# vX.Y.Z')")
	}

	if !contains(allowed, pinned[1]) {
		report(RuleAllowed, pinned[1]+" is not listed under allowed_actions in "+PolicyFile)
	}
}

// stripComment removes a trailing comment: a "#" that starts the line or
// follows white space, outside single or double quotes (a quote counts when
// it starts a word), so that `echo " #" && git fetch` keeps the fetch.
func stripComment(line string) string {
	var quote byte

	for i := 0; i < len(line); i++ {
		ch := line[i]
		wordStart := i == 0 || strings.IndexByte(" \t:=([{,", line[i-1]) >= 0

		switch {
		case quote != 0:
			if ch == quote {
				quote = 0
			}
		case (ch == '"' || ch == '\'') && wordStart:
			quote = ch
		case ch == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t'):
			return line[:i]
		}
	}

	return line
}

func contains(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}

	return false
}

var (
	platformsCall = regexp.MustCompile(`^    uses:\s*\./\.github/workflows/platforms\.yml\s*$`)
	jobNeeds      = regexp.MustCompile(`^    needs:\s*(.*)$`)
	// Any status function suppresses the implicit success() guard. Even
	// success() can allow failure when combined with an alternative condition.
	statusFunction = regexp.MustCompile(`(?i)\b(always|success|failure|cancelled)\s*\(`)
	publishCommand = regexp.MustCompile(`\bgh\s+release\s+(create|upload|edit)\b|\b(p?npm|yarn(\s+npm)?|bun)\s+publish\b|\bcosign\s+sign`)
	releaseCreate  = regexp.MustCompile(`\bgh\s+release\s+create\b`)
	releaseEdit    = regexp.MustCompile(`\bgh\s+release\s+edit\b`)
	draftFlag      = regexp.MustCompile(`\s--draft(\s|$)`)
	verifyBlob     = regexp.MustCompile(`\bcosign\s+verify-blob\s`)
	checksumCheck  = regexp.MustCompile(`\bsha256sum\s+(-c|--check)\b`)
	tagCheck       = regexp.MustCompile(`\btag-verify\s`)
	stepStatusIf   = regexp.MustCompile(`^\s{6,}(-\s+)?if:.*\b(always|failure|cancelled)\s*\(`)
	stepShell      = regexp.MustCompile(`^\s{6,}(-\s+)?shell:\s*(.*)$`)
	errexitOff     = regexp.MustCompile(`\bset\s+(\+[A-Za-z]*e[A-Za-z]*\b|\+o\s+errexit\b)`)
	// Around a verification, these let the job go on when it fails: a
	// fallback, a pipe or an and-list after it, a condition, a negation or
	// an and-list or or-list before it.
	failOpenAfter  = regexp.MustCompile(`\||&&`)
	failOpenBefore = regexp.MustCompile(`&&|\|\||(^|[;|(]|\bthen|\bdo|\belse)\s*(if|elif|while|until|!)\s`)
)

type workflowJob struct {
	id, name, condition string
	line                int
	needs               []string
	hasNeeds, needsOK   bool
	calls, statusCheck  bool
	signs               bool // the job calls the signing workflow at a commit
	stepStatus          bool // a step runs on always(), failure() or cancelled()
	shellNoErrexit      bool // a step shell template without -e
	runs                []script
}

// checkRelease applies rule W11 to release.yml (ADR 0026, sdl.md
// §5.1 and §6 items 11 and 26): the workflow runs the tag check
// (tag-verify) and calls platforms.yml; every publishing job (by its id or
// name, or because it creates, uploads, signs or publishes) needs the call on
// a one-line needs:, needs the tag check directly or through other jobs, and
// has no status function except under the channel guard; the release is created
// only with --draft, after cosign verify-blob and sha256sum --check in the
// same job, every asset named with a fixed suffix (no argument that ends in
// *); in that job a failed verification stops the job (no fallback,
// pipe, and-list, condition or negation around it, no set +e, no shell
// without -e, no step on always(), failure() or cancelled()); gh release
// edit is refused, because the owner publishes the draft. In release.yml a
// job that calls the signing workflow at a commit stands for the tag check
// and the draft release, which run there. The signing workflow itself
// (signer) calls no platforms.yml: its caller does.
func checkRelease(lines []string, runs []script, signer bool, report func(line int, rule, text string)) {
	jobs, err := releaseJobs(lines, runs)
	if err != nil {
		report(1, RuleRelease, "release job conditions cannot be checked: invalid workflow")

		return
	}

	var calls, tagChecks []string

	created := false

	for _, current := range jobs {
		if current.calls {
			calls = append(calls, current.id)
		}

		if current.signs || slices.ContainsFunc(current.runs, func(run script) bool { return tagCheck.MatchString(run.text) }) {
			tagChecks = append(tagChecks, current.id)
		}

		created = created || current.signs
	}

	if len(calls) == 0 && !signer {
		report(1, RuleRelease, "release.yml must call ./.github/workflows/platforms.yml in a job that every publishing job needs (ADR 0026)")
	}

	if len(tagChecks) == 0 {
		report(1, RuleRelease, "the release workflow must run the tag check (tag-verify), or call the signing workflow, in a job that every publishing job needs")
	}

	for _, current := range jobs {
		publishes, verified, checked := releaseJob.MatchString(current.id) || releaseJob.MatchString(current.name), false, false
		creates := slices.ContainsFunc(current.runs, func(run script) bool { return releaseCreate.MatchString(run.text) })
		builds := signer && slices.ContainsFunc(current.runs, func(run script) bool { return releaseBuild.MatchString(run.text) })
		// A dependency alone does not require success when a status function overrides it.
		// The unsigned builds must wait for successful tag verification too.
		if builds && (current.statusCheck || !needsAny(jobs, current, tagChecks)) {
			report(current.line, RuleRelease, "a release build requires successful tag verification through its needs, without a status override")
		}

		if creates {
			checkFailClosed(current, report)
		}

		for _, run := range current.runs {
			for _, line := range logicalLines(run.text) {
				publishes = publishes || publishCommand.MatchString(line)
				verified = verified || verifyBlob.MatchString(line) && !failsOpen(line, verifyBlob)
				checked = checked || checksumCheck.MatchString(line) && !failsOpen(line, checksumCheck)

				switch {
				case releaseEdit.MatchString(line):
					report(run.line, RuleRelease, "gh release edit is not permitted: the owner publishes the draft")
				case !releaseCreate.MatchString(line):
				case !draftFlag.MatchString(line):
					report(run.line, RuleRelease, "gh release create must carry --draft; the owner publishes the release")
				case !verified || !checked:
					report(run.line, RuleRelease, "gh release create must follow cosign verify-blob and sha256sum --check in the same job")
				case bareGlob(line):
					report(run.line, RuleRelease, "gh release create names each asset with a fixed suffix: a glob that ends in * also matches build directories")
				default:
					created = true
				}
			}
		}

		switch {
		case current.calls || !publishes:
		case current.statusCheck && !channelGuarded(current.id, current.condition, current.needs):
			report(current.line, RuleRelease, "a publishing job has no status override, except a channel job under its guard")
		case len(calls) == 0:
		case !current.hasNeeds || !current.needsOK:
			report(current.line, RuleRelease, "a publishing job needs the platforms.yml call on a one-line needs:")
		case !slices.ContainsFunc(current.needs, func(need string) bool { return contains(calls, need) }):
			report(current.line, RuleRelease, "a publishing job needs the platforms.yml call ("+strings.Join(calls, ", ")+")")
		}

		if publishes && !current.calls && len(tagChecks) > 0 && !slices.Contains(tagChecks, current.id) && !needsAny(jobs, current, tagChecks) {
			report(current.line, RuleRelease, "a publishing job needs the tag check ("+strings.Join(tagChecks, ", ")+"), directly or through other jobs")
		}
	}

	if !created {
		report(1, RuleRelease, "the release workflow must create the release with gh release create --draft after the verification, or call the signing workflow at a commit")
	}
}

// bareGlob reports whether an argument of a gh release create line ends in
// *, such as dist/release/secruna_*, which also matches goreleaser's build
// directories; gh release create cannot upload a directory, so the draft
// would stop half uploaded.
func bareGlob(line string) bool {
	return slices.ContainsFunc(strings.Fields(line), func(field string) bool {
		field = strings.Trim(field, `"'`)

		return !strings.HasPrefix(field, "-") && strings.HasSuffix(field, "*")
	})
}

// checkFailClosed reports what lets the job that creates the release go on
// after a failed verification (bash -e is the default shell of a step).
func checkFailClosed(job *workflowJob, report func(line int, rule, text string)) {
	if job.stepStatus {
		report(job.line, RuleRelease, "no step of the job that creates the release runs on always(), failure() or cancelled()")
	}

	if job.shellNoErrexit {
		report(job.line, RuleRelease, "the job that creates the release keeps the default shell or one with -e")
	}

	for _, run := range job.runs {
		for _, line := range logicalLines(run.text) {
			switch {
			case errexitOff.MatchString(line):
				report(run.line, RuleRelease, "the job that creates the release must not switch errexit off (set +e)")
			case failsOpen(line, verifyBlob), failsOpen(line, checksumCheck):
				report(run.line, RuleRelease, "a verification must stop the job when it fails: no ||, |, && or condition around it")
			}
		}
	}
}

// failsOpen reports whether command, in a logical line, sits where its
// failure does not stop a bash -e script.
func failsOpen(line string, command *regexp.Regexp) bool {
	loc := command.FindStringIndex(line)

	return loc != nil && (failOpenBefore.MatchString(line[:loc[0]]) || failOpenAfter.MatchString(line[loc[1]:]))
}

// logicalLines splits a script into lines without comments, a line ending
// in a backslash joined with the next.
func logicalLines(text string) []string {
	var (
		out     []string
		pending string
	)

	for _, line := range strings.Split(text, "\n") {
		line = stripComment(line)
		if trimmed := strings.TrimRight(line, " \t"); strings.HasSuffix(trimmed, `\`) {
			pending += strings.TrimSuffix(trimmed, `\`) + " "

			continue
		}

		out = append(out, pending+line)
		pending = ""
	}

	if pending != "" {
		out = append(out, pending)
	}

	return out
}

// needsAny reports whether job needs one of targets, directly or through
// the jobs it needs. Intermediate jobs with status overrides cannot prove
// successful verification: they may succeed after a failed dependency.
func needsAny(jobs []*workflowJob, job *workflowJob, targets []string) bool {
	byID := make(map[string]*workflowJob, len(jobs))
	for _, current := range jobs {
		byID[current.id] = current
	}

	seen := map[string]bool{}
	queue := slices.Clone(job.needs)

	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]

		if seen[id] {
			continue
		}

		seen[id] = true

		if slices.Contains(targets, id) {
			return true
		}

		if next, ok := byID[id]; ok && !next.statusCheck {
			queue = append(queue, next.needs...)
		}
	}

	return false
}

func releaseJobs(lines []string, runs []script) ([]*workflowJob, error) {
	// Decode conditions as YAML so folded, literal and quoted scalars have
	// the same semantics as inline conditions. Invalid input fails closed.
	var workflow struct {
		Jobs map[string]struct{ If string }
	}
	if err := yaml.Unmarshal([]byte(strings.Join(lines, "\n")), &workflow); err != nil {
		return nil, fmt.Errorf("decode release conditions: %w", err)
	}

	var (
		jobs   []*workflowJob
		inJobs bool
	)

	for index, raw := range lines {
		line := stripComment(raw)

		if raw != "" && !strings.HasPrefix(raw, " ") && !strings.HasPrefix(raw, "#") {
			inJobs = strings.HasPrefix(raw, "jobs:")
		}

		if match := jobKey.FindStringSubmatch(line); inJobs && match != nil {
			condition := workflow.Jobs[match[1]].If
			jobs = append(jobs, &workflowJob{
				id: match[1], line: index + 1, condition: condition,
				statusCheck: statusFunction.MatchString(condition),
			})

			continue
		}

		if !inJobs || len(jobs) == 0 {
			continue
		}

		current := jobs[len(jobs)-1]

		switch match := jobNeeds.FindStringSubmatch(line); {
		case match != nil:
			current.hasNeeds = true
			current.needs, current.needsOK = parseNeeds(match[1])
		case jobName.MatchString(line):
			current.name = jobName.FindStringSubmatch(line)[1]
		case platformsCall.MatchString(line):
			current.calls = true
		case jobCall.MatchString(line) && signingTarget.MatchString(jobCall.FindStringSubmatch(line)[1]):
			current.signs = true
		case stepStatusIf.MatchString(line):
			current.stepStatus = true
		case stepShell.MatchString(line):
			shell := stepShell.FindStringSubmatch(line)[2]
			current.shellNoErrexit = current.shellNoErrexit || strings.Contains(shell, "{0}") && !strings.Contains(shell, " -e")
		}
	}

	for _, run := range runs {
		for index := len(jobs) - 1; index >= 0; index-- {
			if jobs[index].line < run.line {
				jobs[index].runs = append(jobs[index].runs, run)

				break
			}
		}
	}

	return jobs, nil
}

// parseNeeds reads "needs: a" or "needs: [a, b]"; a block list is not read.
func parseNeeds(value string) ([]string, bool) {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "[") {
		if !strings.HasSuffix(value, "]") {
			return nil, false
		}

		value = strings.Trim(value, "[]")
	}

	var needs []string

	for _, item := range strings.Split(value, ",") {
		if item = strings.Trim(strings.TrimSpace(item), `"'`); item != "" {
			needs = append(needs, item)
		}
	}

	return needs, len(needs) > 0
}

var (
	environmentName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	onBlockForm     = regexp.MustCompile(`^(on|"on"|'on'|true)\s*:$`)
	releaseTrigger  = regexp.MustCompile(`^  (push|workflow_dispatch):$`)
	// A job-level uses:, or in any spelling and indentation one that names a workflow file.
	remoteJobUses = regexp.MustCompile(`^    uses:\s*["']?[^\s"'.]|(^|[\s{,])["']?uses["']?\s*:\s*["']?[^\s"'.]\S*/\.github/workflows/`)
)

// jobEnvironment is the environment: key of one job. The name is empty when
// the value is anything but one literal name.
type jobEnvironment struct {
	line int
	name string
}

// jobEnvironments reads the environment: key of every job from the parsed
// workflow, so that no way to write the key hides it and the same text
// elsewhere (an action input, a variable, a command) is not taken for it.
// Every document and every repeated key of the file is read.
func jobEnvironments(content string) ([]jobEnvironment, error) {
	var environments []jobEnvironment

	err := eachJobKey(content, func(key, value *yaml.Node) {
		if !strings.EqualFold(key.Value, "environment") {
			return
		}

		environment := jobEnvironment{line: key.Line}
		if value.Kind == yaml.ScalarNode && environmentName.MatchString(value.Value) {
			environment.name = value.Value
		}

		environments = append(environments, environment)
	})
	if err != nil {
		return nil, err
	}

	return environments, nil
}

// eachJobKey calls visit for every key and value of every job, in every
// document of the file.
func eachJobKey(content string, visit func(key, value *yaml.Node)) error {
	for decoder := yaml.NewDecoder(strings.NewReader(content)); ; {
		var document yaml.Node

		err := decoder.Decode(&document)
		if errors.Is(err, io.EOF) {
			return nil
		}

		if err != nil {
			return fmt.Errorf("parse the workflow: %w", err)
		}

		for _, root := range document.Content {
			eachPair(root, func(key, jobs *yaml.Node) {
				if !strings.EqualFold(key.Value, "jobs") {
					return
				}

				eachPair(jobs, func(_, job *yaml.Node) { eachPair(job, visit) })
			})
		}
	}
}

// checkReleaseCalls applies rule W12 to the reusable workflows that release.yml
// calls. A called job that names the environment release reads its secrets, all
// of them under secrets: inherit. The workflows of this repository cannot name
// it (checkEnvironment); of another repository only the signing workflow at a
// commit is called; and every call passes its secrets by name.
func checkReleaseCalls(content string, report func(line int, rule, text string)) {
	err := eachJobKey(content, func(key, value *yaml.Node) {
		switch strings.ToLower(key.Value) {
		case "uses":
			if value.Kind != yaml.ScalarNode || !strings.HasPrefix(value.Value, "./") && !signingTarget.MatchString(value.Value) {
				report(key.Line, RuleEnvironment, "release.yml calls no reusable workflow of another repository except "+SigningWorkflow+" at a commit: a called job may name the environment release")
			}
		case "secrets":
			if value.Kind != yaml.MappingNode {
				report(key.Line, RuleEnvironment, "release.yml passes secrets to a called workflow by name, never with secrets: inherit")
			}
		}
	})
	if err != nil {
		report(1, RuleEnvironment, "the calls of release.yml cannot be checked: invalid workflow")
	}
}

// eachPair calls visit for every key and value of a mapping, repeated keys
// included.
func eachPair(node *yaml.Node, visit func(key, value *yaml.Node)) {
	if node.Kind != yaml.MappingNode {
		return
	}

	for index := 0; index+1 < len(node.Content); index += 2 {
		visit(node.Content[index], node.Content[index+1])
	}
}

// checkEnvironment applies rule W12 (sdl.md §2.3 "Secrets" and
// §5.4): no job that a pull request starts can read a secret of the
// environment release. In every workflow the environment: key of a job carries
// one literal name, so that the check can read it; the name release
// (in any letter case) appears only in release.yml and, in the tree of
// Secruna/release-workflows only (signer), in the workflow that signs, which
// starts only when it is called; and release.yml starts
// only on a push limited to tags and on workflow_dispatch, written as a block
// mapping indented by two spaces. Outside release.yml, a job that calls a
// reusable workflow of another repository (whose environment: would resolve
// in this repository) is refused as well; the one
// exception is the call of the rehearsal signer at a commit in RehearsalFile,
// which rule W16 confines. Anything else is a violation. checkDispatch
// confines a dispatch to the channel jobs, checkReleaseCalls the calls of
// release.yml.
func checkEnvironment(lines []string, environments []jobEnvironment, onLines map[int]bool, base string, signer bool, report func(line int, rule, text string)) {
	for _, environment := range environments {
		switch {
		case environment.name == "":
			report(environment.line, RuleEnvironment, "environment: takes one literal name; a mapping or an expression is not permitted")
		case strings.EqualFold(environment.name, "release") && base != "release.yml" && !signer:
			report(environment.line, RuleEnvironment, "the environment release is named only in release.yml and in the signing workflow, which starts only when it is called: no job that a pull request starts may read its secrets")
		}
	}

	section, pushLine, tags := "", 0, false

	for index, raw := range lines {
		number := index + 1
		line := strings.TrimRight(stripComment(raw), " \t")

		call := jobCall.FindStringSubmatch(line)
		rehearsal := base == RehearsalFile && call != nil && rehearsalTarget.MatchString(call[1])

		if base != "release.yml" && !rehearsal && remoteJobUses.MatchString(line) {
			report(number, RuleEnvironment, "a reusable workflow of another repository may name the environment release, which resolves here: call only ./.github/workflows/ files")
		}

		if base != "release.yml" || !onLines[number] || line == "" {
			continue
		}

		indent := len(line) - len(strings.TrimLeft(line, " "))
		trigger := releaseTrigger.FindStringSubmatch(line)

		switch {
		case indent == 0 && !onBlockForm.MatchString(line):
			report(number, RuleEnvironment, "the triggers of release.yml are written as a block mapping under 'on:', one per line")
		case indent == 0:
		case trigger != nil:
			section = trigger[1]
			if section == "push" {
				pushLine = number
			}
		case indent <= 2 || section == "":
			section = "refused"

			report(number, RuleEnvironment, "release.yml starts only on a tag push and on workflow_dispatch: its jobs read the environment release")
		case section == "push" && indent == 4 && strings.HasPrefix(line, "    tags:"):
			tags = true
		case section == "push" && indent == 4:
			report(number, RuleEnvironment, "the push trigger of release.yml is limited by tags: only; no branches, paths or other filter")
		}
	}

	if pushLine != 0 && !tags {
		report(pushLine, RuleEnvironment, "the push trigger of release.yml must be limited to tags")
	}
}

// CheckCaller applies rule W15 to release.yml of the product repository
// (sdl.md §5.2): it calls the signing workflow at a commit in exactly one job
// and holds no step that signs, attests or creates the release and no
// release build. A workflow of the tree that it calls (uses: ./…) is read
// the same way; one that is not in the tree is refused. Job npm-publish may
// run one GoReleaser release that skips publication, for comparison. Two
// limits are stated, not checked: npm-publish publishes to npm under its own
// identity, and a script or a local action that a step runs is not read.
// The tree maps ".github/workflows/<file>" to its content.
func CheckCaller(file, content string, tree map[string]string) []Violation {
	var violations []Violation

	calls, job, inJobs := 0, "", false

	for index, raw := range strings.Split(content, "\n") {
		line := stripComment(raw)

		if raw != "" && !strings.HasPrefix(raw, " ") && !strings.HasPrefix(raw, "#") {
			inJobs = strings.HasPrefix(raw, "jobs:")
		}

		if match := jobKey.FindStringSubmatch(line); inJobs && match != nil {
			job = match[1]
		}

		if match := jobCall.FindStringSubmatch(line); match != nil {
			switch target := match[1]; {
			case signingTarget.MatchString(target):
				calls++
			case strings.HasPrefix(target, "./"):
				if problem := localSigning(strings.TrimPrefix(target, "./"), tree, map[string]bool{}); problem != "" {
					violations = append(violations, Violation{File: file, Line: index + 1, Rule: RuleSigning, Text: "release.yml calls " + target + ", " + problem})
				}
			}
		}

		comparison := job == "npm-publish" && comparisonBuild.MatchString(line)
		if signingStep.MatchString(line) || releaseBuild.MatchString(line) && !comparison {
			violations = append(violations, Violation{File: file, Line: index + 1, Rule: RuleSigning, Text: "release.yml does not build, sign, attest or create the release: the signing workflow does, outside the tagged commit"})
		}
	}

	if calls != 1 {
		violations = append(violations, Violation{File: file, Line: 1, Rule: RuleSigning, Text: "release.yml calls " + SigningWorkflow + " at a commit in exactly one job"})
	}

	return violations
}

// localSigning reads a workflow of the tree that release.yml calls, and the
// workflows of the tree that it calls in turn, and says why the call is
// refused: the file is not in the tree, or it builds, signs, attests or
// creates the release. It returns "" when the call is accepted.
func localSigning(path string, tree map[string]string, seen map[string]bool) string {
	if seen[path] {
		return ""
	}

	seen[path] = true

	content, ok := tree[path]
	if !ok {
		return "which is not a workflow of this tree and cannot be read"
	}

	for _, raw := range strings.Split(content, "\n") {
		line := stripComment(raw)

		if signingStep.MatchString(line) || releaseBuild.MatchString(line) {
			return "which builds, signs, attests or creates the release: the signing workflow does, outside the tagged commit"
		}

		if match := jobCall.FindStringSubmatch(line); match != nil && strings.HasPrefix(match[1], "./") {
			if problem := localSigning(strings.TrimPrefix(match[1], "./"), tree, seen); problem != "" {
				return problem
			}
		}
	}

	return ""
}

// ReusableTree reports whether the tree that the arguments of the check name
// holds workflows that start only when they are called, and at least one. No
// event starts a job of such a tree, so the checks of ci.yml, platforms.yml
// and the pull_request_target workflows have nothing to read there. A tree
// that cannot be read is not one.
func ReusableTree(args []string) bool {
	flags := flag.NewFlagSet("workflows", flag.ContinueOnError)
	flags.SetOutput(io.Discard)

	root := flags.String("root", ".", "repository root")
	if err := flags.Parse(args); err != nil {
		return false
	}

	names, err := workflowFiles(*root)
	if err != nil {
		return false
	}

	for _, name := range names {
		content, err := os.ReadFile(name)
		if err != nil {
			return false
		}

		if lines := strings.Split(string(content), "\n"); !calledOnly(lines, triggerLines(lines)) {
			return false
		}
	}

	return true
}

// Main runs the check and returns its exit code.
func Main(_ context.Context, args []string, stdout, stderr io.Writer) int {
	out, errOut := kit.NewPrinter(stdout), kit.NewPrinter(stderr)

	flags := flag.NewFlagSet("workflows", flag.ContinueOnError)
	flags.SetOutput(stderr)

	root := flags.String("root", ".", "repository root")
	if err := flags.Parse(args); err != nil {
		return kit.ExitCannotRun
	}

	violations, files, actions, err := run(*root)
	if err != nil {
		errOut.Printf("workflows: %v\n", err)

		return kit.ExitCannotRun
	}

	for _, violation := range violations {
		out.Printf("%s\n", violation)
	}

	out.Printf("workflows: %d workflow files, %d allowed actions, %d violations\n", files, actions, len(violations))

	switch {
	case out.Err() != nil || errOut.Err() != nil:
		return kit.ExitInternal
	case len(violations) > 0:
		return kit.ExitViolation
	default:
		return kit.ExitClean
	}
}

var errNothingToCheck = errors.New("the check did not run")

func run(root string) (violations []Violation, files, actions int, err error) {
	policy, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(PolicyFile)))
	if err != nil {
		return nil, 0, 0, fmt.Errorf("%w: read the action allow-list: %w", errNothingToCheck, err)
	}

	allowed := AllowedActions(string(policy))
	if len(allowed) == 0 {
		return nil, 0, 0, fmt.Errorf("%w: allowed_actions in %s is empty", errNothingToCheck, PolicyFile)
	}

	names, err := workflowFiles(root)
	if err != nil {
		return nil, 0, 0, err
	}

	contents := make([]string, len(names))
	tree := make(map[string]string, len(names))
	reusable := true

	for index, name := range names {
		content, err := os.ReadFile(name)
		if err != nil {
			return nil, 0, 0, fmt.Errorf("%w: %w", errNothingToCheck, err)
		}

		contents[index] = string(content)
		tree[".github/workflows/"+filepath.Base(name)] = contents[index]
		lines := strings.Split(contents[index], "\n")
		reusable = reusable && calledOnly(lines, triggerLines(lines))
	}

	for index, name := range names {
		content := contents[index]
		file := ".github/workflows/" + filepath.Base(name)
		violations = append(violations, check(file, content, allowed, reusable)...)

		if filepath.Base(name) == "release.yml" {
			violations = append(violations, CheckCaller(file, content, tree)...)
		}
	}

	return violations, len(names), len(allowed), nil
}

// workflowFiles returns the workflow files of the tree, sorted; none is an error.
func workflowFiles(root string) ([]string, error) {
	var names []string

	for _, pattern := range []string{"*.yml", "*.yaml"} {
		found, err := filepath.Glob(filepath.Join(root, ".github", "workflows", pattern))
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errNothingToCheck, err)
		}

		names = append(names, found...)
	}

	if len(names) == 0 {
		return nil, fmt.Errorf("%w: no workflow file under .github/workflows", errNothingToCheck)
	}

	sort.Strings(names)

	return names, nil
}
