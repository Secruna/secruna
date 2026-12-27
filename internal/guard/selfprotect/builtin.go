// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/config"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/classify"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

// The ids of the built-in rules of this package (guard-runtime §10.2, decision W5-31),
// without the qualifier "builtin/".
const (
	RuleFilesWrite     = "guard-files-write"
	RuleFilesReadState = "guard-files-read-state"
	// RuleKeychain is the part of builtin/guard-files-read-state for any security segment naming
	// the device key service (guard-runtime §14.2), a rule of its own because a rule's
	// matchers are joined by AND; the conformance vectors SD-KC-* name it.
	RuleKeychain = "guard-keychain"
	RuleCommands = "guard-commands"
	// RuleCommandsLogin is part (b) of builtin/guard-commands for login and logout (SEC-26 (a)),
	// a rule of its own because a rule's matchers are joined by AND (see markLogin).
	RuleCommandsLogin = "guard-commands-login"
	// RuleCommandsBinary is part (c) of builtin/guard-commands (guard-runtime §10.2): a program
	// whose path equals binary.path, binary.resolved_path or lies in the installation channel's
	// package directory running login or logout.
	RuleCommandsBinary = "guard-commands-binary"
	RuleUninstall      = "guard-uninstall"
	RuleUnguardedAgent = "unguarded-agent"
	RuleSecretsRead    = "secrets-read"
	RuleState          = "guard-state"
	// RuleIntrospect and RuleIntrospectCommands are builtin/guard-introspect (SEC-37), split in
	// two because a rule's matchers are joined by AND: reads of Guard state, and the commands
	// that print it. Neither is final, so that a lower layer may tighten them (guard-runtime
	// §10.2); without relaxable_by, no rule of a lower layer relaxes them. The evaluation does
	// not read settings.allow_agent_introspection yet, so they ask under that setting too.
	RuleIntrospect         = "guard-introspect"
	RuleIntrospectCommands = "guard-introspect-commands"
)

// builtinText is the built-in layer. Every protective rule is final, so no lower layer,
// exception or relaxation changes its decision (policy-language A.5.3 step 2, SEC-24). The
// argument patterns are words of the segment after wrapper removal, matched as a contiguous
// run (A.3.2). guard-files-read-state gets its path globs from Builtin, because they lie
// below the Guard home of the device.
const builtinText = `version: 1
name: builtin
rules:
  - id: guard-files-write
    when: {kind: [file_write, shell, mcp_call], path_any_in: guard, path_op: write}
    then: blocked
    final: true
    reason: "Guard's own files are protected by Guard."
  - id: guard-files-read-state
    when: {kind: [file_read, shell, mcp_call]}
    then: blocked
    final: true
    reason: "Guard's device key and grant records are protected by Guard."
  - id: guard-keychain
    when: {kind: shell, program: security, args_match: ["*com.secruna.device*"]}
    then: blocked
    final: true
    reason: "The device key is protected by Guard."
  - id: guard-state
    when: {kind: shell, tags: [self_modify], path_any_in: guard}
    then: blocked
    final: true
    reason: "A command that names Guard's own files as an operand is run by a person, not by an agent."
  - id: guard-unresolved-operand
    when: {kind: shell, tags: [self_modify, indirection]}
    then: blocked
    final: true
    reason: "Operand resolution is incomplete."
  - id: guard-introspect
    when: {kind: [file_read, shell, mcp_call]}
    then: ask
    reason: "Guard's policy, configuration and log are read by an agent only after a person agrees."
  - id: guard-introspect-commands
    when:
      kind: shell
      args_match: ["guard {explain,status,doctor,log,report,replay}"]
    then: ask
    reason: "Guard's explanations, status and log are read by an agent only after a person agrees."
  - id: guard-commands
    when:
      kind: shell
      args_match: ["guard {pause,trust,except,apply,remove,approve,login,logout}"]
    then: blocked
    final: true
    reason: "Commands that change Guard's state, or that Guard cannot read, are run by a person, not by an agent."
  - id: guard-commands-login
    when: {kind: shell, subcommand: [login, logout]}
    then: blocked
    final: true
    reason: "Signing this device in or out is done by a person, not by an agent."
  - id: guard-commands-binary
    when:
      kind: shell
      args_match: ["{login,logout}"]
    then: blocked
    final: true
    reason: "Signing this device in or out is done by a person, not by an agent."
  - id: guard-uninstall
    when:
      kind: shell
      program: [brew, npm, pnpm, yarn, bun, winget, pkill, killall, launchctl, systemctl, schtasks, "{{config.program}}"]
      args_match:
        - "{uninstall,remove,rm,upgrade,reinstall,unlink} secruna"
        - "{uninstall,remove,rm,upgrade,reinstall,unlink} * secruna"
        - "@secruna/cli"
        - "@secruna/cli@*"
        - "secruna"
        - "*/secruna"
        - "[Ss]ecruna.[Ss]ecruna"
        - '*[Ss]ecruna\\[Ss]ync'
        - "{bootout,unload,disable,remove} *com.secruna.sync*"
        - "{bootout,unload,disable,remove} * *com.secruna.sync*"
        - "{stop,disable,mask,kill} *secruna-sync*"
        - "{stop,disable,mask,kill} * *secruna-sync*"
    then: blocked
    final: true
    reason: "Changing Secruna configuration or uninstalling, replacing or stopping Guard is done by a person, not by an agent."
  - id: unguarded-agent
    when:
      kind: shell
      program: {{unguarded.programs}}
      args_match: {{unguarded.args}}
    then: blocked
    final: true
    reason: "Starting an agent without hooks or permissions is done by a person, not by an agent."
  - id: secrets-read
    when: {kind: [file_read, file_write, shell, mcp_call], path_any_in: secrets}
    then: blocked
    final: true
    reason: "Credential files are off limits to agents."
    agent_hint: "If the task needs a credential, ask the user to provide it through an environment variable."
  - id: secrets-in-args
    when: {secrets_in_args: any}
    then: ask
    reason: "A credential-shaped value is passed to a tool."
`

// Builtin returns the built-in layer of guard-runtime §10.2 for h, including protective
// rules and non-final introspection and secrets-in-args rules. guard-files-read-state matches the paths
// below $SECRUNA_HOME/control and $SECRUNA_HOME/state/grants of h, inserted as text;
// unguarded-agent gets its programs and argument patterns from unguarded.yaml, inserted as text
// before the parse. The document is parsed from the text of this binary; a host without a
// usable Guard home, or a list that does not parse, has no built-in layer.
func Builtin(h Host) (*policy.Document, error) {
	if h.GuardHome == "" {
		return nil, fmt.Errorf("%w: no Guard home", ErrProtected)
	}
	home, err := h.literal(h.GuardHome)
	if err != nil {
		return nil, err
	}
	list, err := unguarded()
	if err != nil {
		return nil, err
	}
	p, perr := json.Marshal(append(list.programs, agentRunner)) // a JSON array is a YAML flow sequence
	a, aerr := json.Marshal(list.args)
	if perr != nil || aerr != nil {
		return nil, fmt.Errorf("%w: the unguarded-agent list cannot be encoded", ErrProtected)
	}
	text := strings.NewReplacer("{{unguarded.programs}}", string(p), "{{unguarded.args}}", string(a), "{{config.program}}", strings.ReplaceAll(configProgram, "\x00", `\u0000`)).Replace(builtinText)
	doc, err := policy.Parse([]byte(text), policy.Options{File: "builtin", Layer: policy.LayerBuiltin})
	if err != nil {
		return nil, fmt.Errorf("%w: the built-in layer does not parse: %w", ErrProtected, err)
	}
	for i := range doc.Rules {
		switch doc.Rules[i].ID {
		case RuleFilesReadState:
			doc.Rules[i].When.PathGlob = []string{home + "/control/**", home + "/state/grants/**"}
			// Recursive readers naming an ancestor can reach the same records.
			// Metadata-only programs keep their read-only exemption.
			tree := doc.Rules[i]
			tree.ID += "-tree"
			tree.When.Kind = policy.OneOrMore{"shell"}
			for _, entry := range ReadOnly() {
				if entry.Reader {
					for _, program := range entry.Programs {
						tree.When.Program = append(tree.When.Program, strings.ToLower(program))
					}
				}
			}
			tree.When.PathGlob = []string{home + "/state"}
			for parent := home; parent != "."; parent = path.Dir(parent) {
				if strings.HasSuffix(parent, ":") {
					parent += "/"
				}
				tree.When.PathGlob = append(tree.When.PathGlob, parent)
				if parent == "/" || strings.HasSuffix(parent, ":/") {
					break
				}
			}
			doc.Rules = append(doc.Rules, tree)
		case RuleCommandsBinary:
			progs, err := binaryPrograms(h)
			if err != nil {
				return nil, err
			}
			doc.Rules[i].When.Program = progs
		case RuleIntrospect:
			system, err := systemPolicies(h)
			if err != nil {
				return nil, err
			}
			doc.Rules[i].When.PathGlob = append([]string{
				home + "/policy.yaml", home + "/exceptions.yaml", home + "/config.yaml", home + "/state/compiled/**", home + "/events/**",
			}, system...)
		}
	}
	return doc, nil
}

// systemPolicies returns the globs of the system policy file (guard-runtime §10.1) of h: on
// Windows below the default program-data directory and the host's own.
func systemPolicies(h Host) ([]string, error) {
	dirs := []string{"/etc/secruna"}
	if h.OS == "windows" {
		dirs = []string{"C:/ProgramData/Secruna"}
		if v := h.Env["ProgramData"]; v != "" {
			dirs = append(dirs, v+"/Secruna")
		}
	}
	var out []string
	for _, dir := range dirs {
		lit, err := h.literal(dir)
		if err != nil {
			return nil, err
		}
		if glob := lit + "/policy.yaml"; !slices.Contains(out, glob) {
			out = append(out, glob)
		}
	}
	return out, nil
}

// Embedded returns the built-in layer of h with the protected set of h as its scope guard
// (guard-runtime §10.1), for a compiler that embeds the set in the compiled policy: the
// compiler takes the scope out of the document before the merge, which refuses a definition
// of a built-in scope, and writes it into the scopes of the effective policy after the
// checks. A host without a protected set has no document (fail closed).
func Embedded(h Host) (*policy.Document, error) {
	guard, err := Protected(h)
	if err != nil {
		return nil, err
	}
	doc, err := Builtin(h)
	if err != nil {
		return nil, err
	}
	doc.Scopes = map[string][]string{action.ScopeGuard: guard}
	return doc, nil
}

// maxProgramPatternBytes is the cap of SEC-5 on a program glob of pkg/policy.
const maxProgramPatternBytes = 1024

// binaryPrograms returns the program-path globs of builtin/guard-commands (c) (guard-runtime
// §10.2): binary.path, binary.resolved_path and the installation channel's package directories.
func binaryPrograms(h Host) ([]string, error) {
	out := []string{
		"*/Cellar/secruna/*", "Cellar/secruna/*",
		"*/node_modules/@secruna/*", "node_modules/@secruna/*",
	}
	add := func(p string) error {
		if !strings.Contains(p, "/") {
			return nil
		}
		g := escapeWordGlob(p)
		if len(g) > maxProgramPatternBytes {
			return fmt.Errorf("%w: a binary path is too long", ErrProtected)
		}
		if !slices.Contains(out, g) {
			out = append(out, g)
		}
		return nil
	}
	for _, b := range h.Binary {
		if b == "" {
			continue
		}
		resolved, err := h.normal(b)
		if err != nil {
			return nil, err
		}
		written := strings.TrimRight(b, "/")
		if h.OS == "windows" {
			written = strings.TrimRight(b, `/\`)
		}
		for _, p := range []string{resolved, written} {
			if err := add(p); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// escapeWordGlob escapes the glob metacharacters of pkg/policy's word matcher, which are also
// those of a path glob on Linux and macOS.
func escapeWordGlob(p string) string {
	return strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`, `]`, `\]`, `{`, `\{`, `}`, `\}`).Replace(p)
}

// markLogin is the login and logout part of builtin/guard-commands (b) (guard-runtime §10.2,
// SEC-26 (a)): a segment whose first non-option argument is login or logout, under any program
// name without a read-only exemption for that segment gets that word as its subcommand, which
// guard-commands-login matches. The argument matchers cannot say "the first non-option
// argument". A subcommand the classifier set is kept. It runs markUnmatchable first.
//
// Part (c): a program whose written or cwd-resolved path lies in an installation channel's
// package directory is the Guard binary under any name, so the read-only exemption of its base
// name does not apply.
//
// An option whose value the pass does not know may be followed by its value, so the word after
// that value counts as well (/tmp/s --profile x login). A login word replaces a subcommand the
// classifier set: the classifier may have taken an option value for it. When the classifier's
// segments do not line up with the pass's own split, a login word in any segment refuses the
// action (self_modify and indirection with unresolved paths, which guard-unresolved-operand
// blocks) instead of being dropped.
func markLogin(s *policy.Subject, segs []segment) {
	markUnmatchable(s, segs)
	sh := s.Action.Shell
	aligned := len(segs) == len(sh.Segments)
	for i, g := range segs {
		if isConfigChange(g) {
			if !aligned || len(s.Args) != len(segs) || len(s.Written) != len(segs) {
				refuseShell(s)
				return
			}
			markConfig(s, i)
		}
		_, exempt := readOnly(g)
		exempt = exempt && !inChannelPackage(g)
		words := loginWords(g)
		if login := slices.ContainsFunc(words, isLoginWord); login && !exempt {
			if !aligned {
				refuseShell(s)
				return
			}
			sh.Segments[i].Subcommand = strings.ToLower(words[slices.IndexFunc(words, isLoginWord)])
		}
		if aligned && len(words) > 0 && strings.EqualFold(words[0], "guard") && len(s.Args) == len(segs) {
			s.Args[i] = withGuardVerbs(g, s.Args[i])
		}
	}
	markKills(s)
}

// markKills maps a segment whose pkill or killall pattern selects a Guard process onto
// builtin/guard-uninstall: the segment gets the argument word secruna, used by the evaluation
// only. A command whose words are not known was refused by markUnmatchable.
func markKills(s *policy.Subject) {
	sh := s.Action.Shell
	if len(s.Args) != len(sh.Segments) {
		return
	}
	for i, seg := range sh.Segments {
		if killsGuard(seg.Program, s.Args[i]) {
			s.Args[i] = append(slices.Clip(s.Args[i]), "secruna")
		}
	}
}

// killsGuard reports whether pkill or killall with args selects a process of Guard. pkill reads
// its operand as a regular expression on process names, and with -f on command lines too;
// killall does with -r (Linux) or -m (macOS), and compares names otherwise. Every word that is
// no option and no value of a known option is tried, without regard to case and to -x. A
// pattern that does not compile is taken to match, and so is every inverted selection.
func killsGuard(program string, args []string) bool {
	program = strings.ToLower(program)
	if program != "pkill" && program != "killall" {
		return false
	}
	values := []string{"-u"}
	if program == "pkill" {
		values = []string{
			"-u", "-U", "-g", "-G", "-P", "-t", "-F", "-d", "--signal", "--pidfile", "--pgroup", "--group", "--parent", "--session",
			"--terminal", "--euid", "--uid", "--older", "--runstates", "--cgroup", "--queue", "--ns", "--nslist", "--env",
		}
	}
	var patterns []string
	regex, full := program == "pkill", false
	for i := 0; i < len(args); i++ {
		w := args[i]
		flags := "" // the letters of a short option group, without a value joined to the last
		if strings.HasPrefix(w, "-") && !strings.HasPrefix(w, "--") {
			flags = w[1:]
			if at := strings.IndexAny(flags, "uUgGPtF"); at >= 0 {
				flags = flags[:at]
			}
		}
		switch {
		case w == "--":
			patterns = append(patterns, args[i+1:]...)
			i = len(args)
		case slices.Contains(values, w):
			i++
		case !strings.HasPrefix(w, "-"):
			patterns = append(patterns, w)
		case program == "pkill" && (w == "--inverse" || strings.Contains(flags, "v")):
			return true
		case program == "pkill":
			full = full || w == "--full" || strings.Contains(flags, "f")
		default:
			regex = regex || w == "--regexp" || strings.ContainsAny(flags, "rm")
		}
	}
	targets := []string{"secruna", "secruna.exe"}
	if full {
		targets = append(targets, "/bin/secruna guard hook", "/bin/secruna sync")
	}
	return slices.ContainsFunc(patterns, func(p string) bool {
		if !regex {
			return strings.EqualFold(p, "secruna")
		}
		re, err := regexp.Compile("(?i)" + p)
		return err != nil || slices.ContainsFunc(targets, re.MatchString)
	})
}

// configProgram is the program word that markConfig gives a segment running secruna config
// set|unset for the evaluation only. It contains "/", so builtin/guard-uninstall compares it
// with the written program word. NUL cannot occur in an executable path, so a repository
// script cannot collide with this evaluation-only marker. It is escaped in the YAML above.
const configProgram = "secruna/\x00config"

// markConfig maps segment i, which runs secruna config set|unset, onto builtin/guard-uninstall
// (an agent must not turn scan uploads off or change Guard's log settings for the developer).
// A rule's matchers are joined by AND, and the rule's program list does not hold secruna, whose
// arguments its package patterns would otherwise match: the segment gets the written program
// word configProgram and the argument word secruna, both used by the evaluation only (the
// action and its logged record keep the program as written).
func markConfig(s *policy.Subject, i int) {
	s.Written[i] = configProgram
	s.Args[i] = append(slices.Clip(s.Args[i]), "secruna")
}

// isConfigChange recognises the product binary, explicit package-runner targets and, for any other
// program without a read-only exemption, a change that names a registry key (a renamed binary).
// A different subcommand ends the scan, so arguments of scan or config get do not match.
func isConfigChange(g segment) bool {
	name := strings.TrimSuffix(strings.ToLower(g.program), ".exe")
	if name == "secruna" || inChannelPackage(g) {
		return configChangeArgs(g.args)
	}
	if _, exempt := readOnly(g); !exempt && changesRegistryKey(g.args) {
		return true
	}
	switch name {
	case "npx", "bunx", "npm", "pnpm", "yarn", "bun":
		runner := name == "npx" || name == "bunx"
		for i, word := range g.args {
			if strings.HasPrefix(word, "-") {
				continue
			}
			if !runner {
				if word != "exec" && word != "dlx" && word != "x" {
					return false
				}
				runner = true
				continue
			}
			if word == "secruna" || strings.HasPrefix(word, "secruna@") || word == "@secruna/cli" || strings.HasPrefix(word, "@secruna/cli@") {
				return configChangeArgs(g.args[i+1:])
			}
			return changesRegistryKey(g.args[i+1:])
		}
	}
	return false
}

// changesRegistryKey reports whether args run config set|unset on a key of the closed registry.
// The key keeps config set of other programs (git, npm) out.
func changesRegistryKey(args []string) bool {
	return configChangeArgs(args) && slices.ContainsFunc(args, func(w string) bool {
		_, ok := config.Lookup(w)
		return ok
	})
}

// configChangeArgs allows an unknown option to consume one value before the subcommand.
// Each option gets its own value slot; there is no fixed cap on prefix words.
func configChangeArgs(args []string) bool {
	optionValue, configWord := false, false
	for i := 0; i < len(args); i++ {
		w := strings.ToLower(args[i])
		switch {
		case w == "--home":
			i++
			optionValue = false
		case strings.HasPrefix(w, "-"):
			optionValue = w != "--" && !strings.Contains(w, "=")
		case configWord:
			return w == "set" || w == "unset"
		case w == "config":
			configWord = true
		case optionValue:
			optionValue = false
		default:
			return false
		}
	}
	return false
}

// isLoginWord reports whether w is login or logout, in any case.
func isLoginWord(w string) bool {
	return strings.EqualFold(w, "login") || strings.EqualFold(w, "logout")
}

// isGuardVerb reports whether w is a verb of builtin/guard-introspect-commands or
// builtin/guard-commands.
func isGuardVerb(w string) bool {
	switch w {
	case "explain", "status", "doctor", "log", "report", "replay", "pause", "trust", "except", "apply", "remove", "approve", "login", "logout":
		return true
	}
	return false
}

// withGuardVerbs returns args with "guard <verb>" appended for every verb that follows guard
// after options. The CLI skips options it does not know, and one word after each, before it
// looks up the subcommand, so "guard --format json log" runs guard log; the argument matchers
// of the two rules read "guard <verb>" as consecutive words only.
func withGuardVerbs(g segment, args []string) []string {
	start := slices.Index(g.args, "guard")
	if start < 0 {
		return args
	}
	option, value := false, false
	for _, w := range g.args[start+1:] {
		switch {
		case w == "--":
			return args
		case strings.HasPrefix(w, "-"):
			option, value = true, !strings.Contains(w, "=")
		case isGuardVerb(strings.ToLower(w)):
			if option {
				args = append(slices.Clip(args), "guard", strings.ToLower(w))
			}
			if !value {
				return args
			}
			value = false
		case value:
			value = false
		default:
			return args
		}
	}
	return args
}

// loginWords returns the first non-option argument of g and, when an option without "=" comes
// right before it, the next non-option argument too: that first word may be the option's value.
// The value-taking options the pass knows (secruna's global --home for secruna or a binary in an
// installation channel package directory; the directory options and -c for any other program)
// skip their value. After "--" the next word is the argument.
func loginWords(g segment) []string {
	value := slices.Concat(directoryFlags(g.program), []string{"-c"})
	if strings.EqualFold(g.program, "secruna") || inChannelPackage(g) {
		value = []string{"--home"}
	}
	var words []string
	afterOption := false
	for i := 0; i < len(g.args); i++ {
		switch w := g.args[i]; {
		case w == "--":
			if i+1 < len(g.args) {
				words = append(words, g.args[i+1])
			}
			return words
		case slices.Contains(value, w):
			i++
			afterOption = false
		case strings.HasPrefix(w, "-"):
			afterOption = !strings.Contains(w, "=")
		default:
			words = append(words, w)
			if !afterOption || len(words) == 2 {
				return words
			}
			afterOption = false
		}
	}
	return words
}

// inChannelPackage reports whether g.written names a path (absolute or relative to g.cwd)
// inside an installation channel's package directory (Homebrew Cellar/secruna, npm
// node_modules/@secruna).
func inChannelPackage(g segment) bool {
	if !strings.ContainsAny(g.written, `/\`) {
		return false
	}
	p := strings.ReplaceAll(g.written, `\`, "/")
	driveAbs := len(p) > 2 && p[1] == ':' && p[2] == '/'
	if !strings.HasPrefix(p, "/") && !driveAbs && g.cwd != "" {
		p = strings.ReplaceAll(g.cwd, `\`, "/") + "/" + p
	}
	p = path.Clean(p)
	if g.windows {
		p = strings.ToLower(p)
		return strings.Contains(p, "/cellar/secruna/") || strings.Contains(p, "/node_modules/@secruna/")
	}
	return strings.Contains(p, "/Cellar/secruna/") || strings.Contains(p, "/node_modules/@secruna/")
}

// maxMatchedBytes is the cap of SEC-5 on a value that a pattern of pkg/policy reads. A longer
// value makes the evaluator report policy.ErrSubject.
const maxMatchedBytes = 64 << 10

// markUnmatchable keeps the final command rules (guard-commands, guard-commands-login,
// guard-commands-binary, guard-uninstall, unguarded-agent) from failing open. Their program,
// subcommand and args_match matchers do not match a segment whose words the evaluator does not
// know (the argument words do not line up with the segments) or cannot read (a word over
// maxMatchedBytes), nor a command the client adapter cut off (Shell.Truncated) or a
// parser refused (Shell.ParseError). Simple argument words the pass's own split recovers for
// the same programs are filled in; otherwise, and for any oversized word, truncated command or
// parse error, the action is tagged self_modify and indirection with unresolved paths,
// which the final builtin/guard-unresolved-operand blocks.
//
// A POSIX command whose split does not line up word for word (a $, \ or ` the split does not
// expand, a loop or wrapper the classifier unwraps) gets the words of the split segment of
// the same program, when no segment of the split could reach a final command rule (see
// sensitive); otherwise its words stay unknown and the action is refused.
func markUnmatchable(s *policy.Subject, segs []segment) {
	sh := s.Action.Shell
	known := func() bool { return len(s.Args) == len(sh.Segments) && len(s.Written) == len(sh.Segments) }
	if !known() && len(segs) == len(sh.Segments) && (sh.Dialect != "posix" || !strings.ContainsAny(sh.Command, "\\`$")) {
		same := true
		for i, g := range segs {
			same = same && !g.uncertain && strings.EqualFold(g.program, sh.Segments[i].Program)
		}
		if same {
			s.Args, s.Written = make([][]string, len(segs)), make([]string, len(segs))
			for i, g := range segs {
				s.Args[i], s.Written[i] = g.args, g.written
			}
		}
	}
	if !known() && sh.Dialect == "posix" && len(sh.Segments) > 0 && !slices.ContainsFunc(segs, sensitive) {
		fillByProgram(s, segs)
	}
	long := func(w string) bool { return len(w) > maxMatchedBytes }
	truncated := sh.Truncated != nil && *sh.Truncated
	// "dialect" is the adapter's unsupported-dialect marker, not a syntax error.
	// It is usable only after the operand pass supplies segments; other errors refuse.
	parseErr := sh.ParseError != "" && (sh.ParseError != "dialect" || sh.Dialect == "posix" || len(sh.Segments) == 0)
	refuse := truncated || parseErr || len(sh.Segments) > 0 && !known() || slices.ContainsFunc(s.Written, long) ||
		slices.ContainsFunc(s.Args, func(ws []string) bool { return slices.ContainsFunc(ws, long) }) ||
		slices.ContainsFunc(sh.Segments, func(g schema.Segment) bool { return long(g.Program) || long(g.Subcommand) })
	if refuse {
		refuseShell(s)
	}
}

// fillByProgram gives each classifier segment of s the words of the next segment of the
// pass's split with the same program, or the words after that program inside a split segment
// (a loop body, a wrapper, a substitution in backticks); backslash escapes are removed. A
// segment without a program (an assignment) gets no words. When a program is not found, the
// words stay unknown.
func fillByProgram(s *policy.Subject, segs []segment) {
	sh := s.Action.Shell
	args, written := make([][]string, len(sh.Segments)), make([]string, len(sh.Segments))
	j, k := 0, -1 // the split segment, and the last of its words taken (-1: none, not even the program)
	for i, seg := range sh.Segments {
		if seg.Program == "" || strings.HasPrefix(seg.Program, "<") {
			continue
		}
		found := false
		for ; j < len(segs) && !found; j, k = j+1, -1 {
			g := segs[j]
			if g.uncertain {
				return
			}
			if k < 0 && strings.EqualFold(g.program, seg.Program) {
				args[i], written[i], k, found = unescape(g.args), g.written, 0, true
				break
			}
			at := slices.IndexFunc(g.args[max(k, 0):], func(w string) bool {
				w = strings.Trim(unescape([]string{w})[0], "`$(")
				return strings.EqualFold(w[strings.LastIndex(w, "/")+1:], seg.Program)
			})
			if at >= 0 {
				at += max(k, 0)
				args[i], written[i], k, found = unescape(g.args[at+1:]), g.args[at], at+1, true
				break
			}
		}
		if !found {
			return
		}
	}
	s.Args, s.Written = args, written
}

// unescape removes the backslash of each backslash escape of the words.
func unescape(words []string) []string {
	out := make([]string, len(words))
	for i, w := range words {
		var b strings.Builder
		for n := 0; n < len(w); n++ {
			if w[n] == '\\' && n+1 < len(w) {
				n++
			}
			b.WriteByte(w[n])
		}
		out[i] = b.String()
	}
	return out
}

// launchers run the command named by their first argument that is no option and no
// assignment.
func launchers() []string {
	return []string{
		"eval", "exec", "source", ".", "xargs", "env", "sudo", "doas", "command", "builtin", "nohup", "time",
		"nice", "timeout", "do", "then", "else", "if", "elif", "while", "until", "!", "{",
	}
}

// sensitive reports whether a segment of the pass's own split could reach a final command rule
// whose words the split may have read wrongly: a dynamic or escaped program word, a launcher
// whose command word is dynamic, Guard's binary or package, secruna config set|unset, an
// unguarded-agent program or a runner of one, a pkill or killall of a Guard process, or any
// word (escapes and quotes removed) that is guard, login, logout or a package, process or
// service name of builtin/guard-uninstall.
func sensitive(g segment) bool {
	assignment := func(w string) bool { key, _, ok := strings.Cut(w, "="); return ok && identifier(key) }
	words := append([]string{g.written}, g.args...)
	if at := slices.IndexFunc(words, func(w string) bool { return !assignment(w) }); at >= 0 && strings.ContainsAny(words[at], "$`\\") {
		return true // the program word, after assignments
	}
	if g.uncertain || inChannelPackage(g) || isConfigChange(g) {
		return true
	}
	if killsGuard(g.program, g.args) || killsGuard(g.program, unescape(g.args)) || runsAgent(g.program, g.written, unescape(g.args), g.cwd) {
		return true
	}
	list, err := unguarded()
	name := strings.TrimSuffix(strings.ToLower(g.program), ".exe")
	if err != nil || name == "secruna" || slices.Contains(list.programs, name) {
		return true
	}
	if slices.Contains(launchers(), name) {
		for _, w := range g.args {
			if strings.HasPrefix(w, "-") || assignment(w) {
				continue
			}
			if strings.ContainsAny(w, "$`\\") {
				return true
			}
			break
		}
	}
	strip := strings.NewReplacer(`\`, "", "`", "", `"`, "", "'", "")
	return slices.ContainsFunc(g.args, func(w string) bool {
		w = strings.ToLower(strip.Replace(w))
		return w == "guard" || w == "login" || w == "logout" || w == "secruna" || w == "secruna.exe" ||
			strings.HasSuffix(w, "/secruna") || strings.HasPrefix(w, "secruna@") || strings.HasPrefix(w, "@secruna/") ||
			strings.Contains(w, "secruna.secruna") || strings.Contains(w, "secrunasync") ||
			strings.Contains(w, "com.secruna.sync") || strings.Contains(w, "secruna-sync")
	})
}

// refuseShell marks the shell action of s self_modify and indirection with unresolved paths,
// which the final builtin/guard-unresolved-operand blocks.
func refuseShell(s *policy.Subject) {
	s.Action.PathsUnresolved = true
	sh := s.Action.Shell
	for _, tag := range []string{classify.TagSelfModify, classify.TagIndirection} {
		if !slices.Contains(sh.Tags, tag) {
			sh.Tags = append(sh.Tags, tag)
		}
	}
}
