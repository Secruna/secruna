// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect

import (
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strings"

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
	// that print it. Neither is final (guard-runtime §10.2).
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
      args_match: ["guard {pause,trust,except,apply,remove,approve}"]
    then: blocked
    final: true
    reason: "Commands that change Guard's state are run by a person, not by an agent."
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
      program: [brew, npm, pnpm, yarn, bun, winget, pkill, killall, launchctl, systemctl, schtasks]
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
    reason: "Uninstalling, replacing or stopping Guard is done by a person, not by an agent."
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
    reason: "Credential files are protected by Guard."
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
	programs, args, _, err := unguarded()
	if err != nil {
		return nil, err
	}
	p, perr := json.Marshal(programs) // a JSON array is a YAML flow sequence
	a, aerr := json.Marshal(args)
	if perr != nil || aerr != nil {
		return nil, fmt.Errorf("%w: the unguarded-agent list cannot be encoded", ErrProtected)
	}
	text := strings.NewReplacer("{{unguarded.programs}}", string(p), "{{unguarded.args}}", string(a)).Replace(builtinText)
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
			doc.Rules[i].When.PathGlob = []string{
				home + "/policy.yaml", home + "/exceptions.yaml", home + "/config.yaml", home + "/state/compiled/**", home + "/events/**",
			}
		}
	}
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
		resolved, err := h.literal(b)
		if err != nil {
			return nil, err
		}
		if h.OS != "windows" {
			if len(resolved) > maxProgramPatternBytes {
				return nil, fmt.Errorf("%w: a binary path is too long", ErrProtected)
			}
			if strings.Contains(resolved, "/") && !slices.Contains(out, resolved) {
				out = append(out, resolved)
			}
			if err := add(strings.TrimRight(b, "/")); err != nil {
				return nil, err
			}
			continue
		}
		if err := add(resolved); err != nil {
			return nil, err
		}
		if err := add(strings.TrimRight(b, `/\`)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// escapeWordGlob escapes the glob metacharacters of pkg/policy's word matcher.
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
func markLogin(s *policy.Subject, segs []segment) {
	markUnmatchable(s, segs)
	sh := s.Action.Shell
	if len(segs) != len(sh.Segments) {
		return
	}
	for i, g := range segs {
		word := strings.ToLower(loginSubcommand(g))
		_, exempt := readOnly(g)
		exempt = exempt && !inChannelPackage(g)
		if (word == "login" || word == "logout") && !exempt && sh.Segments[i].Subcommand == "" {
			sh.Segments[i].Subcommand = word
		}
		if word == "guard" && len(s.Args) == len(segs) {
			s.Args[i] = withGuardVerbs(g, s.Args[i])
		}
	}
}

// isGuardVerb reports whether w is a verb of builtin/guard-introspect-commands or
// builtin/guard-commands.
func isGuardVerb(w string) bool {
	switch w {
	case "explain", "status", "doctor", "log", "report", "replay", "pause", "trust", "except", "apply", "remove", "approve":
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

// loginSubcommand returns the first non-option argument of g, skipping secruna's value-taking
// global flag (--home) for secruna or a binary in an installation channel package directory.
func loginSubcommand(g segment) string {
	if !strings.EqualFold(g.program, "secruna") && !inChannelPackage(g) {
		return subcommand(g)
	}
	for i := 0; i < len(g.args); i++ {
		switch w := g.args[i]; {
		case w == "--home":
			i++
		case strings.HasPrefix(w, "-"):
		default:
			return w
		}
	}
	return ""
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
// value makes the evaluator report policy.ErrSubject, which it treats as no match.
const maxMatchedBytes = 64 << 10

// markUnmatchable keeps the final command rules (guard-commands, guard-commands-login,
// guard-commands-binary, guard-uninstall, unguarded-agent) from failing open. Their program,
// subcommand and args_match matchers do not match a segment whose words the evaluator does not
// know (the argument words do not line up with the segments) or cannot read (a word over
// maxMatchedBytes), nor a command the client adapter cut off (Shell.Truncated) or the POSIX
// parser refused (Shell.ParseError). Simple argument words the pass's own split recovers for
// the same programs are filled in; otherwise, and for any oversized word, truncated command or
// POSIX parse error, the action is tagged self_modify and indirection with unresolved paths,
// which the final builtin/guard-unresolved-operand blocks.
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
	long := func(w string) bool { return len(w) > maxMatchedBytes }
	truncated := sh.Truncated != nil && *sh.Truncated
	parseErr := sh.Dialect == "posix" && sh.ParseError != ""
	refuse := truncated || parseErr || len(sh.Segments) > 0 && !known() || slices.ContainsFunc(s.Written, long) ||
		slices.ContainsFunc(s.Args, func(ws []string) bool { return slices.ContainsFunc(ws, long) }) ||
		slices.ContainsFunc(sh.Segments, func(g schema.Segment) bool { return long(g.Program) || long(g.Subcommand) })
	if !refuse {
		return
	}
	s.Action.PathsUnresolved = true
	for _, tag := range []string{classify.TagSelfModify, classify.TagIndirection} {
		if !slices.Contains(sh.Tags, tag) {
			sh.Tags = append(sh.Tags, tag)
		}
	}
}
