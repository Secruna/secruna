// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// ErrProtected is wrapped by every error of Protected and Builtin. The error text never holds
// a path.
var ErrProtected = errors.New("selfprotect: no protected set")

// Host is what the protected set of guard-runtime §10.1 is computed from: the machine and
// the install manifest applied.json.
type Host struct {
	OS        string            // "linux", "darwin" or "windows"
	Home      string            // the home directory from the account database, absolute
	GuardHome string            // $SECRUNA_HOME: the directory named by --home, absolute
	Env       map[string]string // CLAUDE_CONFIG_DIR, CURSOR_CONFIG_DIR, CODEX_HOME, ProgramData, SystemRoot
	Binary    []string          // binary.path and binary.resolved_path of applied.json
	Files     []string          // every files[].path and backup_path of applied.json
	// Resolve normalises an absolute path (guard-classification §4.2: links resolved, case
	// folded). ok is false for a path that cannot be normalised. Nil takes the path as it is.
	Resolve func(path string) (normalised string, ok bool)
}

// anywhere are the members of the protected set that hold in every repository and every
// installation-channel directory, as globs (§10.1 rows repository policy, binary and files
// that can disable a client's hooks). They are not limited to the workspace: stricter.
func anywhere() []string {
	return []string{
		"**/.secruna/**", "**/Cellar/secruna/**", "**/node_modules/@secruna/**",
		"**/.claude/settings.json", "**/.claude/settings.local.json",
		"**/.cursor/hooks.json", "**/.cursor/cli.json", "**/.codex/config.toml", "**/.codex/hooks.json",
	}
}

// clientDir is a client's configuration directory and the files in it that Guard protects.
type clientDir struct {
	dir, variable string
	files         []string
}

// clientFiles lists, per client, the default configuration directory below the home
// directory, the variable that moves it, and the files in it that can disable Guard's hooks;
// Claude Code's plugin directory holds the secruna-guard plugin (§11.5).
func clientFiles() []clientDir {
	return []clientDir{
		{".claude", "CLAUDE_CONFIG_DIR", []string{"/settings.json", "/plugins/**/secruna-guard/**"}},
		{".cursor", "CURSOR_CONFIG_DIR", []string{"/hooks.json", "/cli-config.json"}},
		{".codex", "CODEX_HOME", []string{"/config.toml", "/hooks.json"}},
	}
}

// systemFiles are the system policy, the managed settings of every client and the scheduled
// sync of §2.7 for an operating system: a directory and the glob below it. "~" is the home
// directory, "%ProgramData%" the program-data directory and "%SystemRoot%" the Windows
// directory, whose System32\Tasks holds the definition of the task \Secruna\Sync.
func systemFiles(osName string) [][2]string {
	claude := []string{"/managed-settings.json", "/managed-settings.d/**", "/managed-mcp.json"}
	var out [][2]string
	add := func(dir string, globs ...string) {
		for _, g := range globs {
			out = append(out, [2]string{dir, g})
		}
	}
	switch osName {
	case "windows":
		add("%ProgramData%/Secruna", "/**")
		add("C:/Program Files/ClaudeCode", claude...)
		add("%ProgramData%/Cursor", "/hooks.json")
		add("%ProgramData%/OpenAI/Codex", "/**")
		add("%SystemRoot%/System32/Tasks/Secruna", "/**")
	case "darwin":
		add("/etc/secruna", "/**")
		add("/Library/Application Support/ClaudeCode", claude...)
		add("/Library/Application Support/Cursor", "/hooks.json")
		add("/etc/codex", "/**")
		add("~/Library/LaunchAgents", "/com.secruna.sync.plist")
	default:
		add("/etc/secruna", "/**")
		add("/etc/claude-code", claude...)
		add("/etc/cursor", "/hooks.json")
		add("/etc/codex", "/**")
		add("~/.config/systemd/user", "/secruna-sync.service", "/secruna-sync.timer")
	}
	return out
}

// Protected returns the protected set of h as globs of the scope guard (guard-runtime
// §10.1), sorted and without duplicates, for action.NewScopes. Every directory and file named
// by h is normalised with h.Resolve and inserted as text, never as a pattern. A host that is
// not complete (unknown operating system, a relative or unresolvable directory) has no
// protected set: an empty set would protect nothing.
func Protected(h Host) ([]string, error) {
	if h.OS != "linux" && h.OS != "darwin" && h.OS != "windows" {
		return nil, fmt.Errorf("%w: unknown operating system", ErrProtected)
	}
	if h.GuardHome == "" || h.Home == "" {
		return nil, fmt.Errorf("%w: no home or Guard home", ErrProtected)
	}
	out := anywhere()
	resolved := map[string]string{} // several files of one directory share its resolution
	add := func(dir, glob string) error {
		lit, ok := resolved[dir]
		if !ok {
			var err error
			if lit, err = h.literal(dir); err != nil {
				return err
			}
			resolved[dir] = lit
		}
		out = append(out, lit+glob)
		return nil
	}
	// A Windows directory variable stands for its default and, when set, the host's value.
	variables := map[string][]string{"ProgramData": {"C:/ProgramData"}, "SystemRoot": {"C:/Windows"}}
	for name := range variables {
		if v := h.Env[name]; v != "" {
			variables[name] = append(variables[name], v)
		}
	}
	var dirs [][2]string
	dirs = append(dirs, [2]string{h.GuardHome, "/**"})
	for _, d := range systemFiles(h.OS) {
		name, rest, ok := strings.Cut(strings.TrimPrefix(d[0], "%"), "%")
		switch {
		case strings.HasPrefix(d[0], "%") && ok:
			for _, dir := range variables[name] {
				dirs = append(dirs, [2]string{dir + rest, d[1]})
			}
		case strings.HasPrefix(d[0], "~"):
			dirs = append(dirs, [2]string{h.Home + d[0][1:], d[1]})
		default:
			dirs = append(dirs, d)
		}
	}
	for _, c := range clientFiles() {
		roots := []string{h.Home + "/" + c.dir}
		if v := h.Env[c.variable]; v != "" {
			roots = append(roots, v)
		}
		for _, root := range roots {
			for _, f := range c.files {
				dirs = append(dirs, [2]string{root, f})
			}
		}
	}
	for _, f := range slices.Concat(h.Binary, h.Files) {
		if f != "" {
			dirs = append(dirs, [2]string{f, ""})
		}
	}
	for _, d := range dirs {
		if err := add(d[0], d[1]); err != nil {
			return nil, err
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// literal normalises an absolute path of h and returns it as glob text: the glob
// metacharacters are escaped. A Windows glob has no escape character, so there "[" and "{"
// become a class of one character; "]" and "}" that close nothing are text, and a Windows
// name holds no "*" or "?".
func (h Host) literal(p string) (string, error) {
	p, err := h.normal(p)
	if err != nil {
		return "", err
	}
	if h.OS == "windows" {
		return strings.NewReplacer(`[`, `[[]`, `{`, `[{]`).Replace(p), nil
	}
	return escapeWordGlob(p), nil
}

// normal normalises an absolute path of h with h.Resolve, without a separator at its end.
func (h Host) normal(p string) (string, error) {
	if !absolute(h.OS, p) {
		return "", fmt.Errorf("%w: a directory or file is not absolute", ErrProtected)
	}
	if h.Resolve != nil {
		n, ok := h.Resolve(p)
		if !ok || !absolute(h.OS, n) {
			return "", fmt.Errorf("%w: a directory or file cannot be normalised", ErrProtected)
		}
		p = n
	}
	return strings.TrimRight(p, `/\`), nil
}

// absolute reports whether p is an absolute path of the operating system: "/" first, or on
// Windows a drive letter with a separator or a network path.
func absolute(osName, p string) bool {
	if osName != "windows" {
		return strings.HasPrefix(p, "/")
	}
	drive := len(p) > 2 && p[1] == ':' && (p[2] == '/' || p[2] == '\\') &&
		(p[0] >= 'a' && p[0] <= 'z' || p[0] >= 'A' && p[0] <= 'Z')
	return drive || strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, "//")
}
