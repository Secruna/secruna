// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package doctor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/guard/hook"
)

// The findings of doctor check 10 (guard-runtime §13.2, SG-1, ADR 0023 rule 4).
const (
	FindingHookWithoutHome = "hook_without_home"  // no --home, an empty one, more than one, or arguments the hook refuses
	FindingHomeMismatch    = "hook_home_mismatch" // --home names another directory than the resolved home
)

// HomeFinding is one Guard registration of a client file that fails check 10.
type HomeFinding struct {
	Event   string `json:"event"`
	Finding string `json:"finding"`
}

// CheckRegistrationHome reads one client hook file (Claude Code settings,
// Cursor or Codex hooks.json) as caller-supplied bytes and checks that every
// Guard registration's command line carries --home with home, the directory of
// guard-runtime §2.1 rule 6. Findings are sorted by event name, then in file
// order. No file is opened. Invalid input, an unknown client, a relative
// home, an unreadable command, an indirect command mentioning secruna or a file
// without any Guard registration returns an error: not assessed.
func CheckRegistrationHome(client string, file []byte, home string) ([]HomeFinding, error) {
	switch client {
	case "claude-code", "cursor", "codex":
	default:
		return nil, errors.New("doctor: unknown client; not assessed")
	}
	if !absoluteHome(home) {
		return nil, errors.New("doctor: the resolved home is not absolute; not assessed")
	}
	doc, err := pluginObject(file)
	if err != nil {
		return nil, errors.New("doctor: client file is not valid JSON; not assessed")
	}
	var events map[string][]map[string]json.RawMessage
	if doc["hooks"] == nil || json.Unmarshal(doc["hooks"], &events) != nil {
		return nil, errors.New("doctor: client file has no readable hooks; not assessed")
	}
	names := make([]string, 0, len(events))
	for name := range events {
		names = append(names, name)
	}
	slices.Sort(names)
	var findings []HomeFinding
	registrations := 0
	for _, event := range names {
		for _, entry := range events[event] {
			handlers := []map[string]json.RawMessage{entry}
			if inner, nested := entry["hooks"]; nested {
				if json.Unmarshal(inner, &handlers) != nil {
					return nil, errors.New("doctor: unreadable hook entry; not assessed")
				}
			}
			for _, h := range handlers {
				lines, ok := commandLines(h)
				if !ok {
					return nil, errors.New("doctor: unreadable hook command; not assessed")
				}
				for _, argv := range lines {
					if !guardRegistration(argv) {
						// Only the compiler's direct invocation can be assessed. Do
						// not interpret wrappers or shell programs to guess their home.
						for _, arg := range argv {
							if strings.Contains(strings.ToLower(arg), "secruna") {
								return nil, errors.New("doctor: indirect Guard command; not assessed")
							}
						}
						continue
					}
					registrations++
					if f := homeFinding(argv, home); f != "" {
						findings = append(findings, HomeFinding{Event: event, Finding: f})
					}
				}
			}
		}
	}
	if registrations == 0 {
		return nil, errors.New("doctor: no Guard registration in the client file; not assessed")
	}
	return findings, nil
}

// checkInstallHome implements the registration part of check 10 before doctor
// executes any registered command. The manifest supplies the expected home.
func checkInstallHome(ctx context.Context, in Install) Result {
	const remedy = "re-run secruna guard apply"
	unassessed := fail("registration home not assessed", remedy)
	if !absoluteHome(in.StateHome) {
		return unassessed
	}
	checked := false
	for _, file := range in.Files {
		if ctx.Err() != nil {
			return unassessed
		}
		raw, err := readHomeFile(ctx, file)
		if err != nil {
			return unassessed
		}
		doc, err := pluginObject(raw)
		if err != nil {
			return unassessed
		}
		if doc["hooks"] == nil {
			continue // a native settings file, not a hook file
		}
		findings, err := CheckRegistrationHome(in.Client, raw, in.StateHome)
		if err != nil {
			return unassessed
		}
		if len(findings) != 0 {
			return fail("registration tampered: "+findings[0].Finding, remedy)
		}
		checked = true
	}
	if !checked {
		return unassessed
	}
	if hook.CheckHome(in.StateHome) != nil {
		return fail("the hook refuses the state directory: another user owns it or has access to it", "make the state directory your own with mode 0700 (chmod 700)")
	}
	return Result{Status: StatusOK, Detail: "registrations carry the manifest home"}
}

func readHomeFile(ctx context.Context, name string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	info, err := os.Stat(name)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("doctor: unreadable registration file")
	}
	f, err := os.Open(name) //nolint:gosec // G304: a client file the apply manifest names; regular-file check above and bounded read below.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, maxManifest+1))
}

// commandLines are the argument vectors of a handler: its command followed by
// args if present and, for Codex on Windows, its commandWindows, which the
// client runs instead and so is checked as well.
func commandLines(h map[string]json.RawMessage) ([][]string, bool) {
	var command string
	var args []string
	if json.Unmarshal(h["command"], &command) != nil || command == "" {
		return nil, false
	}
	if raw, ok := h["args"]; ok && json.Unmarshal(raw, &args) != nil {
		return nil, false
	}
	argv, ok := splitCommand(command)
	lines := [][]string{append(argv, args...)}
	if raw, present := h["commandWindows"]; present {
		var windows string
		if json.Unmarshal(raw, &windows) != nil || windows == "" {
			return nil, false
		}
		w, okW := splitCommand(windows)
		lines, ok = append(lines, w), ok && okW
	}
	return lines, ok
}

// splitCommand splits a command as the compiler quotes it: words separated by
// blanks, single- or double-quoted with no escapes (a backslash is literal, as
// in Windows paths). A leading PowerShell call operator "&" (Cursor on
// Windows) is dropped. An unterminated quote is unreadable.
func splitCommand(s string) ([]string, bool) {
	var argv []string
	var cur strings.Builder
	var quote rune
	inWord := false
	for _, r := range s {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote == 0 && (r == '\'' || r == '"'):
			quote, inWord = r, true
		case quote == 0 && (r == ' ' || r == '\t'):
			if inWord {
				argv, inWord = append(argv, cur.String()), false
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
			inWord = true
		}
	}
	if inWord {
		argv = append(argv, cur.String())
	}
	if len(argv) > 1 && argv[0] == "&" {
		argv = argv[1:]
	}
	return argv, quote == 0
}

// guardRegistration: the program is a secruna binary and runs "guard hook".
func guardRegistration(argv []string) bool {
	if len(argv) < 3 || argv[1] != "guard" || argv[2] != "hook" {
		return false
	}
	name := path.Base(strings.ReplaceAll(argv[0], `\`, "/"))
	return name == "secruna" || name == "secruna.exe"
}

// homeFinding reads the arguments after "guard hook" as the hook does
// (guard-runtime §2.1 rule 2): --client, --event and --home once each, every
// flag and value a word of its own, and nothing else. From any other line, one
// with --home=<dir> included, the hook takes no home.
func homeFinding(argv []string, home string) string {
	args := argv[3:]
	flags := map[string]string{"--client": "", "--event": "", "--home": ""}
	if len(args) != 2*len(flags) {
		return FindingHookWithoutHome
	}
	for i := 0; i < len(args); i += 2 {
		given, known := flags[args[i]]
		if !known || given != "" || args[i+1] == "" || strings.HasPrefix(args[i+1], "-") {
			return FindingHookWithoutHome
		}
		flags[args[i]] = args[i+1]
	}
	if normalHome(flags["--home"]) != normalHome(home) {
		return FindingHomeMismatch
	}
	return ""
}

func absoluteHome(p string) bool {
	p = strings.ReplaceAll(p, `\`, "/")
	return strings.HasPrefix(p, "/") || len(p) > 2 && p[1] == ':' && p[2] == '/'
}

func normalHome(p string) string {
	return path.Clean(strings.ReplaceAll(p, `\`, "/"))
}

// checkSettingsEnv is the env block part of check 10: no settings file of the
// install sets a variable that moves the state directory of Guard or a client's
// configuration root. It reads the JSON files of the manifest and, for Claude
// Code, the settings files beside them and in the recorded project. A file that
// is present and unreadable, or whose env block is, is not assessed.
func checkSettingsEnv(ctx context.Context, in Install) Result {
	unassessed := fail("the env block of the client settings is not assessed", "correct the client's settings files, then run secruna guard doctor again")
	files := slices.Clone(in.Files)
	if in.Client == "claude-code" {
		var dirs []string
		for _, f := range in.Files {
			dirs = append(dirs, filepath.Dir(f))
		}
		if in.ProjectRoot != "" {
			dirs = append(dirs, filepath.Join(in.ProjectRoot, ".claude"))
		}
		for _, dir := range dirs {
			for _, name := range []string{"settings.json", "settings.local.json"} {
				file := filepath.Join(dir, name)
				if _, err := os.Lstat(file); !errors.Is(err, os.ErrNotExist) {
					files = append(files, file)
				}
			}
		}
	}
	slices.Sort(files)
	for _, file := range slices.Compact(files) {
		raw, err := readHomeFile(ctx, file)
		if err != nil {
			return unassessed
		}
		doc, err := pluginObject(raw)
		if err != nil {
			return unassessed
		}
		if doc["env"] == nil {
			continue
		}
		env, err := pluginObject(doc["env"])
		if err != nil {
			return unassessed
		}
		var set []string
		for name := range env {
			if v := redirectVariable(name); v != "" {
				set = append(set, v)
			}
		}
		if len(set) != 0 {
			slices.Sort(set)
			return fail("the env block of "+clean(filepath.Base(file))+" sets "+strings.Join(slices.Compact(set), ", "),
				"remove the variable from the env block, then run secruna guard doctor again")
		}
	}
	return Result{Status: StatusOK}
}

// redirectVariable names the variable of Scan rule SCN-711 (rules/data/redirect_env.yaml)
// that name is, in any letter case, or returns "". The result is never text of the file.
func redirectVariable(name string) string {
	name = strings.ToUpper(name)
	if strings.HasPrefix(name, "SECRUNA_") {
		return "SECRUNA_*"
	}
	for _, v := range []string{
		"HOME", "USERPROFILE",
		"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "XDG_CONFIG_DIRS", "XDG_DATA_DIRS", "XDG_RUNTIME_DIR",
		"CLAUDE_CONFIG_DIR", "CODEX_HOME", "CURSOR_CONFIG_DIR", "COPILOT_HOME",
	} {
		if name == v {
			return v
		}
	}
	return ""
}
