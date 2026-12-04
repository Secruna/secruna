// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	plutilPath = "/usr/bin/plutil"
	regPath    = `C:\Windows\System32\reg.exe`
	regKey     = `HKLM\SOFTWARE\Policies\ClaudeCode`
	toolBudget = 3 * time.Second // plutil and reg each, like the version probes of §11.1 step 2
)

// claudeFileTier is the managed directory of policy-language B.2 per operating system.
func claudeFileTier(goos string) string {
	return map[string]string{
		"darwin": "/Library/Application Support/ClaudeCode", "linux": "/etc/claude-code", "windows": `C:\Program Files\ClaudeCode`,
	}[goos]
}

// DefaultManagedEnv is the environment of this machine: plutil for MDM plists on macOS and reg.exe for the policy
// value on Windows, each with a 3 s budget. It never runs a client.
func DefaultManagedEnv(goos, user, claudeDir, cursorDir, codexHome string) ManagedEnv {
	return ManagedEnv{
		OS: goos, User: user, ClaudeDir: claudeDir, CursorDir: cursorDir, CodexHome: codexHome,
		Plist: func(ctx context.Context, path string) ([]byte, error) {
			return runTool(ctx, plutilPath, "-convert", "json", "-o", "-", path)
		},
		Registry: func(ctx context.Context) ([]byte, error) {
			out, stderr, err := runToolOutput(ctx, regPath, "query", regKey, "/v", "Settings")
			var exit *exec.ExitError
			code := -1
			if errors.As(err, &exit) {
				code = exit.ExitCode()
			}
			return registryOutput(ctx, out, stderr, code, err)
		},
	}
}

// registryOutput recognises only the explicit missing-key diagnostic. Exit status 1
// alone also means access denied or a killed process; unrecognised locales refuse.
func registryOutput(ctx context.Context, out, stderr []byte, code int, err error) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return nil, err
	}
	const missing = "ERROR: The system was unable to find the specified registry key or value."
	if code == 1 && err != nil && len(out) == 0 && len(stderr) <= maxFileSize && strings.TrimSpace(string(stderr)) == missing {
		return nil, fs.ErrNotExist
	}
	return out, err
}

func runTool(ctx context.Context, path string, args ...string) ([]byte, error) {
	out, _, err := runToolOutput(ctx, path, args...)
	return out, err
}

func runToolOutput(ctx context.Context, path string, args ...string) ([]byte, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, toolBudget)
	defer cancel()
	var out, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, path, args...) //nolint:gosec // G204: fixed absolute tool path; the argument is a designed path.
	cmd.Stdout = &limitWriter{b: &out, n: maxFileSize}
	cmd.Stderr = &limitWriter{b: &stderr, n: maxFileSize}
	err := cmd.Run()
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return out.Bytes(), stderr.Bytes(), err
}

// limitWriter keeps at most n bytes and fails beyond them.
type limitWriter struct {
	b *bytes.Buffer
	n int
}

func (w *limitWriter) Write(p []byte) (int, error) {
	if w.b.Len()+len(p) > w.n {
		return 0, errors.New("output too large")
	}
	return w.b.Write(p)
}

// readClaudeManaged returns the admin sources of claude-code notes §1.3, highest rank first: remote
// cache, MDM plists (macOS) or the HKLM registry value (Windows), then the file tier (managed-settings.json and the
// drop-ins merged in their order). Absent sources are left out.
func readClaudeManaged(ctx context.Context, env ManagedEnv) []Source {
	var out []Source
	if env.ClaudeDir != "" {
		// UNVERIFIED file name of the server-managed cache (claude-code notes §1.1).
		if s, ok := env.readJSON(ctx, "remote", env.ClaudeDir+"/remote-settings.json"); ok {
			out = append(out, s)
		}
	}
	switch env.OS {
	case "darwin":
		mdm := []string{"/Library/Managed Preferences/com.anthropic.claudecode.plist"}
		if env.User != "" && !strings.ContainsAny(env.User, `/\`) && env.User != ".." {
			mdm = append(mdm, "/Library/Managed Preferences/"+env.User+"/com.anthropic.claudecode.plist")
		}
		for _, p := range mdm {
			if s, ok := env.readPlist(ctx, "mdm", p); ok {
				out = append(out, s)
			}
		}
	case "windows":
		if s, ok := readRegistry(ctx, env); ok {
			out = append(out, s)
		}
	}
	if s, ok := readFileTier(ctx, env); ok {
		out = append(out, s)
	}
	return out
}

// readRegistry parses the REG_SZ or REG_EXPAND_SZ value Settings out of the registry query output.
func readRegistry(ctx context.Context, env ManagedEnv) (Source, bool) {
	s := Source{Name: "registry", Path: regKey + `\Settings`}
	if env.Registry == nil {
		s.Err = errors.New("no registry reader")
		return s, true
	}
	out, err := env.Registry(ctx)
	if errors.Is(err, fs.ErrNotExist) {
		return Source{}, false
	}
	s.Err = err
	if err == nil {
		s.Err = errors.New("no Settings string value")
		sc := bufio.NewScanner(bytes.NewReader(out))
		sc.Buffer(nil, maxFileSize)
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) >= 3 && strings.EqualFold(f[0], "Settings") && (f[1] == "REG_SZ" || f[1] == "REG_EXPAND_SZ") {
				value := strings.TrimSpace(strings.SplitN(strings.TrimSpace(sc.Text()), f[1], 2)[1])
				s.Doc, s.Err = jsonObject(ctx, []byte(value))
				break
			}
		}
	}
	return s, true
}

// readFileTier merges managed-settings.json and managed-settings.d/*.json (alphabetical; later top-level keys win).
func readFileTier(ctx context.Context, env ManagedEnv) (Source, bool) {
	dir := claudeFileTier(env.OS)
	if dir == "" {
		return Source{}, false
	}
	files := []string{dir + "/managed-settings.json"}
	drops, _ := filepath.Glob(env.path(dir + "/managed-settings.d/*.json"))
	slices.Sort(drops)
	for _, d := range drops {
		files = append(files, env.logical(d))
	}
	merged, found := Source{Name: "file", Path: dir, Doc: map[string]any{}}, false
	for _, f := range files {
		s, ok := env.readJSON(ctx, "file", f)
		if !ok {
			continue
		}
		found = true
		if s.Err != nil && merged.Err == nil {
			merged.Err = s.Err
		}
		for k, v := range s.Doc {
			merged.Doc[k] = v
		}
	}
	return merged, found
}

// claudeChecks are V1-V4 of policy-language B.10.
func claudeChecks(ctx context.Context, env ManagedEnv, in ManagedInput) []Check {
	const c = "claude-code"
	managed := readClaudeManaged(ctx, env)
	system := in.Scope == "system"
	// V1: under first-wins only the highest-ranked source that delivers a key (or cannot be read) is used.
	i := slices.IndexFunc(managed, func(s Source) bool { return s.Err != nil || len(s.Doc) > 0 })
	out := []Check{{ID: "V1", Client: c, Note: "no managed source; the file tier applies"}}
	v2 := check("V2", c, false, "", "a system-scope drop-in is effective (the file tier is the active source)")
	if i >= 0 {
		active := managed[i]
		out[0].Note = "active managed source: " + sourceNote(active)
		switch {
		case active.Name == "file":
		case active.Err != nil:
			v2 = check("V2", c, system, GapDiscarded, sourceNote(active)+" cannot be read ("+errText(active.Err)+"); assumed to take precedence over a drop-in")
		case active.Doc["managedSourcesBehavior"] == "merge":
			v2.Note = "a system-scope drop-in is effective (" + sourceNote(active) + ` sets managedSourcesBehavior "merge")`
		default:
			v2 = check("V2", c, system, GapDiscarded, sourceNote(active)+` takes precedence and does not set managedSourcesBehavior "merge"; a drop-in is ignored`)
		}
	}
	out = append(out, v2)
	// V3: allowManagedHooksOnly in any managed source blocks user and project hooks.
	v3 := check("V3", c, false, "", "no managed source sets allowManagedHooksOnly")
	for _, s := range managed {
		if s.Err != nil || s.Doc["allowManagedHooksOnly"] == true {
			v3 = check("V3", c, !system, GapManagedHooksOnly, sourceNote(s)+" sets allowManagedHooksOnly or cannot be read; user-scope hooks do not run; install with --scope system or add the fragment to your managed settings")
			break
		}
	}
	out = append(out, v3)
	// V4: disableAllHooks in user, project or local settings disables non-managed hooks.
	v4 := check("V4", c, false, "", "no settings file sets disableAllHooks")
	if !system {
		files := map[string]string{}
		if env.ClaudeDir != "" {
			files["user"] = env.ClaudeDir + "/settings.json"
		}
		if in.ProjectRoot != "" {
			files["project"], files["local"] = in.ProjectRoot+"/.claude/settings.json", in.ProjectRoot+"/.claude/settings.local.json"
		}
		for _, name := range []string{"user", "project", "local"} {
			if s, ok := env.readJSON(ctx, name, files[name]); ok && (s.Err != nil || s.Doc["disableAllHooks"] == true) {
				v4 = check("V4", c, true, GapHooksDisabled, sourceNote(s)+" sets disableAllHooks or cannot be parsed")
				break
			}
		}
	}
	return append(out, v4)
}
