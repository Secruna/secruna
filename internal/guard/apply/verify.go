// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/secruna/secruna/internal/guard/compile"
)

// Gap codes of policy-language B.8 that the static checks V1-V11 of B.10 report.
const (
	GapDiscarded        = "discarded_by_managed_precedence"
	GapManagedHooksOnly = "blocked_by_managed_hooks_only"
	GapHooksDisabled    = "hooks_disabled"
	GapTrustPending     = "trust_pending"
	GapModified         = "modified"
)

// Check is the result of one static check of B.10 for one client. Gap is a B.8 gap code, or "" when the check
// passed or is informational; Note names the source by its logical path, never its content.
type Check struct {
	ID     string `json:"id"`
	Client string `json:"client"`
	Gap    string `json:"gap,omitempty"`
	Note   string `json:"note"`
}

// Source is one managed source, requirements layer or settings file as read from disk. Err is set when the file
// is present but cannot be read, converted or parsed; every check then assumes the worst (fail closed).
type Source struct {
	Name, Path string
	Doc        map[string]any
	Err        error
}

// ManagedEnv says where this machine's managed sources are. Every absolute path is read below Root ("" on a real
// machine; a fixture tree in tests). Plist converts a property list to JSON (plutil -convert json -o -); Registry
// returns the output of the registry query for the Claude Code policy value, or an error wrapping fs.ErrNotExist.
type ManagedEnv struct {
	OS, Root, User                  string
	ClaudeDir, CursorDir, CodexHome string
	Plist                           func(ctx context.Context, path string) ([]byte, error)
	Registry                        func(ctx context.Context) ([]byte, error)
}

// ManagedInput selects the checks: the clients, the install scope and project root, whether a Claude Code install
// exists beside Cursor (V5), the tables Guard writes into the system requirements.toml (V7) and whether a Codex
// guard.decision has been observed since apply (V10).
type ManagedInput struct {
	Clients            []string
	Scope, ProjectRoot string
	ClaudeInstalled    bool
	CodexTables        []compile.TOMLTable
	CodexObserved      bool
}

// StaticChecks runs V1-V10 of policy-language B.10 for the selected clients, sorted by check number and client.
// Apply runs it before and after writing; status and doctor call it too. It reads files only and runs no client.
func StaticChecks(ctx context.Context, env ManagedEnv, in ManagedInput) []Check {
	var out []Check
	if slices.Contains(in.Clients, "claude-code") {
		out = append(out, claudeChecks(ctx, env, in)...)
	}
	if slices.Contains(in.Clients, "cursor") {
		out = append(out, cursorChecks(ctx, env, in)...)
	}
	if slices.Contains(in.Clients, "codex") {
		out = append(out, codexChecks(ctx, env, in)...)
	}
	sortChecks(out)
	return out
}

// Gaps returns the sorted distinct gap codes of the checks.
func Gaps(checks []Check) []string {
	var out []string
	for _, c := range checks {
		if c.Gap != "" {
			out = append(out, c.Gap)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// RegistrationChecks is V11: every Guard element of every plan file is present, with the expected values, in the
// file the client reads. A file that is absent, unreadable or unparsable, or that a re-merge would change, is
// "modified" (tamper, guard-runtime §10.4), and so is a plan that names no file to check.
func RegistrationChecks(ctx context.Context, plans []InstallPlan) []Check {
	var out []Check
	for _, p := range plans {
		gap, note := "", "every registration is present"
		if len(p.Files) == 0 {
			gap, note = GapModified, "the plan names no file to check"
		}
		for _, f := range p.Files {
			data, err := readLimited(f.Path)
			if err == nil {
				err = registered(ctx, f, data)
			}
			if err != nil {
				gap, note = GapModified, f.Path+": "+errText(err)
				break
			}
		}
		out = append(out, Check{ID: "V11", Client: p.Client, Gap: gap, Note: note})
	}
	sortChecks(out)
	return out
}

// registered returns nil when data, the file of plan f as read, holds everything the plan writes there: a re-merge
// of a JSON or TOML file changes nothing, a rules file is byte-identical. An unknown strategy is an error.
func registered(ctx context.Context, f FilePlan, data []byte) error {
	var want []byte
	switch {
	case f.Strategy == "owned_file" && f.Format == "starlark":
		if len(f.Data) == 0 {
			return errors.New("the plan names no rules to check")
		}
		want = f.Data
	case f.Strategy == "merge_toml":
		if len(f.TOML) == 0 {
			return errors.New("the plan names no table to check")
		}
		m, err := MergeTOML(ctx, f.Path, data, f.TOML)
		if err != nil {
			return err
		}
		if len(m.Conflicts) > 0 {
			return errors.New("a Guard setting is missing or changed")
		}
		want = m.Data
	case f.Strategy == "merge_json" || f.Strategy == "owned_file":
		m, err := MergeJSON(ctx, f.Path, data, f.Elements, nil)
		if err != nil {
			return err
		}
		want = m.Data
	default:
		return errors.New("unsupported file strategy")
	}
	if !bytes.Equal(want, data) {
		return errors.New("a Guard registration is missing or changed")
	}
	return nil
}

// cursorChecks are V5 and V6: informational only, every Cursor hook runs and deny wins (cursor notes §1.2).
func cursorChecks(ctx context.Context, env ManagedEnv, in ManagedInput) []Check {
	v5 := "third-party import of Claude Code hooks is assumed on"
	if in.ClaudeInstalled {
		v5 += "; a Claude Code install exists, the hook de-duplicates"
	}
	out := []Check{{ID: "V5", Client: "cursor", Note: v5}}
	var found []string
	enterprise := map[string]string{"darwin": "/Library/Application Support/Cursor/hooks.json", "linux": "/etc/cursor/hooks.json", "windows": `C:\ProgramData\Cursor\hooks.json`}[env.OS]
	if s, ok := env.readJSON(ctx, "enterprise", enterprise); ok {
		found = append(found, "enterprise hooks "+s.Path+parsedNote(s))
	}
	if env.CursorDir != "" {
		teams, _ := filepath.Glob(env.path(env.CursorDir + "/managed/team_*/hooks"))
		slices.Sort(teams)
		for _, d := range teams {
			found = append(found, "team hooks "+env.logical(d))
		}
	}
	v6 := "no enterprise or team hooks"
	if len(found) > 0 {
		v6 = strings.Join(found, "; ") + " (they run beside Guard's; deny wins)"
	}
	return append(out, Check{ID: "V6", Client: "cursor", Note: v6})
}

func parsedNote(s Source) string {
	if s.Err != nil {
		return " (cannot be parsed)"
	}
	return ""
}

// path is a logical absolute path below Root.
func (e ManagedEnv) path(logical string) string {
	if e.Root == "" {
		return filepath.FromSlash(logical)
	}
	return filepath.Join(e.Root, filepath.FromSlash(logical))
}

// logical strips Root from a path for notes and messages.
func (e ManagedEnv) logical(p string) string {
	if e.Root == "" {
		return p
	}
	return filepath.ToSlash(strings.TrimPrefix(p, e.Root))
}

// readJSON reads a JSON or JSON-with-comments object; ok is false when the file is absent.
func (e ManagedEnv) readJSON(ctx context.Context, name, logical string) (Source, bool) {
	if logical == "" {
		return Source{}, false
	}
	data, err := readLimited(e.path(logical))
	if errors.Is(err, fs.ErrNotExist) {
		return Source{}, false
	}
	s := Source{Name: name, Path: logical, Err: err}
	if err == nil {
		s.Doc, s.Err = jsonObject(ctx, data)
	}
	return s, true
}

// readPlist converts a property list with env.Plist and parses the JSON; ok is false when the file is absent.
func (e ManagedEnv) readPlist(ctx context.Context, name, logical string) (Source, bool) {
	if _, err := os.Lstat(e.path(logical)); errors.Is(err, fs.ErrNotExist) {
		return Source{}, false
	}
	s := Source{Name: name, Path: logical, Err: errors.New("no property list converter")}
	if e.Plist != nil {
		var data []byte
		if data, s.Err = e.Plist(ctx, e.path(logical)); s.Err == nil {
			s.Doc, s.Err = jsonObject(ctx, data)
		}
	}
	return s, true
}

// jsonObject parses JSON or JSON with comments into a map, within the merge parser's limits.
func jsonObject(ctx context.Context, data []byte) (map[string]any, error) {
	if len(data) > maxFileSize {
		return nil, errors.New("too large")
	}
	root, err := parseDocument(ctx, bytes.TrimPrefix(data, []byte(bom)))
	var b bytes.Buffer
	if err == nil {
		err = writeNode(&b, root)
	}
	var doc map[string]any
	if err == nil {
		err = json.Unmarshal(b.Bytes(), &doc)
	}
	if err == nil && doc == nil {
		err = errors.New("not an object")
	}
	return doc, err
}

// readLimited reads at most maxFileSize bytes of a regular file.
func readLimited(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: a designed client or managed configuration path.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err == nil && len(data) > maxFileSize {
		err = errors.New("too large")
	}
	return data, err
}

// errText is an error's text without file content; parser errors carry positions only.
func errText(err error) string {
	if errors.Is(err, fs.ErrNotExist) {
		return "absent"
	}
	if errors.Is(err, fs.ErrPermission) {
		return "permission denied"
	}
	return err.Error()
}

func sortChecks(cs []Check) {
	num := func(id string) int {
		n, _ := strconv.Atoi(strings.TrimPrefix(id, "V"))
		return n
	}
	slices.SortStableFunc(cs, func(a, b Check) int {
		return cmp.Or(cmp.Compare(num(a.ID), num(b.ID)), cmp.Compare(a.Client, b.Client))
	})
}

// check is a Check whose gap is reported only when bad holds.
func check(id, client string, bad bool, gap, note string) Check {
	if !bad {
		gap = ""
	}
	return Check{ID: id, Client: client, Gap: gap, Note: note}
}

// sourceNote names a source for a note.
func sourceNote(s Source) string {
	return fmt.Sprintf("%s (%s)", s.Name, s.Path)
}
