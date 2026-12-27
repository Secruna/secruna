// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
	scanrules "github.com/secruna/secruna/internal/scan/rules"
)

// KindHook is the node kind of one hook handler (scan-engine §3.4).
const KindHook = "hook"

// The source_kind values of a hook node, besides sourcePlugin (plugin.go).
const (
	sourceSettings     = "settings"
	sourceHooksFile    = "hooks_file"
	sourceFrontMatter  = "frontmatter"
	sourceInlineTOML   = "inline_toml"
	sourceRequirements = "requirements"
)

const (
	clientCopilot = "copilot"
	clientCursor  = "cursor"
	clientCodex   = "codex"
)

// handlerTypes are the handler_type values of §3.4; another type is Unknown.
var handlerTypes = []string{"command", "http", "mcp_tool", "prompt", "agent"} //nolint:gochecknoglobals // immutable data list

// commandKeys are the keys that hold a handler's program, in the order the
// Copilot runtime prefers them on POSIX (exec form, bash, the cross-platform
// command, powershell); the other clients use command only.
var commandKeys = []string{"exec", "bash", "command", "powershell"} //nolint:gochecknoglobals // immutable data list

// claudeSettingsReadByCopilot are the Claude Code repository files whose
// hooks the Copilot runtime also runs (§2.3 D-2, github-copilot notes §1.1).
var claudeSettingsReadByCopilot = []string{".claude/settings.json", ".claude/settings.local.json"} //nolint:gochecknoglobals // immutable data list

// ModelHooks builds one hook node per handler of every hook-bearing file of
// the unit (scan-engine §3.4). An event's entries are matcher groups with
// a hooks list (Claude Code, Codex) or handlers (Cursor, Copilot). A file
// that does not parse, or whose hooks have another shape, yields no node, a
// diagnostic and an Unparsed record naming hook.
func ModelHooks(ctx context.Context, u UnitInput) Produced {
	var out Produced
	copilotRepo := slices.ContainsFunc(u.Files, func(f FileInput) bool {
		return strings.HasPrefix(f.Path, ".github/copilot/")
	})
	for _, f := range u.Files {
		source, ok := hookSource(f)
		if !ok {
			continue
		}
		doc, hosts, diags, ok := hookDoc(ctx, u, f)
		var nodes []model.Node
		if ok {
			var bad *Diagnostic
			if nodes, bad = hookNodes(u, f, source, doc, hosts, copilotRepo); bad != nil {
				diags, ok = append(diags, *bad), false
			}
		}
		out.Diagnostics = append(out.Diagnostics, diags...)
		if !ok {
			out.Unparsed = append(out.Unparsed, Unparsed{Unit: u.ID, Path: f.Path, Kinds: []string{KindHook}})
			continue
		}
		out.Nodes = append(out.Nodes, nodes...)
	}
	return out
}

// hookSource returns the source_kind of a file that can define hooks.
// Privacy-restricted files keep no hooks key and are skipped.
func hookSource(f FileInput) (string, bool) {
	if len(f.Keys) > 0 {
		return "", false
	}
	dir, base := path.Base(path.Dir(f.Path)), path.Base(f.Path)
	switch f.Format {
	case "json", "jsonc":
		if isPluginHooksFile(f) {
			return sourcePlugin, true
		}
		if f.Client != ClientClaudeCode && (base == "hooks.json" || dir == "hooks" || dir == "policy.d") {
			return sourceHooksFile, true
		}
		if f.Settings && (f.Client == ClientClaudeCode || f.Client == clientCopilot) {
			return sourceSettings, true
		}
	case "toml":
		if base == "requirements.toml" {
			return sourceRequirements, f.Client == clientCodex
		}
		return sourceInlineTOML, f.Client == clientCodex
	case "markdown":
		if f.Client == ClientClaudeCode && (dir == "agents" && !isNestedClaudeMD(f) || base == "SKILL.md") ||
			f.Client == clientCopilot && strings.HasSuffix(base, ".agent.md") {
			return sourceFrontMatter, true
		}
	}
	return "", false
}

// isNestedClaudeMD reports whether f is a CLAUDE.md of a repository directory
// outside .claude/. Its discovery row lists no hook, even when the directory
// is named agents: it is an instruction file, not a subagent.
func isNestedClaudeMD(f FileInput) bool {
	return f.Scope == model.ScopeProject && path.Base(f.Path) == "CLAUDE.md" && !strings.HasPrefix(f.Path, ".claude/")
}

// hookDoc parses f into a model value and indexes the host of every url
// string; ok is false when it did not parse. A Markdown file without front
// matter is an empty document.
func hookDoc(ctx context.Context, u UnitInput, f FileInput) (doc model.Value, hosts urlHosts, diags []Diagnostic, ok bool) {
	in := Input{Unit: u.ID, Path: f.Path, Data: f.Data}
	hosts = urlHosts{}
	switch f.Format {
	case "toml":
		t, diags := TOML(ctx, in)
		if t == nil {
			return doc, hosts, diags, false
		}
		hosts.toml(t.Root, "")
		return tomlValue(t.Root, ""), hosts, diags, true
	case "markdown":
		d, diags := FrontMatter(ctx, in)
		if d == nil {
			return doc, hosts, diags, false
		}
		if d.Front == nil || d.Front.Root == nil {
			bad := slices.ContainsFunc(diags, func(x Diagnostic) bool {
				return x.Code == CodeFrontmatterUnterminated || x.Code.Class() == ClassError
			})
			return model.NewMap(nil, model.Loc{}), hosts, diags, !bad
		}
		hosts.yaml(d.Front.Root, "")
		return yamlValue(d.Front.Root, ""), hosts, diags, true
	}
	tree, diags := JSONC(ctx, in)
	if tree == nil {
		return doc, hosts, diags, false
	}
	if tree.Root.Kind != KindObject {
		l := Location{Unit: u.ID, Path: f.Path, Line: tree.Root.Start.Line, Column: tree.Root.Start.Column}
		return doc, hosts, append(diags, NewDiagnostic(CodeParseError, l, "root is not an object")), false
	}
	hosts.json(tree.Root, "")
	return object(tree.Root), hosts, diags, true
}

// urlHosts maps the source position (line, column) of a url string to its
// lower-case host. It is built from the raw tree, before a url that holds a
// secret is redacted in the model, so that the host, which is not secret, is
// still recorded. Only lookups are made; no output depends on its order.
type urlHosts map[[2]int]string

func (ix urlHosts) add(line, col int, raw string) {
	if u, err := url.Parse(raw); err == nil && u.Scheme != "" && u.Hostname() != "" {
		ix[[2]int{line, col}] = strings.ToLower(u.Hostname())
	}
}

func (ix urlHosts) json(n *Node, key string) {
	switch {
	case n == nil:
	case n.Kind == KindString && key == "url" && !n.Truncated:
		ix.add(n.Start.Line, n.Start.Column, n.String)
	case n.Kind == KindObject:
		for _, m := range n.Members {
			ix.json(m.Value, m.Name)
		}
	case n.Kind == KindArray:
		for _, e := range n.Elements {
			ix.json(e, "")
		}
	}
}

func (ix urlHosts) toml(v *TOMLValue, key string) {
	switch {
	case v == nil:
	case v.Kind == TOMLString && key == "url":
		ix.add(v.Span.Start.Line, v.Span.Start.Column, v.Text)
	case v.Kind == TOMLTable:
		for _, m := range v.Members {
			ix.toml(m.Value, m.Name)
		}
	case v.Kind == TOMLArray:
		for _, e := range v.Elems {
			ix.toml(e, "")
		}
	}
}

func (ix urlHosts) yaml(v *YAMLValue, key string) {
	switch {
	case v == nil:
	case v.Kind == YAMLString && key == "url":
		ix.add(v.Pos.Line, v.Pos.Column, v.Text)
	case v.Kind == YAMLMap:
		for _, m := range v.Members {
			ix.yaml(m.Value, m.Name)
		}
	case v.Kind == YAMLSeq:
		for _, e := range v.Elems {
			ix.yaml(e, "")
		}
	}
}

// hookNodes walks doc's hooks map. In Codex requirements the managed
// directory strings under [hooks] are settings, not events (codex notes §1.4,
// §3.6). allow_managed_hooks_only is a top-level key there (§1.4); as a
// boolean under [hooks], which §3.6 leaves open, it is also a setting. Any
// other member that is not a list makes the file malformed, except the
// trust-state table in inline Codex configuration.
func hookNodes(u UnitInput, f FileInput, source string, doc model.Value, hosts urlHosts, copilotRepo bool) ([]model.Node, *Diagnostic) {
	shape := func(v model.Value, msg string) *Diagnostic {
		d := NewDiagnostic(CodeParseError, Location{Unit: u.ID, Path: f.Path, Line: v.Loc().Line, Column: v.Loc().Col}, msg)
		return &d
	}
	hooks, st := doc.Get("hooks")
	if st == model.StatusAbsent {
		return nil, nil
	}
	if hooks.Kind() != model.KindMap {
		return nil, shape(hooks, "hooks is not an object")
	}
	also := slices.Clone(f.AlsoReadBy)
	if copilotRepo && f.Client == ClientClaudeCode && slices.Contains(claudeSettingsReadByCopilot, f.Path) &&
		!slices.Contains(also, clientCopilot) {
		also = append(also, clientCopilot)
	}
	slices.Sort(also)
	var nodes []model.Node
	for _, ev := range hooks.Members() {
		if source == sourceRequirements && (ev.Value.Kind() == model.KindString &&
			(ev.Key == "managed_dir" || ev.Key == "windows_managed_dir") ||
			ev.Value.Kind() == model.KindBool && ev.Key == "allow_managed_hooks_only") {
			continue
		}
		// Codex writes per-hook trust records as [hooks.state."<key>"] tables
		// into config.toml beside the hooks; state is not an event, and its
		// inner format is unverified, so it is not read.
		if source == sourceInlineTOML && ev.Key == "state" {
			if ev.Value.Kind() != model.KindMap {
				return nil, shape(ev.Value, "hook state is not a table")
			}
			continue
		}
		if ev.Value.Kind() != model.KindList {
			return nil, shape(ev.Value, "hook event is not a list")
		}
		for _, entry := range ev.Value.Items() {
			if entry.Kind() != model.KindMap {
				return nil, shape(entry, "hook entry is not an object")
			}
			handlers := []model.Value{entry}
			if inner, st := entry.Get("hooks"); st != model.StatusAbsent {
				if inner.Kind() != model.KindList {
					return nil, shape(inner, "hooks of a matcher group is not a list")
				}
				handlers = inner.Items()
			}
			for _, h := range handlers {
				if h.Kind() != model.KindMap {
					return nil, shape(h, "hook handler is not an object")
				}
				n := commonNode(u, f, KindHook)
				n.AlsoReadBy = also
				n.Fields = hookFields(u, f, source, ev.Key, entry, h, hosts)
				nodes = append(nodes, n)
			}
		}
	}
	return nodes, nil
}

// hookFields maps the handler h of the event's entry to the hook fields, in a
// fixed order.
func hookFields(u UnitInput, f FileInput, source, event string, entry, h model.Value, hosts urlHosts) []model.Member {
	none := model.Loc{}
	matcher, closed := optString(entry, "matcher"), failClosed(f.Client, h)
	if isCursorTeamHooks(f) {
		matcher, closed = model.NewNull(none), model.NewBool(false, none)
	}
	htype := model.NewString("command", "type", none)
	if t, st := h.Get("type"); st != model.StatusAbsent {
		htype = model.NewUnknown(reasonUnparsed, t.Loc())
		if s, ok := t.Str(); ok && slices.Contains(handlerTypes, s) {
			htype = t
		}
	}
	cmd, execForm := model.NewNull(none), false
	for _, k := range commandKeys {
		if _, st := h.Get(k); st != model.StatusAbsent {
			cmd, execForm = optString(h, k), k == "exec"
			break
		}
	}
	args := model.NewList(nil, none)
	if a, st := h.Get("args"); st != model.StatusAbsent {
		args, execForm = a, true
		if a.Kind() != model.KindList {
			args = model.NewUnknown(reasonUnparsed, a.Loc())
		}
	}
	rawURL := optString(h, "url")
	line := hookCommandLine(htype, cmd, args, execForm)
	tracked, script := hookScript(u, line)
	return []model.Member{
		{Key: "event", Value: str(event)},
		{Key: "matcher", Value: matcher},
		{Key: "handler_type", Value: htype},
		{Key: "command", Value: cmd},
		{Key: "args", Value: args},
		{Key: "command_line", Value: line},
		{Key: "url", Value: rawURL},
		{Key: "url_host", Value: hostOf(rawURL, hosts)},
		{Key: "timeout_s", Value: timeoutSeconds(f.Client, h)},
		{Key: "on_failure", Value: onFailure(f.Client, h)},
		{Key: "fail_closed", Value: closed},
		{Key: "async", Value: runsAsync(f.Client, h)},
		{Key: "pre_execution", Value: model.NewBool(slices.Contains(scanrules.BuiltinListValues("pre_execution_events"), event), none)},
		{Key: "runs_tracked_script", Value: tracked},
		{Key: "script_path", Value: script},
		{Key: "dangerous_patterns", Value: hookPatterns(line)},
		{Key: "source_kind", Value: str(source)},
	}
}

// isCursorTeamHooks reports whether f holds Cursor dashboard (team) hooks,
// which take neither failClosed nor matcher (cursor notes §2): a value in the
// file has no effect, so the hook fails open and runs on every call.
func isCursorTeamHooks(f FileInput) bool {
	return f.Client == clientCursor && strings.Contains(f.Path, ".cursor/managed/team_")
}

// hookScript is runs_tracked_script and script_path of a hook's command_line,
// as on its command node: false and null without a command.
func hookScript(u UnitInput, line model.Value) (tracked, script model.Value) {
	null := model.NewNull(line.Loc())
	if line.Kind() == model.KindNull {
		return model.NewBool(false, line.Loc()), null
	}
	s := valueSource(cmdHook, "", line)
	if !s.known {
		return model.NewUnknown(reasonUnparsed, line.Loc()), null
	}
	tracked, p := runsTrackedScript(u, s)
	return tracked, optText(p, line.Loc())
}

// hookPatterns is dangerous_patterns of a hook's command_line, null without a
// command.
func hookPatterns(line model.Value) model.Value {
	if line.Kind() == model.KindNull {
		return line
	}
	return (&scanrules.Patterns{}).Value(line)
}

// timeoutSeconds is the handler's timeout: Copilot's timeoutSec or its alias
// timeout, timeout for the other clients. It is null when unset, as the
// default depends on the client and event, and Unknown when it is not a whole
// number of seconds (the model has no fractions).
func timeoutSeconds(client string, h model.Value) model.Value {
	v, st := h.Get("timeout")
	if client == clientCopilot {
		if sec, found := h.Get("timeoutSec"); found != model.StatusAbsent {
			v, st = sec, found
		}
	}
	if st == model.StatusAbsent {
		return model.NewNull(model.Loc{})
	}
	if i, ok := v.Int(); !ok || i < 0 {
		return model.NewUnknown(reasonUnparsed, v.Loc())
	}
	return v
}

// runsAsync reports whether the handler runs in the background, where it
// cannot gate: async, or Claude Code's asyncRewake. It is null for the clients
// that define neither, and Unknown when a key is not a boolean and none is true.
func runsAsync(client string, h model.Value) model.Value {
	var keys []string
	switch client {
	case ClientClaudeCode:
		keys = []string{"async", "asyncRewake"}
	case clientCodex:
		keys = []string{"async"}
	default:
		return model.NewNull(model.Loc{})
	}
	out := model.NewBool(false, model.Loc{})
	for _, k := range keys {
		v, st := h.Get(k)
		if st == model.StatusAbsent {
			continue
		}
		b, ok := v.Bool()
		if b {
			return v
		}
		if !ok {
			out = model.NewUnknown(reasonUnparsed, v.Loc())
		}
	}
	return out
}

// optString is a string member: null when absent, Unknown when not a string.
func optString(m model.Value, key string) model.Value {
	v, st := m.Get(key)
	if st == model.StatusAbsent {
		return model.NewNull(model.Loc{})
	}
	if _, ok := v.Str(); !ok {
		return model.NewUnknown(reasonUnparsed, v.Loc())
	}
	return v
}

// hookCommandLine is commandLine for a hook handler, which is in exec form
// when args is present, even empty, or under Copilot's exec key
// (claude-code notes §3.2, github-copilot notes hooks): the program alone is then
// shell-quoted too, so that a later tokenizer does not split it.
func hookCommandLine(htype, cmd, args model.Value, execForm bool) model.Value {
	cl := commandLine(htype, cmd, args)
	if c, ok := cmd.Str(); ok && execForm && len(args.Items()) == 0 && cl.Kind() == model.KindString {
		return model.NewString(shellQuote(c), "command_line", cmd.Loc())
	}
	return cl
}

// commandLine joins a command handler's program and arguments, each
// shell-quoted (exec form); without arguments the command is already a shell
// line and is kept as written. Other handler types have none (null); a
// command handler whose program or arguments are not strings is Unknown.
func commandLine(htype, cmd, args model.Value) model.Value {
	t, ok := htype.Str()
	if !ok {
		return model.NewUnknown(reasonUnparsed, htype.Loc())
	}
	if t != "command" {
		return model.NewNull(model.Loc{})
	}
	c, ok := cmd.Str()
	if !ok || args.Kind() != model.KindList {
		return model.NewUnknown(reasonUnparsed, cmd.Loc())
	}
	items := args.Items()
	if len(items) == 0 {
		return model.NewString(c, "command_line", cmd.Loc())
	}
	parts := []string{shellQuote(c)}
	for _, a := range items {
		s, ok := a.Str()
		if !ok {
			return model.NewUnknown(reasonUnparsed, a.Loc())
		}
		parts = append(parts, shellQuote(s))
	}
	return model.NewString(strings.Join(parts, " "), "command_line", cmd.Loc())
}

const shellSafeChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_@%+=:,./-"

// shellQuote quotes s for a POSIX shell when it has a character outside
// shellSafeChars (the set of Python's shlex.quote).
func shellQuote(s string) string {
	if s != "" && strings.Trim(s, shellSafeChars) == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// hostOf is the host of a url value, looked up in hosts by its position: null
// without a url, Unknown when it is not a string holding an absolute URL with
// a host.
func hostOf(v model.Value, hosts urlHosts) model.Value {
	if v.Kind() == model.KindNull {
		return v
	}
	h, ok := hosts[[2]int{v.Loc().Line, v.Loc().Col}]
	if v.Kind() != model.KindString || !ok {
		return model.NewUnknown(reasonUnparsed, v.Loc())
	}
	return model.NewString(h, "url_host", v.Loc())
}

// onFailure is Claude Code's onFailure (continue or block); the other
// clients do not define it (null).
func onFailure(client string, h model.Value) model.Value {
	if client != ClientClaudeCode {
		return model.NewNull(model.Loc{})
	}
	v := optString(h, "onFailure")
	if s, ok := v.Str(); ok && s != "continue" && s != "block" {
		return model.NewUnknown(reasonUnparsed, v.Loc())
	}
	return v
}

// failClosed is Cursor's failClosed (default false), the string unsupported
// for Codex, and null for the clients that do not define it.
func failClosed(client string, h model.Value) model.Value {
	switch client {
	case clientCursor:
		v, st := h.Get("failClosed")
		if st == model.StatusAbsent {
			return model.NewBool(false, model.Loc{})
		}
		if _, ok := v.Bool(); !ok {
			return model.NewUnknown(reasonUnparsed, v.Loc())
		}
		return v
	case clientCodex:
		return str("unsupported")
	}
	return model.NewNull(model.Loc{})
}

// yamlValue converts a front-matter value. keyName is the key that holds v,
// for secrets.Detect.
func yamlValue(v *YAMLValue, keyName string) model.Value {
	l := model.Loc{Line: v.Pos.Line, Col: v.Pos.Column}
	switch v.Kind {
	case YAMLMap:
		members := make([]model.Member, len(v.Members))
		for i, m := range v.Members {
			members[i] = model.Member{Key: m.Name, Value: yamlValue(m.Value, m.Name)}
		}
		return model.NewMap(members, l)
	case YAMLSeq:
		items := make([]model.Value, len(v.Elems))
		for i, e := range v.Elems {
			items[i] = yamlValue(e, keyName)
		}
		return model.NewList(items, l)
	case YAMLBool:
		return model.NewBool(strings.EqualFold(v.Text, "true"), l)
	case YAMLNull:
		return model.NewNull(l)
	case YAMLInt:
		if i, err := strconv.ParseInt(v.Text, 0, 64); err == nil {
			return model.NewInt(i, l)
		}
	case YAMLString, YAMLFloat, YAMLOther:
	}
	return model.NewString(v.Text, keyName, l)
}
