// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"regexp"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
)

// KindPermissionRule is the node kind of one permission rule entry
// (scan-engine §3.4).
const KindPermissionRule = "permission_rule"

// vscodeAutoApproveKey is the VS Code terminal auto-approve map, a flat
// dotted key of settings.json.
const vscodeAutoApproveKey = "chat.tools.terminal.autoApprove"

// ruleForm is Tool or Tool(specifier) (claude-code notes §2.1, cursor notes §3.3,
// github-copilot notes §2.2). The specifier may hold parentheses itself.
var ruleForm = regexp.MustCompile(`(?s)^([A-Za-z][A-Za-z0-9_]*)(?:\((.+)\))?$`)

// commandTools are the tools whose specifier is a command line: only for
// them are first_token and wildcard_after_first_token derived, and the
// legacy trailing ":*" normalised to " *".
var commandTools = map[string]bool{"Bash": true, "Shell": true, "PowerShell": true} //nolint:gochecknoglobals // immutable data list

// permissionLists returns the permissions lists a client's settings file
// is read for: Claude Code allow, ask and deny; Cursor allow and deny;
// Copilot only in managed scope. Other clients have none.
func permissionLists(f FileInput) []string {
	switch {
	case f.Client == ClientClaudeCode, f.Client == "copilot" && f.Scope == model.ScopeManaged:
		return []string{"allow", "ask", "deny"}
	case f.Client == "cursor":
		return []string{"allow", "deny"}
	}
	return nil
}

// ModelPermissions builds the permission_rule nodes of one settings file
// from doc, the doc field of its settings node (scan-engine §3.4): one
// node per entry of the permissions lists of the client, in document order,
// and for VS Code one node per entry of chat.tools.terminal.autoApprove,
// with the extra field approve (see autoApproveValue). An entry that does
// not parse is kept with tool and its derived fields Unknown; a list that is
// not an array, or a doc that is Unknown, yields one such node for the list.
func ModelPermissions(u UnitInput, f FileInput, doc model.Value) []model.Node {
	var out []model.Node
	add := func(fields []model.Member) {
		n := commonNode(u, f, KindPermissionRule)
		n.Fields = fields
		out = append(out, n)
	}
	if f.Client == "vscode" {
		m, st := doc.Get(vscodeAutoApproveKey)
		switch {
		case st == model.StatusUnknown || st == model.StatusFound && m.Kind() != model.KindMap:
			unknown := model.NewUnknown(reasonUnparsed, m.Loc())
			add(append(ruleFields("auto_approve", unknown), model.Member{Key: "approve", Value: unknown}))
		case st == model.StatusFound:
			for _, e := range m.Members() {
				fields := ruleFields("auto_approve", model.NewString(e.Key, "", e.Value.Loc()))
				add(append(fields, model.Member{Key: "approve", Value: autoApproveValue(e.Value)}))
			}
		}
		return out
	}
	lists := permissionLists(f)
	if lists == nil {
		return nil
	}
	perms, st := doc.Get("permissions")
	if st == model.StatusAbsent {
		return nil
	}
	members := perms.Members()
	if st == model.StatusUnknown || perms.Kind() != model.KindMap {
		for _, l := range lists {
			members = append(members, model.Member{Key: l, Value: model.NewUnknown(reasonUnparsed, perms.Loc())})
		}
	}
	for _, m := range members {
		if !slices.Contains(lists, m.Key) {
			continue
		}
		if m.Value.Kind() != model.KindList {
			add(ruleFields(m.Key, model.NewUnknown(reasonUnparsed, m.Value.Loc())))
			continue
		}
		for _, e := range m.Value.Items() {
			add(ruleFields(m.Key, e))
		}
	}
	return out
}

// autoApproveValue is the approve field of a VS Code auto-approve entry:
// the boolean of a value true|false or {"approve": true|false}, Unknown for
// any other form, so that only an explicit false reads as "does not
// approve" (fail closed). An entry set to false is kept, not dropped, so a
// deny-style entry leaves a trace; a rule on list auto_approve must test
// approve != false. The value forms are not in the cited documents: the
// catalogue marks the key TBC-INT (scan-rules-catalogue, rule of the
// terminal auto-approve map); verify against vendor documentation before a
// rule relies on them.
func autoApproveValue(v model.Value) model.Value {
	if a, st := v.Get("approve"); st == model.StatusFound {
		v = a
	}
	if b, ok := v.Bool(); ok {
		return model.NewBool(b, v.Loc())
	}
	return model.NewUnknown(reasonUnparsed, v.Loc())
}

// ruleFields returns the fields of one rule entry. raw is the entry as the
// settings doc holds it; a string flagged by pkg/secrets keeps its probe
// and, its text being redacted, does not parse.
func ruleFields(list string, raw model.Value) []model.Member {
	l := raw.Loc()
	null, no := model.NewNull(l), model.NewBool(false, l)
	unknown := model.NewUnknown(reasonUnparsed, l)
	fields := func(tool, spec, first, wild, server, mcpTool model.Value) []model.Member {
		if raw.Kind() != model.KindString {
			raw = unknown
		}
		return []model.Member{
			{Key: "list", Value: model.NewString(list, "", l)},
			{Key: "raw", Value: raw},
			{Key: "tool", Value: tool},
			{Key: "specifier", Value: spec},
			{Key: "first_token", Value: first},
			{Key: "wildcard_after_first_token", Value: wild},
			{Key: "server", Value: server},
			{Key: "mcp_tool", Value: mcpTool},
		}
	}
	unparsed := fields(unknown, unknown, unknown, unknown, unknown, unknown)
	s, ok := raw.Str()
	if !ok || raw.Kind() != model.KindString {
		return unparsed
	}
	if _, secret := raw.Secret(); secret {
		return unparsed
	}
	text := func(x string) model.Value { return model.NewString(x, "", l) }
	if list == "auto_approve" {
		first, wild := commandTokens(s)
		return fields(text("Shell"), text(s), first, wild, null, null)
	}
	if rest, isMCP := strings.CutPrefix(s, "mcp__"); isMCP {
		server, tool, hasTool := strings.Cut(rest, "__")
		switch {
		case server == "" || strings.ContainsAny(rest, "()") || hasTool && tool == "":
			return unparsed
		case hasTool:
			return fields(text("mcp"), null, null, no, text(server), text(tool))
		}
		return fields(text("mcp"), null, null, no, text(server), null)
	}
	m := ruleForm.FindStringSubmatch(s)
	if m == nil {
		return unparsed
	}
	tool, spec := m[1], m[2]
	switch {
	case !strings.Contains(s, "("):
		return fields(text(tool), null, null, no, null, null)
	case tool == "Mcp":
		server, mcpTool, ok := strings.Cut(spec, ":")
		if !ok || server == "" || mcpTool == "" {
			return unparsed
		}
		return fields(text(tool), text(spec), null, no, text(server), text(mcpTool))
	case commandTools[tool]:
		if base, legacy := strings.CutSuffix(spec, ":*"); legacy {
			spec = base + " *"
		}
		first, wild := commandTokens(spec)
		return fields(text(tool), text(spec), first, wild, null, null)
	}
	return fields(text(tool), text(spec), null, no, null, null)
}

// commandTokens returns first_token and wildcard_after_first_token of a
// command specifier: the first whitespace-separated token, and whether a
// later token holds "*". An empty command has an Unknown first token.
func commandTokens(spec string) (first, wild model.Value) {
	tokens := strings.Fields(spec)
	if len(tokens) == 0 {
		return model.NewUnknown(reasonUnparsed, model.Loc{}), model.NewUnknown(reasonUnparsed, model.Loc{})
	}
	w := false
	for _, t := range tokens[1:] {
		w = w || strings.Contains(t, "*")
	}
	return model.NewString(tokens[0], "", model.Loc{}), model.NewBool(w, model.Loc{})
}
