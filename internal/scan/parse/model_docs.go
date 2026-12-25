// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/pkg/secrets"
)

// The node kinds of this file (scan-engine §3.4).
const (
	KindAgentDoc        = "agent_doc"
	KindInstructionFile = "instruction_file"
)

// inlineShell is Claude Code's inline shell execution, !`command`
// (scan-rules-catalogue SCN-108).
var inlineShell = regexp.MustCompile("!`[^`]+`")

// agentDocKind returns the doc_kind of an agent, skill, command, Cursor rule
// or Copilot agent file, or "".
func agentDocKind(f FileInput) string {
	base, dir := path.Base(f.Path), path.Base(path.Dir(f.Path))
	md := strings.HasSuffix(base, ".md")
	switch {
	case f.Client == ClientClaudeCode && md && dir == "agents":
		return "agent"
	case f.Client == ClientClaudeCode && base == "SKILL.md":
		return "skill"
	case f.Client == ClientClaudeCode && md && (strings.HasPrefix(f.Path, "commands/") || strings.Contains(f.Path, "/commands/")):
		return "command"
	case f.Client == "cursor" && strings.HasSuffix(base, ".mdc"):
		return "cursor_rule"
	case f.Client == clientCopilot && strings.HasSuffix(base, ".agent.md"):
		return "copilot_agent"
	}
	return ""
}

// instructionKind returns the doc_kind of a file in SCN-703's list: the agent
// documents by their agent_doc kind, the instruction files by their name.
func instructionKind(f FileInput) string {
	if k := agentDocKind(f); k != "" {
		return k
	}
	switch base := path.Base(f.Path); {
	case base == "CLAUDE.md" || base == "CLAUDE.local.md":
		return "claude_md"
	case base == "AGENTS.md" || base == "AGENTS.override.md":
		return "agents_md"
	case base == "GEMINI.md":
		return "gemini_md"
	case base == ".cursorrules":
		return "cursorrules"
	case base == "copilot-instructions.md", f.Client == clientCopilot && strings.HasSuffix(base, ".instructions.md"):
		return "copilot_instructions"
	}
	return ""
}

// ModelDocs builds, per file of the unit in walk order, the agent_doc node of
// an agent document and the instruction_file node of every file in SCN-703's
// list (scan-engine §3.4). A file over the size limit yields no node, a
// diagnostic and an Unparsed record; front matter that does not parse is
// Unknown and the file still yields its instruction_file node.
func ModelDocs(ctx context.Context, u UnitInput) Produced {
	var out Produced
	for _, f := range u.Files {
		if isPluginManifest(f) && f.Parsed {
			m := pluginManifest(ctx, u, f)
			out.Nodes, out.Diagnostics = append(out.Nodes, m.Nodes...), append(out.Diagnostics, m.Diagnostics...)
			out.Unparsed = append(out.Unparsed, m.Unparsed...)
			continue
		}
		agentKind, instrKind := agentDocKind(f), instructionKind(f)
		if instrKind == "" {
			continue
		}
		in := Input{Unit: u.ID, Path: f.Path, Data: f.Data}
		if agentKind != "" {
			doc, diags := FrontMatter(ctx, in)
			out.Diagnostics = append(out.Diagnostics, diags...)
			if doc == nil {
				out.Unparsed = append(out.Unparsed, Unparsed{Unit: u.ID, Path: f.Path, Kinds: []string{KindAgentDoc, KindInstructionFile}})
				continue
			}
			out.Nodes = append(out.Nodes, agentDocNode(u, f, agentKind, doc, diags))
		} else if _, d, ok := lineInput(ctx, in); !ok {
			out.Diagnostics = append(out.Diagnostics, d)
			out.Unparsed = append(out.Unparsed, Unparsed{Unit: u.ID, Path: f.Path, Kinds: []string{KindInstructionFile}})
			continue
		}
		out.Nodes = append(out.Nodes, instructionNode(u, f, instrKind))
	}
	return out
}

func agentDocNode(u UnitInput, f FileInput, kind string, doc *FrontMatterDoc, diags []Diagnostic) model.Node {
	front := model.NewMap(nil, model.Loc{})
	bad := slices.ContainsFunc(diags, func(x Diagnostic) bool {
		return x.Code == CodeFrontmatterUnterminated || x.Code.Class() == ClassError
	})
	switch {
	case bad:
		front = model.NewUnknown(reasonUnparsed, model.Loc{Line: 1})
	case doc.Front != nil && doc.Front.Root != nil:
		if front = redactKeys(yamlValue(doc.Front.Root, "")); front.Kind() != model.KindMap {
			front = model.NewUnknown(reasonUnparsed, front.Loc())
		}
	}
	text := strings.TrimPrefix(string(f.Data), "\xEF\xBB\xBF")
	_, off, _, opened, closed := splitFrontMatter(text)
	bodyLines := model.NewInt(int64(countLines(text[off:])), model.Loc{})
	if opened && !closed {
		// Where the body starts is not known.
		bodyLines = model.NewUnknown(reasonUnparsed, model.Loc{Line: 1})
	}
	n := commonNode(u, f, KindAgentDoc)
	n.Fields = []model.Member{
		{Key: "doc_kind", Value: str(kind)},
		{Key: "front_matter", Value: front},
		{Key: "inline_shell_count", Value: model.NewInt(int64(inlineShellCount(doc.Body)), model.Loc{})},
		{Key: "body_lines", Value: bodyLines},
	}
	return n
}

// redactKeys applies producer rule 4 (scan-engine §3.4) to the map keys
// of v at every depth: a key that secrets.Detect flags becomes
// <secret:pattern>, or <secret:pattern>#n with the smallest n ≥ 2 that no
// other key of the map uses, so that no member merges into another and is
// lost. String values are already probes (model.NewString).
func redactKeys(v model.Value) model.Value { return redactKeysOf(v, "") }

// redactKeysOf is redactKeys for the value of keyName. A key without a value,
// as in password: {word}, is checked as the value of keyName; a key with a
// value is a field name and has no such hint.
func redactKeysOf(v model.Value, keyName string) model.Value {
	switch v.Kind() {
	case model.KindMap:
		members := v.Members()
		flagged := make([]string, len(members))
		used := make(map[string]bool, len(members))
		for i, m := range members {
			hint := ""
			if m.Value.Kind() == model.KindNull {
				hint = keyName
			}
			if ms := secrets.Detect(m.Key, hint); len(ms) > 0 {
				flagged[i] = "<secret:" + ms[0].Pattern + ">"
			} else {
				used[m.Key] = true
			}
		}
		for i, m := range members {
			if k := flagged[i]; k != "" {
				for n := 2; used[k]; n++ {
					k = flagged[i] + "#" + strconv.Itoa(n)
				}
				used[k] = true
				members[i].Key = k
			}
			members[i].Value = redactKeysOf(m.Value, m.Key)
		}
		return model.NewMap(members, v.Loc())
	case model.KindList:
		items := v.Items()
		for i, it := range items {
			items[i] = redactKeysOf(it, keyName)
		}
		return model.NewList(items, v.Loc())
	case model.KindUnknown, model.KindNull, model.KindBool, model.KindInt, model.KindString:
	}
	return v
}

// countLines counts the lines of s; a final line break ends the last line.
func countLines(s string) int {
	n := lineBreaks(s)
	if s != "" && !strings.HasSuffix(s, "\n") && !strings.HasSuffix(s, "\r") {
		n++
	}
	return n
}

// inlineShellCount counts the inline shell executions of a body: fenced
// blocks whose info string starts with ! and !`…` outside fenced blocks.
func inlineShellCount(body []Line) int {
	n, fence := 0, ""
	for _, l := range body {
		if fence != "" {
			if t := strings.TrimSpace(l.Text); strings.HasPrefix(t, fence) && strings.Trim(t, fence[:1]) == "" {
				fence = ""
			}
			continue
		}
		if f, info, ok := fenceOpen(l.Text); ok {
			fence = f
			if strings.HasPrefix(info, "!") {
				n++
			}
			continue
		}
		n += len(inlineShell.FindAllStringIndex(l.Text, -1))
	}
	return n
}

// fenceOpen reports a CommonMark fence opener: up to three spaces, then three
// or more backticks or tildes, then the info string.
func fenceOpen(s string) (fence, info string, ok bool) {
	t := strings.TrimLeft(s, " ")
	if len(s)-len(t) > 3 {
		return "", "", false
	}
	for _, c := range []string{"`", "~"} {
		if k := len(t) - len(strings.TrimLeft(t, c)); k >= 3 {
			return t[:k], strings.TrimSpace(t[k:]), true
		}
	}
	return "", "", false
}

func instructionNode(u UnitInput, f FileInput, kind string) model.Node {
	text := string(f.Data)
	hidden := []model.Value{}
	for _, h := range hiddenChars(text) {
		l := model.Loc{Line: h.line}
		hidden = append(hidden, model.NewMap([]model.Member{
			{Key: "char_class", Value: model.NewString(h.class, "", l)},
			{Key: "line", Value: model.NewInt(int64(h.line), l)},
			{Key: "count", Value: model.NewInt(int64(h.count), l)},
			{Key: "decoded_preview", Value: model.NewString(h.preview, "", l)},
		}, l))
	}
	comments := []model.Value{}
	for _, c := range longHTMLComments(text) {
		l := model.Loc{Line: c.line}
		comments = append(comments, model.NewMap([]model.Member{
			{Key: "line", Value: model.NewInt(int64(c.line), l)},
			{Key: "length", Value: model.NewInt(int64(c.length), l)},
		}, l))
	}
	n := commonNode(u, f, KindInstructionFile)
	n.Fields = []model.Member{
		{Key: "doc_kind", Value: str(kind)},
		{Key: "hidden", Value: model.NewList(hidden, model.Loc{})},
		{Key: "long_html_comments", Value: model.NewList(comments, model.Loc{})},
	}
	return n
}
