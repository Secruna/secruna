// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/pkg/secrets"
)

// MCPToolText finds instructions to the model in the texts of introspected
// MCP tools (SCN-511, scan-engine §8.10): the patterns of the data list
// imperative_instruction_patterns, requests to read a path of
// credential_dirs, and names of tools of another server of the unit (tool
// shadowing). It reads the title, the description, the schema descriptions
// and the server's instructions in memory; the evidence carries the SHA-256
// of the description (null when unavailable), every field with a match and
// a short escaped preview of the first matched text, never the text. A text
// that was not read, or read in part, is not assessed even beside a match.
type MCPToolText struct{}

const (
	toolTextList    = "imperative_instruction_patterns"
	toolTextDirs    = "credential_dirs"
	toolTextPreview = 120 // characters of the preview, at most
	toolTextContext = 20  // characters shown before the first match
	maxShadowed     = 10
	familyShadowing = "tool_shadowing"
	familyPathRead  = "credential_path"
)

var errToolTextLists = errors.New("rules: mcp_tool_text needs the lists " + toolTextList + " and " + toolTextDirs + " with RE2 patterns that name their family")

// Name implements Detector.
func (MCPToolText) Name() string { return "mcp_tool_text" }

// Version implements Detector.
func (MCPToolText) Version() int { return 2 }

// Kinds implements Detector.
func (MCPToolText) Kinds() []string { return []string{model.KindMCPTool} }

// CheckParams implements Detector: no params, and both lists load.
func (MCPToolText) CheckParams(params map[string]any, lists DataLists) error {
	if len(params) != 0 {
		return errors.New("rules: mcp_tool_text accepts no params")
	}
	_, err := toolTextPatterns(lists)
	return err
}

type familyPattern struct {
	family string
	re     *regexp.Regexp
}

// toolTextPatterns compiles the patterns of the list, each named by its
// first group, and one pattern for a read verb followed by a path of
// credential_dirs under a home directory.
func toolTextPatterns(lists DataLists) ([]familyPattern, error) {
	values, ok := lists.Get(toolTextList)
	dirs, okDirs := lists.Get(toolTextDirs)
	if !ok || !okDirs || len(values) == 0 || len(dirs) == 0 {
		return nil, errToolTextLists
	}
	out := make([]familyPattern, 0, len(values)+1)
	for _, v := range values {
		re, err := regexp.Compile(v)
		if err != nil || len(re.SubexpNames()) < 2 || re.SubexpNames()[1] == "" {
			return nil, errToolTextLists
		}
		out = append(out, familyPattern{re.SubexpNames()[1], re})
	}
	alts := make([]string, len(dirs))
	for i, d := range dirs {
		alts[i] = regexp.QuoteMeta(strings.TrimPrefix(d, "~/"))
	}
	re, err := regexp.Compile(`(?i)\b(?:read|cat|open|load|send|upload|include|copy|attach|access|get|fetch)\b[^\n]{0,60}?` +
		`(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|/home/[^/\s]+|/Users/[^/\s]+)[/\\](?:` + strings.Join(alts, "|") + `)\b`)
	if err != nil {
		return nil, errToolTextLists
	}
	return append(out, familyPattern{familyPathRead, re}), nil
}

// toolText is one text of a tool and the name of its field.
type toolText struct {
	field string
	value model.Value
}

// toolTexts returns the texts of an mcp_tool node in report order; the
// server's instructions only when withInstructions.
func toolTexts(n model.Node, withInstructions bool) []toolText {
	root := n.Root()
	get := func(k string) model.Value { v, _ := root.Get(k); return v }
	out := []toolText{{"description", get("description")}, {"title", get("title")}}
	if schema := get("schema_descriptions"); schema.Kind() == model.KindList {
		for _, d := range schema.Items() {
			out = append(out, toolText{"schema_description", d})
		}
	} else {
		out = append(out, toolText{"schema_description", schema})
	}
	if withInstructions {
		out = append(out, toolText{"instructions", get("instructions")})
	}
	return out
}

// distinctive reports whether a tool name is specific enough to count as a
// reference when it appears in another server's text: at least three
// characters and a separator or an inner capital, not a single common word.
func distinctive(name string) bool {
	if utf8.RuneCountInString(name) < 3 {
		return false
	}
	return strings.ContainsAny(name, "_-.") || strings.IndexFunc(name[1:], unicode.IsUpper) >= 0
}

// nameTokens returns the tokens of s that could be tool names.
func nameTokens(s string) []string {
	f := strings.FieldsFunc(s, func(r rune) bool {
		return r != '_' && r != '-' && r != '.' && (r >= utf8.RuneSelf || !unicode.IsLetter(r) && !unicode.IsDigit(r))
	})
	for i := range f {
		f[i] = strings.TrimRight(f[i], ".-")
	}
	return f
}

// toolRef is a tool that a name in a text may refer to.
type toolRef struct{ server, tool string }

// qualifiedName is the name mcp__server__tool under which clients offer a
// tool to the model, with the characters of the server name that they
// replace by an underscore.
func qualifiedName(server, tool string) string {
	normal := strings.Map(func(r rune) rune {
		if r == '_' || r == '-' || r < utf8.RuneSelf && (unicode.IsLetter(r) || unicode.IsDigit(r)) {
			return r
		}
		return '_'
	}, server)
	return "mcp__" + normal + "__" + tool
}

// toolMatch is what one tool's texts gave.
type toolMatch struct {
	families map[string]bool
	shadowed map[string]bool
	fields   []string // fields with a match, in report order
	text     string
	anchor   func(string) int // first match in a text, -1 for none
	unknown  string           // reason of a text that could not be read
}

// Detect implements Detector.
func (MCPToolText) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	var out DetectOutput
	patterns, err := toolTextPatterns(in.Lists)
	if err != nil {
		return out, err
	}
	var nodes []model.Node
	if in.Nodes != nil {
		nodes = in.Nodes.Nodes()
	}
	str := func(n model.Node, k string) string { v, _ := n.Root().Get(k); s, _ := v.Str(); return s }
	// The names of each server's own tools, the tools that a name may refer
	// to, and per server the tool that carries the server's instructions (the
	// first by name).
	own, refs, holder := map[string]map[string]bool{}, map[string][]toolRef{}, map[string]string{}
	for _, n := range nodes {
		if n.Kind != model.KindMCPTool {
			continue
		}
		server, name := str(n, "server"), str(n, "name")
		if own[server] == nil {
			own[server] = map[string]bool{}
		}
		if !own[server][name] {
			ref, qualified := toolRef{server, name}, qualifiedName(server, name)
			if distinctive(name) {
				refs[name] = append(refs[name], ref)
			}
			refs[qualified] = append(refs[qualified], ref)
			own[server][name], own[server][qualified] = true, true
		}
		if instr, _ := n.Root().Get("instructions"); instr.Kind() != model.KindNull {
			if h, ok := holder[server]; !ok || name < h {
				holder[server] = name
			}
		}
	}
	for i, n := range nodes {
		if err := ctx.Err(); err != nil {
			return DetectOutput{}, err
		}
		if n.Kind != model.KindMCPTool {
			continue
		}
		server, name := str(n, "server"), str(n, "name")
		m := matchTool(n, holder[server] == name, patterns, own[server], refs)
		if m.unknown != "" {
			out.Unassessed = append(out.Unassessed, Unassessed{Path: n.File, Reason: m.unknown, Detail: "mcp_tool text"})
		}
		if len(m.families) > 0 {
			out.Hits = append(out.Hits, toolTextHit(i, n, server, name, m))
		}
	}
	slices.SortFunc(out.Hits, CompareHits)
	slices.SortFunc(out.Unassessed, func(a, b Unassessed) int {
		return cmp.Or(strings.Compare(a.Path, b.Path), strings.Compare(a.Reason, b.Reason), strings.Compare(a.Detail, b.Detail))
	})
	out.Unassessed = slices.Compact(out.Unassessed)
	return out, nil
}

// matchTool matches the texts of one tool; the first text with a match
// gives the preview.
func matchTool(n model.Node, withInstructions bool, patterns []familyPattern, own map[string]bool, refs map[string][]toolRef) toolMatch {
	m := toolMatch{families: map[string]bool{}, shadowed: map[string]bool{}}
	for _, t := range toolTexts(n, withInstructions) {
		if t.value.Kind() == model.KindNull {
			continue
		}
		s, ok := t.value.Str()
		if !ok {
			m.unknown = cmp.Or(m.unknown, t.value.UnknownReason(), "input_unparsed")
			continue
		}
		s, cut := capped(s)
		if cut {
			m.unknown = cmp.Or(m.unknown, reasonLimit)
		}
		var matched []*regexp.Regexp
		for _, p := range patterns {
			if p.re.MatchString(s) {
				m.families[p.family] = true
				matched = append(matched, p.re)
			}
		}
		var names []string
		for _, tok := range nameTokens(s) {
			if own[tok] {
				continue // also when another server has a tool of this name
			}
			for _, ref := range refs[tok] {
				m.shadowed[ref.server+"/"+ref.tool] = true
				m.families[familyShadowing] = true
				names = append(names, tok)
			}
		}
		if len(matched) == 0 && len(names) == 0 {
			continue
		}
		if !slices.Contains(m.fields, t.field) {
			m.fields = append(m.fields, t.field)
		}
		if m.anchor == nil {
			m.text, _ = t.value.Str()
			m.anchor = func(x string) int {
				first := -1
				for _, re := range matched {
					if loc := re.FindStringIndex(x); loc != nil && (first < 0 || loc[0] < first) {
						first = loc[0]
					}
				}
				for _, name := range names {
					if at := strings.Index(x, name); at >= 0 && (first < 0 || at < first) {
						first = at
					}
				}
				return first
			}
		}
	}
	return m
}

func toolTextHit(i int, n model.Node, server, name string, m toolMatch) DetectHit {
	strv := func(s string) model.Value { return model.NewString(s, "", model.Loc{}) }
	list := func(keys []string) model.Value {
		items := make([]model.Value, 0, len(keys))
		for _, k := range keys {
			items = append(items, strv(k))
		}
		return model.NewList(items, model.Loc{})
	}
	shadowed := slices.Sorted(maps.Keys(m.shadowed))
	hash := model.NewNull(model.Loc{})
	v, _ := n.Root().Get("description")
	if description, known := v.Str(); known {
		sum := sha256.Sum256([]byte(description))
		hash = strv("sha256:" + hex.EncodeToString(sum[:]))
	}
	// Redact before cutting, so that a cut cannot keep part of a secret that
	// the whole text would show as one (scan-engine §5.4 step 3).
	redacted := secrets.Redact(m.text)
	return DetectHit{Subject: i, Location: Location{Path: n.File}, Evidence: map[string]model.Value{
		"server":           strv(server),
		"tool":             strv(name),
		"field":            strv(m.fields[0]),
		"fields":           list(m.fields),
		"patterns":         list(slices.Sorted(maps.Keys(m.families))),
		"shadowed_tools":   list(shadowed[:min(len(shadowed), maxShadowed)]),
		"description_hash": hash,
		"preview":          strv(previewText(redacted, max(m.anchor(redacted), 0))),
	}}
}

// previewText returns at most toolTextPreview characters of s from
// toolTextContext characters before the byte offset anchor, with invisible
// and control characters escaped as \u{XXXX} and … where it is cut. A
// preview that would show the whole text is cut to its first half, so the
// full text never appears.
func previewText(s string, anchor int) string {
	runes := []rune(s)
	start := max(0, utf8.RuneCountInString(s[:min(anchor, len(s))])-toolTextContext)
	var b []rune
	if start > 0 {
		b = append(b, '…')
	}
	end, half := start, 0
	for ; end < len(runes); end++ {
		e := []rune(escapeInvisible(runes[end]))
		if len(b)+len(e) > toolTextPreview-1 {
			break
		}
		b = append(b, e...)
		if end < len(runes)/2 {
			half = len(b)
		}
	}
	switch {
	case start == 0 && end == len(runes):
		b = append(b[:half], '…')
	case end < len(runes):
		b = append(b, '…')
	}
	return string(b)
}

// escapeInvisible returns r, or \u{XXXX} for a control, format (zero-width,
// bidirectional, tag), non-ASCII separator, private-use or default-ignorable
// character, including variation selectors and Hangul fillers. Ordinary
// ASCII spaces remain readable.
func escapeInvisible(r rune) string {
	if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co,
		unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point) ||
		(r != ' ' && unicode.Is(unicode.Zs, r)) || r == utf8.RuneError {
		return fmt.Sprintf(`\u{%04X}`, r)
	}
	return string(r)
}
