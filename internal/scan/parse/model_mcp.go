// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"bytes"
	"context"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/secruna/secruna/internal/scan/hostclass"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/pkg/mcpid"
)

// Produced is the output of one model producer for one file.
type Produced struct {
	Nodes       []model.Node
	Diagnostics []Diagnostic
	Unparsed    []Unparsed
}

// Unparsed records a file that failed to parse and the node kinds it would
// have produced (scan-engine §4.5), so that rules on those kinds report
// not assessed instead of no match.
type Unparsed struct {
	Unit  string   `json:"unit"`
	Path  string   `json:"path"`
	Kinds []string `json:"kinds"`
}

// KindMCPServer is the node kind of an MCP server entry (scan-engine §3.4).
const KindMCPServer = "mcp_server"

// ClientClaudeCode is the client name of Claude Code (scan-engine §3.4).
const ClientClaudeCode = "claude-code"

// reasonUnparsed is the not_assessed reason of a value the input did not
// determine.
const reasonUnparsed = "input_unparsed"

// ModelClaudeMCP builds one mcp_server node per mcpServers.<name> of a Claude
// Code project .mcp.json (scan-engine §8.1, §3.4). A file that does not
// parse, or whose mcpServers is not an object, yields no node, its diagnostic
// and an Unparsed record naming mcp_server; an entry that is not an object
// yields the same beside the nodes of the other entries. ids carries the
// machine paths that pkg/mcpid replaces by tokens.
func ModelClaudeMCP(ctx context.Context, in Input, ids mcpid.Context) Produced {
	unparsed := func(diags []Diagnostic) Produced {
		return Produced{Diagnostics: diags, Unparsed: []Unparsed{{Unit: in.Unit, Path: in.Path, Kinds: []string{KindMCPServer}}}}
	}
	tree, diags := JSONC(ctx, in)
	if tree == nil {
		return unparsed(diags)
	}
	at := Location{Unit: in.Unit, Path: in.Path}
	shapeError := func(n *Node, msg string) Produced {
		l := at
		l.Line, l.Column, l.Key = n.Start.Line, n.Start.Column, n.Pointer
		return unparsed(append(diags, NewDiagnostic(CodeParseError, l, msg)))
	}
	if tree.Root.Kind != KindObject {
		return shapeError(tree.Root, "root is not an object")
	}
	servers := tree.Root.Get("mcpServers")
	if servers == nil {
		return Produced{Diagnostics: diags}
	}
	if servers.Kind != KindObject {
		return shapeError(servers, "mcpServers is not an object")
	}
	entries, bad := serverEntries(servers)
	out := Produced{Diagnostics: diags}
	for _, n := range bad {
		out = shapeError(n, "mcpServers entry is not an object")
		diags = out.Diagnostics
	}
	for _, m := range entries.Members {
		out.Nodes = append(out.Nodes, model.Node{
			Kind: KindMCPServer, Unit: in.Unit, File: in.Path, Scope: model.ScopeProject,
			Client: ClientClaudeCode, Fields: serverFields(m, mcpDialect{headers: "headers", helper: "headersHelper"}, ids, false),
		})
	}
	return out
}

// serverEntries splits the members in use of a server container: a copy of
// the container with the entries that are objects, and the values of the
// others. A repeated name counts by its last value only.
func serverEntries(servers *Node) (entries *Node, bad []*Node) {
	c := *servers
	c.Members = nil
	for _, m := range objectMembers(servers) {
		if m.Value.Kind == KindObject {
			c.Members = append(c.Members, m)
		} else {
			bad = append(bad, m.Value)
		}
	}
	return &c, bad
}

// mcpDialect names what one client's entry format adds to, or renames in,
// the Claude Code format (scan-engine §8.1).
type mcpDialect struct {
	headers, helper        string // keys of the static headers and of the header-helper command
	url                    string // the client's own URL key, read before url (Gemini CLI, Windsurf)
	extended               bool   // emit the fields after package (env_var_names … enabled)
	outcomes               bool   // env and headers values are outcome forms of the privacy reader
	cursor, codex, copilot bool
}

// values converts env or headers. With outcomes (a privacy-restricted file,
// §2.9) each value is already the outcome form and is not checked again
// under its key name. An unknown outcome, and anything that is not a complete
// string in an outcome form, is Unknown. A secret outcome form
// <secret:p> is itself flagged by secrets.Detect, so it stays a probe (rules
// see a secret) whose pattern is not p: the model has no constructor of a
// probe from a summary yet (known follow-up).
func values(n *Node, outcomes bool) model.Value {
	if !outcomes || n == nil || n.Kind != KindObject {
		return credentials(n)
	}
	members := make([]model.Member, len(n.Members))
	for i, m := range n.Members {
		v := model.NewUnknown(reasonUnparsed, loc(m.Value))
		if s, ok := plainString(m.Value); ok && isKnownOutcome(s) {
			v = model.NewString(s, "", loc(m.Value))
		}
		members[i] = model.Member{Key: m.Name, Value: v}
	}
	return model.NewMap(members, loc(n))
}

// isKnownOutcome reports whether s is the form of an outcome other than
// unknown.
func isKnownOutcome(s string) bool {
	return s == (Outcome{Kind: OutcomeReference}).form() || s == (Outcome{Kind: OutcomeNotSecret}).form() ||
		(strings.HasPrefix(s, "<secret:") && strings.HasSuffix(s, ">"))
}

func dialectOf(client string) mcpDialect {
	d := mcpDialect{headers: "headers", helper: "headersHelper", extended: true}
	switch client {
	case "cursor":
		d.cursor = true
	case "codex":
		d.headers, d.helper, d.codex = "http_headers", "http_headers_helper", true
	case "copilot":
		d.copilot = true
	case "gemini":
		d.url = "httpUrl"
	case "windsurf":
		d.url = "serverUrl"
	}
	return d
}

// urlKey is the key of an entry's server URL: the client's own key when the
// entry has it, else url.
func (d mcpDialect) urlKey(e *Node) string {
	if d.url != "" && e.Get(d.url) != nil {
		return d.url
	}
	return "url"
}

// mcpGroup is one object of server entries, with the scope and the machine
// context of its entries, and the values of the entries left out because they
// are not objects.
type mcpGroup struct {
	servers *Node
	scope   model.Scope
	ids     mcpid.Context
	bad     []*Node
}

// privacyRestricted reports whether f is read with the privacy reader of
// §2.9: its discovery row restricts the keys, or it is a ~/.claude.json,
// whatever its client label.
func privacyRestricted(f FileInput) bool {
	return len(f.Keys) > 0 || isClaudeJSONPath(f.Path)
}

// isClaudeJSONPath reports whether the last element of p, after a / or a \,
// is .claude.json in any case (Windows and macOS ignore case).
func isClaudeJSONPath(p string) bool {
	return strings.EqualFold(p[strings.LastIndexAny(p, `/\`)+1:], ".claude.json")
}

// ModelMCPFile builds one mcp_server node per MCP entry of one client file
// of scan-engine §8.1: mcpServers.<name> of the Claude Code, Cursor,
// Copilot runtime and Claude Desktop files, servers.<name> of VS Code,
// mcp_servers.<id> and plugins.<p>.mcp_servers.<id> of every Codex
// config.toml layer. ~/.claude.json is read with the privacy reader of §2.9:
// its top-level entries have scope user, its projects.<path> entries scope
// local, and of env and headers only the outcome of each value is kept. A
// file that does not parse, or whose containers are not objects, yields no
// node, its diagnostic and an Unparsed record naming mcp_server. An entry that
// is not an object yields the same beside the nodes of the other entries.
func ModelMCPFile(ctx context.Context, u UnitInput, f FileInput, ids mcpid.Context) Produced {
	return modelMCPFile(ctx, u, f, ids, false)
}

func modelMCPFile(ctx context.Context, u UnitInput, f FileInput, ids mcpid.Context, evidence bool) Produced {
	restricted := privacyRestricted(f)
	unparsed := func(diags []Diagnostic) Produced {
		return Produced{Diagnostics: diags, Unparsed: []Unparsed{{Unit: u.ID, Path: f.Path, Kinds: []string{KindMCPServer}}}}
	}
	root, diags := mcpRoot(ctx, Input{Unit: u.ID, Path: f.Path, Data: f.Data}, f.Format, restricted)
	if root == nil {
		return unparsed(diags)
	}
	shapeError := func(n *Node, msg string) Produced {
		l := Location{Unit: u.ID, Path: f.Path, Line: n.Start.Line, Column: n.Start.Column}
		if !restricted {
			l.Key = n.Pointer // a pointer into ~/.claude.json may name a project path
		}
		return unparsed(append(diags, NewDiagnostic(CodeParseError, l, msg)))
	}
	if root.Kind != KindObject {
		return shapeError(root, "root is not an object")
	}
	groups, bad := mcpGroups(root, f, restricted, ids)
	if bad != nil {
		return shapeError(bad, "MCP server container is not an object")
	}
	d := dialectOf(f.Client)
	d.outcomes = restricted
	out := Produced{Diagnostics: diags}
	for _, g := range groups {
		for _, n := range g.bad {
			out = shapeError(n, "MCP server entry is not an object")
			diags = out.Diagnostics
		}
	}
	for _, g := range groups {
		for _, m := range g.servers.Members {
			n := commonNode(u, f, KindMCPServer)
			n.Scope, n.PrivacyRestricted = g.scope, n.PrivacyRestricted || restricted
			n.Fields = serverFields(m, d, g.ids, evidence)
			out.Nodes = append(out.Nodes, n)
		}
	}
	return out
}

// mcpRoot parses a client file into the tree type of the JSON parser. A
// ~/.claude.json is read with the privacy reader whatever the caller says.
func mcpRoot(ctx context.Context, in Input, format string, restricted bool) (*Node, []Diagnostic) {
	switch {
	case restricted || isClaudeJSONPath(in.Path):
		r, diags := ClaudeJSON(ctx, in)
		if r == nil {
			return nil, diags
		}
		return r.Tree.Root, diags
	case format == "toml":
		doc, diags := TOML(ctx, in)
		if doc == nil {
			return nil, diags
		}
		return tomlNode(doc.Root, "", tomlOffsets(in.Data)), diags
	}
	tree, diags := JSONC(ctx, in)
	if tree == nil {
		return nil, diags
	}
	return tree.Root, diags
}

// mcpGroups returns the server objects of a file with the entries that are
// objects, or the first container that is present and not an object.
func mcpGroups(root *Node, f FileInput, restricted bool, ids mcpid.Context) ([]mcpGroup, *Node) {
	restricted = restricted || privacyRestricted(f)
	key, nested := "mcpServers", ""
	switch {
	case restricted:
		nested = "projects"
	case f.Format == "toml":
		key, nested = "mcp_servers", "plugins"
	case f.Client == "vscode":
		key = "servers"
	}
	top := mcpGroup{servers: root.Get(key), scope: f.Scope, ids: ids}
	if restricted {
		top.scope = model.ScopeUser
	}
	groups := []mcpGroup{top}
	if c := root.Get(nested); nested != "" && c != nil {
		if c.Kind != KindObject {
			return nil, c
		}
		for _, m := range c.Members {
			if c.Get(m.Name) != m.Value {
				continue
			}
			if m.Value.Kind != KindObject {
				return nil, m.Value
			}
			g := mcpGroup{servers: m.Value.Get(key), scope: f.Scope, ids: ids}
			if restricted {
				g.scope, g.ids.Workspace = model.ScopeLocal, m.Name
			}
			groups = append(groups, g)
		}
	}
	var out []mcpGroup
	for _, g := range groups {
		if g.servers == nil {
			continue
		}
		if g.servers.Kind != KindObject {
			return nil, g.servers
		}
		g.servers, g.bad = serverEntries(g.servers)
		out = append(out, g)
	}
	return out, nil
}

// tomlNode converts a TOML value to the tree type of the JSON parser, so that
// one mapping serves every client file. Integers and floats keep their
// literal without underscores; date-times become strings. No string is
// Truncated: the TOML parser never cuts one. A member name starts where the
// span of its value does; its end is not known.
func tomlNode(v *TOMLValue, ptr string, offset func(TOMLPos) int) *Node {
	n := &Node{
		Pointer: ptr, StartOffset: offset(v.Span.Start), EndOffset: offset(v.Span.End),
		Start: Position{Line: v.Span.Start.Line, Column: v.Span.Start.Column},
		End:   Position{Line: v.Span.End.Line, Column: v.Span.End.Column},
	}
	switch v.Kind {
	case TOMLTable:
		n.Kind = KindObject
		for _, m := range v.Members {
			c := tomlNode(m.Value, ptr+"/"+pointerToken(m.Name), offset)
			n.Members = append(n.Members, Member{Name: m.Name, NameStartOffset: c.StartOffset, NameStart: c.Start, Value: c})
		}
	case TOMLArray:
		n.Kind = KindArray
		for i, e := range v.Elems {
			n.Elements = append(n.Elements, tomlNode(e, ptr+"/"+strconv.Itoa(i), offset))
		}
	case TOMLBool:
		n.Kind, n.Bool = KindBool, v.Text == "true"
	case TOMLInteger, TOMLFloat:
		n.Kind, n.Number = KindNumber, strings.ReplaceAll(v.Text, "_", "")
	case TOMLString, TOMLDateTime:
		n.Kind, n.String = KindString, v.Text
	}
	return n
}

// tomlMark is a position of a TOML file with its byte offset.
type tomlMark struct {
	pos TOMLPos
	off int
}

// next returns the mark one code point further, counting as tomlCursor does.
func (m tomlMark) next(data []byte) tomlMark {
	r, size := utf8.DecodeRune(data[m.off:])
	m.off += size
	if m.pos.Column++; r == '\n' {
		m.pos = TOMLPos{Line: m.pos.Line + 1, Column: 1}
	}
	return m
}

// tomlMarkStep is the number of code points between two kept marks.
const tomlMarkStep = 1024

// tomlOffsets returns the function that converts a position of the TOML
// parser to the byte offset in data as read, a byte order mark included; the
// zero position has offset 0. The values of a tree are not in source order,
// so marks bound the walk of every conversion.
func tomlOffsets(data []byte) func(TOMLPos) int {
	text := bytes.TrimPrefix(data, []byte(bom))
	var marks []tomlMark
	m := tomlMark{pos: TOMLPos{Line: 1, Column: 1}}
	for i := 0; m.off < len(text); i++ {
		if i%tomlMarkStep == 0 {
			marks = append(marks, m)
		}
		m = m.next(text)
	}
	return func(p TOMLPos) int {
		after, _ := slices.BinarySearchFunc(marks, p, func(m tomlMark, p TOMLPos) int {
			if m.pos.before(p) || m.pos == p {
				return -1
			}
			return 1
		})
		if after == 0 {
			return 0
		}
		m := marks[after-1]
		for m.off < len(text) && m.pos.before(p) {
			m = m.next(text)
		}
		return len(data) - len(text) + m.off
	}
}

func (p TOMLPos) before(q TOMLPos) bool {
	return p.Line < q.Line || (p.Line == q.Line && p.Column < q.Column)
}

// codexNames returns the variable names of a Codex entry (difference D-13):
// envVars from env_vars, which also enter the server's environment; vars,
// the env_var_names field (env_vars, bearer_token_env_var and the variables
// of env_http_headers); and headers, the header names that
// bearer_token_env_var (Authorization) and env_http_headers set. ok is false
// when a name is not a plain string or a container has the wrong type.
func codexNames(e *Node) (envVars, vars, headers []string, ok bool) {
	ok = true
	name := func(n *Node) string {
		s, sok := plainString(n)
		ok = ok && sok
		return s
	}
	if a := e.Get("env_vars"); a != nil {
		ok = a.Kind == KindArray
		for _, it := range a.Elements {
			envVars = appendNew(envVars, name(it))
		}
	}
	vars = slices.Clone(envVars)
	if b := e.Get("bearer_token_env_var"); b != nil {
		vars, headers = appendNew(vars, name(b)), appendNew(headers, "Authorization")
	}
	if h := e.Get("env_http_headers"); h != nil {
		ok = ok && h.Kind == KindObject
		for _, m := range h.Members {
			if h.Get(m.Name) == m.Value {
				headers, vars = appendNew(headers, m.Name), appendNew(vars, name(m.Value))
			}
		}
	}
	return envVars, vars, headers, ok
}

// appendNew appends the strings that dst does not hold yet.
func appendNew(dst []string, more ...string) []string {
	for _, s := range more {
		if !slices.Contains(dst, s) {
			dst = append(dst, s)
		}
	}
	return dst
}

// oauthOf is the oauth field: Codex oauth.client_id and client_secret, null
// for the other clients and when absent.
func oauthOf(e *Node, d mcpDialect) model.Value {
	o := e.Get("oauth")
	if !d.codex || o == nil {
		return model.NewNull(model.Loc{})
	}
	if o.Kind != KindObject {
		return model.NewUnknown(reasonUnparsed, loc(o))
	}
	return model.NewMap([]model.Member{
		{Key: "client_id", Value: scalar(o.Get("client_id"), "client_id")},
		{Key: "client_secret", Value: scalar(o.Get("client_secret"), "client_secret")},
	}, loc(o))
}

// approvalOf is approval{mode, tools[{name, mode}]}: Codex
// default_tools_approval_mode and tools.<t>.approval_mode, Copilot tools
// (names only); a container of the wrong type makes it Unknown.
func approvalOf(e *Node, d mcpDialect) model.Value {
	none := model.Loc{}
	mode, tools := model.NewNull(none), []model.Value{}
	tool := func(name string, mode model.Value) model.Value {
		return model.NewMap([]model.Member{{Key: "name", Value: model.NewString(name, "", none)}, {Key: "mode", Value: mode}}, none)
	}
	t := e.Get("tools")
	switch {
	case d.codex:
		mode = scalar(e.Get("default_tools_approval_mode"), "")
		if t != nil && t.Kind != KindObject {
			return model.NewUnknown(reasonUnparsed, loc(t))
		}
		for _, m := range objectMembers(t) {
			if m.Value.Kind != KindObject {
				return model.NewUnknown(reasonUnparsed, loc(m.Value))
			}
			if am := m.Value.Get("approval_mode"); am != nil {
				tools = append(tools, tool(m.Name, scalar(am, "")))
			}
		}
	case d.copilot && t != nil:
		if t.Kind != KindArray {
			return model.NewUnknown(reasonUnparsed, loc(t))
		}
		for _, it := range t.Elements {
			s, ok := plainString(it)
			if !ok {
				return model.NewUnknown(reasonUnparsed, loc(it))
			}
			tools = append(tools, tool(s, model.NewNull(none)))
		}
	}
	return model.NewMap([]model.Member{{Key: "mode", Value: mode}, {Key: "tools", Value: model.NewList(tools, none)}}, none)
}

// objectMembers returns the members of an object that are used (the last of
// a repeated name), or nil.
func objectMembers(n *Node) []Member {
	if n == nil || n.Kind != KindObject {
		return nil
	}
	var out []Member
	for _, m := range n.Members {
		if n.Get(m.Name) == m.Value {
			out = append(out, m)
		}
	}
	return out
}

// enabledOf is Codex enabled as written: null when absent and for the other
// clients, Unknown when not a boolean.
func enabledOf(e *Node, d mcpDialect) model.Value {
	n := e.Get("enabled")
	switch {
	case !d.codex || n == nil:
		return model.NewNull(model.Loc{})
	case n.Kind == KindBool:
		return model.NewBool(n.Bool, loc(n))
	}
	return model.NewUnknown(reasonUnparsed, loc(n))
}

// serverFields maps one entry to the mcp_server fields, in a fixed order:
// the base fields of the Claude Code .mcp.json model, then, when d.extended, the fields of the other
// clients' rows of §8.1. Every string goes through model.NewString, which
// replaces a string that secrets.Detect flags by a probe.
func serverFields(m Member, d mcpDialect, ids mcpid.Context, evidence bool) []model.Member {
	e := m.Value
	none := model.Loc{}
	cmd, args, envMap, hdrMap := e.Get("command"), e.Get("args"), e.Get("env"), e.Get(d.headers)
	rawURL := e.Get(d.urlKey(e))
	envKeys, hdrKeys := objectKeys(envMap), objectKeys(hdrMap)
	launchEnv, varNames, namesOK := envKeys, []string(nil), true
	if d.codex {
		var envVars, hdrNames []string
		envVars, varNames, hdrNames, namesOK = codexNames(e)
		launchEnv, hdrKeys = appendNew(slices.Clone(envKeys), envVars...), appendNew(hdrKeys, hdrNames...)
	}

	cmdBase := model.NewNull(none)
	if s, ok := plainString(cmd); ok {
		cmdBase = model.NewString(s[strings.LastIndexAny(s, `/\`)+1:], "command", loc(cmd))
	} else if cmd != nil {
		cmdBase = model.NewUnknown(reasonUnparsed, loc(cmd))
	}
	host, scheme := urlParts(rawURL)
	hostClass := model.NewNull(none)
	if rawURL != nil {
		if raw, ok := plainString(rawURL); ok {
			class := hostclass.Classify(raw)
			if class == hostclass.Unparsed {
				hostClass = model.NewUnknown(reasonUnparsed, loc(rawURL))
			} else {
				hostClass = model.NewString(class, "host_class", loc(rawURL))
			}
		} else {
			hostClass = model.NewUnknown(reasonUnparsed, loc(rawURL))
		}
	}
	authPresent := model.NewBool(slices.ContainsFunc(hdrKeys, func(k string) bool { return strings.EqualFold(k, "authorization") }), none)
	if (hdrMap != nil && hdrMap.Kind != KindObject) || !namesOK || ((d.outcomes || e.Get(d.helper) != nil) && !slices.ContainsFunc(hdrKeys, func(k string) bool { return strings.EqualFold(k, "authorization") })) {
		authPresent = model.NewUnknown(reasonUnparsed, loc(e))
	}

	helpers := []model.Value{}
	if h := e.Get(d.helper); h != nil {
		helpers = append(helpers, model.NewMap([]model.Member{
			{Key: "key", Value: model.NewString(d.helper, "", none)},
			{Key: "command", Value: scalar(h, d.helper)},
		}, loc(h)))
	}
	helperCommands := model.NewList(helpers, none)
	if d.outcomes {
		// §2.9 drops headersHelper. Its absence from the restricted tree
		// says nothing about its presence or authentication in the file.
		helperCommands = model.NewUnknown(reasonUnparsed, loc(e))
	}
	launchID, pinned, pkg, autoYes := launchFields(e, d.urlKey(e), launchEnv, hdrKeys, namesOK, ids)
	line := model.NewNull(none)
	if cmd != nil {
		line = commandLine(str("command"), scalar(cmd, "command"), argList(args))
	}

	name := model.NewString(m.Name, "name", model.Loc{Line: m.NameStart.Line, Col: m.NameStart.Column, Offset: m.NameStartOffset, End: m.NameEndOffset})
	fields := []model.Member{
		{Key: "name", Value: name},
		{Key: "server", Value: name},
		{Key: "key", Value: keyValue(e.Pointer)},
		{Key: "transport", Value: transportOf(e)},
		{Key: "command", Value: scalar(cmd, "command")},
		{Key: "command_line", Value: line},
		{Key: "dangerous_patterns", Value: hookPatterns(line)},
		{Key: "command_base", Value: cmdBase},
		{Key: "args", Value: argList(args)},
		{Key: "cwd", Value: scalar(e.Get("cwd"), "cwd")},
		{Key: "env", Value: values(envMap, d.outcomes)},
		{Key: "env_keys", Value: names(envKeys)},
		{Key: "url", Value: scalar(rawURL, "url")},
		{Key: "url_host", Value: host},
		{Key: "url_scheme", Value: scheme},
		{Key: "headers", Value: values(hdrMap, d.outcomes)},
		{Key: "header_keys", Value: names(hdrKeys)},
		{Key: "helper_commands", Value: helperCommands},
		{Key: "launch_id", Value: launchID},
		{Key: "pinned", Value: pinned},
		{Key: "package", Value: pkg},
	}
	if evidence {
		fields = append(fields,
			model.Member{Key: "host_class", Value: hostClass},
			model.Member{Key: "auth_header_present", Value: authPresent},
			model.Member{Key: "auto_yes", Value: autoYes},
			model.Member{Key: "image_ref", Value: imageRef(pkg)},
		)
	}
	if !d.extended {
		return fields
	}
	vars := names(varNames)
	if !namesOK {
		vars = model.NewUnknown(reasonUnparsed, loc(e))
	}
	envFile, auth := model.NewNull(none), model.NewMap(nil, none)
	if d.cursor {
		envFile, auth = scalar(e.Get("envFile"), "envFile"), credentials(e.Get("auth"))
	}
	return append(fields,
		model.Member{Key: "env_var_names", Value: vars},
		model.Member{Key: "env_file", Value: envFile},
		model.Member{Key: "auth", Value: auth},
		model.Member{Key: "oauth", Value: oauthOf(e, d)},
		model.Member{Key: "approval", Value: approvalOf(e, d)},
		model.Member{Key: "enabled", Value: enabledOf(e, d)},
	)
}

// transportOf is the transport field: stdio, http, sse or ws for the spellings
// of type that pkg/mcpid maps to it. Without a type, or with an empty one, it
// is stdio when the entry has a command, else http. A type that names no
// transport is Unknown, as the launch identity then is.
func transportOf(e *Node) model.Value {
	typ, at := e.Get("type"), model.Loc{}
	s, ok := plainString(typ)
	if typ != nil {
		at = loc(typ)
	}
	name := ""
	switch strings.ToLower(s) {
	case "stdio", "local":
		name = "stdio"
	case "http", "streamable-http", "streamablehttp":
		name = "http"
	case "sse":
		name = "sse"
	case "ws", "websocket":
		name = "ws"
	case "":
		if typ != nil && !ok {
			break // not a complete string
		}
		name = "http"
		if e.Get("command") != nil {
			name = "stdio"
		}
	}
	if name == "" {
		return model.NewUnknown(reasonUnparsed, at)
	}
	return model.NewString(name, "type", at)
}

// keyValue is the key field: the pointer of an entry, or the probe of the
// first name in it that is a secret under the key name "key". The names are
// checked one by one, because a long pointer of plain names would read as the
// keyed literal key=…. The path in /projects/<path> is only checked without a
// key name: it is a directory, and readers of local entries need it.
func keyValue(ptr string) model.Value {
	for i, tok := range strings.Split(ptr, "/") {
		if i == 2 && strings.HasPrefix(ptr, "/projects/") {
			continue
		}
		name := strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		v := model.NewString(name, "key", model.Loc{})
		if _, ok := v.Secret(); ok {
			return v
		}
	}
	return model.NewString(ptr, "", model.Loc{})
}

// launchFields returns launch_id, pinned, package and auto_yes (-y or --yes
// among the launcher's own options, SCN-502) from pkg/mcpid. An entry that
// pkg/mcpid rejects, whose strings are not all plain, or whose names are not
// (ok false), has Unknown values: never an absent identity.
func launchFields(e *Node, urlKey string, envKeys, hdrKeys []string, ok bool, ids mcpid.Context) (id, pinned, pkg, autoYes model.Value) {
	none := model.Loc{}
	unknown := model.NewUnknown(reasonUnparsed, loc(e))
	entry := mcpid.Entry{EnvKeys: envKeys, HeaderKeys: hdrKeys}
	for _, f := range []struct {
		key string
		dst *string
	}{{"type", &entry.Transport}, {"command", &entry.Command}, {urlKey, &entry.URL}, {"cwd", &entry.Cwd}} {
		if n := e.Get(f.key); n != nil {
			*f.dst, ok = plainStringAnd(n, ok)
		}
	}
	if a := e.Get("args"); a != nil {
		ok = ok && a.Kind == KindArray
		for _, it := range a.Elements {
			var s string
			s, ok = plainStringAnd(it, ok)
			entry.Args = append(entry.Args, s)
		}
	}
	if !ok {
		return unknown, unknown, unknown, unknown
	}
	l, err := mcpid.LaunchID(entry, ids)
	if err != nil {
		return unknown, unknown, unknown, unknown
	}
	pinned = model.NewNull(none)
	if l.Pinned != nil {
		pinned = model.NewBool(*l.Pinned, none)
	}
	pkg = model.NewNull(none)
	if l.Package != "" {
		pkg = model.NewMap([]model.Member{
			{Key: "coordinate", Value: model.NewString(l.Package, "coordinate", none)},
			{Key: "pinned", Value: pinned},
		}, none)
	}
	return model.NewString(l.ID, "launch_id", none), pinned, pkg, model.NewBool(l.AutoYes, none)
}

// imageRef is the image_ref field of SCN-502: the normalised image reference
// of a container runner (the OCI coordinate without its oci: prefix), null
// for every other package and without one, Unknown when package is.
func imageRef(pkg model.Value) model.Value {
	if pkg.IsUnknown() {
		return pkg
	}
	coord, _ := pkg.Get("coordinate")
	if s, ok := coord.Str(); ok && strings.HasPrefix(s, "oci:") {
		return model.NewString(strings.TrimPrefix(s, "oci:"), "image_ref", model.Loc{})
	}
	return model.NewNull(model.Loc{})
}

// urlParts returns url_host (lower case) and url_scheme of a url value: null
// when there is no url, Unknown when it is not an absolute URL with a host or
// when the host holds a reference: net/url refuses ${VAR} but accepts $VAR.
func urlParts(n *Node) (host, scheme model.Value) {
	if n == nil {
		return model.NewNull(model.Loc{}), model.NewNull(model.Loc{})
	}
	unknown := model.NewUnknown(reasonUnparsed, loc(n))
	s, ok := plainString(n)
	if !ok {
		return unknown, unknown
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Hostname() == "" || strings.Contains(u.Hostname(), "$") {
		return unknown, unknown
	}
	return model.NewString(strings.ToLower(u.Hostname()), "url_host", loc(n)), model.NewString(u.Scheme, "url_scheme", loc(n))
}

func plainString(n *Node) (string, bool) {
	if n == nil || n.Kind != KindString || n.Truncated {
		return "", false
	}
	return n.String, true
}

func plainStringAnd(n *Node, ok bool) (string, bool) {
	s, sok := plainString(n)
	return s, ok && sok
}

func loc(n *Node) model.Loc {
	return model.Loc{Line: n.Start.Line, Col: n.Start.Column, Offset: n.StartOffset, End: n.EndOffset}
}

// scalar converts a string-valued field: null when absent, Unknown when it is
// not a complete string.
func scalar(n *Node, keyName string) model.Value {
	if n == nil {
		return model.NewNull(model.Loc{})
	}
	if s, ok := plainString(n); ok {
		return model.NewString(s, keyName, loc(n))
	}
	return model.NewUnknown(reasonUnparsed, loc(n))
}

// list converts an array field: empty when absent, Unknown when not an array.
func list(n *Node) model.Value {
	if n == nil {
		return model.NewList(nil, model.Loc{})
	}
	if n.Kind != KindArray {
		return model.NewUnknown(reasonUnparsed, loc(n))
	}
	items := make([]model.Value, len(n.Elements))
	for i, it := range n.Elements {
		items[i] = treeValue(it, "")
	}
	return model.NewList(items, loc(n))
}

// argList converts args. The argument after a flag is checked under the name
// of the flag, so that --token VALUE is a secret where --token=VALUE is one;
// an argument that starts with -- is a flag of its own, not a value.
func argList(n *Node) model.Value {
	if n == nil || n.Kind != KindArray {
		return list(n)
	}
	items, flag := make([]model.Value, len(n.Elements)), ""
	for i, it := range n.Elements {
		s, _ := plainString(it)
		if strings.HasPrefix(s, "--") {
			flag = ""
		}
		items[i] = credential(it, flag)
		flag = ""
		if strings.HasPrefix(s, "-") && !strings.Contains(s, "=") {
			flag = strings.TrimLeft(s, "-")
		}
	}
	return model.NewList(items, loc(n))
}

// credentials converts a map field whose values may be credentials: object,
// with every value converted by credential.
func credentials(n *Node) model.Value {
	if n == nil || n.Kind != KindObject {
		return object(n)
	}
	members := make([]model.Member, len(n.Members))
	for i, m := range n.Members {
		members[i] = model.Member{Key: m.Name, Value: credential(m.Value, m.Name)}
	}
	return model.NewMap(members, loc(n))
}

// credential is treeValue that also checks a number and the elements of an
// array under keyName: a client may read "PASSWORD": 12345678 as a string.
func credential(n *Node, keyName string) model.Value {
	switch n.Kind {
	case KindNumber:
		v := model.NewString(n.Number, keyName, loc(n))
		if _, ok := v.Secret(); ok {
			return v
		}
	case KindArray:
		items := make([]model.Value, len(n.Elements))
		for i, it := range n.Elements {
			items[i] = credential(it, keyName)
		}
		return model.NewList(items, loc(n))
	case KindObject:
		return credentials(n)
	case KindNull, KindBool, KindString:
	}
	return treeValue(n, keyName)
}

// object converts a map field: empty when absent, Unknown when not an object.
func object(n *Node) model.Value {
	if n == nil {
		return model.NewMap(nil, model.Loc{})
	}
	if n.Kind != KindObject {
		return model.NewUnknown(reasonUnparsed, loc(n))
	}
	members := make([]model.Member, len(n.Members))
	for i, m := range n.Members {
		members[i] = model.Member{Key: m.Name, Value: treeValue(m.Value, m.Name)}
	}
	return model.NewMap(members, loc(n))
}

// objectKeys returns the distinct member names of an object in document
// order, or nil.
func objectKeys(n *Node) []string {
	if n == nil || n.Kind != KindObject {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, m := range n.Members {
		if !seen[m.Name] {
			seen[m.Name] = true
			out = append(out, m.Name)
		}
	}
	return out
}

func names(ss []string) model.Value {
	items := make([]model.Value, len(ss))
	for i, s := range ss {
		items[i] = model.NewString(s, "", model.Loc{})
	}
	return model.NewList(items, model.Loc{})
}

// treeValue converts any tree value. keyName is the key that holds it, for
// secrets.Detect. A truncated string is Unknown (scan-engine §3.4).
func treeValue(n *Node, keyName string) model.Value {
	switch n.Kind {
	case KindNull:
		return model.NewNull(loc(n))
	case KindBool:
		return model.NewBool(n.Bool, loc(n))
	case KindNumber:
		if i, err := strconv.ParseInt(n.Number, 10, 64); err == nil {
			return model.NewInt(i, loc(n))
		}
		return model.NewString(n.Number, keyName, loc(n))
	case KindString:
		return scalar(n, keyName)
	case KindArray:
		return list(n)
	case KindObject:
		return object(n)
	}
	return model.NewUnknown(reasonUnparsed, loc(n))
}
