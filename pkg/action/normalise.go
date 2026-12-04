// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/secruna/secruna/pkg/classify"
	"github.com/secruna/secruna/pkg/mcpid"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

// Errors of Normalise. No message carries content of the payload.
var (
	// ErrPayload is wrapped by the error for a client, an event or a payload that gives no
	// Action. The caller fails closed.
	ErrPayload = errors.New("action: the payload cannot be normalised")
	// ErrEnv is wrapped by the error for an Env without a session mode or a time.
	ErrEnv = errors.New("action: the environment of the hook is incomplete")
)

// Limits of Normalise: those of the schema action-v1 and of guard-classification §3.4.
// Where a list is cut the Action says so (paths_unresolved, a host "<unknown>").
const (
	maxSecrets        = 64       // secrets[]
	maxWhereBytes     = 256      // secrets[].where
	maxCommandBytes   = 64 << 10 // shell.command; a longer command is truncated and not parsed
	maxToolPaths      = 256      // paths of one apply_patch text
	maxWorkspaceRoots = 32       // workspace_roots[]
	maxPaths          = 256      // paths[]
	maxHosts          = 64       // hosts[]
	maxListed         = 256      // mcp.arg_keys[] and shell.segments[]
	maxPathBytes      = 4096     // a path
	maxPointerBytes   = 512      // paths[].arg_pointer
)

const (
	classRead, classUnknown, classPublish = "read", "unknown", "publish"
	opRead, opWrite                       = "read", "write"
	unknownName                           = "<unknown>" // a host or an MCP server that is not known
)

// MCPServer is the launch definition of one MCP server, which the hook read from the
// configuration of the client (guard-classification §3.4). It carries names only.
type MCPServer struct {
	// Entry is the definition in the form pkg/mcpid hashes.
	Entry mcpid.Entry
	// Source is where the definition is configured: user, project, local, plugin, managed.
	Source string
}

// Env is what Normalise needs besides the payload. The hook fills it; Normalise reads no
// environment variable, no clock and no client configuration itself.
type Env struct {
	// OS is the operating system whose path rules apply: linux, darwin or windows.
	OS string
	// Home is the home directory from the account database of the operating system.
	Home string
	// Vars is the environment of the hook process, for the variables a path may name (§4.2).
	Vars map[string]string
	// Mode and ModeSource are the session mode and where it was detected (guard-runtime).
	Mode, ModeSource string
	// Time is the local time of the device. Normalise has no clock.
	Time *schema.ActionTime
	// ClientVersion is the version of the install manifest, for a payload without one.
	ClientVersion string
	// WorkspaceRoots are roots besides the repository root and those of the payload (§4.4).
	WorkspaceRoots []string
	// Identity is the verified membership of an enrolled device, or nil.
	Identity *schema.Identity
	// MCPServers are the launch definitions of the client's MCP servers by server name.
	MCPServers map[string]MCPServer

	host *hostFS                         // the file system of path resolution; tests replace it
	repo func(cwd string) (Repo, string) // the repository and its raw remote URL; tests replace it
}

// hookPayload holds the members of a hook payload that Normalise reads, by the names the
// three clients use (guard-classification §3). Decoding per client and event belongs to
// the adapter tasks; until then one reader takes every known name.
type hookPayload struct {
	SessionID      string   `json:"session_id"`
	ConversationID string   `json:"conversation_id"`
	CursorVersion  string   `json:"cursor_version"`
	CWD            string   `json:"cwd"`
	Roots          []string `json:"workspace_roots"`
	Permission     string   `json:"permission_mode"`
	AgentType      string   `json:"agent_type"`
	Tool           string   `json:"tool_name"`
	ToolUseID      string   `json:"tool_use_id"`
	Server         struct {
		Name   string `json:"name"`
		Source string `json:"source"`
	} `json:"mcp_server"`
	ServerName string `json:"mcp_server_name"`
	URL        string `json:"url"`
	ServerURL  string `json:"mcp_server_url"`
	Command    string `json:"command"`

	top map[string]json.RawMessage
}

// input returns the action input: tool_input, the object inside a tool_input that is a JSON
// string (Cursor beforeMCPExecution), or the object of the members the row lists (§2.1).
func (p hookPayload) input(row clientRow) []byte {
	raw, ok := p.top["tool_input"]
	switch {
	case ok && len(raw) > 0 && raw[0] == '"':
		var s string
		_ = json.Unmarshal(raw, &s) // raw is a valid JSON string; InputSHA256 refuses what is inside
		return []byte(s)
	case ok && string(raw) != "null":
		return raw
	}

	obj := map[string]json.RawMessage{}
	for _, name := range row.Input {
		if v, ok := p.top[name]; ok {
			obj[name] = v
		}
	}
	doc, _ := json.Marshal(obj) // raw messages of a decoded document
	return doc
}

// builder assembles one Action.
type builder struct {
	a      *Action
	p      hookPayload
	row    clientRow
	env    Env
	ctx    PathContext
	host   hostFS
	input  map[string]any
	remote string // the raw URL of the repository's remote, for git push
}

// Normalise maps the payload of a hook event of a client to the normalised Action
// (guard-classification §1, §2): kind and fields from the mapping of clientmap.yaml (§3),
// normalised paths (§4), repository identity (§5), the shell classification (§6), the hosts
// (§7), the secret findings over the locations of §8.6 and the MCP server identity (§3.4).
// A tool that the mapping does not know is kind other (§3.5).
//
// It returns the zero Action and an error wrapping ErrPayload, ErrInput, ErrEnv or
// ErrClientMap for what it cannot read, and for a result that the schema action-v1 cannot
// hold; the caller then fails closed. Its only I/O is that of NormalisePath and RepoIdentity.
func Normalise(client, event string, payload []byte, env Env) (Action, error) {
	sources := []string{"env_explicit", "env_ci", "client_permission_mode", "client_process", "client_session_start", "default"}
	switch {
	case !knownClient(client):
		return Action{}, fmt.Errorf("%w: unknown client", ErrPayload)
	case event == "" || len(event) > 64 || !utf8.ValidString(event):
		return Action{}, fmt.Errorf("%w: no usable event name", ErrPayload)
	case len(payload) > MaxInputSize:
		return Action{}, fmt.Errorf("%w: larger than %d bytes", ErrPayload, MaxInputSize)
	case (env.Mode != "interactive" && env.Mode != "unattended") || !slices.Contains(sources, env.ModeSource) || env.Time == nil:
		return Action{}, fmt.Errorf("%w: session mode or time", ErrEnv)
	}

	mapping, err := loadClientMap()
	if err != nil {
		return Action{}, err
	}

	var p hookPayload
	if json.Unmarshal(payload, &p.top) != nil || p.top == nil || json.Unmarshal(payload, &p) != nil {
		return Action{}, fmt.Errorf("%w: not a JSON object with members of the expected types", ErrPayload)
	}

	row := mapping.lookup(client, event, p.Tool)
	now := *env.Time
	a := Action{
		Schema: "secruna.action/v1", Client: client, ClientVersion: cmp.Or(p.CursorVersion, env.ClientVersion),
		NativeEvent: event, NativeTool: p.Tool, ToolUseID: p.ToolUseID, Kind: row.Kind, Time: &now, Identity: env.Identity,
		Session: schema.Session{ID: cmp.Or(p.SessionID, p.ConversationID), Mode: env.Mode, ModeSource: env.ModeSource, AgentType: p.AgentType},
	}
	if row.NativeTool != "" {
		a.NativeTool = strings.ReplaceAll(row.NativeTool, "{tool}", p.Tool)
	}
	if a.NativeTool == "" {
		return Action{}, fmt.Errorf("%w: no tool name", ErrPayload)
	}
	if client != "cursor" {
		a.Session.ClientPermission = p.Permission
	}

	b := builder{a: &a, p: p, row: row, env: env, ctx: PathContext{OS: env.OS, Home: env.Home, Env: env.Vars}, host: realFS()}
	if env.host != nil {
		b.host = *env.host
	}
	b.host = memoFS(b.host) // the paths of one call share their directories

	input := p.input(row)
	if a.InputSHA256, err = InputSHA256(input); err != nil {
		return Action{}, err
	}
	if json.Unmarshal(input, &b.input) != nil {
		return Action{}, ErrInput
	}
	if err := b.place(); err != nil {
		return Action{}, err
	}

	switch row.Kind {
	case kindShell:
		err = b.shell()
	case kindFileRead:
		b.file(opRead)
	case kindFileWrite:
		b.file(opWrite)
	case kindFetch:
		err = b.fetch()
	case kindMCP:
		b.mcp(input)
	}
	if err != nil {
		return Action{}, err
	}

	b.secrets()
	if a.Fingerprint, err = Fingerprint(a); err != nil {
		return Action{}, fmt.Errorf("%w: %w", ErrPayload, err)
	}
	if !b.withinLimits() {
		return Action{}, fmt.Errorf("%w: a member is longer than action-v1 allows", ErrPayload)
	}
	return a, nil
}

// withinLimits keeps the Action inside the limits of the schema action-v1 without validating
// it (compiling the schema costs more than the whole budget of §1 rule 4). More paths or
// hosts than the schema holds are cut and marked: paths_unresolved, or a last host
// "<unknown>". It reports false for a text member, an argument list or a segment list that
// is too long. Lengths are in bytes where the schema counts characters, which is stricter.
func (b *builder) withinLimits() bool {
	a := b.a
	if len(a.Paths) > maxPaths {
		a.Paths, a.PathsUnresolved = a.Paths[:maxPaths], true
	}
	if len(a.Hosts) > maxHosts {
		a.Hosts = append(a.Hosts[:maxHosts-1:maxHosts-1], schema.HostRef{Host: unknownName})
	}

	mcp, fetch, shell := cmp.Or(a.MCP, &schema.ActionMCP{}), cmp.Or(a.Fetch, &schema.Fetch{}), cmp.Or(a.Shell, &schema.ActionShell{})
	ok := len(a.ClientVersion) <= 64 && len(a.NativeTool) <= 256 && len(a.ToolUseID) <= 256 && len(a.Session.ID) <= 256 &&
		len(a.Session.ClientPermission) <= 64 && len(a.Session.AgentType) <= 128 && len(mcp.Server) <= 256 &&
		len(mcp.Tool) <= 256 && len(mcp.ServerSource) <= 32 && len(mcp.ArgKeys) <= maxListed && len(fetch.URL) <= 8192 &&
		len(shell.Segments) <= maxListed
	for _, key := range mcp.ArgKeys {
		ok = ok && len(key) <= 256
	}
	for _, seg := range shell.Segments {
		ok = ok && len(seg.Program) <= 256 && *seg.Depth <= classify.MaxDepth
		for _, w := range seg.Wrappers {
			ok = ok && len(w) <= 64
		}
	}
	return ok
}

// place sets cwd, repo and workspace_roots (§2.1, §4.4, §5).
func (b *builder) place() error {
	raw := b.p.CWD
	if raw == "" && len(b.p.Roots) > 0 {
		raw = b.p.Roots[0]
	}
	cwd, info := b.resolve(raw, "")
	if info.Unresolved || len(cwd) > maxPathBytes {
		return fmt.Errorf("%w: no usable working directory", ErrPayload)
	}

	repoOf := b.env.repo
	if repoOf == nil {
		repoOf = diskRepo
	}
	b.a.CWD = cwd
	b.a.Repo, b.remote = repoOf(cwd)
	b.a.WorkspaceRoots = []string{cmp.Or(b.a.Repo.Root, cwd)}
	for _, r := range slices.Concat(b.p.Roots, b.env.WorkspaceRoots) {
		root, info := b.resolve(r, "")
		if !info.Unresolved && len(root) <= maxPathBytes && !slices.Contains(b.a.WorkspaceRoots, root) &&
			len(b.a.WorkspaceRoots) < maxWorkspaceRoots {
			b.a.WorkspaceRoots = append(b.a.WorkspaceRoots, root)
		}
	}
	return nil
}

// diskRepo is the repository of cwd and the raw URL of its remote, which RepoIdentity does
// not keep. The URL is read from <root>/.git/config only: a linked work tree has none here.
func diskRepo(cwd string) (Repo, string) {
	repo := RepoIdentity(cwd)
	if repo.Root == "" {
		return repo, ""
	}
	data, _ := readCapped(filepath.Join(filepath.FromSlash(repo.Root), ".git", "config"), maxGitConfigBytes)
	return repo, parseGitConfig(data).remoteURL()
}

func (b *builder) resolve(p, cwd string) (string, PathInfo) {
	ctx := b.ctx
	ctx.Cwd = cwd
	return normalisePath(p, ctx, b.host)
}

// path returns the reference for a path word. A word that cannot be normalised, or that the
// schema cannot hold, gives none and marks the Action (§4.3).
func (b *builder) path(word, cwd, op, source, pointer string) (schema.PathRef, bool) {
	p, info := b.resolve(word, cwd)
	if info.Unresolved || len(p) > maxPathBytes || len(pointer) > maxPointerBytes {
		b.a.PathsUnresolved = true
		return schema.PathRef{}, false
	}
	ref := schema.PathRef{Path: p, Op: op, Source: source, Exists: &info.Exists, ArgPointer: pointer}
	if info.SymlinkResolved {
		ref.SymlinkResolved = &info.SymlinkResolved
	}
	return ref, true
}

// file sets the paths of a file tool: the first path member of the row that is present, or
// the files an apply_patch text names (§3.1, §3.3). No readable path is an unresolved path.
func (b *builder) file(op string) {
	var words []string
	if text, ok := b.input[b.row.Patch].(string); ok && b.row.Patch != "" {
		for line := range strings.Lines(text) {
			for _, marker := range []string{"*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: "} {
				if rest, ok := strings.CutPrefix(line, marker); ok && len(words) <= maxToolPaths {
					words = append(words, strings.TrimSpace(rest))
				}
			}
		}
	}
	for _, key := range b.row.Paths {
		if s, ok := b.input[key].(string); ok {
			words = []string{s}
			break
		}
	}

	if len(words) == 0 || len(words) > maxToolPaths {
		b.a.PathsUnresolved = true
		words = words[:min(len(words), maxToolPaths)]
	}
	for _, w := range words {
		if ref, ok := b.path(w, b.a.CWD, op, "tool", ""); ok {
			b.a.Paths = append(b.a.Paths, ref)
		}
	}
}

// fetch sets the fetch member and the host of its URL (§3.1, §7).
func (b *builder) fetch() error {
	raw, ok := b.input[b.row.URL].(string)
	if !ok {
		return fmt.Errorf("%w: the URL of the fetch is not a string", ErrPayload)
	}
	host, ok := urlHost(raw, "tool", true)
	if !ok {
		host = schema.HostRef{Host: unknownName}
	}
	b.a.Fetch, b.a.Hosts = &schema.Fetch{URL: raw, Method: "GET"}, append(b.a.Hosts, host)
	return nil
}

// urlHost returns the host reference of an absolute URL of a network scheme, normalised by
// §7.1 without the IDNA step: a host that is not already in ASCII form is "<unknown>". The
// port is the one of the URL, or with defaultPort the default of the scheme.
func urlHost(raw, source string, defaultPort bool) (schema.HostRef, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return schema.HostRef{}, false
	}
	standard, known := map[string]int{"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21, "ssh": 22, "git": 9418}[u.Scheme]
	if !known {
		return schema.HostRef{}, false
	}
	host, ok := cleanHost(u.Hostname())
	if !ok {
		return schema.HostRef{Host: unknownName}, true
	}

	ref := schema.HostRef{Host: host, Scheme: u.Scheme, Source: source}
	if port, err := strconv.Atoi(u.Port()); err == nil && port >= 1 && port <= 65535 {
		ref.Port = port
	} else if defaultPort {
		ref.Port = standard
	}
	return ref, true
}

// cleanHost lower-cases a host, removes a trailing dot and brackets an IPv6 address. It
// reports false for a host that hosts[].host of action-v1 cannot hold.
func cleanHost(host string) (string, bool) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	allowed := "abcdefghijklmnopqrstuvwxyz0123456789.-"
	if strings.Contains(host, ":") {
		host, allowed = "["+host+"]", "0123456789abcdef:.[]"
	}
	return host, host != "" && len(host) <= 253 && strings.Trim(host, allowed) == ""
}

func addHost(hosts []schema.HostRef, h schema.HostRef) []schema.HostRef {
	if slices.Contains(hosts, h) {
		return hosts
	}
	return append(hosts, h)
}

// mcp sets the mcp member: server and tool name, the launch identity with its source, the
// argument keys and values, and the paths and hosts inside the arguments (§3.4).
func (b *builder) mcp(input []byte) {
	server, tool := cmp.Or(b.p.Server.Name, b.p.ServerName), b.p.Tool
	if rest, ok := strings.CutPrefix(tool, "mcp__"); ok {
		if named, ok := strings.CutPrefix(rest, server+"__"); ok && server != "" {
			tool = named
		} else {
			server, tool, _ = strings.Cut(rest, "__")
			if b.a.Client == "codex" {
				server, tool = b.configuredPrefix(rest, server, tool)
			}
		}
	}

	m := &schema.ActionMCP{
		Server: cmp.Or(server, unknownName), ServerSource: b.p.Server.Source, Tool: tool,
		ArgKeys: slices.Sorted(maps.Keys(b.input)), Args: input, IdentitySource: "unavailable",
	}
	b.a.MCP = m

	// The identity: the configured definition of that name, accepted only when the payload's
	// mcp_server.source (when present) is its source, and for a Cursor payload only when its URL
	// or launch command is the one of the payload; else the payload alone; else none.
	payloadURL := cmp.Or(b.p.URL, b.p.ServerURL)
	def, configured := b.env.MCPServers[server]
	launch := strings.TrimSpace(strings.Join(append([]string{def.Entry.Command}, def.Entry.Args...), " "))
	sameURL, sameCommand := payloadURL != "" && payloadURL == def.Entry.URL, b.p.Command != "" && b.p.Command == launch
	if b.a.Client == "cursor" {
		configured = configured && (sameURL || sameCommand)
	} else {
		configured = configured && (b.p.Server.Source == "" || b.p.Server.Source == def.Source) &&
			((payloadURL == "" && b.p.Command == "") || sameURL || sameCommand)
	}
	entry, ctx := mcpid.Entry{}, mcpid.Context{Home: b.env.Home}
	switch {
	case configured:
		entry, m.IdentitySource, m.ServerSource = def.Entry, "client_config", cmp.Or(m.ServerSource, def.Source)
		if def.Source == "project" || def.Source == "local" {
			ctx.Workspace = b.a.Repo.Root
		}
	case payloadURL != "":
		entry, m.IdentitySource = mcpid.Entry{Transport: "http", URL: payloadURL}, "payload_url"
	case b.p.Command != "":
		if parsed, err := classify.Parse(b.p.Command); err == nil && len(parsed.Segments) == 1 {
			entry = mcpid.Entry{Command: parsed.Segments[0].Program, Args: parsed.Segments[0].Args}
			m.IdentitySource = "payload_command"
		}
	}
	if id, err := mcpid.LaunchID(entry, ctx); err == nil {
		m.ServerIdentity = id.ID
	} else {
		m.IdentitySource = "unavailable"
	}

	if host, ok := urlHost(payloadURL, "tool", true); ok {
		b.a.Hosts = append(b.a.Hosts, host)
	}
	b.mcpArgs()
}

// configuredPrefix matches the configured server names longest-first against the rest of a
// Codex tool name, so that a server name holding "__" is not cut at its first "__" (§3.4). It
// returns server and tool unchanged when no configured name followed by "__" and a tool is a
// prefix of rest.
func (b *builder) configuredPrefix(rest, server, tool string) (string, string) {
	names := slices.SortedFunc(maps.Keys(b.env.MCPServers), func(x, y string) int {
		return cmp.Or(cmp.Compare(len(y), len(x)), strings.Compare(x, y))
	})
	for _, name := range names {
		if named, ok := strings.CutPrefix(rest, name+"__"); ok && name != "" && named != "" {
			return name, named
		}
	}

	return server, tool
}

// secrets searches the action input for secrets (§8.6): the command line as "command", the
// fetch URL as "url", every other string as tool_input.<dotted key path>.
func (b *builder) secrets() {
	for _, key := range slices.Sorted(maps.Keys(b.input)) {
		where := "tool_input." + key
		if b.row.Kind == kindShell && key == b.row.Command {
			where = "command"
		} else if b.row.Kind == kindFetch && key == b.row.URL {
			where = "url"
		}
		b.scan(b.input[key], key, where)
	}
}

func (b *builder) scan(v any, key, where string) {
	switch t := v.(type) {
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(t)) {
			b.scan(t[k], k, where+"."+k)
		}
	case []any:
		for i, item := range t {
			b.scan(item, key, where+"["+strconv.Itoa(i)+"]")
		}
	case string:
		if len(b.a.Secrets) >= maxSecrets {
			return
		}
		for _, m := range secrets.Detect(t, key) {
			if len(b.a.Secrets) < maxSecrets {
				sum := sha256.Sum256([]byte(t[m.Start:m.End]))
				b.a.Secrets = append(b.a.Secrets, schema.Secret{
					Pattern: m.Pattern, Where: cut(where, maxWhereBytes), Fingerprint: "sha256:" + hex.EncodeToString(sum[:]),
				})
			}
		}
	}
}

// cut returns s shortened to at most limit bytes at a character boundary.
func cut(s string, limit int) string {
	for len(s) > limit {
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
	}
	return s
}

// shell sets the shell member. INTERIM: pkg/classify has no Classify function and no
// classification table yet, only the parsing and unwrapping core. Until it has, the segments
// come from classify.Unwrap and the class from the few rules of segment below; every segment
// they do not know is class unknown, never read or local. A command that does not parse, that
// is longer than 64 KiB or that is not POSIX shell is class unknown with an unresolved path.
func (b *builder) shell() error {
	cmd, ok := b.input[b.row.Command].(string)
	if !ok {
		return fmt.Errorf("%w: the command is not a string", ErrPayload)
	}
	sh := &schema.ActionShell{Command: cmd, Dialect: cmp.Or(b.row.Dialect, dialectPosix), Class: classUnknown}
	b.a.Shell = sh

	effs, err := classify.Unwrap(cmd)
	var limit *classify.LimitError
	switch {
	case len(cmd) > maxCommandBytes:
		sh.Command, sh.Truncated, sh.Tags = cut(cmd, maxCommandBytes), new(true), []string{classify.TagIndirection}
	case sh.Dialect != dialectPosix:
		sh.ParseError = "dialect"
	case errors.As(err, &limit):
		sh.ParseError = "limit"
	case err != nil:
		sh.ParseError = "syntax"
	}
	if sh.Truncated != nil || sh.ParseError != "" {
		b.a.PathsUnresolved = true
		return nil
	}

	rank := map[string]int{classRead: 0, "local": 1, classUnknown: 2, classPublish: 3, "outbound": 4}
	dir := tracked{cwd: b.a.CWD}
	var walk func(effs []classify.Effective)
	walk = func(effs []classify.Effective) {
		for _, e := range effs {
			seg := b.segment(e, &dir)
			if len(sh.Segments) == 0 || rank[seg.Class] > rank[sh.Class] {
				sh.Class = seg.Class
			}
			if !slices.Contains(sh.Programs, seg.Program) {
				sh.Programs = append(sh.Programs, seg.Program)
			}
			for _, h := range seg.Hosts {
				b.a.Hosts = addHost(b.a.Hosts, h)
			}
			sh.Segments, sh.Tags, b.a.Paths = append(sh.Segments, seg), append(sh.Tags, seg.Tags...), append(b.a.Paths, seg.Paths...)
			walk(e.Inner)
		}
	}
	walk(effs)
	sh.Tags = slices.Compact(slices.Sorted(slices.Values(sh.Tags)))
	return nil
}

// tracked is the working directory across the segments of a command line (§4.2 step 4). Only
// a cd at depth 0 moves it. After a cd that cannot be followed it is not known (lost); after
// a cd in a subshell, substitution or shell body it is not known for nested segments (deepLost).
type tracked struct {
	cwd            string
	lost, deepLost bool
}

// segment maps one unwrapped segment and applies the interim rules: cd (tracked, and class
// unknown when it leaves the workspace roots; pushd and popd lose the directory), git push
// (publish), curl (publish with a write marker), and the redirection paths of §4.1.
func (b *builder) segment(e classify.Effective, dir *tracked) schema.Segment {
	depth := e.Depth
	seg := schema.Segment{
		Program: e.Program, Class: classUnknown, Tags: slices.Clone(e.Tags), CWD: dir.cwd, Wrappers: e.Wrappers,
		Depth: &depth, Paths: []schema.PathRef{}, Hosts: []schema.HostRef{},
	}
	base := dir.cwd
	if (depth == 0 && dir.lost) || (depth > 0 && dir.deepLost) {
		base = ""
	}

	switch e.Program {
	case "cd", "pushd", "popd":
		b.cd(e, &seg, dir, base)
	case "git":
		b.gitPush(e.Args, &seg)
	case "curl":
		curl(e.Args, &seg)
	}

	for _, r := range e.Source.Redirs {
		op := map[string]string{">": opWrite, ">>": opWrite, ">|": opWrite, "&>": opWrite, "&>>": opWrite, "<>": opWrite, "<": opRead}[r.Op]
		if op == "" || slices.Contains([]string{"/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty"}, r.Target) {
			continue
		}
		if ref, ok := b.path(r.Target, base, op, "redirection", ""); ok {
			seg.Paths = append(seg.Paths, ref)
		}
	}
	if slices.Contains(seg.Tags, classify.TagNetwork) && len(seg.Hosts) == 0 {
		seg.Hosts = append(seg.Hosts, schema.HostRef{Host: unknownName}) // §7.2, PR-21
	}
	seg.Tags = slices.Compact(slices.Sorted(slices.Values(seg.Tags)))
	return seg
}

func (b *builder) cd(e classify.Effective, seg *schema.Segment, dir *tracked, base string) {
	target := "~"
	if i := slices.IndexFunc(e.Args, func(a string) bool { return a == "-" || !strings.HasPrefix(a, "-") }); i >= 0 {
		target = e.Args[i]
	}
	ref, ok := b.path(target, base, opRead, "cd", "")
	switch {
	case !ok || target == "-" || e.Program != "cd": // the previous directory and the directory stack are not tracked
		b.a.PathsUnresolved = true
		dir.lost, dir.deepLost = dir.lost || e.Depth == 0, true
		return
	case e.Depth == 0:
		dir.cwd, dir.lost, dir.deepLost = ref.Path, false, false
	default:
		dir.deepLost = true
	}

	seg.Paths = append(seg.Paths, ref)
	seg.Class, seg.Rule = classUnknown, "builtin.cd-outside"
	for _, root := range b.a.WorkspaceRoots {
		if ref.Path == root || strings.HasPrefix(ref.Path, root+"/") {
			seg.Class, seg.Rule = classRead, "builtin.cd"
		}
	}
}

// gitPush applies the table rows git.push-force and git.push; every other git command stays
// unknown. The host is that of a URL or scp-form argument, of the repository's remote when
// the remote word is origin or absent, and "<unknown>" otherwise (§7.2 git_remote).
func (b *builder) gitPush(args []string, seg *schema.Segment) {
	sub := slices.IndexFunc(args, func(a string) bool { return !strings.HasPrefix(a, "-") })
	if sub < 0 || args[sub] != "push" {
		return
	}
	seg.Subcommand, seg.Class, seg.Rule = "push", classPublish, "git.push"
	seg.Tags = append(seg.Tags, classify.TagNetwork)

	remote, named, force := b.remote, false, false
	for _, w := range args[sub+1:] {
		option, _, _ := strings.Cut(w, "=")
		switch {
		case slices.Contains([]string{"-f", "--force", "--force-with-lease", "--force-if-includes", "--mirror", "-d", "--delete", "--prune"}, option):
			force = true
		case strings.HasPrefix(w, "-"):
		case !named:
			if named = true; w != "origin" {
				remote = w
			}
		case strings.HasPrefix(w, "+") || strings.HasPrefix(w, ":"):
			force = true
		}
	}
	if force {
		seg.Rule = "git.push-force"
		seg.Tags = append(seg.Tags, "history_rewrite", "destructive")
	}

	if host, ok := urlHost(remote, "git_remote", false); ok {
		seg.Hosts = append(seg.Hosts, host)
	} else if at, _, ok := strings.Cut(remote, ":"); ok && !strings.Contains(remote, "://") && !strings.Contains(at, "/") {
		if host, ok := cleanHost(at[strings.LastIndex(at, "@")+1:]); ok && len(host) > 1 {
			seg.Hosts = append(seg.Hosts, schema.HostRef{Host: host, Scheme: "ssh", Source: "git_remote"})
		}
	}
}

// curl applies the table row curl.any with the http-client rule of §6.6: unknown, and publish
// with a write marker (a method other than GET and HEAD, a body or an upload).
func curl(args []string, seg *schema.Segment) {
	seg.Rule = "curl.any"
	seg.Tags = append(seg.Tags, classify.TagNetwork)
	for i, w := range args {
		if host, ok := urlHost(w, "url", true); ok {
			seg.Hosts = addHost(seg.Hosts, host)
			continue
		}

		method, isMethod := strings.CutPrefix(w, "--request=")
		switch {
		case (w == "-X" || w == "--request") && i+1 < len(args):
			method, isMethod = args[i+1], true
		case !isMethod && strings.HasPrefix(w, "-X") && len(w) > 2:
			method, isMethod = w[2:], true
		}
		body := strings.HasPrefix(w, "--data") || strings.HasPrefix(w, "--form") || strings.HasPrefix(w, "--json") ||
			strings.HasPrefix(w, "--upload-file") || (!strings.HasPrefix(w, "--") &&
			(strings.HasPrefix(w, "-d") || strings.HasPrefix(w, "-F") || strings.HasPrefix(w, "-T")))
		if body || (isMethod && !strings.EqualFold(method, "GET") && !strings.EqualFold(method, "HEAD")) {
			seg.Class = classPublish
		}
	}
}
