// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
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
	// ErrEnv is wrapped by the error for an Env without a session mode or a time, or with a
	// time or an identity that action-v1 cannot hold.
	ErrEnv = errors.New("action: the environment of the hook is incomplete or invalid")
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
	maxOffsetMin      = 840      // time.utc_offset_min, in both directions
	maxTeamBytes      = 128      // identity.teams[]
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
	// Time is the local time of the device. Normalise has no clock; it refuses a time that does
	// not exist or whose weekday is that of another date.
	Time *schema.ActionTime
	// ClientVersion is the version of the install manifest, for a payload without one.
	ClientVersion string
	// WorkspaceRoots are roots besides the repository root and those of the payload (§4.4).
	WorkspaceRoots []string
	// Identity is the verified membership of an enrolled device, or nil. The caller verifies it;
	// Normalise checks only the form of its members.
	Identity *schema.Identity
	// MCPServers are the launch definitions of the client's MCP servers by server name.
	MCPServers map[string]MCPServer
	// Lookups is the memory of file-system answers of the hook call, shared with the PathContext of
	// its later steps; nil: Normalise remembers for itself only.
	Lookups *Lookups

	host *hostFS                         // the file system of path resolution; tests replace it
	repo func(cwd string) (Repo, string) // the repository and the text of its config; tests replace it
}

// hookPayload holds the members of a hook payload that Normalise reads, by the names the
// three clients use (guard-classification §3). Decoding per client and event belongs to
// the adapter tasks; until then one reader takes every known name.
type hookPayload struct {
	SessionID, ConversationID  string
	CursorVersion              string
	CWD                        string
	Roots                      []string
	Permission, AgentType      string
	Tool, ToolUseID            string
	Server                     struct{ Name, Source string }
	ServerName, URL, ServerURL string
	Command                    string

	top map[string]json.RawMessage
}

// decode reads the members by their exact names. It reports false for a payload that is not
// one JSON object, that repeats a member, or that has a member of another type than expected.
func (p *hookPayload) decode(payload []byte) bool {
	top, ok := uniqueMembers(payload)
	if !ok {
		return false
	}
	p.top = top

	server := map[string]json.RawMessage{}
	if raw, ok := top["mcp_server"]; ok && string(raw) != "null" {
		if server, ok = uniqueMembers(raw); !ok {
			return false
		}
	}
	return readMembers(top, map[string]any{
		"session_id": &p.SessionID, "conversation_id": &p.ConversationID, "cursor_version": &p.CursorVersion, "cwd": &p.CWD,
		"workspace_roots": &p.Roots, "permission_mode": &p.Permission, "agent_type": &p.AgentType, "tool_name": &p.Tool,
		"tool_use_id": &p.ToolUseID, "mcp_server_name": &p.ServerName, "url": &p.URL, "mcp_server_url": &p.ServerURL, "command": &p.Command,
	}) && readMembers(server, map[string]any{"name": &p.Server.Name, "source": &p.Server.Source})
}

// uniqueMembers returns the members of the JSON object doc. It reports false for any other document
// and for a repeated member, of which encoding/json would keep the last.
func uniqueMembers(doc []byte) (map[string]json.RawMessage, bool) {
	dec, out := json.NewDecoder(bytes.NewReader(doc)), map[string]json.RawMessage{}
	if start, err := dec.Token(); err != nil || start != json.Delim('{') {
		return nil, false
	}
	for dec.More() {
		var value json.RawMessage
		token, err := dec.Token()
		name, ok := token.(string)
		if _, repeated := out[name]; err != nil || !ok || repeated || dec.Decode(&value) != nil {
			return nil, false
		}
		out[name] = value
	}
	if _, err := dec.Token(); err != nil { // the closing brace
		return nil, false
	}
	_, err := dec.Token()
	return out, errors.Is(err, io.EOF)
}

// readMembers decodes the members that dst names into its pointers; an absent or null member leaves
// the zero value.
func readMembers(from map[string]json.RawMessage, dst map[string]any) bool {
	for name, ptr := range dst {
		if raw, ok := from[name]; ok && json.Unmarshal(raw, ptr) != nil {
			return false
		}
	}
	return true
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
	a         *Action
	p         hookPayload
	row       clientRow
	env       Env
	ctx       PathContext
	host      hostFS
	input     map[string]any
	gitConfig string // the text of the repository's config, for the hosts of git commands
	redirs    int    // the redirections resolved so far
}

// Normalise maps the payload of a hook event of a client to the normalised Action
// (guard-classification §1, §2): kind and fields from the mapping of clientmap.yaml (§3),
// normalised paths (§4), repository identity (§5), the shell classification (§6), the hosts
// (§7), the secret findings over the locations of §8.6 and the MCP server identity (§3.4).
// A tool that the mapping does not know is kind other (§3.5).
//
// It returns the zero Action and an error wrapping ErrPayload, ErrInput, ErrEnv or
// ErrClientMap for what it cannot read, and for a result that the schema action-v1 cannot
// hold; the caller then fails closed. Its only I/O is reading: that of NormalisePath and
// RepoIdentity, and the read of the config of the repository for the remotes of git commands
// (diskRepo, §1 rule 1).
func Normalise(client, event string, payload []byte, env Env) (Action, error) {
	sources := []string{"env_explicit", "env_ci", "client_permission_mode", "client_process", "client_session_start", "default"}
	switch {
	case !knownClient(client):
		return Action{}, fmt.Errorf("%w: unknown client", ErrPayload)
	case event == "" || len(event) > 64 || !utf8.ValidString(event):
		return Action{}, fmt.Errorf("%w: no usable event name", ErrPayload)
	case len(payload) > MaxInputSize:
		return Action{}, fmt.Errorf("%w: larger than %d bytes", ErrPayload, MaxInputSize)
	case (env.Mode != "interactive" && env.Mode != "unattended") || !slices.Contains(sources, env.ModeSource) || !validTime(env.Time):
		return Action{}, fmt.Errorf("%w: session mode or time", ErrEnv)
	case !validIdentity(env.Identity):
		return Action{}, fmt.Errorf("%w: identity", ErrEnv)
	}

	mapping, err := loadClientMap()
	if err != nil {
		return Action{}, err
	}

	var p hookPayload
	if !p.decode(payload) {
		return Action{}, fmt.Errorf("%w: not a JSON object with unique members of the expected types", ErrPayload)
	}

	row := mapping.lookup(client, event, p.Tool)
	now, identity := *env.Time, env.Identity
	if identity != nil {
		identity = &schema.Identity{UserID: identity.UserID, DeviceID: identity.DeviceID, Teams: slices.Clone(identity.Teams)}
	}
	a := Action{
		Schema: "secruna.action/v1", Client: client, ClientVersion: cmp.Or(p.CursorVersion, env.ClientVersion),
		NativeEvent: event, NativeTool: p.Tool, ToolUseID: p.ToolUseID, Kind: row.Kind, Time: &now, Identity: identity,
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

	b := builder{a: &a, p: p, row: row, env: env, ctx: PathContext{OS: env.OS, Home: env.Home, Env: env.Vars}}
	switch { // the paths of one call share their directories
	case env.host != nil:
		b.host = memoFS(*env.host)
	case env.Lookups != nil:
		b.host = env.Lookups.host()
	default:
		b.host = memoFS(realFS())
	}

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
	a.Paths = uniquePaths(a.Paths)

	b.secrets()
	if a.Fingerprint, err = Fingerprint(a); err != nil {
		return Action{}, fmt.Errorf("%w: %w", ErrPayload, err)
	}
	if !b.withinLimits() {
		return Action{}, fmt.Errorf("%w: a member is longer than action-v1 allows", ErrPayload)
	}
	return a, nil
}

// validTime reports whether t is a time that action-v1 can hold: a date and time that exist, in
// exactly the layout of the schema, the weekday of that date, and an offset of at most 14 hours.
func validTime(t *schema.ActionTime) bool {
	const layout = "2006-01-02T15:04:05"
	if t == nil || t.UTCOffsetMin < -maxOffsetMin || t.UTCOffsetMin > maxOffsetMin {
		return false
	}
	at, err := time.Parse(layout, t.Local)
	// Parse also takes a fraction of a second and a one-digit hour; Format writes neither.
	return err == nil && at.Format(layout) == t.Local && strings.ToLower(at.Weekday().String()[:3]) == t.Weekday
}

// validIdentity reports whether action-v1 can hold id. A device that is not enrolled has no
// identity, and each member of an identity is optional.
func validIdentity(id *schema.Identity) bool {
	return id == nil || (id.UserID == "" || validID(id.UserID, "usr_")) && (id.DeviceID == "" || validID(id.DeviceID, "dev_")) &&
		!slices.ContainsFunc(id.Teams, func(team string) bool { return len(team) > maxTeamBytes })
}

// validID reports whether id is the prefix and 26 lower-case Crockford base-32 characters.
func validID(id, prefix string) bool {
	tail, ok := strings.CutPrefix(id, prefix)
	return ok && len(tail) == 26 && strings.Trim(tail, "0123456789abcdefghjkmnpqrstvwxyz") == ""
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

// uniquePaths keeps the first reference of each (path, op), as paths[] of action-v1 requires.
func uniquePaths(paths []schema.PathRef) []schema.PathRef {
	if len(paths) < 2 {
		return paths
	}
	seen, out := map[[2]string]bool{}, make([]schema.PathRef, 0, len(paths))
	for _, p := range paths {
		if key := [2]string{p.Path, p.Op}; !seen[key] {
			seen[key], out = true, append(out, p)
		}
	}
	return out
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
		if b.env.host == nil { // a test may replace the path resolution only
			repoCache.getOn(filepath.Clean(cwd), b.host) // diskRepo then finds the identity in the cache
		}
	}
	b.a.CWD = cwd
	b.a.Repo, b.gitConfig = repoOf(cwd)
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

// diskRepo is the repository of cwd and the text of its config, which RepoIdentity does not
// keep. The config is read on every call, so a remote that changed after RepoIdentity cached
// the repository is seen.
func diskRepo(cwd string) (Repo, string) {
	repo := RepoIdentity(cwd)
	if repo.Root == "" {
		return repo, ""
	}
	return repo, repoConfig(filepath.FromSlash(repo.Root))
}

// repoConfig is the text of the config of the repository whose work tree is root. In a linked
// work tree and in a submodule .git is a file that leads to it, as in readRepo. It is "", and
// every named remote then "<unknown>", for a config that cannot be read and for one beside a
// config.worktree that may change a remote.
func repoConfig(root string) string {
	gitDir := filepath.Join(root, ".git")
	if data, ok := readCapped(gitDir, maxGitFileBytes); ok {
		target, ok := strings.CutPrefix(firstLine(data), "gitdir:")
		if target = strings.TrimSpace(target); !ok || target == "" {
			return ""
		}
		gitDir = resolvePath(root, target)
	}
	commonDir := gitDir
	if data, ok := readCapped(filepath.Join(gitDir, "commondir"), maxGitFileBytes); ok && firstLine(data) != "" {
		commonDir = resolvePath(gitDir, firstLine(data))
	}
	data, _ := readCapped(filepath.Join(commonDir, "config"), maxGitConfigBytes)

	// git reads config.worktree only with extensions.worktreeConfig.
	if own := filepath.Join(gitDir, "config.worktree"); strings.Contains(strings.ToLower(string(data)), "worktreeconfig") {
		text, ok := readCapped(own, maxGitConfigBytes)
		if _, err := os.Lstat(own); !ok && !errors.Is(err, fs.ErrNotExist) {
			return ""
		}
		for _, word := range []string{"remote", "branch", "url", "include"} {
			if strings.Contains(strings.ToLower(string(text)), word) {
				return ""
			}
		}
		// The other file changes no remote. Without this, classify takes every remote of a config
		// with the extension as unknown, since it does not see that file.
		data = append(data, "\n[extensions]\n\tworktreeConfig = false\n"...)
	}
	return string(data)
}

// resolve normalises p against the tracked directory cwd, which is also the value of $PWD in
// p (§4.2 step 3). Without a tracked directory both are unresolved.
func (b *builder) resolve(p, cwd string) (string, PathInfo) {
	ctx := b.ctx
	ctx.Cwd = cwd
	if strings.Contains(p, "PWD") {
		ctx.Env = maps.Clone(ctx.Env)
		if ctx.Env == nil {
			ctx.Env = map[string]string{}
		}
		ctx.Env["PWD"] = cwd
	}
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
				// Leading white space is tolerated: the grammar is not verified (CA1), and a marker
				// that is skipped would hide a path.
				if rest, ok := strings.CutPrefix(strings.TrimLeft(line, " \t"), marker); ok && len(words) <= maxToolPaths {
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
// §7.1: a host that has no A-label is "<unknown>". The port is the one of the URL, or with
// defaultPort the default of the scheme.
func urlHost(raw, source string, defaultPort bool) (schema.HostRef, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return schema.HostRef{}, false
	}
	standard := standardPort(u.Scheme)
	if standard == 0 {
		return schema.HostRef{}, false
	}
	host, ok := classify.NormaliseHost(u.Hostname())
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

// standardPort returns the port of a network scheme of a URL, 0 for another scheme.
func standardPort(scheme string) int {
	return map[string]int{"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21, "ssh": 22, "git": 9418}[scheme]
}

// addHost adds h to a set of hosts. The set holds at most one host more than hosts[], which is
// enough for withinLimits to cut and mark it.
func addHost(hosts []schema.HostRef, h schema.HostRef) []schema.HostRef {
	if len(hosts) > maxHosts || slices.Contains(hosts, h) {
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

	// server_source is never inferred from a name plugin_<plugin>_<server>: a project may give its
	// own server such a name, and trust is based on the source.
	m := &schema.ActionMCP{
		Server: cmp.Or(server, unknownName), ServerSource: b.p.Server.Source, Tool: tool,
		ArgKeys: slices.Sorted(maps.Keys(b.input)), Args: input, IdentitySource: "unavailable",
	}
	b.a.MCP = m

	// The identity: the configured definition of that name, accepted only when the payload's
	// mcp_server.source (when present) is its source, and for a Cursor payload only when its URL
	// or launch command is the one of the payload; else the payload alone; else none.
	// The payload's launch command is compared argv for argv, split by the word rules of §6.1. A
	// command that is more than an argv (a variable prefix, a redirection, a subshell) has none.
	payloadURL := cmp.Or(b.p.URL, b.p.ServerURL)
	def, configured := b.env.MCPServers[server]
	var argv []string
	if parsed, err := classify.Parse(b.p.Command); b.p.Command != "" && err == nil && len(parsed.Segments) == 1 {
		seg := parsed.Segments[0]
		if len(seg.Assigns) == 0 && len(seg.Redirs) == 0 && seg.Depth == 0 {
			argv = append([]string{seg.Program}, seg.Args...)
		}
	}
	sameURL := payloadURL != "" && payloadURL == def.Entry.URL
	sameCommand := argv != nil && def.Entry.Command != "" && argv[0] == def.Entry.Command && slices.Equal(argv[1:], def.Entry.Args)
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
	case argv != nil:
		entry, m.IdentitySource = mcpid.Entry{Command: argv[0], Args: argv[1:]}, "payload_command"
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

// shell sets the shell member and the hosts of the command. The segments come from
// classify.Unwrap, and their hosts, network tags and API destinations from the classification
// table (NetworkCommand). INTERIM: classify.Classify needs the scopes of the policy, so the hook
// calls it on the result and replaces class, tags, segments and paths, but not hosts. Until then
// a segment that the table calls read or local is class unknown. A command that does not parse,
// that is longer than 64 KiB or that is not POSIX shell is class unknown with an unresolved path.
func (b *builder) shell() error {
	cmd, ok := b.input[b.row.Command].(string)
	if !ok {
		return fmt.Errorf("%w: the command is not a string", ErrPayload)
	}
	sh := &schema.ActionShell{Command: cmd, Dialect: cmp.Or(b.row.Dialect, dialectPosix), Class: classUnknown}
	b.a.Shell = sh

	// The length and the dialect are tested before the command is parsed.
	var effs []classify.Effective
	var limit *classify.LimitError
	switch {
	case len(cmd) > maxCommandBytes:
		sh.Command, sh.Truncated, sh.Tags = cut(cmd, maxCommandBytes), new(true), []string{classify.TagIndirection}
	case sh.Dialect != dialectPosix:
		sh.ParseError = "dialect"
	default:
		var err error
		if effs, err = classify.Unwrap(cmd); errors.As(err, &limit) {
			sh.ParseError = "limit"
		} else if err != nil {
			sh.ParseError = "syntax"
		}
	}
	if sh.Truncated != nil || sh.ParseError != "" {
		b.a.PathsUnresolved = true
		return nil
	}

	// A named remote is that of the repository's config. A segment that runs outside the
	// repository, or in a directory that is not known, has another config: its remotes are unknown.
	table, err := classify.Builtin()
	if err != nil {
		return fmt.Errorf("%w: the classification table: %w", ErrPayload, err)
	}
	here, err := table.NetworkCommand(cmd, classify.GitInfo{Config: b.gitConfig, Branch: b.a.Repo.Branch})
	if err != nil {
		return fmt.Errorf("%w: the hosts of the command: %w", ErrPayload, err)
	}
	var outside []classify.NetMatch // computed when the first segment needs it

	rank := map[string]int{classRead: 0, "local": 1, classUnknown: 2, classPublish: 3, "outbound": 4}
	dir := tracked{cwd: b.a.CWD}
	var walk func(effs []classify.Effective)
	walk = func(effs []classify.Effective) {
		for _, e := range effs {
			base, i := dir.base(e.Depth), len(sh.Segments)
			if err != nil || i >= len(here) {
				return
			}
			net := here[i]
			if len(net.Hosts) > 0 && (otherGitConfig(e) || !b.inRepo(base)) {
				if outside == nil {
					outside, err = table.NetworkCommand(cmd, classify.GitInfo{})
				}
				if err != nil || i >= len(outside) {
					return
				}
				net = outside[i]
			}
			seg := b.segment(e, net, &dir, base)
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
	if err != nil || len(sh.Segments) != len(here) {
		return fmt.Errorf("%w: the hosts of the command", ErrPayload)
	}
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

// base is the directory of a segment at depth; "" when it is not known.
func (d *tracked) base(depth int) string {
	if (depth == 0 && d.lost) || (depth > 0 && d.deepLost) {
		return ""
	}
	return d.cwd
}

// inRepo reports whether dir is in the work tree of the action's repository and in no
// repository nested below it, which would have its own config.
func (b *builder) inRepo(dir string) bool {
	root := b.a.Repo.Root
	for ; root != "" && strings.HasPrefix(dir, root+"/"); dir = path.Dir(dir) {
		if _, err := b.host.lstat(dir + "/.git"); !errors.Is(err, fs.ErrNotExist) {
			return false
		}
	}
	return root != "" && dir == root
}

// otherGitConfig reports whether a git command reads more or another config than that of its
// directory: -c, --git-dir, --config-env, or a GIT_ variable (GIT_DIR, GIT_CONFIG_COUNT).
func otherGitConfig(e classify.Effective) bool {
	return e.Program == "git" && (slices.ContainsFunc(e.Args, func(w string) bool {
		option, _, _ := strings.Cut(w, "=")
		return slices.Contains([]string{"-c", "--git-dir", "--config-env"}, option)
	}) || slices.ContainsFunc(e.Source.Assigns, func(a classify.Assign) bool { return strings.HasPrefix(a.Name, "GIT_") }) ||
		slices.ContainsFunc(e.Source.Args, func(w string) bool { return strings.HasPrefix(w, "GIT_") && strings.Contains(w, "=") }))
}

// segment maps one unwrapped segment: the verdict of the table when the segment uses the
// network, cd (tracked, and class unknown when it leaves the workspace roots; pushd and popd
// lose the directory), and the redirection paths of §4.1. Every other segment is class unknown.
func (b *builder) segment(e classify.Effective, net classify.NetMatch, dir *tracked, base string) schema.Segment {
	depth := e.Depth
	seg := schema.Segment{
		Program: e.Program, Class: classUnknown, Tags: slices.Clone(e.Tags), CWD: dir.cwd, Wrappers: e.Wrappers,
		Depth: &depth, Paths: []schema.PathRef{}, Hosts: []schema.HostRef{},
	}
	if slices.Contains(net.Tags, classify.TagNetwork) {
		seg.Subcommand, seg.Rule, seg.Tags = net.Subcommand, net.Rule, append(seg.Tags, net.Tags...)
		if net.Class == classify.ClassPublish || net.Class == classify.ClassOutbound {
			seg.Class = string(net.Class)
		}
		for _, h := range net.Hosts {
			if h.Source == classify.SourceGitRemote && h.Port == standardPort(h.Scheme) {
				h.Port = 0 // a remote has a port in the Action only when it is not that of its scheme
			}
			seg.Hosts = append(seg.Hosts, schema.HostRef{Host: h.Host, Scheme: h.Scheme, Port: h.Port, Source: h.Source})
		}
	}
	if slices.Contains([]string{"cd", "pushd", "popd"}, e.Program) {
		b.cd(e, &seg, dir, base)
	}

	for _, r := range e.Source.Redirs {
		op := map[string]string{">": opWrite, ">>": opWrite, ">|": opWrite, "&>": opWrite, "&>>": opWrite, "<>": opWrite, "<": opRead}[r.Op]
		if op == "" || slices.Contains([]string{"/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty"}, r.Target) {
			continue
		}
		if b.redirs++; b.redirs > maxPaths { // more than paths[] holds: marked, not resolved
			b.a.PathsUnresolved = true
			break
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
