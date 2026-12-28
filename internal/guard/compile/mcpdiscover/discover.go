// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpdiscover

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/pkg/mcpid"
)

const claudeClient = "claude-code"

// unitID names the one unit of a discovery for apply; it never reaches the output.
const unitID = "local/guard"

// DiscoverClaudeMCP uses Scan's bounded discovery table and privacy-aware MCP
// parser. It reads only MCP rows and refuses incomplete or malformed discovery.
// An empty repo requests user and managed configuration only. No server runs.
// It returns every configured definition, not the ones the client would load: precedence,
// approval and disabled servers are not modelled. The compiler matches by launch, so an
// extra definition adds no server entry for a launch the registry does not name; a tool
// deny carries the configured name and so covers every definition of that name. The list
// is never nil on success, because the compiler reads nil as "not discovered".
func DiscoverClaudeMCP(ctx context.Context, resolver *paths.Resolver, goos, repo string) ([]compile.ClaudeMCPServer, error) {
	rows := []discover.Row{}
	for _, r := range discover.Table() {
		if r.Client == claudeClient && r.NotRead == "" && slices.Contains(r.Nodes, "mcp_server") {
			rows = append(rows, r)
		}
	}
	return discoverClaudeMCP(ctx, resolver, goos, repo, rows)
}

func discoverClaudeMCP(ctx context.Context, resolver *paths.Resolver, goos, repo string, rows []discover.Row) ([]compile.ClaudeMCPServer, error) {
	if resolver == nil || !compile.AbsoluteRoot(goos, resolver.Home()) || repo != "" && !compile.AbsoluteRoot(goos, repo) {
		return nil, fmt.Errorf("%w: invalid MCP discovery roots", compile.ErrInput)
	}
	user, err := discover.WalkUser(ctx, resolver, goos, rows)
	if err != nil {
		return nil, fmt.Errorf("%w: MCP discovery failed", compile.ErrInput)
	}
	if !user.Complete || len(user.Diagnostics) > 0 {
		return nil, fmt.Errorf("%w: incomplete MCP discovery", compile.ErrInput)
	}
	files := user.Files
	if repo != "" {
		walker, err := discover.NewWalker(discover.WalkConfig{Patterns: discover.RepoPatterns(rows)})
		if err != nil {
			return nil, fmt.Errorf("%w: MCP discovery setup failed", compile.ErrInput)
		}
		found, err := walker.Walk(ctx, discover.Unit{ID: unitID, Root: repo})
		if err != nil || !found.Complete || len(found.Diagnostics) > 0 {
			return nil, fmt.Errorf("%w: incomplete project MCP discovery", compile.ErrInput)
		}
		files = append(files, found.Files...)
	}
	servers := []compile.ClaudeMCPServer{}
	for _, f := range files {
		if f.Refused != "" || f.Unread {
			return nil, fmt.Errorf("%w: unread MCP configuration", compile.ErrInput)
		}
		ids := mcpid.Context{Home: resolver.Home()}
		if f.Pattern.Scope == discover.FindingProject {
			ids.Workspace = repo
		}
		produced := parse.ModelMCPFile(ctx, parse.UnitInput{ID: unitID, OS: goos}, parse.FileInput{Path: f.Path, Client: claudeClient, Scope: model.Scope(f.Pattern.Scope), Format: f.Pattern.Format, Data: f.Content}, ids)
		if len(produced.Unparsed) > 0 || len(produced.Diagnostics) > 0 {
			return nil, fmt.Errorf("%w: malformed MCP configuration", compile.ErrInput)
		}
		if servers, err = appendClaudeServers(servers, produced.Nodes, repo, ids); err != nil {
			return nil, err
		}
	}
	return servers, nil
}

// appendClaudeServers adds the servers of one file. ids is the launch context of the file;
// the result does not depend on the order of the nodes.
func appendClaudeServers(servers []compile.ClaudeMCPServer, nodes []model.Node, repo string, ids mcpid.Context) ([]compile.ClaudeMCPServer, error) {
	for _, n := range nodes {
		nodeIDs := ids // per node: a local entry's workspace must not reach later nodes
		if n.Scope == model.ScopeLocal {
			key, _ := n.Root().Get("key")
			pointer, ok := key.Str()
			parts := strings.Split(pointer, "/")
			if !ok || len(parts) < 3 {
				return nil, fmt.Errorf("%w: unresolved local MCP source", compile.ErrInput)
			}
			root := strings.ReplaceAll(strings.ReplaceAll(parts[2], "~1", "/"), "~0", "~")
			if root != repo || repo == "" {
				continue
			}
			nodeIDs.Workspace = repo
		}
		s, err := claudeServer(n, nodeIDs)
		if err != nil {
			return nil, err
		}
		servers = append(servers, s)
		if len(servers) > 4096 {
			return nil, fmt.Errorf("%w: MCP server limit", compile.ErrInput)
		}
	}
	return servers, nil
}

func claudeServer(n model.Node, ids mcpid.Context) (compile.ClaudeMCPServer, error) {
	s := compile.ClaudeMCPServer{Context: ids}
	ok := true
	field := func(key string) model.Value { v, _ := n.Root().Get(key); return v }
	text := func(key string) string {
		v := field(key)
		if v.Kind() == model.KindNull {
			return ""
		}
		text, valid := v.Str()
		ok = ok && valid
		return text
	}
	s.Name = text("name")
	s.Entry.Transport = text("transport")
	s.Entry.Command = text("command")
	s.Entry.URL = text("url")
	s.Entry.Cwd = text("cwd")
	args := field("args")
	if args.Kind() != model.KindList {
		ok = false
	}
	for _, v := range args.Items() {
		arg, valid := v.Str()
		ok = ok && valid
		s.Entry.Args = append(s.Entry.Args, arg)
	}
	for _, pair := range []struct {
		key string
		dst *[]string
	}{{"env", &s.Entry.EnvKeys}, {"headers", &s.Entry.HeaderKeys}} {
		v := field(pair.key)
		if v.Kind() != model.KindMap {
			ok = false
		}
		for _, m := range v.Members() {
			*pair.dst = append(*pair.dst, m.Key)
		}
	}
	id, err := mcpid.LaunchID(s.Entry, ids)
	if !ok || err != nil || id.ID != text("launch_id") {
		return compile.ClaudeMCPServer{}, fmt.Errorf("%w: unrepresentable MCP configuration", compile.ErrInput)
	}
	return s, nil
}
