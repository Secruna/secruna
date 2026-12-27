// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/mcpid"
	"github.com/secruna/secruna/pkg/secrets"
)

// ModelMCPServers is ModelMCPFile completed per scan-engine §8.1: every
// mcp_server node also has launch_canonical (the launch_id canonical object
// of §8.2 as a map), entry_sha256, repo_local and feed_matches, and its
// package is {manager, name, version, pinned, coordinate}. enabled, approval
// and also_read_by are those of ModelMCPFile. An entry without a launch
// identity has Unknown in all of them: never an absent or empty identity.
func ModelMCPServers(ctx context.Context, u UnitInput, f FileInput, ids mcpid.Context) Produced {
	p := modelMCPFile(ctx, u, f, ids, true)
	if len(p.Nodes) == 0 {
		return p
	}
	launches := mcpLaunches(ctx, u, f, ids)
	for i := range p.Nodes {
		var l mcpLaunch
		if len(launches) == len(p.Nodes) {
			l = launches[i]
		}
		p.Nodes[i].Fields = withIdentity(p.Nodes[i], l)
	}
	return p
}

// mcpLaunch is the launch of an entry, nil when it has none, and the machine
// context it was computed with.
type mcpLaunch struct {
	*mcpid.Launch
	ids mcpid.Context
}

// mcpLaunches returns the launch of every entry of f in the order of the
// nodes of ModelMCPFile. ModelMCPFile keeps only the id of a launch, so the
// file is parsed a second time here (known follow-up: one pass once
// model_mcp.go may change).
func mcpLaunches(ctx context.Context, u UnitInput, f FileInput, ids mcpid.Context) []mcpLaunch {
	restricted := f.Client == ClientClaudeCode && path.Base(f.Path) == ".claude.json"
	root, _ := mcpRoot(ctx, Input{Unit: u.ID, Path: f.Path, Data: f.Data}, f.Format, restricted)
	if root == nil || root.Kind != KindObject {
		return nil
	}
	groups, bad := mcpGroups(root, f, restricted, ids)
	if bad != nil {
		return nil
	}
	d := dialectOf(f.Client)
	var out []mcpLaunch
	for _, g := range groups {
		for _, m := range objectMembers(g.servers) {
			if m.Value.Kind != KindObject {
				return nil
			}
			out = append(out, mcpLaunch{entryLaunch(m.Value, d, g.ids), g.ids})
		}
	}
	return out
}

// entryLaunch builds the pkg/mcpid entry of e as serverFields and
// launchFields do, and returns its launch, or nil when it has none.
func entryLaunch(e *Node, d mcpDialect, ids mcpid.Context) *mcpid.Launch {
	entry := mcpid.Entry{EnvKeys: objectKeys(e.Get("env")), HeaderKeys: objectKeys(e.Get(d.headers))}
	ok := true
	if d.codex {
		var envVars, hdrNames []string
		envVars, _, hdrNames, ok = codexNames(e)
		entry.EnvKeys = appendNew(slices.Clone(entry.EnvKeys), envVars...)
		entry.HeaderKeys = appendNew(entry.HeaderKeys, hdrNames...)
	}
	for _, f := range []struct {
		key string
		dst *string
	}{{"type", &entry.Transport}, {"command", &entry.Command}, {d.urlKey(e), &entry.URL}, {"cwd", &entry.Cwd}} {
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
		return nil
	}
	l, err := mcpid.LaunchID(entry, ids)
	if err != nil {
		return nil
	}
	return &l
}

// withIdentity returns the fields of n with package replaced and
// launch_canonical, entry_sha256, repo_local and feed_matches appended. They
// are Unknown unless l is the launch whose id the node already holds.
func withIdentity(n model.Node, l mcpLaunch) []model.Member {
	none := model.Loc{}
	unknown := model.NewUnknown(reasonUnparsed, none)
	canonical, sum, repoLocal, feed, pkg := unknown, unknown, unknown, unknown, unknown
	root := n.Root()
	id, _ := root.Get("launch_id")
	name, _ := root.Get("name")
	if s, ok := id.Str(); ok && l.Launch != nil && s == l.ID {
		if obj, hash, ok := entryHash(name, l.Canonical); ok {
			canonical, sum = jsonValue(obj), model.NewString(hash, "", none)
			repoLocal = model.NewBool(isRepoScope(n.Scope) && repoLocalLaunch(obj, l.ids), none)
			feed, pkg = model.NewList(nil, none), packageValue(l.Launch)
		}
	}
	fields := slices.Clone(n.Fields)
	for i := range fields {
		if fields[i].Key == "package" {
			fields[i].Value = pkg
		}
		if canonical.IsUnknown() && slices.Contains([]string{"launch_id", "pinned", "image_ref", "auto_yes"}, fields[i].Key) {
			fields[i].Value = unknown
		}
	}
	return append(fields,
		model.Member{Key: "launch_canonical", Value: canonical},
		model.Member{Key: "entry_sha256", Value: sum},
		model.Member{Key: "repo_local", Value: repoLocal},
		model.Member{Key: "feed_matches", Value: feed},
	)
}

// entryHash returns the decoded canonical object and entry_sha256:
// "sha256:" and the hexadecimal SHA-256 over the JCS of {"name": name,
// "launch": the launch_id canonical object} (scan-engine §8.1). Only the
// redacted canonical object and the model's name (the redacted form when
// the name is a secret probe) are hashed, never the raw entry.
func entryHash(name model.Value, canonical []byte) (map[string]any, string, bool) {
	s, ok := name.Str()
	var obj map[string]any
	if !ok || json.Unmarshal(canonical, &obj) != nil || obj == nil || !safeCanonical(obj) {
		return nil, "", false
	}
	b, err := canon.Marshal(struct {
		Name   string          `json:"name"`
		Launch json.RawMessage `json:"launch"`
	}{s, canonical})
	if err != nil {
		return nil, "", false
	}
	sum := sha256.Sum256(b)
	return obj, "sha256:" + hex.EncodeToString(sum[:]), true
}

// safeCanonical rejects secret-shaped values, URL userinfo and credential
// query keys before hashing.
// Userinfo is rejected even after password redaction: it can also
// carry a credential in the username. This is a Scan eligibility check, not
// a change to the frozen launch_id algorithm. Never hash a sanitised substitute.
func safeCanonical(x any) bool {
	switch v := x.(type) {
	case string:
		if len(secrets.Detect(v, "")) != 0 {
			return false
		}
		if _, tail, ok := strings.Cut(v, "://"); ok {
			authority, _, _ := strings.Cut(tail, "/")
			authority, _, _ = strings.Cut(authority, "?")
			authority, _, _ = strings.Cut(authority, "#")
			return !strings.Contains(authority, "@") && safeCanonicalQuery(tail)
		}
		return true
	case bool:
		return true
	case []any:
		for _, it := range v {
			if !safeCanonical(it) {
				return false
			}
		}
		return true
	case map[string]any:
		for _, it := range v {
			if !safeCanonical(it) {
				return false
			}
		}
		return true
	}
	return false
}

// safeCanonicalQuery applies the credential-key exclusions of §8.2 steps
// 6 and 8 to URLs retained in package coordinates and launcher arguments.
// Reject rather than rewrite: rewriting would diverge from launch_id.
func safeCanonicalQuery(tail string) bool {
	tail, _, _ = strings.Cut(tail, "#")
	_, query, _ := strings.Cut(tail, "?")
	values, err := url.ParseQuery(query)
	if err != nil {
		return false
	}
	for key, items := range values {
		key = strings.ReplaceAll(strings.ToLower(key), "-", "_")
		switch key {
		case "key", "sig", "signature", "code", "auth":
			return false
		}
		for _, suffix := range []string{"password", "passwd", "secret", "token", "api_key", "apikey", "access_key", "client_secret", "private_key", "authorization", "credential", "credentials"} {
			if strings.HasSuffix(key, suffix) {
				return false
			}
		}
		for _, value := range items {
			if len(secrets.Detect(value, "")) != 0 {
				return false
			}
		}
	}
	return true
}

// jsonValue converts a decoded canonical object: strings, booleans, lists
// and maps (keys in byte order); anything else is Unknown.
func jsonValue(x any) model.Value {
	none := model.Loc{}
	switch v := x.(type) {
	case string:
		return model.NewString(v, "", none)
	case bool:
		return model.NewBool(v, none)
	case []any:
		items := make([]model.Value, len(v))
		for i, it := range v {
			items[i] = jsonValue(it)
		}
		return model.NewList(items, none)
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		members := make([]model.Member, len(keys))
		for i, k := range keys {
			members[i] = model.Member{Key: k, Value: jsonValue(v[k])}
		}
		return model.NewMap(members, none)
	}
	return model.NewUnknown(reasonUnparsed, none)
}

// repoLocalLaunch reports whether a canonical stdio launch starts code of
// the repository (scan-rules-catalogue SCN-505): the command directory, the
// working directory, an argument or a local package is relative or under the
// workspace of ids.
func repoLocalLaunch(obj map[string]any, ids mcpid.Context) bool {
	if obj["t"] != "stdio" {
		return false
	}
	dir, _ := obj["cmd_dir"].(string)
	cwd, _ := obj["cwd"].(string)
	pkg, _ := obj["pkg"].(string)
	local := repoPath(dir, ids) || repoPath(cwd, ids) || repoPackage(pkg, ids)
	for _, key := range []string{"args", "launcher_args"} {
		args, _ := obj[key].([]any)
		for _, a := range args {
			s, _ := a.(string)
			if strings.HasPrefix(s, "-") {
				_, s, _ = strings.Cut(s, "=")
			}
			// Bare words can be subcommands or values; require path syntax
			// in arguments. cmd_dir, cwd and packages are known path fields.
			local = local || (repoPath(s, ids) && (s == "<workspace>" || strings.ContainsAny(s, `/\.`)))
		}
	}
	return local
}

// repoPackage reports whether a canonical coordinate names a package of the
// repository: npm-file:<path>, pypi:<path>, pypi:<name>@<path> or a git
// repository at a file: URL. A relative path without a leading dot is not
// told from a name, except after file:.
func repoPackage(coord string, ids mcpid.Context) bool {
	prefix, spec, _ := strings.Cut(coord, ":")
	switch prefix {
	case "npm-file":
		return repoPath(spec, ids)
	case "npm-git", "pypi-git":
		spec, _, _ = strings.Cut(strings.TrimPrefix(spec, "git+"), "#")
		if at := strings.LastIndex(spec, "@"); at > strings.LastIndex(spec, "/") {
			spec = spec[:at]
		}
		return strings.HasPrefix(spec, "file:") && repoPath(spec, ids)
	case "pypi":
		if p, ok := strings.CutPrefix(spec, "file@:"); ok {
			return repoPath("file:"+p, ids) // pkg/mcpid reads file:<path> as a name and a version
		}
		if name, ref, ok := strings.Cut(spec, "@"); ok && !strings.ContainsAny(name, `/\`) {
			spec = ref
		}
		return slices.ContainsFunc([]string{"file:", ".", "/", "<workspace>", "<home>"}, func(p string) bool {
			return strings.HasPrefix(spec, p)
		}) && repoPath(spec, ids)
	}
	return false
}

// repoPath reports whether a path or a file: reference is relative or under
// the workspace, without consulting the filesystem. Other references, URLs
// and absolute paths elsewhere are not evidence of repository code.
func repoPath(p string, ids mcpid.Context) bool {
	p = strings.ReplaceAll(p, `\`, "/")
	if ref, ok := strings.CutPrefix(p, "file:"); ok {
		p = ref
		if ref, ok = strings.CutPrefix(ref, "//"); ok {
			if !strings.HasPrefix(ref, "/") && !strings.HasPrefix(ref, "<") {
				return false // a file on another host
			}
			p = ref
		}
	}
	if p == "<workspace>" || strings.HasPrefix(p, "<workspace>/") {
		return true
	}
	if rest, ok := strings.CutPrefix(p, "<home>/"); ok && ids.Home != "" {
		p = ids.Home + "/" + rest
	}
	if abs, root := cleanRoot(p), cleanRoot(ids.Workspace); root != "." && root != "/" && (abs == root || strings.HasPrefix(abs, root+"/")) {
		return true
	}
	return p != "" && !strings.ContainsAny(p[:1], "/<$~-") && !strings.Contains(p, ":")
}

// cleanRoot returns p with forward slashes, a lower-case drive letter
// without the slash a file URL has before it, and no . or .. element.
func cleanRoot(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	if len(p) > 2 && p[0] == '/' && p[2] == ':' {
		p = p[1:]
	}
	if len(p) > 1 && p[1] == ':' {
		p = strings.ToLower(p[:1]) + p[1:]
	}
	return path.Clean(p)
}

// packageValue splits the canonical coordinate of l (scan-engine §8.2
// step 5) into package{manager, name, version, pinned, coordinate}: null
// without a coordinate, Unknown for a coordinate form it does not know.
// version is what follows the name as written: also a range, a tag or a
// branch, for which pinned is false.
func packageValue(l *mcpid.Launch) model.Value {
	none := model.Loc{}
	if l.Package == "" {
		return model.NewNull(none)
	}
	prefix, rest, _ := strings.Cut(l.Package, ":")
	manager, name, version := prefix, rest, ""
	switch prefix {
	case "npm", "pypi", "nuget":
		// The first @ after the first character: a leading @ is an npm scope.
		if i := strings.Index(rest[min(1, len(rest)):], "@"); i >= 0 {
			name, version = rest[:i+1], rest[i+2:]
		}
		if prefix == "pypi" {
			name = withoutExtras(name)
		}
	case "oci":
		if n, digest, ok := strings.Cut(rest, "@"); ok {
			name, version = n, digest
		} else if i := strings.LastIndex(rest, ":"); i > strings.LastIndex(rest, "/") {
			// A tag follows the last "/"; a ":" before it is a registry port.
			name, version = rest[:i], rest[i+1:]
		}
	case "npm-git":
		manager = "git"
		name, version, _ = strings.Cut(rest, "#")
	case "pypi-git":
		manager = "git"
		// The revision is as in pip: after the last @ that follows the last /.
		// The fragment (#subdirectory=…) stays in the coordinate only.
		name, _, _ = strings.Cut(rest, "#")
		if at := strings.LastIndex(name, "@"); at > strings.LastIndex(name, "/") {
			name, version = name[:at], name[at+1:]
		}
	case "npm-file":
		manager = "file"
	case "npm-url":
		manager = "url"
	default:
		return model.NewUnknown(reasonUnparsed, none)
	}
	ver, pinned := model.NewNull(none), model.NewNull(none)
	if version != "" {
		ver = model.NewString(version, "version", none)
	}
	if l.Pinned != nil {
		pinned = model.NewBool(*l.Pinned, none)
	}
	return model.NewMap([]model.Member{
		{Key: "manager", Value: model.NewString(manager, "manager", none)},
		{Key: "name", Value: model.NewString(name, "name", none)},
		{Key: "version", Value: ver},
		{Key: "pinned", Value: pinned},
		{Key: "coordinate", Value: model.NewString(l.Package, "coordinate", none)},
	}, none)
}

// withoutExtras removes the [extras] of a PyPI name: the known-bad feed names
// the project alone. A path is returned as it is.
func withoutExtras(name string) string {
	if project, _, ok := strings.Cut(name, "["); ok && project != "" && strings.HasSuffix(name, "]") && !strings.ContainsAny(project, `/\`) {
		return project
	}
	return name
}
