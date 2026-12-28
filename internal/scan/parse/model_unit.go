// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"path"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/internal/scan/model"
)

// The node kinds of this file and model_settings.go (scan-engine §3.4).
const (
	KindUnit     = "unit"
	KindClient   = "client"
	KindFile     = "file"
	KindSettings = "settings"
)

// Unknown reasons of the unit, client and file nodes.
const (
	reasonGitIndex     = "git_index_unavailable"
	reasonNotInRepo    = "not_in_repository"
	reasonNoCodeowners = "codeowners_unavailable"
	reasonNotDetected  = "not_detected"
	reasonSymlink      = "symlink_unknown"
)

// FileInput is one discovered candidate as the producers see it.
type FileInput struct {
	// Path is unit-relative, or the logical user path (§5.3).
	Path   string
	Client string
	Scope  model.Scope
	Format string
	Size   int64
	// Parsed is the parse outcome of a file that is not a settings file;
	// for a settings file the producer's own parse decides.
	Parsed bool
	// Symlink is none, inside or outside; "" is none and any other value
	// gives an Unknown symlink field.
	Symlink    string
	AlsoReadBy []string
	// Settings is true when the discovery row lists the settings kind.
	Settings bool
	// Keys, when set, are the only top-level keys read: the file is
	// privacy-restricted and read with the allow-list reader (§2.9).
	Keys []string
	// Data is the content of a settings file.
	Data []byte
}

// UnitInput is everything the unit, client, file and settings producers
// read for one unit.
type UnitInput struct {
	// ID is the unit id; Kind is repository or user; OS the GOOS; Mode is
	// local, staged or github; Environment the result of Environment.
	ID, Kind, OS, Mode, Environment string
	// Files are the candidates in walk order.
	Files []FileInput
	// Tracked reports git_tracked from the unit's index; nil is Unknown.
	Tracked func(string) gitindex.Tracked
	// CodeownersFile is the path of the CODEOWNERS file in use, "" when
	// there is none; Codeowners is nil when it could not be read.
	CodeownersFile string
	Codeowners     *Codeowners
}

// agentConfigPaths is the list of rule SCN-704, as its description names it:
// directories end in "/", the others are files. All are at the unit root,
// except that AGENTS.md and CLAUDE.md count in every directory, because the
// clients read them there too.
var agentConfigPaths = []string{ //nolint:gochecknoglobals // immutable data list
	".claude/", ".cursor/", ".codex/", ".mcp.json", ".vscode/mcp.json", "AGENTS.md", "CLAUDE.md",
	".github/copilot-instructions.md",
}

// credentialStoreNames are the names of rule SCN-706: a base name, or a
// base name directly under the named directory, at any depth.
var credentialStoreNames = []string{ //nolint:gochecknoglobals // immutable data list
	".claude.json", ".claude/.credentials.json", ".codex/auth.json", ".cursor/cli-config.json",
	"claude_desktop_config.json",
}

// clientNames are the client names of the client node (§3.4); files of
// other clients (cross-tool rows) detect no client.
var clientNames = []string{ //nolint:gochecknoglobals // immutable data list
	"claude-code", "cursor", "codex", "copilot", "vscode", "claude-desktop", "gemini-cli", "windsurf",
	"github-actions", "generic",
}

// Environment returns the unit environment of §3.4: container when
// /.dockerenv or /run/.containerenv exists, else ci when CI or
// GITHUB_ACTIONS is "true", else workstation. Both lookups are injected.
func Environment(getenv func(string) string, exists func(string) bool) string {
	switch {
	case exists("/.dockerenv") || exists("/run/.containerenv"):
		return "container"
	case getenv("CI") == "true" || getenv("GITHUB_ACTIONS") == "true":
		return "ci"
	}
	return "workstation"
}

// ModelUnit builds the nodes of one unit: the unit node, one client node per
// detected client (by name), then per file its file node and, for a
// settings file, its settings node. A path listed more than once is one
// file: its first entry is used.
func ModelUnit(ctx context.Context, u UnitInput) Produced {
	var out Produced
	u.Files = uniqueFiles(u.Files)
	var files []model.Node
	settings := map[string]settingsResult{}
	for _, f := range u.Files {
		parsed := f.Parsed
		if f.Settings {
			r := modelSettings(ctx, u, f)
			settings[f.Path] = r
			parsed = r.node != nil
			out.Diagnostics = append(out.Diagnostics, r.diags...)
			if r.node == nil {
				out.Unparsed = append(out.Unparsed, Unparsed{Unit: u.ID, Path: f.Path, Kinds: []string{KindSettings}})
			}
		}
		files = append(files, fileNode(u, f, parsed))
		if r := settings[f.Path]; f.Settings && r.node != nil {
			files = append(files, *r.node)
		}
	}
	out.Nodes = append([]model.Node{unitNode(u)}, clientNodes(u, settings)...)
	out.Nodes = append(out.Nodes, files...)
	return out
}

// uniqueFiles keeps the first entry of every path, in walk order.
func uniqueFiles(files []FileInput) []FileInput {
	seen := make(map[string]bool, len(files))
	out := make([]FileInput, 0, len(files))
	for _, f := range files {
		if !seen[f.Path] {
			seen[f.Path] = true
			out = append(out, f)
		}
	}
	return out
}

func str(s string) model.Value { return model.NewString(s, "", model.Loc{}) }

func strList(ss []string) model.Value { return names(ss) }

func unitScope(u UnitInput) model.Scope {
	if u.Kind == "user" {
		return model.ScopeUser
	}
	return model.ScopeProject
}

func unitNode(u UnitInput) model.Node {
	present := []string{}
	for _, a := range agentConfigPaths {
		for _, f := range u.Files {
			if agentConfigEntry(f) != a {
				continue
			}
			if strings.HasSuffix(a, "/") {
				present = append(present, a)
				break
			}
			present = append(present, f.Path)
		}
	}
	owners := model.NewNull(model.Loc{})
	if u.CodeownersFile != "" {
		owners = str(u.CodeownersFile)
	}
	return model.Node{
		Kind: KindUnit, Unit: u.ID, Scope: unitScope(u), GitTracked: model.NewUnknown(reasonNotInRepo, model.Loc{}),
		Fields: []model.Member{
			{Key: "id", Value: str(u.ID)},
			{Key: "kind", Value: str(u.Kind)},
			{Key: "environment", Value: str(u.Environment)},
			{Key: "os", Value: str(u.OS)},
			{Key: "agent_config_paths", Value: strList(present)},
			{Key: "codeowners_file", Value: owners},
			{Key: "mode", Value: str(u.Mode)},
		},
	}
}

// clientNodes returns one node per client of clientNames that has a file in
// the unit, sorted by name. A CODEOWNERS file is not client configuration.
func clientNodes(u UnitInput, settings map[string]settingsResult) []model.Node {
	byClient := map[string][]FileInput{}
	for _, f := range u.Files {
		if slices.Contains(clientNames, f.Client) && path.Base(f.Path) != "CODEOWNERS" {
			byClient[f.Client] = append(byClient[f.Client], f)
		}
	}
	clients := make([]string, 0, len(byClient))
	for c := range byClient {
		clients = append(clients, c)
	}
	slices.Sort(clients)
	out := make([]model.Node, 0, len(clients))
	for _, c := range clients {
		var paths []string
		policy, requirements := false, false
		disable := model.NewBool(false, model.Loc{})
		for _, f := range byClient[c] {
			paths = append(paths, f.Path)
			base := path.Base(f.Path)
			policy = policy || f.Scope == model.ScopeManaged || base == "remote-settings.json"
			requirements = requirements || base == "requirements.toml"
			if c == ClientClaudeCode && f.Scope == model.ScopeManaged && f.Settings {
				disable = orDisable(disable, settings[f.Path])
			}
		}
		slices.Sort(paths)
		out = append(out, model.Node{
			Kind: KindClient, Unit: u.ID, Scope: unitScope(u), Client: c,
			GitTracked: model.NewUnknown(reasonNotInRepo, model.Loc{}),
			Fields: []model.Member{
				{Key: "name", Value: str(c)},
				{Key: "config_paths", Value: strList(paths)},
				{Key: "version", Value: model.NewUnknown(reasonNotDetected, model.Loc{})},
				{Key: "managed_policy_present", Value: model.NewBool(policy, model.Loc{})},
				{Key: "managed_disable_present", Value: disable},
				{Key: "requirements_present", Value: model.NewBool(requirements, model.Loc{})},
			},
		})
	}
	return out
}

// orDisable folds one managed Claude Code settings file into
// managed_disable_present: true once a file sets
// permissions.disableBypassPermissionsMode to "disable"; Unknown when a file
// did not parse and none sets it (fail closed).
func orDisable(acc model.Value, r settingsResult) model.Value {
	if b, _ := acc.Bool(); b {
		return acc
	}
	if r.node == nil {
		return model.NewUnknown(reasonUnparsed, model.Loc{})
	}
	if v, err := r.node.Resolve("/doc/permissions/disableBypassPermissionsMode"); err == nil &&
		v.Status() == model.StatusFound && len(v.Hits) == 1 {
		if s, ok := v.Hits[0].Value.Str(); ok && s == "disable" {
			return model.NewBool(true, model.Loc{})
		}
	}
	return acc
}

func fileNode(u UnitInput, f FileInput, parsed bool) model.Node {
	owned := model.NewUnknown(reasonNoCodeowners, model.Loc{})
	if u.CodeownersFile != "" && u.Codeowners != nil && isRepoScope(f.Scope) {
		owned = model.NewBool(u.Codeowners.Owned(f.Path), model.Loc{})
	}
	link := model.NewUnknown(reasonSymlink, model.Loc{})
	switch f.Symlink {
	case "", "none":
		link = str("none")
	case "inside", "outside":
		link = str(f.Symlink)
	}
	n := commonNode(u, f, KindFile)
	n.Fields = []model.Member{
		{Key: "path", Value: str(f.Path)},
		{Key: "format", Value: str(f.Format)},
		{Key: "size", Value: model.NewInt(f.Size, model.Loc{})},
		{Key: "parsed", Value: model.NewBool(parsed, model.Loc{})},
		{Key: "agent_config", Value: model.NewBool(agentConfigEntry(f) != "", model.Loc{})},
		{Key: "codeowners_owned", Value: owned},
		{Key: "symlink", Value: link},
		{Key: "name", Value: str(path.Base(f.Path))},
		{Key: "credential_store", Value: model.NewBool(credentialStore(f.Path), model.Loc{})},
	}
	return n
}

// commonNode fills the common fields of a node of file f.
func commonNode(u UnitInput, f FileInput, kind string) model.Node {
	return model.Node{
		Kind: kind, Unit: u.ID, File: f.Path, Scope: f.Scope, Client: f.Client,
		GitTracked: gitTracked(u, f), AlsoReadBy: slices.Clone(f.AlsoReadBy), PrivacyRestricted: len(f.Keys) > 0,
	}
}

func isRepoScope(s model.Scope) bool { return s == model.ScopeProject || s == model.ScopeLocal }

// gitTracked is Unknown for user and managed files and whenever the index
// was not read; otherwise the index decides.
func gitTracked(u UnitInput, f FileInput) model.Value {
	if !isRepoScope(f.Scope) {
		return model.NewUnknown(reasonNotInRepo, model.Loc{})
	}
	if u.Tracked != nil {
		switch u.Tracked(f.Path) {
		case gitindex.TrackedTrue:
			return model.NewBool(true, model.Loc{})
		case gitindex.TrackedFalse:
			return model.NewBool(false, model.Loc{})
		case gitindex.TrackedUnknown:
		}
	}
	return model.NewUnknown(reasonGitIndex, model.Loc{})
}

// agentConfigEntry returns the first entry of agentConfigPaths that f is or
// lies under, "" when there is none.
func agentConfigEntry(f FileInput) string {
	for _, a := range agentConfigPaths {
		switch {
		case f.Path == a, strings.HasSuffix(a, "/") && strings.HasPrefix(f.Path, a):
			return a
		case (a == "AGENTS.md" || a == "CLAUDE.md") && path.Base(f.Path) == a && isRepoScope(f.Scope):
			return a
		}
	}
	return ""
}

// credentialStore reports whether p is an entry of credentialStoreNames, in
// any directory.
func credentialStore(p string) bool {
	return slices.ContainsFunc(credentialStoreNames, func(name string) bool {
		return p == name || strings.HasSuffix(p, "/"+name)
	})
}
