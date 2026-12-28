// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"cmp"
	"encoding/json"
	"path"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/pkg/classify"
)

// ConfigFile is a configuration file that discovery found and read; it
// makes its client present (FR-1.7: tools by configuration presence).
type ConfigFile struct {
	Unit, Client, Scope, Path string
	AlsoReadBy                []string
	// Version is the client version detected with --detect-versions; ""
	// is unknown (version_source not_detected).
	Version string
}

// ConfigRoot is a configuration root of scan-engine §2.4.
type ConfigRoot struct {
	Client, Root, Variable string
	Active                 bool
}

type clientJSON struct {
	Client        string   `json:"client"`
	Scope         string   `json:"scope"`
	Unit          string   `json:"unit"`
	ConfigFiles   []string `json:"config_files"`
	Version       string   `json:"version,omitempty"`
	VersionSource string   `json:"version_source"`
	AlsoReadBy    []string `json:"also_read_by"`
	// ManagedPolicyPresent is only ever written as true. Policies that are no
	// files (MDM, registry) are not read, so without a managed file it is not
	// known whether there is a policy, and the member is absent.
	ManagedPolicyPresent bool `json:"managed_policy_present,omitempty"`
}

type agentJobJSON struct {
	Job    string   `json:"job"`
	Agents []string `json:"agents"`
	// Permissions are the scopes of the job's token with read or write; a
	// scope that is not listed is none, and no member is not known. A result
	// that is read back may hold the string form of the schema instead.
	Permissions json.RawMessage `json:"permissions,omitempty"`
	SecretNames []string        `json:"secret_names"`
}

// jobRef names one job of a workflow file.
type jobRef struct{ unit, file, job string }

type workflowJSON struct {
	Unit           string         `json:"unit"`
	Path           string         `json:"path"`
	Name           string         `json:"name,omitempty"`
	Triggers       []string       `json:"triggers"`
	TriggerClasses []string       `json:"trigger_classes"`
	AgentJobs      []agentJobJSON `json:"agent_jobs"`
}

type configRootJSON struct {
	Client   string `json:"client"`
	Root     string `json:"root"`
	Variable string `json:"variable,omitempty"`
	Active   bool   `json:"active"`
}

type inventoryJSON struct {
	Clients     []clientJSON      `json:"clients"`
	MCPServers  []MCPServerRecord `json:"mcp_servers"`
	Workflows   []workflowJSON    `json:"workflows"`
	ConfigRoots []configRootJSON  `json:"config_roots"`
	Publish     []PublishTool     `json:"publish_tooling,omitempty"`
}

// buildInventory builds the inventory from the configuration files, the
// model nodes and the roots, ordered as scan-engine §5.7 says. Paths
// must already be logical. MCP nodes without an identity are returned in
// skipped, and jobs that may run an agent that is not listed in unknown.
func buildInventory(files []ConfigFile, nodes []model.Node, roots []ConfigRoot) (inv inventoryJSON, skipped []MCPSkipped, unknown []jobRef) {
	inv = inventoryJSON{Clients: clients(files, nodes), ConfigRoots: []configRootJSON{}}
	inv.Workflows, unknown = workflows(nodes)

	inv.MCPServers, skipped = MCPInventory(nodes)
	inv.Publish = publishTooling(nodes)

	for _, r := range roots {
		inv.ConfigRoots = append(inv.ConfigRoots, configRootJSON(r))
	}

	slices.SortFunc(inv.ConfigRoots, func(a, b configRootJSON) int {
		return cmp.Or(strings.Compare(a.Client, b.Client), strings.Compare(a.Root, b.Root), strings.Compare(a.Variable, b.Variable))
	})

	return inv, skipped, unknown
}

// scrubMCP replaces the host roots in the text that a user chose for a server
// (its name, launcher and package) and restores the order of
// MCPInventory, which must not depend on a host path.
func (in Input) scrubMCP(records []MCPServerRecord) {
	pm := in.Paths
	for i := range records {
		r := &records[i]
		if in.keepsText(r.Unit, r.Scope) {
			continue
		}

		r.Name, r.Key, r.Command = pm.scrub(r.Name), pm.scrubKey(r.Key), pm.scrub(r.Command)
		if p := r.Package; p != nil {
			p.Name, p.Coordinate = pm.scrub(p.Name), pm.scrub(p.Coordinate)
			if p.Version != nil {
				*p.Version = pm.scrub(*p.Version)
			}
		}
	}

	slices.SortFunc(records, func(a, b MCPServerRecord) int {
		return cmp.Or(
			strings.Compare(a.Unit, b.Unit), strings.Compare(a.Client, b.Client), strings.Compare(a.Scope, b.Scope),
			strings.Compare(a.Name, b.Name), strings.Compare(a.ConfigPath, b.ConfigPath), strings.Compare(a.Key, b.Key),
			strings.Compare(a.LaunchID, b.LaunchID), strings.Compare(a.EntrySHA256, b.EntrySHA256),
		)
	})
}

// clients groups the files and the node files by (unit, client, scope). A
// client carries a version only when a file of it carries one detected
// with --detect-versions (version_source detect_versions).
func clients(files []ConfigFile, nodes []model.Node) []clientJSON {
	for _, n := range nodes {
		files = append(files, ConfigFile{Unit: n.Unit, Client: n.Client, Scope: string(n.Scope), Path: n.File, AlsoReadBy: n.AlsoReadBy})
	}

	byKey := map[[3]string]*clientJSON{}
	managed := map[[2]string]bool{}
	out := []clientJSON{}

	for _, f := range files {
		if f.Client == "" || f.Path == "" {
			continue
		}

		k := [3]string{f.Unit, f.Client, f.Scope}
		if byKey[k] == nil {
			byKey[k] = &clientJSON{Client: f.Client, Scope: f.Scope, Unit: f.Unit, VersionSource: "not_detected"}
		}

		// remote-settings.json is where Claude Code caches the settings that
		// the organisation's server sends.
		if f.Scope == string(model.ScopeManaged) || f.Client == parse.ClientClaudeCode && path.Base(f.Path) == "remote-settings.json" {
			managed[[2]string{f.Unit, f.Client}] = true
		}

		c := byKey[k]
		c.ConfigFiles = append(c.ConfigFiles, f.Path)

		if f.Version != "" && c.Version == "" {
			c.Version, c.VersionSource = f.Version, "detect_versions"
		}
		c.AlsoReadBy = append(c.AlsoReadBy, f.AlsoReadBy...)
	}

	for _, c := range byKey {
		c.ManagedPolicyPresent = managed[[2]string{c.Unit, c.Client}]
		c.ConfigFiles = slices.Compact(slices.Sorted(slices.Values(c.ConfigFiles)))
		c.AlsoReadBy = slices.Compact(slices.Sorted(slices.Values(c.AlsoReadBy)))

		if c.AlsoReadBy == nil {
			c.AlsoReadBy = []string{}
		}

		out = append(out, *c)
	}

	slices.SortFunc(out, func(a, b clientJSON) int {
		return cmp.Or(strings.Compare(a.Unit, b.Unit), strings.Compare(a.Client, b.Client), strings.Compare(a.Scope, b.Scope))
	})

	return out
}

// workflows lists the workflows that have at least one job with an agent
// step whose is_agent is true (scan-engine §4.10). A step whose
// is_agent is unknown names no agent here; its job is returned in unknown.
// secret_names holds the secrets the job can reach and those its agent steps
// reference: reachable_secrets leaves out the model credential of the agent,
// which the inventory shows.
func workflows(nodes []model.Node) (out []workflowJSON, unknown []jobRef) {
	str := func(n model.Node, k string) string { s, _ := nodeField(n, k).Str(); return s }
	agents, stepSecrets := map[jobRef][]string{}, map[jobRef][]string{}

	for _, s := range nodes {
		if s.Kind != "step" {
			continue
		}

		isAgent, _ := nodeField(s, "is_agent").Bool()
		agent, _ := nodeField(s, "agent").Get("id")

		if id, ok := agent.Str(); ok && isAgent {
			k := jobRef{s.Unit, s.File, str(s, "job")}
			agents[k] = append(agents[k], id)
			stepSecrets[k] = append(stepSecrets[k], stringItems(nodeField(s, "secrets_referenced"))...)
		}
	}

	byFile := map[[2]string]*workflowJSON{}

	for _, n := range nodes {
		if n.Kind != "workflow" && n.Kind != "job" {
			continue
		}

		k, job := [2]string{n.Unit, n.File}, jobRef{n.Unit, n.File, str(n, "id")}

		if n.Kind == "job" && nodeField(n, "agent_steps").IsUnknown() {
			unknown = append(unknown, job)
		}

		switch {
		case n.Kind == "workflow":
			if byFile[k] == nil {
				byFile[k] = &workflowJSON{AgentJobs: []agentJobJSON{}}
			}

			byFile[k].Unit, byFile[k].Path, byFile[k].Name = n.Unit, n.File, str(n, "name")
			byFile[k].Triggers, byFile[k].TriggerClasses = stringItems(nodeField(n, "triggers")), stringItems(nodeField(n, "trigger_classes"))
		case n.Kind == "job" && len(agents[job]) > 0:
			if byFile[k] == nil {
				byFile[k] = &workflowJSON{AgentJobs: []agentJobJSON{}}
			}

			secrets := append(stringItems(nodeField(n, "reachable_secrets")), stepSecrets[job]...)
			secrets = slices.DeleteFunc(secrets, func(s string) bool { return strings.EqualFold(s, "GITHUB_TOKEN") })
			slices.Sort(secrets)

			byFile[k].AgentJobs = append(byFile[k].AgentJobs, agentJobJSON{
				Job:         job.job,
				Agents:      slices.Compact(slices.Sorted(slices.Values(agents[job]))),
				Permissions: jobPermissions(nodeField(n, "permissions_effective")),
				SecretNames: slices.Compact(secrets),
			})
		}
	}

	out = []workflowJSON{}

	for _, w := range byFile {
		if w.Path != "" && len(w.AgentJobs) > 0 {
			slices.SortFunc(w.AgentJobs, func(a, b agentJobJSON) int { return strings.Compare(a.Job, b.Job) })
			out = append(out, *w)
		}
	}

	slices.SortFunc(out, func(a, b workflowJSON) int {
		return cmp.Or(strings.Compare(a.Unit, b.Unit), strings.Compare(a.Path, b.Path))
	})

	return out, unknown
}

// nodeField is the field key of n without building the whole node value; the
// last one of a repeated key counts, as in Node.Root.
func nodeField(n model.Node, key string) model.Value {
	for _, mb := range slices.Backward(n.Fields) {
		if mb.Key == key {
			return mb.Value
		}
	}

	return model.Value{}
}

// jobPermissions converts the effective permissions of a job; nil when they
// or the level of a scope are not known, because a partial list would show
// that scope as none.
func jobPermissions(v model.Value) json.RawMessage {
	if v.Kind() != model.KindMap || hasUnknown(v) {
		return nil
	}

	out := map[string]string{}

	for _, mb := range v.Members() {
		if level, ok := mb.Value.Str(); ok && level != "none" {
			out[mb.Key] = level
		}
	}

	b, _ := json.Marshal(out) // a map of strings always encodes

	return b
}

// publishTooling lists the commands of repository scripts that pkg/classify
// classifies as publish: one record per unit, program and sub-command with the
// scripts that hold it, or nil. The program is its base name, and neither
// arguments nor a word that may be a secret are kept. A command that the shell
// parser did not read is not listed.
func publishTooling(nodes []model.Node) []PublishTool {
	sources := map[[3]string][]string{}

	for _, n := range nodes {
		if n.Kind != parse.KindCommand {
			continue
		}

		if kind, _ := nodeField(n, "source_kind").Str(); kind != "script_line" && kind != "followed_script" {
			continue
		}

		for _, s := range nodeField(n, "segments").Items() {
			str := func(key string) string { v, _ := s.Get(key); t, _ := v.Str(); return t }

			program, sub := path.Base(str("program")), str("subcommand")
			if str("class") != string(classify.ClassPublish) || !copyable(program, forms().word) {
				continue
			}

			if slices.ContainsFunc(strings.Fields(sub), func(w string) bool { return !copyable(w, forms().word) }) {
				sub = ""
			}

			k := [3]string{n.Unit, program, sub}
			sources[k] = append(sources[k], n.File)
		}
	}

	var out []PublishTool
	for k, files := range sources {
		slices.Sort(files)
		out = append(out, PublishTool{Unit: k[0], Program: k[1], Subcommand: k[2], Sources: slices.Compact(files)})
	}

	slices.SortFunc(out, func(a, b PublishTool) int {
		return cmp.Or(strings.Compare(a.Unit, b.Unit), strings.Compare(a.Program, b.Program), strings.Compare(a.Subcommand, b.Subcommand))
	})

	return out
}
