// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package gen

import (
	"encoding/json"
	"fmt"
)

// HostSets is the number of host sets of a generated policy.
const HostSets = 10

// Programs returns the program names that the shell rules of a generated policy name.
func Programs() []string {
	return []string{
		"git", "npm", "docker", "kubectl", "terraform", "curl", "aws", "gh", "make", "go", "cargo", "pip", "helm",
		"ssh", "scp", "rsync", "psql", "node", "python3", "yarn", "pnpm", "gcloud", "az", "rm", "chmod",
	}
}

// Scope names the n-th custom scope of a generated policy.
func Scope(n int) string { return fmt.Sprintf("area-%02d", n) }

// HostSet names the n-th host set.
func HostSet(n int) string { return fmt.Sprintf("hosts-%02d", n) }

// Server names the n-th MCP server.
func Server(n int) string { return fmt.Sprintf("srv-%02d", n) }

type m = map[string]any

// Policy returns the text of the benchmark policy as a JSON document of secruna.policy/v1
// in enforce mode: rules rules in the mix of guard-runtime §20.1 item 1 (of every twenty
// rules eight match a shell class or program, four match paths, three MCP calls, two hosts,
// two argument words and one the command line by a regular expression), scopes custom
// scopes, servers MCP servers and HostSets host sets. Equal numbers give equal bytes.
func Policy(rules, scopes, servers int) []byte {
	doc := m{"version": 1, "name": "benchmark", "mode": "enforce"}

	scopeSet, hostSet, serverSet := m{}, m{}, m{}
	for i := range scopes {
		scopeSet[Scope(i)] = []string{fmt.Sprintf("${workspace}/area-%02d/**", i), fmt.Sprintf("~/data-%02d/**", i)}
	}

	for i := range HostSets {
		hostSet[HostSet(i)] = []string{fmt.Sprintf("api-%02d.example.com", i), fmt.Sprintf("*.svc-%02d.example.com", i)}
	}

	for i := range servers {
		serverSet[Server(i)] = m{"default": "ask", "tools": m{"get_*": "auto", "list_*": "auto", "delete_*": "blocked"}}
	}

	list := make([]m, 0, rules)
	for i := range rules {
		list = append(list, m{
			"id": fmt.Sprintf("rule-%03d", i), "when": when(i, max(scopes, 1), max(servers, 1)),
			"then": then(i), "reason": fmt.Sprintf("Benchmark rule %d.", i),
		})
	}

	doc["scopes"], doc["hosts"], doc["rules"] = scopeSet, hostSet, list
	doc["mcp"] = m{"unlisted": "ask", "servers": serverSet}

	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil { // maps of strings and numbers always encode
		return nil
	}

	return append(out, '\n')
}

// then is the decision of rule i: mostly ask, so that most evaluations combine several
// matches, with every other form present.
func then(i int) any {
	switch i % 7 {
	case 0:
		return "blocked"
	case 1, 2:
		return "auto"
	case 3:
		return m{"ask": m{"approvers": "leads", "timeout": "30m"}}
	}

	return "ask"
}

// when is the when block of rule i; i modulo 20 selects the family of the mix.
func when(i, scopes, servers int) m {
	programs := Programs()
	n, program := i/20, programs[i%len(programs)]
	scope, hosts := (3*n+i)%scopes, (n+i)%HostSets
	subcommands := []string{"push", "install", "run", "apply", "delete", "publish"}
	classes := []string{"read", "local", "publish", "outbound"}
	tags := []string{"destructive", "install", "credential_access", "privilege", "indirection", "self_modify", "history_rewrite"}

	switch k := i % 20; {
	case k < 3: // shell: a literal program and a sub-command
		return m{"kind": "shell", "program": program, "subcommand": subcommands[(i+n)%len(subcommands)]}
	case k < 6: // shell: literal programs and a class
		return m{"kind": "shell", "program": []string{program, programs[(i+7)%len(programs)]}, "class": classes[(i+n)%len(classes)]}
	case k == 6: // shell: a class and tags
		return m{"kind": "shell", "class": classes[n%len(classes)], "tags_any": []string{"network", tags[n%len(tags)]}}
	case k == 7: // shell: a program glob
		return m{"kind": "shell", "program": program[:2] + "*", "tags_none": []string{tags[n%len(tags)]}}
	case k == 8:
		return m{"kind": "file_write", "path_in": Scope(scope)}
	case k == 9:
		return m{"kind": []string{"file_read", "file_write"}, "path_any_in": []string{Scope(scope), Scope((scope + 3) % scopes)}}
	case k == 10:
		return m{"kind": "file_read", "path_glob": []string{fmt.Sprintf("${workspace}/area-%02d/**/*.pem", scope), "~/.config/**/*.key"}}
	case k == 11:
		return m{"kind": "shell", "path_op": "write", "path_not_in": []string{"workspace", Scope(scope)}}
	case k == 12:
		return m{"kind": "mcp_call", "mcp": m{"server": Server(i % servers), "tool": "delete_*"}}
	case k == 13:
		return m{"kind": "mcp_call", "mcp": m{"server": Server(i % servers), "tool": []string{"create_*", "update_*"}, "arg_present": []string{"id"}}}
	case k == 14:
		return m{"kind": "mcp_call", "mcp": m{"server": "srv-*", "tool": "query", "arg_matches": m{"sql": fmt.Sprintf(`(?i)\b(drop|truncate)\b.*t%d`, n)}}}
	case k == 15:
		return m{"kind": "net_fetch", "host_in": HostSet(hosts), "scheme": "https"}
	case k == 16:
		return m{"kind": "shell", "tags_any": []string{"network"}, "host_not_in": []string{HostSet(hosts), HostSet((hosts + 1) % HostSets)}}
	case k < 19: // argument words
		return m{"kind": "shell", "program": program, "args_match": []string{"--force*", "-X POST", fmt.Sprintf("--env=prod-%d*", n)}}
	}

	return m{"kind": "shell", "command_regex": fmt.Sprintf(`(?i)\b(drop\s+table|rm\s+-rf)\b.*-%d\b`, n)}
}
