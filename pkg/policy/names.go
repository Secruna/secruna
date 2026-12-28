// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import "strings"

// RuleText is the readable name and the description of a rule (FR-4.22): a name of two to six
// words that names the action, and one or two sentences that a person outside engineering can
// read. It is shown beside the rule's identifier; the reason sentence of the decision record
// keeps its own wording.
type RuleText struct {
	Name        string
	Description string
}

// registryTextKey is the catalogue key of every default/mcp.<server>.<key>: a tool that the
// MCP registry of a policy decides.
const registryTextKey = "default/mcp.<server>.<key>"

// RuleTexts returns the catalogue of the rules the binary defines itself, by catalogue key:
// the defaults (default/<key>, beside defaultReason) and the built-in rules of Guard
// (builtin/<id>). A rule of a policy document has no entry.
func RuleTexts() map[string]RuleText {
	return map[string]RuleText{
		"default/shell.read": {
			"Looking around",
			"Commands that only look at things on the machine: list files, show a diff, search the code.",
		},
		"default/shell.local": {
			"Local work",
			"Commands that change things on this machine only: build, run tests, commit.",
		},
		"default/shell.publish": {
			"Publishing or pushing",
			"Commands that change something other people share: push commits, publish a package, deploy.",
		},
		"default/shell.outbound": {
			"Sending data out",
			"Commands that send a message or data to an address outside the machine.",
		},
		"default/shell.unknown": {
			"Unrecognised command",
			"A command that Guard could not classify. It is handled with care because nobody knows what it does.",
		},
		"default/file_read.in_workspace": {
			"Reading files in the repository",
			"The agent opens a file that belongs to the repository it works in.",
		},
		"default/file_read.elsewhere": {
			"Reading files outside the repository",
			"The agent opens a file that is not part of the repository it works in.",
		},
		"default/file_write.in_workspace": {
			"Editing files in the repository",
			"The agent creates or changes a file inside the repository it works in.",
		},
		"default/file_write.elsewhere": {
			"Writing files outside the repository",
			"The agent creates or changes a file that is not part of the repository it works in.",
		},
		"default/net_fetch": {
			"Fetching from the network",
			"The agent downloads a page or a file from the internet.",
		},
		"default/subagent": {
			"Starting a subagent",
			"The agent starts a helper agent to take on part of its task.",
		},
		"default/other": {
			"Other kinds of action",
			"An action that no other default names, such as a tool Guard does not recognise. It is handled with care because nobody has said what it does.",
		},
		"default/mcp.unlisted": {
			"MCP server not on the list",
			"A tool call to an MCP server that your policy does not list. Nobody has reviewed what that server can do.",
		},
		registryTextKey: {
			"Tool of a listed MCP server",
			"A tool call to an MCP server that your policy lists. The policy's entry for that server and tool decides it.",
		},
		"builtin/secrets-read": {
			"Reading secrets",
			"Reading or changing files that hold credentials: cloud keys, tokens, environment files.",
		},
		"builtin/secrets-in-args": {
			"A secret inside a command",
			"A command or a tool call carries something that looks like a credential. The developer confirms that this is intended.",
		},
		"builtin/unguarded-agent": {
			"Starting an agent without checks",
			"Starting an agent client in a mode that skips its hooks or its permission prompts, so Guard would not see what it does.",
		},
		"builtin/guard-commands": {
			"Switching Guard off or changing it",
			"Commands that pause, remove or reconfigure Guard, or sign the device in or out. A person does these, not an agent.",
		},
		"builtin/guard-introspect": {
			"Reading Guard's policy and logs",
			"The agent asks to read the policy, the exceptions or the event log. A developer may want that; an unattended agent is refused.",
		},
		"builtin/guard-uninstall": {
			"Removing Guard",
			"Commands that uninstall or replace Guard, stop its processes or switch off its scheduled sync.",
		},
		"builtin/guard-files-write": {
			"Changing Guard's own files",
			"Writing to the files Guard keeps on the machine: its policy copy, its settings, its hooks.",
		},
		"builtin/guard-state": {
			"Reaching into Guard's files or secrets",
			"A command with any path that leads into Guard's own folder or into the places where credentials are kept.",
		},
		"builtin/guard-files-read-state": {
			"Reading the device key",
			"Reading the key that identifies this device to Control, or the records of granted approvals.",
		},
		"builtin/guard-keychain": {
			"Reading the keychain's device key",
			"Asking the system keychain for the entry in which Guard keeps the device key.",
		},
		"builtin/guard-unresolved-operand": {
			"Command target not worked out",
			"A command whose target Guard could not resolve, for example because it is computed while the command runs. Guard blocks it because the target might be its own files or stored credentials.",
		},
		"builtin/policy-stale": {
			"Policy too old for unattended work",
			"An unattended session on a device whose policy is older than your limit. Its actions are blocked until the device has fetched a current policy.",
		},
		"builtin/internal-error": {
			"Guard could not decide",
			"Guard met an internal error while it checked an action. The action is blocked, unless your policy only observes or allows actions on errors.",
		},
	}
}

// RuleTextKey returns the catalogue key of a qualified rule id: the parent of a variant of a
// built-in rule, registryTextKey for a tool the MCP registry decides, and id itself otherwise.
func RuleTextKey(id string) string {
	switch id {
	case "builtin/guard-commands-login", "builtin/guard-commands-binary":
		return "builtin/guard-commands"
	case "builtin/guard-introspect-commands":
		return "builtin/guard-introspect"
	case "builtin/guard-files-read-state-tree":
		return "builtin/guard-files-read-state"
	}

	// The registry names its decisions mcp.<server>.<key>; mcp.unlisted has no second dot.
	if key, ok := strings.CutPrefix(id, "default/mcp."); ok && strings.Contains(key, ".") {
		return registryTextKey
	}

	return id
}

// RuleTextOf returns the catalogue entry of a qualified rule id; false for a rule the binary
// does not define, such as a rule of a policy document.
func RuleTextOf(id string) (RuleText, bool) {
	t, ok := RuleTexts()[RuleTextKey(id)]

	return t, ok
}

// ruleLabel is a rule as the trace shows it: the catalogue name before the identifier, or
// the identifier alone for a rule without an entry.
func ruleLabel(id string) string {
	if t, ok := RuleTextOf(id); ok {
		return t.Name + " · " + id
	}

	return id
}
