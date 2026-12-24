// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"slices"

	"github.com/secruna/secruna/pkg/schema"
)

// copilotAgentDetail names the part of SCN-404 that organisation mode does
// not read.
const copilotAgentDetail = "MCP configuration of the Copilot cloud agent in the repository settings"

// copilotAgentConfig is the record of one repository for the MCP
// configuration of the Copilot cloud agent: an mcpServers document with a
// tools list per server, kept in the repository settings and not in a file
// of the tree. The project's references name no documented read-only
// endpoint for it (doc.go, not re-checked live), so the client requests
// nothing and a tools wildcard in it cannot be seen.
// That is not "no finding": the repository lists SCN-404 as not assessed,
// reason unsupported_in_mode. The agent documents of the tree are still
// assessed by the rule, and their findings are kept.
func copilotAgentConfig(unit string) schema.NotAssessed {
	return schema.NotAssessed{RuleID: "SCN-404", Unit: unit, Reason: reasonUnsupported, Detail: copilotAgentDetail}
}

// hasCopilotRecord reports whether a result of the state file holds the
// record of its repository. One written before the record existed does not:
// resuming it would show SCN-404 as assessed, so the repository is scanned
// again.
func hasCopilotRecord(res RepoResult, unit string) bool {
	return slices.Contains(res.NotAssessed, copilotAgentConfig(unit))
}
