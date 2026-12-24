// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

// The more-clients rows (FR-2.14): the MCP configuration files of Gemini CLI,
// Claude Desktop, Windsurf, Amazon Q Developer and OpenClaw. Their servers
// enter the inventory and the shared SCN-5xx rules; no client-specific rule
// reads them. User-scope files are opened by exact path only.
//
// Each path is recorded with the vendor documentation it was taken from
// (extraSources). The pages were not re-fetched when the rows were written:
// a path that a page no longer gives is a discovery gap, not a finding.
//
// Amazon Q Developer and OpenClaw rows carry the client id "generic" because
// the result schema's client list has no entry for either. OpenClaw documents
// no MCP configuration file, so its configuration is listed, not read, and
// reported as not assessed. The agent files of Amazon Q Developer can declare
// MCP servers too; their format is not modelled, so they are listed the same way.

// extraSource ties a row (base and per-OS path) to its documentation.
type extraSource struct {
	base Base
	path PerOS
	url  string
}

const (
	srcGemini        = "https://github.com/google-gemini/gemini-cli/blob/main/docs/get-started/configuration.md"
	srcClaudeDesktop = "https://modelcontextprotocol.io/quickstart/user"
	srcWindsurf      = "https://docs.windsurf.com/windsurf/cascade/mcp"
	srcAmazonQ       = "https://docs.aws.amazon.com/amazonq/latest/qdeveloper-ug/command-line-mcp-configuration.html"
	srcAmazonQAgents = "https://github.com/aws/amazon-q-developer-cli/blob/main/docs/agent-file-locations.md"
	srcOpenClaw      = "https://docs.openclaw.ai/gateway/configuration"
)

// The paths of the rows, relative to their base, the same on every OS
// (%USERPROFILE% on Windows) unless a function below says otherwise.
const (
	pathGeminiSettings    = ".gemini/settings.json"
	pathWindsurf          = ".codeium/windsurf/mcp_config.json"
	pathAmazonQUser       = ".aws/amazonq/mcp.json"
	pathAmazonQRepo       = ".amazonq/mcp.json"
	pathAmazonQUserAgents = ".aws/amazonq/cli-agents/*.json"
	pathAmazonQRepoAgents = ".amazonq/cli-agents/*.json"
	pathOpenClaw          = ".openclaw/openclaw.json"
)

// geminiSystemPath is the settings file an administrator deploys. A path set
// by GEMINI_CLI_SYSTEM_SETTINGS_PATH is not followed.
func geminiSystemPath() PerOS {
	return PerOS{
		Darwin:  "/Library/Application Support/GeminiCli/settings.json",
		Linux:   "/etc/gemini-cli/settings.json",
		Windows: "C:/ProgramData/gemini-cli/settings.json",
	}
}

// claudeDesktopPath is under the application configuration directory of
// macOS and Windows; Linux has none documented (scan-engine §2.2.6).
func claudeDesktopPath() PerOS {
	return PerOS{Darwin: "Claude/claude_desktop_config.json", Windows: "Claude/claude_desktop_config.json"}
}

func extraSources() []extraSource {
	return []extraSource{
		{BaseRepo, same(pathGeminiSettings), srcGemini},
		{BaseHome, same(pathGeminiSettings), srcGemini},
		{BaseSystem, geminiSystemPath(), srcGemini},
		{BaseAppConfig, claudeDesktopPath(), srcClaudeDesktop},
		{BaseHome, same(pathWindsurf), srcWindsurf},
		{BaseHome, same(pathAmazonQUser), srcAmazonQ},
		{BaseRepo, same(pathAmazonQRepo), srcAmazonQ},
		{BaseHome, same(pathAmazonQUserAgents), srcAmazonQAgents},
		{BaseRepo, same(pathAmazonQRepoAgents), srcAmazonQAgents},
		{BaseHome, same(pathOpenClaw), srcOpenClaw},
	}
}

// SourceOf returns the vendor documentation URL a more-clients row was
// taken from, "" for any other row.
func SourceOf(r Row) string {
	for _, s := range extraSources() {
		if s.base == r.Base && s.path == r.Path {
			return s.url
		}
	}
	return ""
}

// nodesExtraMCP are the model node kinds of an MCP configuration file.
func nodesExtraMCP() []string { return []string{"file", "mcp_server", "command"} }

// extraRows are the rows added after the cross-tool rows. The Gemini CLI
// project file and Claude Desktop are rows of crossRows (scan-engine §2.2.6).
func extraRows() []Row {
	user := func(client, p string) Row {
		return Row{Client: client, Scope: FindingUser, Base: BaseHome, Path: same(p), Format: "json", Parser: "jsonc", Nodes: nodesExtraMCP()}
	}
	return []Row{
		user("gemini", pathGeminiSettings),
		user("windsurf", pathWindsurf),
		{
			Client: "gemini", Scope: FindingManaged, Base: BaseSystem, Path: geminiSystemPath(),
			Format: "json", Parser: "jsonc", Nodes: nodesExtraMCP(),
		},
		user("generic", pathAmazonQUser),
		{
			Client: "generic", Scope: FindingProject, Base: BaseRepo, Path: same(pathAmazonQRepo),
			Format: "json", Parser: "jsonc", Nodes: nodesExtraMCP(),
		},
		{
			Client: "generic", Scope: FindingUser, Base: BaseHome, Path: same(pathAmazonQUserAgents),
			NotRead: "Amazon Q Developer agent files: format not modelled", NotAssessed: ReasonUnsupportedInMode,
			Detail: "Amazon Q Developer agent files",
		},
		{
			Client: "generic", Scope: FindingProject, Base: BaseRepo, Path: same(pathAmazonQRepoAgents),
			NotRead: "Amazon Q Developer agent files: format not modelled",
		},
		{
			Client: "generic", Scope: FindingUser, Base: BaseHome, Path: same(pathOpenClaw),
			NotRead: "no documented MCP configuration", NotAssessed: ReasonUnsupportedInMode,
			Detail: "OpenClaw MCP configuration",
		},
	}
}
