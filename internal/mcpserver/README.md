# `internal/mcpserver`

`secruna mcp serve`: stdio MCP server with read-only tools.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.1 (S1) |
| May import (besides the standard library and approved libraries) | `internal/scan/rules` (the embedded catalogue, for `explain_rule`); the scan itself is passed in by `internal/cli`. Tests also import `internal/scan/engine`, `internal/scan/rules/ruletest` and `internal/cli` |
| Imported by | `internal/cli` |
| Design | Design notes (private): scan-engine §10, mcp notes |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../docs/dependency-rules.md)) |
| Status | Implemented: `scan_path`, `list_findings` (filters `severity`, `rule_id`, `path_glob`; pages of at most `limit` records and 128 KiB) and `explain_rule` over stdio, protocol revisions 2025-06-18 and 2026-07-28. A scan reads only below the given roots; the last 8 scans are kept in memory. Text from scanned files is neutralised (`untrusted.go`) |
