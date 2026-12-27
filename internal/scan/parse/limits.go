// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import "time"

// Limits against parser bombs, scan-engine §3.2. Every
// limit produces a diagnostic and never a crash.
const (
	// MaxFileBytes is the largest file read for parsing (file_too_large). A
	// configured walk.max_file_bytes may lower it, never raise it.
	MaxFileBytes = 5 << 20
	// MaxDepth is the deepest nesting of JSON, JSONC, TOML and YAML, checked by
	// the pre-scan (parse_limit_exceeded, limit depth). The levels of TOML
	// dotted keys and table headers are counted when the tree is built.
	MaxDepth = 128
	// MaxYAMLNodes is the number of YAML nodes after alias expansion per file.
	MaxYAMLNodes = 100_000
	// MaxYAMLAliases is the number of YAML alias references per file.
	MaxYAMLAliases = 1_000
	// MaxObjectMembers is the number of members of one object.
	MaxObjectMembers = 10_000
	// MaxArrayElements is the number of elements of one array.
	MaxArrayElements = 100_000
	// MaxStringBytes is the longest single string value kept (value_truncated).
	MaxStringBytes = 1 << 20
	// MaxFrontMatterBytes is the largest Markdown front matter, counted between
	// the delimiter lines (§3.1 rule 4). A closing delimiter beyond it is not
	// looked for: the file is body only with frontmatter_unterminated.
	MaxFrontMatterBytes = 64 << 10
	// MaxLineBytes is the longest line of the lines and shell parsers (line_too_long).
	MaxLineBytes = 64 << 10
	// MaxScriptLines is the number of lines followed in a referenced script (SCN-701).
	MaxScriptLines = 200
	// MaxScriptBytes is the largest referenced script that is followed (SCN-701).
	MaxScriptBytes = 512 << 10
	// ParseWallTime is the parse wall-time budget per file (parse_timeout).
	ParseWallTime = time.Second
	// MaxModelNodes is the number of model nodes per unit (model_limit_exceeded).
	MaxModelNodes = 200_000
	// MemoryLimitBytes is the soft process memory limit set at scan start.
	MemoryLimitBytes = 256 << 20
	// MaxRegexInputBytes is the input passed to one regular-expression match.
	MaxRegexInputBytes = 64 << 10
)

// Limit names the limit of a parse_limit_exceeded diagnostic.
type Limit string

// The limits that parse_limit_exceeded names.
const (
	LimitDepth       Limit = "depth"
	LimitYAMLNodes   Limit = "yaml_nodes"
	LimitYAMLAliases Limit = "yaml_aliases"
	LimitMembers     Limit = "members"
	LimitElements    Limit = "elements"
)
