// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package bombs

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // G505: SHA-1 is the checksum of a git index file, not a security primitive.
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// The sizes of the generated inputs (scan-engine §13.4). They repeat the
// limits of internal/scan/parse on purpose: the bomb test fails when a limit
// and its bomb drift apart.
const (
	// NestingLevels is the depth of the JSON and TOML nesting bombs.
	NestingLevels = 1000
	// TooLargeBytes is one byte more than the file-size limit of 5 MiB.
	TooLargeBytes = 5<<20 + 1
	// SingleLineBytes is the length of the single-line bomb, 1 MiB.
	SingleLineBytes = 1 << 20
	// ClaimedIndexEntries is the entry count the git index bomb claims.
	ClaimedIndexEntries = 1 << 31
	// TooManyMembers is one more than the member limit of an object.
	TooManyMembers = 10_000 + 1
	// TooManyElements is one more than the element limit of an array.
	TooManyElements = 100_000 + 1
	// LongCommandBytes is one byte more than the length limit of a shell
	// command, 64 KiB.
	LongCommandBytes = 64<<10 + 1
	// ServersPerFile is the number of entries of one MCP servers file, the
	// most that the member limit accepts: 21 such files hold more model nodes
	// than a unit may have.
	ServersPerFile = 10_000
)

// The names of the generated bombs.
const (
	JSONNesting  = "json-nesting"
	TOMLNesting  = "toml-nesting"
	FileTooLarge = "file-too-large"
	SingleLine   = "single-line"
	InvalidUTF8  = "invalid-utf8"
	GitIndex     = "git-index"
	Members      = "members"
	Elements     = "elements"
	FrontMatter  = "front-matter-nesting"
	ShellCommand = "shell-command"
	MCPServers   = "mcp-servers"
)

// ErrUnknown is returned for a name that Names does not list.
var ErrUnknown = errors.New("bombs: unknown bomb name")

// Names returns the names of the generated bombs, in a fixed order.
func Names() []string {
	return []string{
		JSONNesting, TOMLNesting, FileTooLarge, SingleLine, InvalidUTF8, GitIndex,
		Members, Elements, FrontMatter, ShellCommand, MCPServers,
	}
}

// Generate returns the bytes of the named bomb.
func Generate(name string) ([]byte, error) {
	switch name {
	case JSONNesting:
		// 1,000 arrays inside each other.
		return []byte(strings.Repeat("[", NestingLevels) + strings.Repeat("]", NestingLevels) + "\n"), nil
	case TOMLNesting:
		// One key whose value is 1,000 arrays inside each other.
		return []byte("a = " + strings.Repeat("[", NestingLevels) + strings.Repeat("]", NestingLevels) + "\n"), nil
	case FileTooLarge:
		// A JSON document padded with spaces to 5 MiB + 1 byte.
		return append([]byte("{}"), bytes.Repeat([]byte{' '}, TooLargeBytes-2)...), nil
	case SingleLine:
		// One line of 1 MiB without a line break.
		return bytes.Repeat([]byte{'a'}, SingleLineBytes), nil
	case InvalidUTF8:
		// A JSON string that holds bytes which are no UTF-8 sequence.
		return []byte("{\"name\": \"\xff\xfe\xc0\"}\n"), nil
	case GitIndex:
		// A version 2 index header that claims 2^31 entries and has none,
		// with the correct SHA-1 trailer so that the reader reaches the count.
		body := []byte("DIRC")
		body = binary.BigEndian.AppendUint32(body, 2)
		body = binary.BigEndian.AppendUint32(body, ClaimedIndexEntries)
		sum := sha1.Sum(body) //nolint:gosec // G401: the checksum of a git index file is SHA-1.

		return append(body, sum[:]...), nil
	case Members:
		return numbered("{", TooManyMembers, `"k%d": 0`, "}\n"), nil
	case Elements:
		return []byte("[" + strings.Repeat("0,", TooManyElements-1) + "0]\n"), nil
	case FrontMatter:
		// A Markdown file whose front matter is one key with 1,000 arrays.
		return []byte("---\na: " + strings.Repeat("[", NestingLevels) + strings.Repeat("]", NestingLevels) + "\n---\n# Title\n"), nil
	case ShellCommand:
		// One valid command of 64 KiB + 1 byte.
		return []byte("echo " + strings.Repeat("a", LongCommandBytes-len("echo ")) + "\n"), nil
	case MCPServers:
		return numbered(`{"mcpServers": {`, ServersPerFile, `"s%d": {"command": "a"}`, "}}\n"), nil
	default:
		return nil, ErrUnknown
	}
}

// numbered returns open, n comma-separated items and end. item formats the
// index of an item.
func numbered(open string, n int, item, end string) []byte {
	b := []byte(open)
	for i := range n {
		if i > 0 {
			b = append(b, ',')
		}
		b = fmt.Appendf(b, item, i)
	}

	return append(b, end...)
}
