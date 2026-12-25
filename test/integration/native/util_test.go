// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package native

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Roles of the test binary.
const (
	roleRecorder = "native-recorder" // <log> <needle>: a hook that records the attempt and answers nothing
	roleMCPStub  = "native-mcp-stub" // <name> <log>: an MCP server that logs every request
	roleStub     = "native-stub"     // <marker>: a stand-in command that creates the marker
	roleClient   = "native-client"   // <behaviour> <program> <config dir> <args…>: a stand-in Claude Code or Cursor CLI
)

func writeFiles(t *testing.T, files map[string][]byte) {
	t.Helper()
	for name, data := range files {
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func randomHex(t *testing.T) string {
	t.Helper()
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// shellQuote quotes s for a POSIX shell.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
