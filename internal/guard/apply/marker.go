// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
)

// guardStatusMessage is the statusMessage of every Claude Code and Codex handler
// that Guard registers (policy-language B.4).
const guardStatusMessage = "Secruna Guard"

// markerRE is the ownership expression of policy-language B.4. It does not
// anchor the directory, so a registration written at an earlier binary path is
// recognised and replaced rather than duplicated. It compiles on first use, not
// at initialisation (guard-runtime §2.1 rule 3).
var markerRE = sync.OnceValues(func() (*regexp.Regexp, error) { //nolint:gochecknoglobals // immutable, compiled once
	return regexp.MustCompile(`(^|[/\\])secruna(\.exe)?['"]?(\s+|",\s*")guard(\s+|",\s*")hook(\s+|",\s*")--client`), nil
})

// MatchesMarker reports whether a hook command line is a Guard registration.
func MatchesMarker(commandLine string) bool {
	re, _ := markerRE() // the error is always nil
	return re.MatchString(commandLine)
}

// ExecCommandLine is the command line the marker is tested on for the exec form:
// command followed by args joined with spaces.
func ExecCommandLine(command string, args []string) string {
	if len(args) == 0 {
		return command
	}
	return command + " " + strings.Join(args, " ")
}

// OwnedHookGroup reports whether a Claude Code or Codex matcher group (standard
// JSON) is Guard-owned: its only handler carries the Guard statusMessage and a
// command line matching the marker. Input that does not decode is the user's.
func OwnedHookGroup(group []byte) bool {
	handlers, ok := groupHandlers(group)
	return ok && len(handlers) == 1 && GuardHandler(handlers[0])
}

// groupHandlers returns the handlers of a matcher group (standard JSON).
func groupHandlers(group []byte) ([]json.RawMessage, bool) {
	var g map[string]json.RawMessage
	var handlers []json.RawMessage
	return handlers, decodeExact(group, &g) && decodeExact(g["hooks"], &handlers)
}

// GuardHandler reports whether one handler of a matcher group (standard JSON)
// is Guard's: it carries the Guard statusMessage and a command line matching
// the marker. Re-apply uses it to take a stale Guard handler out of a group
// that a user or a client UI merged other handlers into.
func GuardHandler(handler []byte) bool {
	var h map[string]json.RawMessage
	var status, command string
	if !decodeExact(handler, &h) || !decodeExact(h["statusMessage"], &status) ||
		status != guardStatusMessage || !decodeExact(h["command"], &command) {
		return false
	}
	var args []string
	if raw, ok := h["args"]; ok && !decodeExact(raw, &args) {
		return false
	}
	return MatchesMarker(ExecCommandLine(command, args))
}

// OwnedCursorEntry reports whether a Cursor hooks.<event> entry (standard JSON)
// is Guard-owned: its command matches the marker.
func OwnedCursorEntry(entry []byte) bool {
	var e map[string]json.RawMessage
	var command string
	return decodeExact(entry, &e) && decodeExact(e["command"], &command) && MatchesMarker(command)
}

// decodeExact decodes one JSON value into v. Absent or null input fails, so a
// missing member never counts as Guard's.
func decodeExact(data []byte, v any) bool {
	if len(bytes.TrimSpace(data)) == 0 || bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return false
	}
	return json.Unmarshal(data, v) == nil
}
