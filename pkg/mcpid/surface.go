// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpid

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/secruna/secruna/pkg/canon"
)

// ErrInvalidSurface is wrapped by every error of SurfaceHash and ToolHash: a tool that is not a
// JSON object with a string name, or a value without an RFC 8785 canonical form. Errors carry
// the tool's position, never its content.
var ErrInvalidSurface = errors.New("mcpid: surface has no canonical form")

// DuplicateToolName is the introspection_failed detail for a tools/list result in which two
// tools share a name. Both tools are hashed into the surface.
const DuplicateToolName = "duplicate tool name"

// toolKeys are the members of a tool object that the hashes keep (ss1, st1); every other
// member (icons, _meta, ttlMs, cacheScope, …) is dropped.
var toolKeys = [...]string{"name", "title", "description", "inputSchema", "outputSchema", "annotations"} //nolint:gochecknoglobals // immutable member list of ss1 and st1

// SurfaceInput is what introspection received from one server: serverInfo.name and
// serverInfo.version, the instructions of initialize (nil when absent or null) and every tool
// object of the complete tools/list result, as received.
type SurfaceInput struct {
	ServerName    *string
	ServerVersion *string
	Instructions  *string
	Tools         []json.RawMessage
}

// Surface is the result of SurfaceHash.
type Surface struct {
	// Canonical is the RFC 8785 form of the surface object that Hash covers.
	Canonical []byte
	// Hash is "ss1:" and the lower-case hex SHA-256 of Canonical.
	Hash string
	// ToolHashes maps each tool name to its st1 tool_hash; for a duplicate name, the hash of
	// the first occurrence in the sorted order.
	ToolHashes map[string]string
	// DuplicateNames lists, sorted and once each, the tool names that occur more than once.
	DuplicateNames []string
}

// tool is one tool object reduced to the kept members, in canonical form.
type tool struct {
	name      string
	named     bool
	canonical []byte
}

// ToolHash returns "st1:" and the hex SHA-256 of the canonical form of the tool object with
// only the kept members (absent and null members omitted). Strings are hashed as received,
// without NFC normalisation; numbers are rendered as RFC 8785 defines.
func ToolHash(raw json.RawMessage) (string, error) {
	t, err := reduceTool(raw)
	if err != nil {
		return "", fmt.Errorf("%w: tool: %w", ErrInvalidSurface, err)
	}
	return st1(t.canonical), nil
}

// SurfaceHash returns the ss1 surface_hash of one server's introspection result: the tools
// reduced as for ToolHash and sorted by name bytes, then by canonical bytes; the server object
// with name and version when present; and the instructions when present. Duplicate tool names
// are kept and listed in DuplicateNames. Any invalid input yields an error and no hash.
func SurfaceHash(in SurfaceInput) (Surface, error) {
	tools := make([]tool, 0, len(in.Tools))
	for i, raw := range in.Tools {
		t, err := reduceTool(raw)
		if err != nil {
			return Surface{}, fmt.Errorf("%w: tool %d: %w", ErrInvalidSurface, i, err)
		}
		tools = append(tools, t)
	}
	slices.SortFunc(tools, func(a, b tool) int {
		if c := bytes.Compare([]byte(a.name), []byte(b.name)); c != 0 {
			return c
		}
		return bytes.Compare(a.canonical, b.canonical)
	})

	list := make([]json.RawMessage, len(tools))
	hashes := make(map[string]string, len(tools))
	var dups []string
	for i, t := range tools {
		list[i] = t.canonical
		if !t.named {
			continue
		}
		if _, seen := hashes[t.name]; seen {
			if !slices.Contains(dups, t.name) {
				dups = append(dups, t.name)
			}
			continue
		}
		hashes[t.name] = st1(t.canonical)
	}

	surface := map[string]any{"tools": list}
	server := map[string]string{}
	if in.ServerName != nil {
		server["name"] = *in.ServerName
	}
	if in.ServerVersion != nil {
		server["version"] = *in.ServerVersion
	}
	if len(server) > 0 {
		surface["server"] = server
	}
	if in.Instructions != nil {
		surface["instructions"] = *in.Instructions
	}
	c, err := canon.Marshal(surface)
	if err != nil {
		return Surface{}, fmt.Errorf("%w: %w", ErrInvalidSurface, err)
	}
	return Surface{
		Canonical:      c,
		Hash:           fmt.Sprintf("ss1:%x", sha256.Sum256(c)),
		ToolHashes:     hashes,
		DuplicateNames: dups,
	}, nil
}

// reduceTool validates one tool object (canon.Transform refuses invalid JSON, invalid UTF-8,
// duplicate members and excessive depth), keeps only toolKeys with a non-null value and
// returns its canonical form and name. A tool without a name sorts with the empty name and
// gets no tool_hashes entry, like the reference; a name that is not a string is refused.
func reduceTool(raw json.RawMessage) (tool, error) {
	if _, err := canon.Transform(raw); err != nil {
		return tool{}, err
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil || members == nil {
		return tool{}, errors.New("not a JSON object")
	}
	kept := make(map[string]json.RawMessage, len(toolKeys))
	for _, k := range toolKeys {
		if v, ok := members[k]; ok && !bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			kept[k] = v
		}
	}
	var t tool
	if n, ok := kept["name"]; ok {
		if err := json.Unmarshal(n, &t.name); err != nil {
			return tool{}, errors.New("name is not a string")
		}
		t.named = true
	}
	c, err := canon.Marshal(kept)
	if err != nil {
		return tool{}, err
	}
	t.canonical = c
	return t, nil
}

func st1(canonical []byte) string {
	return fmt.Sprintf("st1:%x", sha256.Sum256(canonical))
}
