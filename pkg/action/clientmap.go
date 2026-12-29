// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"bytes"
	_ "embed" // the mapping file is embedded
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	yaml "go.yaml.in/yaml/v3"
)

// ErrClientMap is wrapped by every error for a client mapping that does not keep the format
// described in clientmap.yaml.
var ErrClientMap = errors.New("action: invalid client mapping")

// maxClientMapBytes is the largest mapping file that is read.
const maxClientMapBytes = 256 << 10

// The kinds of an Action (guard-classification §2) and the dialects of a shell row.
const (
	kindShell, kindFileRead, kindFileWrite = "shell", "file_read", "file_write"
	kindMCP, kindFetch, kindSubagent       = "mcp_call", "net_fetch", "subagent"
	kindOther                              = "other"
	dialectPosix, dialectPowerShell        = "posix", "powershell"
)

//go:embed clientmap.yaml
var clientMapYAML []byte

// loadClientMap returns the mapping of clientmap.yaml, built on first use and once per process
// (guard-classification §1 rule 2). Every hook call is a new process, so the mapping comes from
// clientmap.gen.go, which a test compares with the parsed file.
var loadClientMap = sync.OnceValues(func() (*clientMap, error) { //nolint:gochecknoglobals // immutable mapping, built once on first use
	return generatedClientMap(), nil
})

// clientRow is one row of the mapping: what a tool of a client is and where its fields are.
// The members are described in clientmap.yaml.
type clientRow struct {
	Client     string   `yaml:"client"`
	Event      string   `yaml:"event"`
	Tool       string   `yaml:"tool"`
	Kind       string   `yaml:"kind"`
	NativeTool string   `yaml:"native_tool"`
	Input      []string `yaml:"input"`
	Command    string   `yaml:"command"`
	Dialect    string   `yaml:"dialect"`
	Paths      []string `yaml:"paths"`
	Patch      string   `yaml:"patch"`
	URL        string   `yaml:"url"`
}

// clientMap is the mapping of guard-classification §3 as data.
type clientMap struct {
	Version int         `yaml:"version"`
	Unknown *clientRow  `yaml:"unknown"`
	Rows    []clientRow `yaml:"rows"`
}

// parseClientMap reads a mapping file. Whatever is not in the format is an error, and no
// mapping is returned with it: a member that is not known, a row without client or kind, a
// row that lacks the member its kind needs, two rows for the same tool, and a file without
// the unknown-tool row {kind: other}.
func parseClientMap(doc []byte) (*clientMap, error) {
	if len(doc) > maxClientMapBytes {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrClientMap, maxClientMapBytes)
	}

	dec := yaml.NewDecoder(bytes.NewReader(doc))
	dec.KnownFields(true)

	var m clientMap
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrClientMap, err)
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: more than one document", ErrClientMap)
	}
	if m.Version != 1 {
		return nil, fmt.Errorf("%w: version is not 1", ErrClientMap)
	}
	if m.Unknown == nil || m.Unknown.Kind != kindOther || m.Unknown.check(true) != nil {
		return nil, fmt.Errorf("%w: the unknown-tool row is not {kind: other}", ErrClientMap)
	}

	seen := map[[3]string]bool{}
	for i, row := range m.Rows {
		key := [3]string{row.Client, row.Event, row.Tool}
		if err := row.check(false); err != nil {
			return nil, fmt.Errorf("%w: row %d: %w", ErrClientMap, i+1, err)
		}
		if seen[key] {
			return nil, fmt.Errorf("%w: row %d repeats an earlier row", ErrClientMap, i+1)
		}
		seen[key] = true
	}
	return &m, nil
}

// check reports what is wrong with a row; unknown is true for the unknown-tool row, which
// carries its kind and nothing else.
func (r clientRow) check(unknown bool) error {
	keyed := r.Command != "" || r.Dialect != "" || len(r.Paths) > 0 || r.Patch != "" || r.URL != ""
	switch {
	case unknown && (r.Client != "" || r.Event != "" || r.Tool != "" || r.NativeTool != "" || len(r.Input) > 0 || keyed):
		return errors.New("a member besides kind")
	case unknown:
		return nil
	case !knownClient(r.Client):
		return errors.New("client is not claude-code, cursor or codex")
	case r.Tool == "" && r.Event == "":
		return errors.New("neither tool nor event")
	}

	switch r.Kind {
	case kindShell:
		if r.Command == "" || len(r.Paths) > 0 || r.Patch != "" || r.URL != "" {
			return errors.New("a shell row needs command and no paths, patch or url")
		}
		if r.Dialect != "" && r.Dialect != dialectPosix && r.Dialect != dialectPowerShell {
			return errors.New("dialect is not posix or powershell")
		}
	case kindFileRead, kindFileWrite:
		if (len(r.Paths) == 0) == (r.Patch == "") || r.Command != "" || r.Dialect != "" || r.URL != "" {
			return errors.New("a file row needs paths or patch and nothing else")
		}
	case kindFetch:
		if r.URL == "" || r.Command != "" || r.Dialect != "" || len(r.Paths) > 0 || r.Patch != "" {
			return errors.New("a net_fetch row needs url and nothing else")
		}
	case kindMCP, kindSubagent, kindOther:
		if keyed {
			return errors.New("a member that the kind does not use")
		}
	default:
		return errors.New("kind is not a kind of secruna.action/v1")
	}
	return nil
}

func knownClient(client string) bool {
	return client == "claude-code" || client == "cursor" || client == "codex"
}

// lookup returns the first row for the tool of an event of a client, and the unknown-tool row
// when there is none (guard-classification §3.5).
func (m *clientMap) lookup(client, event, tool string) clientRow {
	for _, row := range m.Rows {
		if row.Client != client || (row.Event != "" && row.Event != event) {
			continue
		}
		prefix, wild := strings.CutSuffix(row.Tool, "*")
		if row.Tool == "" || row.Tool == tool || (wild && tool != prefix && strings.HasPrefix(tool, prefix)) {
			return row
		}
	}
	return *m.Unknown
}
