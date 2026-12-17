// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/pkg/mcpid"
)

// maxRecordedTools is the most tools one recorded tools/list response may
// hold: the limit of introspection (scan-engine §8.6).
const maxRecordedTools = 1000

// errRecorded is the error of a recorded response that is refused. Its text
// never contains the response.
var errRecorded = errors.New("rules: recorded tools/list response refused")

// RecordedToolsList returns the mcp_tool nodes of a recorded tools/list
// response of the MCP server node server, one per tool in response order, as
// introspection builds them (model.MCPToolNode with the pkg/mcpid tool hash):
// the node keeps the unit, file, scope, client and git state of server, so a
// finding is located at the configuration that defines the server. The rule
// tests use it to give the tool-description rules (SCN-510 to SCN-512) the
// tools of a server without contacting one.
//
// response is one JSON-RPC response whose result holds tools. An error
// response, a result without a tools list, a nextCursor (a listing that is not
// complete), more than maxRecordedTools tools, a tool that is not an object
// with a string name, or a title or description that is not a string is
// refused, never read as "no tools"; so is a server node that is not a named
// mcp_server. The error does not echo the response.
func RecordedToolsList(server model.Node, response []byte) ([]model.Node, error) {
	name, _ := server.Root().Get("name")
	serverName, ok := name.Str()
	if server.Kind != "mcp_server" || !ok || serverName == "" {
		return nil, fmt.Errorf("%w: the server node is not a named mcp_server", errRecorded)
	}
	var msg struct {
		Error  json.RawMessage `json:"error"`
		Result *struct {
			Tools      []json.RawMessage `json:"tools"`
			NextCursor json.RawMessage   `json:"nextCursor"`
		} `json:"result"`
	}
	dec := json.NewDecoder(bytes.NewReader(response))
	if err := dec.Decode(&msg); err != nil || dec.More() {
		return nil, fmt.Errorf("%w: not one JSON object of the expected shape", errRecorded)
	}
	switch {
	case msg.Error != nil:
		return nil, fmt.Errorf("%w: an error response", errRecorded)
	case msg.Result == nil || msg.Result.Tools == nil:
		return nil, fmt.Errorf("%w: no result.tools list", errRecorded)
	case msg.Result.NextCursor != nil:
		return nil, fmt.Errorf("%w: nextCursor set, the listing is not complete", errRecorded)
	case len(msg.Result.Tools) > maxRecordedTools:
		return nil, fmt.Errorf("%w: more than %d tools", errRecorded, maxRecordedTools)
	}
	source := server
	source.Fields = nil
	nodes := make([]model.Node, 0, len(msg.Result.Tools))
	for i, raw := range msg.Result.Tools {
		var tool struct {
			Name        *string         `json:"name"`
			Title       *string         `json:"title"`
			Description *string         `json:"description"`
			InputSchema json.RawMessage `json:"inputSchema"`
			Annotations json.RawMessage `json:"annotations"`
		}
		if err := json.Unmarshal(raw, &tool); err != nil || tool.Name == nil {
			return nil, fmt.Errorf("%w: tool %d is not an object with a string name and string texts", errRecorded, i+1)
		}
		hash, err := mcpid.ToolHash(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: tool %d cannot be hashed", errRecorded, i+1)
		}
		nodes = append(nodes, model.MCPToolNode(source, model.MCPTool{
			Server: serverName, Name: *tool.Name, Title: tool.Title, Description: tool.Description,
			InputSchema: tool.InputSchema, Annotations: tool.Annotations, ToolHash: hash,
		}))
	}
	return nodes, nil
}
