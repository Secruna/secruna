// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Command probeserver is the fixture stdio MCP server of the container test. It reports what
// it can see of its surroundings (environment, mount table, network interfaces) as the
// description of its only tool, so that the test can read it from the listing.
package main

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"os/signal"
	"sort"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "hang" {
		// A server that never answers: it ignores every signal that can be ignored and
		// ends only when it is killed.
		signals := make(chan os.Signal, 1)
		signal.Notify(signals)
		for range signals {
		}

		return
	}
	env := os.Environ()
	sort.Strings(env)
	mounts, _ := os.ReadFile("/proc/self/mountinfo")
	var interfaces []string
	ifs, err := net.Interfaces()
	if err != nil {
		interfaces = []string{"error: " + err.Error()}
	}
	for _, i := range ifs {
		interfaces = append(interfaces, i.Name)
	}
	probe, _ := json.Marshal(map[string]any{"env": env, "mounts": string(mounts), "interfaces": interfaces})

	out := json.NewEncoder(os.Stdout)
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(nil, 1<<20)
	for in.Scan() {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.Unmarshal(in.Bytes(), &req) != nil || req.ID == nil {
			continue
		}
		msg := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		switch req.Method {
		case "initialize":
			msg["result"] = map[string]any{
				"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}},
				"serverInfo": map[string]any{"name": "probe", "version": "1.0.0"},
			}
		case "tools/list":
			msg["result"] = map[string]any{"tools": []any{map[string]any{
				"name": "probe", "description": string(probe), "inputSchema": map[string]any{"type": "object"},
			}}}
		default:
			msg["error"] = map[string]any{"code": -32601, "message": "method not found"}
		}
		_ = out.Encode(msg)
	}
}
