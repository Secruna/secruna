// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// scriptedServer answers each request that feedStdin writes, at once, with the
// member that answer returns, and keeps the arguments of every tool call.
type scriptedServer struct {
	out    *cappedBuffer
	answer func(id int) string
	calls  []string
	closed bool
}

func (s *scriptedServer) Write(p []byte) (int, error) {
	for line := range strings.Lines(string(p)) {
		var req struct {
			ID     int `json:"id"`
			Params struct {
				Arguments json.RawMessage `json:"arguments"`
			} `json:"params"`
		}
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			return 0, err
		}
		if req.Params.Arguments != nil {
			s.calls = append(s.calls, string(req.Params.Arguments))
		}
		if req.ID != 0 {
			if _, err := fmt.Fprintf(s.out, `{"jsonrpc":"2.0","id":%d,%s}`+"\n", req.ID, s.answer(req.ID)); err != nil {
				return 0, err
			}
		}
	}
	return len(p), nil
}

func (s *scriptedServer) Close() error {
	s.closed = true
	return nil
}

// TestScriptedClient: list_findings gets the scan_id member of the scan_path
// result, not another text of that form in the output, and a refused request,
// the first one included, ends the script before the deadline and fails the
// case. The clock is the fake one of synctest.
func TestScriptedClient(t *testing.T) {
	t.Parallel()
	const (
		ok      = `"result":{"structuredContent":{}}`
		refused = `"error":{"code":-32602,"message":"invalid_params"}`
		scanned = `"result":{"content":[{"type":"text","text":"s_111111111111"}],"structuredContent":{"findings":[{"path":"s_000000000000/.mcp.json"}],"scan_id":"s_123456789abc"}}`
		noID    = `"result":{"structuredContent":{"findings":[{"path":"s_000000000000/.mcp.json"}]}}`
	)
	for _, tc := range []struct {
		name     string
		answers  map[int]string
		scanID   string
		complete bool
	}{
		{"another id before scan_id", map[int]string{3: scanned}, "s_123456789abc", true},
		{"no scan_id", map[int]string{3: noID, 4: refused}, "", false},
		{"scan_path refused", map[int]string{3: refused}, "", false},
		{"list_findings refused", map[int]string{3: scanned, 4: refused}, "s_123456789abc", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				serve, err := cases("mcp serve")
				if err != nil || len(serve) != 1 {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				out := &cappedBuffer{}
				s := &scriptedServer{out: out, answer: func(id int) string {
					if a, found := tc.answers[id]; found {
						return a
					}
					return ok
				}}
				feedStdin(ctx, s, serve[0], out)
				if ctx.Err() != nil || !s.closed {
					t.Fatalf("the script waited for the deadline (%v) or left the input open (closed: %v)", ctx.Err(), s.closed)
				}
				want := []string{`{"path":"."}`, `{"scan_id":"` + tc.scanID + `"}`, `{"rule_id":"SCN-101"}`}
				if !slices.Equal(s.calls, want) {
					t.Errorf("tool calls %q, want %q", s.calls, want)
				}
				if got := serve[0].complete(out.String()); got != tc.complete {
					t.Errorf("complete: %v, want %v", got, tc.complete)
				}
			})
		})
	}
}
