// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/model"
)

// TestVersionCaseConfig: case.yaml accepts flags [detect_versions] and
// client_versions under that flag only; any other flag, and client versions
// without the flag (the engine detects none then), are refused.
func TestVersionCaseConfig(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		bad       bool
		flags     []string
		versions  map[string]string
	}{
		{"flag", "flags: [detect_versions]\n", false, []string{"detect_versions"}, nil},
		{"versions", "flags: [detect_versions]\nclient_versions: {claude-code: \"1.0.0\"}\n", false, []string{"detect_versions"}, map[string]string{"claude-code": "1.0.0"}},
		{"other flag", "flags: [detect_versions, fail_on]\n", true, nil, nil},
		{"versions without flag", "client_versions: {claude-code: \"1.0.0\"}\n", true, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := writeFile(filepath.Join(dir, "case.yaml"), []byte(tc.src)); err != nil {
				t.Fatal(err)
			}
			cfg, err := readCaseConfig(dir)
			if (err != nil) != tc.bad {
				t.Fatalf("readCaseConfig error=%v, want error=%v", err, tc.bad)
			}
			if tc.bad {
				return
			}
			if diff := cmp.Diff(tc.flags, cfg.Flags); diff != "" {
				t.Errorf("flags (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.versions, cfg.ClientVersions); diff != "" {
				t.Errorf("client_versions (-want +got):\n%s", diff)
			}
		})
	}
}

// TestApplyClientVersions: a client version of the case replaces the Unknown
// version of that client's node, as the engine's applyVersions does; other
// clients and other kinds keep theirs.
func TestApplyClientVersions(t *testing.T) {
	var none model.Loc
	unknown := model.NewUnknown("not_detected", none)
	node := func(kind, client string) model.Node {
		return model.Node{Kind: kind, Client: client, Fields: []model.Member{{Key: "version", Value: unknown}}}
	}
	nodes := []model.Node{node("client", "claude-code"), node("client", "codex"), node("mcp_server", "claude-code")}
	applyClientVersions(nodes, map[string]string{"claude-code": "2.1.0-dev+local"})
	var got []string
	for _, n := range nodes {
		v, _ := n.Root().Get("version")
		got = append(got, v.String())
	}
	want := []string{`"2.1.0-dev+local"`, unknown.String(), unknown.String()}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("versions (-want +got):\n%s", diff)
	}
}
