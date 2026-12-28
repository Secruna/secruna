// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/scan/versions"
)

func TestDetectedApplyClients(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   versions.Result
		want map[string]string
	}{
		{"refused", versions.Result{Refused: []versions.Refusal{{Program: "claude"}}}, map[string]string{"claude-code": ""}},
		{"failed", versions.Result{Failed: []versions.Failure{{Program: "codex"}}}, map[string]string{"codex": ""}},
		{"unrelated", versions.Result{Versions: []versions.Version{{Program: "code", Client: "vscode", Version: "1.0.0"}}}, map[string]string{}},
		{"cursor precedence", versions.Result{
			Versions: []versions.Version{{Program: "cursor", Version: "3.0.0"}, {Program: "cursor-agent", Version: "2026.1.1"}},
		}, map[string]string{"cursor": "3.0.0"}},
		{"cursor unreadable", versions.Result{
			Failed: []versions.Failure{{Program: "cursor"}}, Versions: []versions.Version{{Program: "cursor-agent", Version: "2026.1.1"}},
		}, map[string]string{"cursor": ""}},
		{"later trusted candidate", versions.Result{
			Refused: []versions.Refusal{{Program: "claude"}}, Versions: []versions.Version{{Program: "claude", Version: "2.1.327"}},
		}, map[string]string{"claude-code": "2.1.327"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if diff := cmp.Diff(tc.want, detectedApplyClients(tc.in)); diff != "" {
				t.Fatalf("selected clients (-want +got):\n%s", diff)
			}
		})
	}
}
