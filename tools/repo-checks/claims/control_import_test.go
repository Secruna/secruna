// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claims

import (
	"strings"
	"testing"
)

func TestControlImportBoundary(t *testing.T) {
	const client = "github.com/secruna/secruna/internal/controlclient"
	const cli = "github.com/secruna/secruna/internal/cli"
	graph := "net []\nnet/http [net]\nos/exec []\n" + client + " [net net/http]\n" + cli + " [os/exec]\n"
	for _, tc := range []struct{ name, extra, want string }{
		{"documented commands", "", ""},
		{"cli network refused", cli + " [net/http]\n", "net/http through " + cli},
		{"client executor refused", client + " [os/exec]\n", "os/exec through " + client},
		{"client subpackage refused", client + "/other [net/http]\n", "net/http through " + client + "/other"},
		{"cli subpackage refused", cli + "/other [os/exec]\n", "os/exec through " + cli + "/other"},
		{"unrelated importer refused", "example.com/other [net/http os/exec]\n", "through example.com/other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, problems := linkViolations("./cmd/secruna", graph+tc.extra, secrunaNetworkImporters())
			if tc.want == "" && len(problems) != 0 || tc.want != "" && !strings.Contains(strings.Join(problems, "\n"), tc.want) {
				t.Fatalf("violations %q, want %q", problems, tc.want)
			}
		})
	}
	for _, reason := range []string{secrunaNetworkImporters()[client], secrunaExecImporters()[cli]} {
		if !strings.Contains(reason, "login") || !strings.Contains(reason, "logout") || !strings.Contains(reason, "PRIVACY.md") {
			t.Fatal("missing command-specific disclosure reason")
		}
	}
}
