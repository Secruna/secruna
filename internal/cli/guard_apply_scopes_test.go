// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"testing"

	"github.com/secruna/secruna/pkg/action"
)

// TestBuiltinSecretsCoverActionSecrets: the secrets globs that guard apply writes to the native deny list are a copy
// of pkg/action's list (guard-classification §4.4, row secrets). For each operating system, a path for every entry
// of that list is in pkg/action's secrets scope and is matched by a glob of the copy, so the copy cannot drift.
func TestBuiltinSecretsCoverActionSecrets(t *testing.T) {
	home := []string{
		".ssh/id_x", ".aws/credentials", ".azure/a", ".config/gcloud/a", ".kube/config", ".kube/a.yaml",
		".gnupg/a", ".netrc", ".npmrc", ".yarnrc.yml", ".pypirc", ".docker/config.json", ".git-credentials",
		".config/gh/hosts.yml", ".config/git/credentials", ".terraform.d/credentials.tfrc.json", ".vault-token",
		".claude.json", ".claude/.credentials.json", ".codex/auth.json", ".cursor/cli-config.json",
		".copilot/mcp-oauth-config/a", ".copilot/mcp-secrets/a",
	}
	anywhere := []string{
		".env", ".env.local", ".envrc", "a.pem", "a.key", "a.p12", "a.pfx", "id_rsa", "id_rsa.pub",
		"id_ed25519", "id_ed25519.pub", "id_ecdsa", "id_ecdsa.pub", ".secrets/a",
	}
	for _, tc := range []struct {
		goos, home, root string
		home2, abs       []string
	}{
		{goos: "linux", home: "/home/u", root: "/w/", home2: []string{".local/share/keyrings/login.keyring"}},
		{
			goos: "darwin", home: "/Users/u", root: "/w/", home2: []string{"Library/Keychains/login.keychain-db"},
			abs: []string{"/Library/Keychains/System.keychain"},
		},
		{goos: "windows", home: `C:\Users\u`, root: "c:/w/", home2: []string{
			"AppData/Roaming/Microsoft/Credentials/a",
			"AppData/Local/Microsoft/Credentials/a", "AppData/Roaming/gcloud/a",
		}},
	} {
		t.Run(tc.goos, func(t *testing.T) {
			ctx := action.PathContext{OS: tc.goos, Home: tc.home}
			scopes, err := action.NewScopes(ctx, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			var globs []*action.Glob
			for _, g := range builtinScopesFor(tc.goos, "/s", "/bin/secruna")["secrets"] {
				compiled, err := action.CompileGlob(g, ctx)
				if err != nil {
					t.Fatalf("glob %s: %v", g, err)
				}
				globs = append(globs, compiled)
			}
			probes := tc.abs
			for _, p := range append(home, tc.home2...) {
				probes = append(probes, "~/"+p)
			}
			for _, p := range anywhere {
				probes = append(probes, tc.root+p)
			}
			for _, probe := range probes {
				p, info := action.NormalisePath(probe, ctx)
				if info.Unresolved || !scopes.InScope(p, action.ScopeSecrets) {
					t.Fatalf("%s is not in pkg/action's secrets scope; the probe list is stale", probe)
				}
				matched := false
				for _, g := range globs {
					matched = matched || g.Match(p)
				}
				if !matched {
					t.Errorf("%s is a secret for pkg/action but not in guard apply's native deny list", probe)
				}
			}
		})
	}
}
