// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build linux && netns

package cli

import (
	"context"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestGuardExplainInEmptyNetworkNamespace: the test binary re-runs itself with unshare in a new
// network namespace without interfaces (loopback down) and runs secruna guard explain there through
// the command tree; explain reads only local state, so it succeeds without a network.
// Opt-in behind the registered developer tag netns, as the status test, because the unit-gate
// container refuses user namespaces; there it fails, it does not skip. Run it with
// tools/go test -tags netns -run TestGuardExplainInEmptyNetworkNamespace ./internal/cli
// on a host that allows unprivileged user namespaces.
func TestGuardExplainInEmptyNetworkNamespace(t *testing.T) {
	if slices.Contains(os.Args, "guard-explain-netns-child") {
		ifaces, err := net.Interfaces()
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range ifaces {
			if i.Flags&net.FlagUp != 0 || i.Flags&net.FlagLoopback == 0 {
				t.Fatalf("unexpected interface %s (%s) inside the namespace", i.Name, i.Flags)
			}
		}
		t.Run("explain", func(t *testing.T) {
			explainHome(t)
			for _, args := range [][]string{
				{"guard", "explain", "--shell", "curl https://example.com"},
				{"guard", "explain", "--fetch", "https://example.com/", "--format", "json"},
			} {
				code, out, errOut := runTree(t, args...)
				if code != ExitOK || out == "" || errOut != "" {
					t.Fatalf("%v: exit %d, stdout %q, stderr %q", args, code, out, errOut)
				}
			}
		})
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "unshare", "--user", "--map-root-user", "--net", bin, "-test.run=^TestGuardExplainInEmptyNetworkNamespace$", "-test.count=1", "-test.v", "guard-explain-netns-child")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("guard explain in an empty network namespace: %v\n%s", err, out)
	}
	// A child that matched no test also exits 0; require the namespaced run to have passed.
	if !strings.Contains(string(out), "--- PASS: TestGuardExplainInEmptyNetworkNamespace/explain ") {
		t.Fatalf("namespaced explain did not pass:\n%s", out)
	}
	t.Logf("%s", out)
}
