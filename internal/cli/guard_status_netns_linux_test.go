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

// TestGuardStatusInEmptyNetworkNamespace is acceptance criterion 4 on Linux: the test binary
// re-runs itself with unshare in a new network namespace without interfaces (loopback down) and
// runs installed and uninstalled status there through the real local-state readers.
// It is opt-in (registered developer tag netns) because the unit-gate container refuses user namespaces;
// there it fails, it does not skip. Run it with
// tools/go test -tags netns -run TestGuardStatusInEmptyNetworkNamespace ./internal/cli
// on a host that allows unprivileged user namespaces. Every CI run also traces guard status --json in an
// empty network namespace through the egress gate (tools/repo-checks/egress).
func TestGuardStatusInEmptyNetworkNamespace(t *testing.T) {
	if slices.Contains(os.Args, "guard-status-netns-child") {
		ifaces, err := net.Interfaces()
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range ifaces {
			if i.Flags&net.FlagUp != 0 || i.Flags&net.FlagLoopback == 0 {
				t.Fatalf("unexpected interface %s (%s) inside the namespace", i.Name, i.Flags)
			}
		}
		t.Run("installed", TestGuardStatusInstalledLocalState)
		t.Run("not_installed", TestGuardStatusWithoutInstallFailsClosed)
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "unshare", "--user", "--map-root-user", "--net", bin, "-test.run=^TestGuardStatusInEmptyNetworkNamespace$", "-test.count=1", "-test.v", "guard-status-netns-child")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("guard status in an empty network namespace: %v\n%s", err, out)
	}
	// A child that matched no test also exits 0; require every namespaced run to have passed.
	for _, run := range []string{"installed/healthy", "installed/removed_registration", "installed/managed_hooks_disabled", "not_installed"} {
		if !strings.Contains(string(out), "--- PASS: TestGuardStatusInEmptyNetworkNamespace/"+run+" ") {
			t.Fatalf("namespaced run %s did not pass:\n%s", run, out)
		}
	}
	t.Logf("%s", out)
}
