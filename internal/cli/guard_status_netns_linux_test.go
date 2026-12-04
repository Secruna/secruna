// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build linux && netns

package cli

import (
	"net"
	"os"
	"os/exec"
	"testing"
)

// TestGuardStatusInEmptyNetworkNamespace is acceptance criterion 4 on Linux: the test binary
// re-runs itself with unshare in a new network namespace without interfaces (loopback down) and
// runs guard status --json there. Run it with
// tools/go test -tags netns -run TestGuardStatusInEmptyNetworkNamespace ./internal/cli
// on a host that allows unprivileged user namespaces.
func TestGuardStatusInEmptyNetworkNamespace(t *testing.T) {
	if os.Getenv("SECRUNA_STATUS_NETNS_CHILD") == "1" {
		ifaces, err := net.Interfaces()
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range ifaces {
			if i.Flags&net.FlagUp != 0 {
				t.Fatalf("interface %s is up inside the namespace", i.Name)
			}
		}
		_, out := runGuardStatus(t, "--json")
		if err := validateGuardStatus([]byte(out)); err != nil {
			t.Fatalf("does not validate: %v\n%s", err, out)
		}
		return
	}
	cmd := exec.CommandContext(t.Context(), "unshare", "--user", "--map-root-user", "--net", os.Args[0], "-test.run=^TestGuardStatusInEmptyNetworkNamespace$", "-test.v")
	cmd.Env = append(os.Environ(), "SECRUNA_STATUS_NETNS_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("guard status in an empty network namespace: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
