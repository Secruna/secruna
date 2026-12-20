// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/cli"
)

// A refused feed update exits 1 in the CLI (internal/cli feed_update_test.go:
// a downgrade or a refused redirect). The traced case must expect that code,
// or the gate fails a CLI that behaves as documented.
func TestFeedUpdateCaseExitCode(t *testing.T) {
	t.Parallel()
	commands, err := cases("feed update")
	if err != nil {
		t.Fatal(err)
	}
	if len(commands) != 1 || commands[0].code != cli.ExitFindings || len(commands[0].codes) != 0 {
		t.Fatalf("feed update cases %+v, want one case with exit %d alone", commands, cli.ExitFindings)
	}
}

// Only feed update and the three commands of the configured Control origin
// (login, logout, sync) may declare a destination in the host table.
func TestNetworkRows(t *testing.T) {
	t.Parallel()
	doc, err := os.ReadFile("../../../PRIVACY.md")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := parsePrivacy(string(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows["sync"]) == 0 {
		t.Fatal("the sync row declares no Control origin; the exemption below is untested")
	}
	for key, hosts := range rows {
		if err := networkRow(key, hosts); err != nil {
			t.Errorf("PRIVACY.md row %q: %v", key, err)
		}
	}
	origin := []string{"configured Control origin"}
	for _, tc := range []struct {
		key   string
		hosts []string
		ok    bool
	}{
		{"sync", origin, true},
		{"login", origin, true},
		{"logout", origin, true},
		{"feed update", []string{"example.com"}, true},
		{"scan", nil, true},
		{"scan", []string{"example.com"}, false},
		{"guard doctor", origin, false},
		{"sync status", origin, false},
		{"", origin, false},
	} {
		err := networkRow(tc.key, tc.hosts)
		if tc.ok != (err == nil) {
			t.Errorf("networkRow(%q, %v) = %v, want ok %t", tc.key, tc.hosts, err, tc.ok)
		}
		if err != nil && !strings.Contains(err.Error(), "unexpected network command: "+tc.key) {
			t.Errorf("networkRow(%q): %v", tc.key, err)
		}
	}
}

// missingRowControl is the host-table row that the negative control of the
// egress job deletes (run-linux.sh, ci.yml).
const missingRowControl = "rules show"

// The deleted row must reach the documentation check of help discovery. A row
// that the Control destinations table names (scan, for scan --upload) stops at
// the Control coverage check first, so its message would never appear.
func TestMissingRowControl(t *testing.T) {
	doc, err := os.ReadFile("../../../PRIVACY.md")
	if err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile("run-linux.sh")
	if err != nil {
		t.Fatal(err)
	}
	workflow, err := os.ReadFile("../../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	sed := "sed '/| `secruna` | `secruna " + missingRowControl + "` |/d' PRIVACY.md"
	grep := "grep -F 'command not documented: " + missingRowControl + "' .cache/missing.log"
	for _, text := range []string{string(script), string(workflow)} {
		if !strings.Contains(text, sed) || !strings.Contains(text, grep) {
			t.Fatalf("the negative control does not delete and grep the row %q", missingRowControl)
		}
	}
	without := func(command string) string {
		var kept []string
		for _, line := range strings.Split(string(doc), "\n") {
			if !strings.HasPrefix(line, "| `secruna` | `secruna "+command+"` |") {
				kept = append(kept, line)
			}
		}
		if len(kept) != strings.Count(string(doc), "\n") {
			t.Fatalf("PRIVACY.md has no single row for %q", command)
		}
		return strings.Join(kept, "\n")
	}
	rows, err := checkPrivacy(without(missingRowControl))
	if err != nil {
		t.Fatalf("the control stops before help discovery: %v", err)
	}
	d := driver{out: io.Discard, traceCommand: func(ctx context.Context, args []string, _ int, _ string) (string, error) {
		var out, errOut bytes.Buffer
		cli.Run(ctx, args, &out, &errOut, cli.Build{Version: "0.0.0-test", Commit: "unknown", Date: "unknown"})
		return out.String() + errOut.String(), nil
	}}
	err = d.discover(context.Background(), rows, nil, 0)
	if err == nil || err.Error() != "command not documented: "+missingRowControl {
		t.Fatalf("help discovery without the row: %v", err)
	}
	// Negative control: the former target, scan, fails earlier and elsewhere.
	if _, err := checkPrivacy(without("scan")); err == nil || err.Error() != "untraced Control destination: scan --upload" {
		t.Fatalf("without the scan row: %v", err)
	}
	if _, err := checkPrivacy(string(doc)); err != nil {
		t.Fatal(err)
	}
}
