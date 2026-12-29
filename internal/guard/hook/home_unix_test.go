// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package hook

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// TestHomeOwnerAndMode: --home must be a directory of the hook's user with
// mode 0700 (guard-runtime §2.1 rule 5). Each hook runs against an install
// whose own manifest and policy say observe: they count only while nobody else
// could have written them.
func TestHomeOwnerAndMode(t *testing.T) {
	bin := pipelineBinary(t, "")
	const mismatch = "state_owner_mismatch"
	for _, tc := range []struct {
		name, mode, event string
		perm              fs.FileMode
		code              int
		states            []string
		decisions         int
	}{
		{"private", "observe", "PreToolUse", 0o700, 0, nil, 1},
		{"readable by others, observe", "observe", "PreToolUse", 0o755, 0, []string{mismatch}, 0},
		{"readable by others, enforce", "enforce", "PreToolUse", 0o755, 2, []string{mismatch}, 0},
		{"traversable by the group, enforce", "enforce", "PreToolUse", 0o710, 2, []string{mismatch}, 0},
		{"writable by the group, observe", "observe", "PreToolUse", 0o770, 2, nil, 0},
		{"writable by others, observe", "observe", "PreToolUse", 0o707, 2, nil, 0},
		{"sticky and writable by others, observe", "observe", "PreToolUse", 0o777 | fs.ModeSticky, 2, nil, 0},
		{"writable by others, no answer event", "enforce", "PostToolUse", 0o777, 0, nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFaultInstall(t, bin, tc.mode, "interactive", "")
			if err := os.Chmod(f.home, tc.perm); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), bin, "guard", "hook", "--client", "claude-code", "--event", tc.event, "--home", f.home)
			cmd.Env = append(cmd.Environ(), "SECRUNA_HOME="+f.home)
			var payload map[string]any
			if err := json.Unmarshal(f.payload("ls"), &payload); err != nil {
				t.Fatal(err)
			}
			payload["hook_event_name"] = tc.event
			raw, err := json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
			cmd.Stdin = bytes.NewReader(raw)
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
				t.Fatal(err)
			}
			if code := cmd.ProcessState.ExitCode(); code != tc.code || strings.Contains(stdout.String(), `"allow"`) {
				t.Fatalf("exit = %d, want %d; stdout=%s stderr=%s", code, tc.code, stdout.String(), stderr.String())
			}
			recs := pipelineRecords(t, f.home)
			if diff := cmp.Diff(tc.states, tamperStates(recs)); diff != "" {
				t.Errorf("tamper findings (-want +got):\n%s", diff)
			}
			if n := len(recordsOfType(recs, "guard.decision")); n != tc.decisions {
				t.Errorf("decisions = %d, want %d", n, tc.decisions)
			}
			// Nothing is written where another user can plant a link.
			if tc.perm&0o022 != 0 {
				if _, err := os.Lstat(filepath.Join(f.home, "events")); !os.IsNotExist(err) {
					t.Errorf("the hook wrote to a directory others can write: %v", err)
				}
			}
		})
	}
}

// TestHomeTrust covers the owners a test cannot create without root: self is
// the user id the hook would run as.
func TestHomeTrust(t *testing.T) {
	self := os.Geteuid()
	dir := func(perm fs.FileMode) string {
		t.Helper()
		d := filepath.Join(t.TempDir(), "home")
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, perm); err != nil {
			t.Fatal(err)
		}
		return d
	}
	link := func(target string) string {
		t.Helper()
		l := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(target, l); err != nil {
			t.Fatal(err)
		}
		return l
	}
	file := filepath.Join(t.TempDir(), "file")
	mustWrite(t, file)
	private, open := dir(0o700), dir(0o777)
	for _, tc := range []struct {
		name, home, system string
		self               int
		want               homeTrust
	}{
		{"own, 0700", private, "", self, homePrivate},
		{"own, 0750", dir(0o750), "", self, homeReadable},
		{"own, 0777", open, "", self, homeForeign},
		{"another user's, 0700", private, "", self + 1, homeForeign},
		{"another user's, 0755", dir(0o755), "", self + 1, homeForeign},
		{"link to an own directory", link(private), "", self, homePrivate},
		{"link to an open directory", link(open), "", self, homeForeign},
		{"another user's link", link(private), "", self + 1, homeForeign},
		{"dangling link", link(filepath.Join(private, "gone")), "", self, homeForeign},
		{"regular file", file, "", self, homeForeign},
		{"below a regular file", filepath.Join(file, "home"), "", self, homeForeign},
		{"absent", filepath.Join(private, "gone"), "", self, homePrivate},
		{"root's directory", "/", "", 1 << 20, homeForeign},
		{"root's directory as the system state root", "/", "/", 1 << 20, homePrivate},
		{"another user's directory as the system state root", open, open, self + 1, homeForeign},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := homeTrustOf(tc.home, tc.system, tc.self); got != tc.want {
				t.Fatalf("homeTrustOf = %d, want %d", got, tc.want)
			}
		})
	}
}
