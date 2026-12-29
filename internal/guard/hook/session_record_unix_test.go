// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || linux

package hook

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestSessionRecordsMustBeRegularFiles: a Cursor session record or an
// unattended marker that is a FIFO or a symbolic link is unreadable, so it
// counts as unattended. Opening a FIFO never blocks the hook.
func TestSessionRecordsMustBeRegularFiles(t *testing.T) {
	t.Parallel()

	sessions := func(t *testing.T) string {
		t.Helper()

		home := t.TempDir()
		if err := os.MkdirAll(filepath.Join(home, "state", "sessions"), 0o700); err != nil {
			t.Fatal(err)
		}

		return home
	}
	fifo := func(t *testing.T, path string) {
		t.Helper()

		if err := syscall.Mkfifo(path, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := func(t *testing.T, path, content string) {
		t.Helper()

		target := filepath.Join(t.TempDir(), "target")
		if err := os.WriteFile(target, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}

		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	marker := func(home string) string {
		return filepath.Join(home, "state", "sessions", "unattended-"+conversationDigest("claude-code\x00session-1"))
	}
	detectMarker := func(t *testing.T, home string) Session {
		t.Helper()

		return DetectSession(t.Context(), SessionInputs{Client: "claude-code", SessionID: "session-1", Env: env(nil), Home: home})
	}

	t.Run("cursor record is a FIFO", func(t *testing.T) {
		t.Parallel()

		home := sessions(t)
		fifo(t, cursorSessionPath(home, "conv-1"))

		if got := detectCursor(t, home, "conv-1"); got != unattended(SourceClientSessionStart) {
			t.Errorf("FIFO record: %+v, want unattended from the session record", got)
		}
	})

	t.Run("cursor record is a symbolic link", func(t *testing.T) {
		t.Parallel()

		home := sessions(t)
		link(t, cursorSessionPath(home, "conv-1"), `{"is_background_agent":false}`)

		if got := detectCursor(t, home, "conv-1"); got != unattended(SourceClientSessionStart) {
			t.Errorf("linked record: %+v, want unattended from the session record", got)
		}
	})

	t.Run("unattended marker is a FIFO", func(t *testing.T) {
		t.Parallel()

		home := sessions(t)
		fifo(t, marker(home))

		if got := detectMarker(t, home); got != unattended(SourceClientSessionStart) {
			t.Errorf("FIFO marker: %+v, want unattended", got)
		}
	})

	t.Run("unattended marker is a symbolic link", func(t *testing.T) {
		t.Parallel()

		home := sessions(t)
		link(t, marker(home), string(SourceEnvCI))

		if got := detectMarker(t, home); got != unattended(SourceClientSessionStart) {
			t.Errorf("linked marker: %+v, want unattended without the linked source", got)
		}
	})
}

// TestSessionUnwritableStoreStaysUnattended: where the marker of an unattended session cannot
// be created, a later call without the signal must not read its absence as interactive.
func TestSessionUnwritableStoreStaysUnattended(t *testing.T) {
	t.Parallel()

	for _, readOnly := range []string{"state/sessions", "state", "."} {
		t.Run(readOnly, func(t *testing.T) {
			t.Parallel()

			home := t.TempDir()
			dir := filepath.Join(home, readOnly)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

			in := SessionInputs{Client: "claude-code", SessionID: "session-1", Env: env(map[string]string{"CI": "true"}), Home: home}
			if got := DetectSession(t.Context(), in); got.Mode != ModeUnattended {
				t.Fatalf("call with the signal: %+v, want unattended", got)
			}
			in.Env = env(nil)
			if got := DetectSession(t.Context(), in); got.Mode != ModeUnattended {
				t.Errorf("later call without the signal: %+v, want unattended", got)
			}
		})
	}
}
