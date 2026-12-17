// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/doctor"
	"github.com/secruna/secruna/internal/platform/schedule"
)

// brewLayout mirrors a package-manager install: the command on PATH is a
// relative symlink whose target lies outside its own directory.
func brewLayout(t *testing.T) (link, target, want string) {
	t.Helper()
	prefix := t.TempDir()
	content := []byte("test executable")
	target = filepath.Join(prefix, "Caskroom", "secruna", "0.1.5", "secruna")
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, content, 0o600); err != nil {
		t.Fatal(err)
	}
	link = filepath.Join(prefix, "bin", "secruna")
	if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "Caskroom", "secruna", "0.1.5", "secruna"), link); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	return link, target, "sha256:" + hex.EncodeToString(sum[:])
}

func TestExecutableDigestFollowsSymlinkOutsideDirectory(t *testing.T) {
	link, target, want := brewLayout(t)
	for _, path := range []string{link, target} {
		got, err := executableDigest(path)
		if err != nil {
			t.Fatalf("%s: %v", filepath.Base(filepath.Dir(path)), err)
		}
		if got != want {
			t.Fatalf("%s: digest %s, want %s", filepath.Base(filepath.Dir(path)), got, want)
		}
	}
}

func TestExecutableDigestRefusesUnreadable(t *testing.T) {
	dir := t.TempDir()
	dangling := filepath.Join(dir, "dangling")
	if err := os.Symlink(filepath.Join(dir, "absent"), dangling); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(dir, "absent"), dangling, dir, ""} {
		if got, err := executableDigest(path); err == nil || got != "" {
			t.Fatalf("%q: digest %q accepted (err %v)", filepath.Base(path), got, err)
		}
	}
}

func TestLogoutStateThroughSymlinkedBinary(t *testing.T) {
	link, _, want := brewLayout(t)
	home := t.TempDir()
	d := loginDeviceFixture(t)
	d.SyncTimer = "declined"
	cfg := logoutStateConfig{
		binary: link, at: time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC),
		schedule: schedule.Config{OS: "linux", Home: home, UserHome: home, Binary: link},
		status:   doctor.Status{Policy: doctor.PolicyStatus{PolicyHash: "sha256:" + strings.Repeat("a", 64)}},
	}
	got, err := logoutStateWith(t.Context(), home, Build{Version: "v0.1.5"}, d, cfg)
	if err != nil {
		t.Fatalf("logout state through a symlinked binary: %v", err)
	}
	if got.Binary.SHA256 != want {
		t.Fatalf("binary digest %s, want the link target's %s", got.Binary.SHA256, want)
	}
}
