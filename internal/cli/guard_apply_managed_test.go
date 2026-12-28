// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/guard/apply"
)

// TestGuardApplySystemManagedSources: guard apply --scope system reads the MDM profiles of macOS, of the machine and
// of the invoking account, and the policy value of the Windows registry before it installs (policy-language B.10 V2).
// A source that takes precedence over the drop-in, or that cannot be read, refuses and writes nothing; one that sets
// managedSourcesBehavior "merge" lets the install through.
func TestGuardApplySystemManagedSources(t *testing.T) {
	const (
		machine  = "/Library/Managed Preferences/com.anthropic.claudecode.plist"
		account  = "/Library/Managed Preferences/alice/com.anthropic.claudecode.plist"
		registry = `HKLM\SOFTWARE\Policies\ClaudeCode\Settings`
		first    = `{"permissions":{"deny":["Bash(*)"]}}`
		merge    = `{"managedSourcesBehavior":"merge"}`
	)
	for _, tc := range []struct {
		name, goos, source, doc string
		err                     error
		real                    bool   // the readers of a real machine
		want                    string // in the refusal; "" when the install goes through
	}{
		{name: "machine profile", goos: "darwin", source: machine, doc: first, want: "mdm (" + machine + ") takes precedence"},
		{name: "account profile", goos: "darwin", source: account, doc: first, want: "mdm (" + account + ") takes precedence"},
		{name: "merging profile", goos: "darwin", source: machine, doc: merge},
		{name: "unreadable profile", goos: "darwin", source: machine, err: errors.New("no conversion"), want: "mdm (" + machine + ") cannot be read"},
		{name: "invalid profile, real converter", goos: "darwin", source: machine, real: true, want: "mdm (" + machine + ") cannot be read"},
		{name: "registry value", goos: "windows", source: registry, doc: first, want: "registry (" + registry + ") takes precedence"},
		{name: "unreadable registry", goos: "windows", source: registry, err: errors.New("access denied"), want: "registry (" + registry + ") cannot be read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _ := guardHome(t, "enforce", "2.1.327")
			sysroot := t.TempDir()
			profile := filepath.Join(sysroot, filepath.FromSlash(tc.source))
			if tc.goos == "darwin" {
				if err := os.MkdirAll(filepath.Dir(profile), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(profile, []byte("not a property list"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			home := filepath.Join(dir, "home")
			env := map[string]string{
				"HOME": home, "USER": "alice", "USERPROFILE": home, "USERNAME": "alice", "SECRUNA_HOME": filepath.Join(home, ".secruna"),
			}
			id := apply.Identity{GOOS: tc.goos, Elevated: func() bool { return true }, Getenv: func(k string) string { return env[k] }}
			ctx := cli.WithSystem(cli.WithCaller(t.Context(), notTerminal(), true), id, sysroot)
			if tc.goos == "windows" && runtime.GOOS != "windows" {
				// The plan needs a Windows path of an executable; elsewhere this is a file name in the working directory.
				const exe = `C:\secruna.exe`
				t.Chdir(t.TempDir())
				if err := os.WriteFile(exe, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				ctx = cli.WithExecutable(ctx, exe)
			}
			reads := 0
			if !tc.real {
				ctx = cli.WithManagedReaders(ctx, func(_ context.Context, path string) ([]byte, error) {
					reads++
					if path != profile {
						t.Errorf("converted %s, want %s", path, profile)
					}
					return []byte(tc.doc), tc.err
				}, func(context.Context) ([]byte, error) {
					reads++
					return []byte("    Settings    REG_SZ    " + tc.doc + "\r\n"), tc.err
				})
			}
			before, systemBefore := tree(t, dir), tree(t, sysroot)
			var stdout, stderr bytes.Buffer
			code := cli.Run(ctx, []string{"guard", "apply", "--scope", "system", "--client", "claude-code", "--yes"}, &stdout, &stderr, cli.Build{Version: "0.1.0"})
			if !tc.real && reads == 0 {
				t.Error("the managed source was not read")
			}
			if diff := cmp.Diff(before, tree(t, dir)); diff != "" {
				t.Errorf("system apply changed the user's files (-before +after):\n%s", diff)
			}
			if tc.want == "" {
				drop := filepath.Join(sysroot, "Library", "Application Support", "ClaudeCode", "managed-settings.d", "50-secruna.json")
				if _, err := os.Stat(drop); code != cli.ExitOK || err != nil {
					t.Fatalf("exit %d, drop-in %v, stderr %q; want an install", code, err, stderr.String())
				}
				return
			}
			if errs := stderr.String(); code != cli.ExitUsage || stdout.Len() != 0 || !strings.Contains(errs, tc.want) || !strings.Contains(errs, apply.GapDiscarded) {
				t.Errorf("exit %d, stdout %q, stderr %q; want exit 2 and %q", code, stdout.String(), errs, tc.want)
			}
			if diff := cmp.Diff(systemBefore, tree(t, sysroot)); diff != "" {
				t.Errorf("a refused apply wrote system files (-before +after):\n%s", diff)
			}
		})
	}
}
