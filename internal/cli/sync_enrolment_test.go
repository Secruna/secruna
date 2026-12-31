// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSyncEnrolmentDiagnostic(t *testing.T) {
	for _, dry := range []bool{false, true} {
		for _, state := range []string{"missing home", "missing record", "malformed", "directory", "blocked parent"} {
			t.Run(state+map[bool]string{false: "", true: " dry run"}[dry], func(t *testing.T) {
				home := filepath.Join(t.TempDir(), "home")
				if state != "missing home" {
					if err := os.MkdirAll(filepath.Join(home, "control"), 0o700); err != nil {
						t.Fatal(err)
					}
				}
				switch state {
				case "malformed":
					if err := os.WriteFile(filepath.Join(home, "control", "device.json"), []byte(`{}`), 0o600); err != nil {
						t.Fatal(err)
					}
				case "directory":
					if err := os.Mkdir(filepath.Join(home, "control", "device.json"), 0o700); err != nil {
						t.Fatal(err)
					}
				case "blocked parent":
					if err := os.Remove(filepath.Join(home, "control")); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(home, "control"), nil, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				ctx := withSyncDeps(t.Context(), syncDeps{
					now:    func() time.Time { return time.Date(2026, 11, 22, 14, 0, 0, 0, time.UTC) },
					jitter: func() float64 { return 0 },
					key: func(context.Context) (ed25519.PrivateKey, error) {
						t.Fatal("sync loaded a key without a valid enrolment")
						return nil, nil
					},
					transport: syncRoundTrip(func(*http.Request) (*http.Response, error) {
						t.Fatal("sync contacted Control without a valid enrolment")
						return nil, nil
					}),
				})
				args := []string{"sync", "--home", home}
				if dry {
					args = append(args, "--dry-run", "--show")
				}
				var stdout, stderr bytes.Buffer
				code := Run(ctx, args, &stdout, &stderr, Build{Version: "0.1.0"})
				if code != ExitFindings || stdout.Len() != 0 {
					t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
				}
				if strings.HasPrefix(state, "missing") {
					if want := "secruna sync: not enrolled; run secruna login\n"; stderr.String() != want {
						t.Errorf("stderr = %q, want %q", stderr.String(), want)
					}
					for _, name := range []string{"sync.json", "stage.lock"} {
						if _, err := os.Stat(filepath.Join(home, "state", name)); !errors.Is(err, os.ErrNotExist) {
							t.Errorf("unenrolled sync created %s: %v", name, err)
						}
					}
				} else if stderr.Len() == 0 || strings.Contains(stderr.String(), "not enrolled") || strings.Contains(stderr.String(), "secruna login") {
					t.Errorf("invalid enrolment misreported: %q", stderr.String())
				}
			})
		}
	}
}
