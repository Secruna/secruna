// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package schedule

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestTimerLifecycle(t *testing.T) {
	for _, platform := range []string{"darwin", "linux", "windows"} {
		t.Run(platform, func(t *testing.T) {
			var commands []string
			cfg := Config{OS: platform, UserHome: t.TempDir(), Home: t.TempDir(), Binary: "/opt/acme/secruna", UID: "501", Run: func(_ context.Context, name string, args ...string) error {
				commands = append(commands, name+" "+strings.Join(args, " "))
				return nil
			}}
			if err := Install(t.Context(), cfg); err != nil {
				t.Fatal(err)
			}
			files, err := Files(cfg)
			if err != nil {
				t.Fatal(err)
			}
			for _, file := range files {
				raw, err := os.ReadFile(file.Path)
				if err != nil || string(raw) != file.Content {
					t.Fatal("unit mismatch", err)
				}
			}
			if Status(t.Context(), cfg, "installed") != "installed" {
				t.Fatal("missing installed timer")
			}
			if err = Remove(t.Context(), cfg); err != nil {
				t.Fatal(err)
			}
			for _, file := range files {
				if _, err = os.Stat(file.Path); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("unit survived")
				}
			}
			if Status(t.Context(), cfg, "installed") != "missing" {
				t.Fatal("missing not reported")
			}
			if Status(t.Context(), cfg, "declined") != "declined" || Status(t.Context(), cfg, "unavailable") != "unavailable" {
				t.Fatal("choice lost")
			}
			joined := strings.Join(commands, "\n")
			if !strings.Contains(joined, map[string]string{"darwin": "bootstrap", "linux": "enable --now", "windows": "/create"}[platform]) {
				t.Fatal("job not installed")
			}
		})
	}
}

func TestTimerCommandAndRefusal(t *testing.T) {
	for _, platform := range []string{"darwin", "linux", "windows"} {
		cfg := Config{OS: platform, UserHome: t.TempDir(), Home: t.TempDir(), Binary: "/opt/acme/secruna", UID: "501", Run: func(context.Context, string, ...string) error { return errors.New("unavailable") }}
		files, err := Files(cfg)
		if err != nil {
			t.Fatal(err)
		}
		var content string
		for _, file := range files {
			if !filepath.IsAbs(file.Path) {
				t.Fatal("relative unit path")
			}
			content += file.Content
		}
		if !strings.Contains(content, "sync") || !strings.Contains(content, "timer") || !strings.Contains(content, "--home") {
			t.Fatal("command contract")
		}
		if err = Install(t.Context(), cfg); err == nil {
			t.Fatal("installation failure hidden")
		}
		if Status(t.Context(), cfg, "installed") != "missing" {
			t.Fatal("disabled job hidden")
		}
		cfg.Binary = "/opt/acme/$(unsafe)"
		if _, err = Files(cfg); err == nil {
			t.Fatal("unsafe executable accepted")
		}
	}
}

// A job the person already unloaded must not block logout; a job that is still
// registered after a failed unregister must.
func TestRemoveAlreadyUnregistered(t *testing.T) {
	unregister := map[string]string{"darwin": "bootout", "linux": "disable", "windows": "/delete"}
	for _, platform := range []string{"darwin", "linux", "windows"} {
		for _, stillRegistered := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/registered=%t", platform, stillRegistered), func(t *testing.T) {
				cfg := Config{OS: platform, UserHome: t.TempDir(), Home: t.TempDir(), Binary: "/opt/acme/secruna", UID: "501", Run: func(context.Context, string, ...string) error { return nil }}
				if err := Install(t.Context(), cfg); err != nil {
					t.Fatal(err)
				}
				cfg.Run = func(_ context.Context, _ string, args ...string) error {
					if slices.Contains(args, unregister[platform]) || !stillRegistered {
						return errors.New("job operation failed")
					}
					return nil
				}
				err := Remove(t.Context(), cfg)
				if (err != nil) != stillRegistered {
					t.Fatalf("Remove = %v, still registered %t", err, stillRegistered)
				}
				files, err := Files(cfg)
				if err != nil {
					t.Fatal(err)
				}
				for _, file := range files {
					_, err := os.Stat(file.Path)
					if removed := errors.Is(err, os.ErrNotExist); removed == stillRegistered {
						t.Fatalf("definition removed=%t with job still registered=%t", removed, stillRegistered)
					}
				}
			})
		}
	}
}

// A failed registration leaves no definition behind, so a later install can succeed;
// an identical definition is reused and a changed one is refused.
func TestInstallRecoversFromPartialInstall(t *testing.T) {
	for _, platform := range []string{"darwin", "linux", "windows"} {
		t.Run(platform, func(t *testing.T) {
			fail := true
			cfg := Config{OS: platform, UserHome: t.TempDir(), Home: t.TempDir(), Binary: "/opt/acme/secruna", UID: "501", Run: func(context.Context, string, ...string) error {
				if fail {
					return errors.New("job operation failed")
				}
				return nil
			}}
			files, err := Files(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err = Install(t.Context(), cfg); err == nil {
				t.Fatal("registration failure hidden")
			}
			for _, file := range files {
				if _, err = os.Stat(file.Path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("partial definition left behind: %s", file.Path)
				}
			}
			// A definition left by an earlier interrupted install is identical and reused.
			if err = os.MkdirAll(filepath.Dir(files[0].Path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(files[0].Path, []byte(files[0].Content), 0o600); err != nil {
				t.Fatal(err)
			}
			fail = false
			if err = Install(t.Context(), cfg); err != nil {
				t.Fatalf("retry after partial install: %v", err)
			}
			if Status(t.Context(), cfg, "installed") != "installed" {
				t.Fatal("retried job not installed")
			}
			if err = Remove(t.Context(), cfg); err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(files[0].Path, []byte(files[0].Content+"changed"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err = Install(t.Context(), cfg); err == nil {
				t.Fatal("changed definition overwritten")
			}
			if raw, err := os.ReadFile(files[0].Path); err != nil || string(raw) != files[0].Content+"changed" {
				t.Fatal("changed definition removed by a failed install", err)
			}
		})
	}
}

func TestTimerScheduleContract(t *testing.T) {
	for _, tc := range []struct{ platform, command, period string }{
		{"darwin", "<string>sync</string><string>--background</string><string>--reason</string><string>timer</string><string>--home</string>", "<key>StartInterval</key><integer>300</integer>"},
		{"linux", `"sync" "--background" "--reason" "timer" "--home"`, "OnUnitActiveSec=5min\n"},
		{"windows", "<Arguments>sync --background --reason timer --home &quot;", "<Interval>PT5M</Interval>"},
	} {
		t.Run(tc.platform, func(t *testing.T) {
			cfg := Config{OS: tc.platform, UserHome: t.TempDir(), Home: t.TempDir(), Binary: "/opt/acme/secruna", UID: "501"}
			files, err := Files(cfg)
			if err != nil {
				t.Fatal(err)
			}
			var content string
			for _, file := range files {
				content += file.Content
			}
			if !strings.Contains(content, tc.command) || !strings.Contains(content, tc.period) {
				t.Fatalf("scheduled command or five-minute period missing: %s", content)
			}
		})
	}
}
