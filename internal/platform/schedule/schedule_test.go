// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package schedule

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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
			if platform != "windows" && Status(t.Context(), cfg, "installed") != "missing" {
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
