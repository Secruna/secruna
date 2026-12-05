// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestLoginProcessArguments(t *testing.T) {
	for _, platform := range []string{"darwin", "linux", "windows"} {
		cmd, err := loginBrowserCommand(t.Context(), platform, "https://example.com/device?user_code=BCDF-GHJK")
		if err != nil {
			t.Fatal(err)
		}
		if cmd.Args[len(cmd.Args)-1] != "https://example.com/device?user_code=BCDF-GHJK" {
			t.Fatal("URL not passed as one argument")
		}
		for _, target := range []string{"http://example.com/device", "-x", "https://example.com/device\n-x", "https://example.com/other", "https://Alice@example.com/device"} {
			if _, err := loginBrowserCommand(t.Context(), platform, target); err == nil {
				t.Fatal("invalid browser argument accepted")
			}
		}
	}
	cmd, err := loginScheduleCommand(t.Context(), "systemctl", "--user", "enable", "--now", "secruna-sync.timer")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cmd.Args[1:], []string{"--user", "enable", "--now", "secruna-sync.timer"}) {
		t.Fatalf("scheduler arguments: %v", cmd.Args)
	}
	for _, name := range []string{"sh", "unknown", "systemctl;false"} {
		if _, err := loginScheduleCommand(t.Context(), name, "--user"); err == nil {
			t.Fatal("unknown scheduler accepted")
		}
	}
	if _, err := loginScheduleCommand(t.Context(), "systemctl", "--user\n"); err == nil {
		t.Fatal("control character accepted")
	}
	if _, err := loginScheduleCommand(t.Context(), "systemctl", strings.Repeat("x", 4097)); err == nil {
		t.Fatal("oversized argument accepted")
	}
	if _, err := loginScheduleCommand(t.Context(), "systemctl", make([]string, 9)...); err == nil {
		t.Fatal("too many arguments accepted")
	}
	if _, err := loginBrowserCommand(t.Context(), "linux", "https://example.com/device?"+strings.Repeat("x", 2048)); err == nil {
		t.Fatal("oversized URL accepted")
	}
}

// A PATH entry must not substitute the scheduler or the browser launcher: each is a fixed system path.
func TestLoginProcessFixedExecutables(t *testing.T) {
	allowed := map[string][]string{
		"launchctl": {"/bin/launchctl"},
		"systemctl": {"/usr/bin/systemctl", "/bin/systemctl"},
		"schtasks":  {`C:\Windows\System32\schtasks.exe`},
		"darwin":    {"/usr/bin/open"},
		"linux":     {"/usr/bin/xdg-open", "/bin/xdg-open"},
		"windows":   {`C:\Windows\System32\rundll32.exe`},
	}
	for _, name := range []string{"launchctl", "systemctl", "schtasks"} {
		cmd, err := loginScheduleCommand(t.Context(), name, "--user")
		if err != nil || !slices.Contains(allowed[name], cmd.Args[0]) {
			t.Fatalf("%s resolved to %v (%v)", name, cmd.Args, err)
		}
	}
	for _, platform := range []string{"darwin", "linux", "windows"} {
		cmd, err := loginBrowserCommand(t.Context(), platform, "https://example.com/device")
		if err != nil || !slices.Contains(allowed[platform], cmd.Args[0]) {
			t.Fatalf("%s browser resolved to %v (%v)", platform, cmd.Args, err)
		}
	}
}
