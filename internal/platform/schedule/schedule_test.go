// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package schedule

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// hostPath makes a slash-rooted path absolute on this host: Windows needs a drive letter.
func hostPath(path string) string {
	if runtime.GOOS == "windows" {
		return "C:" + path
	}
	return path
}

// Drive paths are recognised on every host, and each spelling of a path gives the same task.
func TestWindowsDrivePaths(t *testing.T) {
	const wantCommand, wantHome = `<Command>C:\Program Files\Secruna\secruna.exe</Command>`, `--home &quot;C:\Users\alice\.secruna&quot;<`
	for _, tc := range []struct{ name, binary, home, userHome string }{
		{"backslashes", `C:\Program Files\Secruna\secruna.exe`, `C:\Users\alice\.secruna`, `C:\Users\alice`},
		{"slashes and a lower-case drive", `c:/Program Files/Secruna/secruna.exe`, `c:/Users/alice/.secruna`, `c:/Users/alice`},
		{"mixed separators", `C:/Program Files\Secruna/secruna.exe`, `c:\Users/alice\.secruna`, `C:\Users/alice`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files, err := Files(Config{OS: "windows", Binary: tc.binary, Home: tc.home, UserHome: tc.userHome})
			if err != nil {
				t.Fatal(err)
			}
			if len(files) != 1 || !strings.Contains(files[0].Content, wantCommand) || !strings.Contains(files[0].Content, wantHome) {
				t.Fatalf("task definition: %+v", files)
			}
		})
	}
	valid := Config{OS: "windows", Binary: `C:\acme\secruna.exe`, Home: `C:\acme`, UserHome: `C:\acme`}
	for _, path := range []string{"", `acme\secruna.exe`, "C:", `C:secruna.exe`, `1:\secruna.exe`, `CC:\secruna.exe`, `C:\acme\%TEMP%\secruna.exe`, "C:\\acme\"", "c:/acme\r\n"} {
		for name, set := range map[string]func(*Config){
			"binary": func(c *Config) { c.Binary = path }, "home": func(c *Config) { c.Home = path }, "user home": func(c *Config) { c.UserHome = path },
		} {
			cfg := valid
			set(&cfg)
			if _, err := Files(cfg); err == nil {
				t.Errorf("%s %q accepted", name, path)
			}
		}
	}
	if runtime.GOOS != "windows" {
		valid.OS = "linux"
		if _, err := Files(valid); err == nil {
			t.Error("drive path accepted for a Linux job")
		}
	}
}

func TestTimerLifecycle(t *testing.T) {
	for _, platform := range []string{"darwin", "linux", "windows"} {
		t.Run(platform, func(t *testing.T) {
			var commands []string
			cfg := Config{OS: platform, UserHome: t.TempDir(), Home: t.TempDir(), Binary: hostPath("/opt/acme/secruna"), UID: "501", Run: func(_ context.Context, name string, args ...string) error {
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
			// Removal also unregisters the job from the operating system.
			cfg.Run = func(context.Context, string, ...string) error { return errors.New("job not registered") }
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

func TestStatusUsesScheduler(t *testing.T) {
	for _, platform := range []string{"darwin", "linux", "windows"} {
		for _, variation := range []string{"other executable", "reformatted definition", "removed definition"} {
			t.Run(platform+"/"+variation, func(t *testing.T) {
				cfg := Config{OS: platform, UserHome: t.TempDir(), Home: t.TempDir(), Binary: hostPath("/opt/acme/secruna"), UID: "501", Run: func(context.Context, string, ...string) error { return nil }}
				if err := Install(t.Context(), cfg); err != nil {
					t.Fatal(err)
				}
				files, err := Files(cfg)
				if err != nil {
					t.Fatal(err)
				}
				switch variation {
				case "other executable":
					cfg.Binary = hostPath("/opt/acme/new-version/secruna")
				case "reformatted definition":
					for _, file := range files {
						content := strings.ReplaceAll(file.Content, "><", ">\n<") + "\n"
						if err := os.WriteFile(file.Path, []byte(content), 0o600); err != nil {
							t.Fatal(err)
						}
					}
				case "removed definition":
					// A loaded job can outlive its on-disk definition.
					for _, file := range files {
						if err := os.Remove(file.Path); err != nil {
							t.Fatal(err)
						}
					}
				}
				var commands []string
				cfg.Run = func(ctx context.Context, name string, args ...string) error {
					if _, ok := ctx.Deadline(); !ok {
						t.Fatal("scheduler query has no deadline")
					}
					commands = append(commands, name+" "+strings.Join(args, " "))
					return nil
				}
				if got := Status(t.Context(), cfg, "installed"); got != "installed" {
					t.Fatalf("Status = %q, want installed for a registered job", got)
				}
				want := map[string][]string{
					"darwin":  {"launchctl print gui/501/com.secruna.sync"},
					"linux":   {"systemctl --user is-active --quiet secruna-sync.timer", "systemctl --user is-enabled --quiet secruna-sync.timer"},
					"windows": {`schtasks /query /tn \Secruna\Sync`},
				}[platform]
				if !slices.Equal(commands, want) {
					t.Fatalf("scheduler commands = %q, want %q", commands, want)
				}
				// A stale definition or a persisted installed value is insufficient.
				cfg.Run = func(context.Context, string, ...string) error { return errors.New("scheduler unavailable") }
				if got := Status(t.Context(), cfg, "installed"); got != "missing" {
					t.Fatalf("Status = %q after scheduler failure, want missing", got)
				}
			})
		}
	}
}

func TestStatusPreservesChoicesAndFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name, platform, persisted, want string
		failAt                          int
		noRunner                        bool
		calls                           int
	}{
		{name: "declined", platform: "darwin", persisted: "declined", want: "declined"},
		{name: "unavailable", platform: "linux", persisted: "unavailable", want: "unavailable"},
		{name: "absent", platform: "darwin", want: "missing"},
		{name: "unknown", platform: "windows", persisted: "unknown", want: "missing"},
		{name: "unsupported", platform: "unsupported", persisted: "installed", want: "missing"},
		{name: "no runner", platform: "darwin", persisted: "installed", want: "missing", noRunner: true},
		{name: "unloaded", platform: "darwin", persisted: "installed", want: "missing", failAt: 1, calls: 1},
		{name: "inactive", platform: "linux", persisted: "installed", want: "missing", failAt: 1, calls: 1},
		{name: "disabled", platform: "linux", persisted: "installed", want: "missing", failAt: 2, calls: 2},
		{name: "absent task", platform: "windows", persisted: "installed", want: "missing", failAt: 1, calls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			cfg := Config{OS: tc.platform, UID: "501"}
			if !tc.noRunner {
				cfg.Run = func(context.Context, string, ...string) error {
					calls++
					if calls == tc.failAt {
						return errors.New("scheduler query failed")
					}
					return nil
				}
			}
			if got := Status(t.Context(), cfg, tc.persisted); got != tc.want {
				t.Fatalf("Status = %q, want %q", got, tc.want)
			}
			if calls != tc.calls {
				t.Fatalf("scheduler calls = %d, want %d", calls, tc.calls)
			}
		})
	}
}

func TestTimerCommandAndRefusal(t *testing.T) {
	for _, platform := range []string{"darwin", "linux", "windows"} {
		cfg := Config{OS: platform, UserHome: t.TempDir(), Home: t.TempDir(), Binary: hostPath("/opt/acme/secruna"), UID: "501", Run: func(context.Context, string, ...string) error { return errors.New("unavailable") }}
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
		cfg.Binary = hostPath("/opt/acme/$(unsafe)")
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
				cfg := Config{OS: platform, UserHome: t.TempDir(), Home: t.TempDir(), Binary: hostPath("/opt/acme/secruna"), UID: "501", Run: func(context.Context, string, ...string) error { return nil }}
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
			cfg := Config{OS: platform, UserHome: t.TempDir(), Home: t.TempDir(), Binary: hostPath("/opt/acme/secruna"), UID: "501", Run: func(context.Context, string, ...string) error {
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
			cfg := Config{OS: tc.platform, UserHome: t.TempDir(), Home: t.TempDir(), Binary: hostPath("/opt/acme/secruna"), UID: "501"}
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

func TestReinstallReplacesJobForMovedBinary(t *testing.T) {
	unregister := map[string]string{"darwin": "bootout", "linux": "disable", "windows": "/delete"}
	register := map[string]string{"darwin": "bootstrap", "linux": "enable --now", "windows": "/create"}
	for _, platform := range []string{"darwin", "linux", "windows"} {
		t.Run(platform, func(t *testing.T) {
			var commands []string
			old := Config{OS: platform, UserHome: t.TempDir(), Home: t.TempDir(), Binary: hostPath("/opt/acme/secruna"), UID: "501", Run: func(_ context.Context, name string, args ...string) error {
				commands = append(commands, name+" "+strings.Join(args, " "))
				return nil
			}}
			if err := Install(t.Context(), old); err != nil {
				t.Fatal(err)
			}
			moved := old
			moved.Binary = hostPath("/usr/local/bin/secruna")
			if err := Install(t.Context(), moved); err == nil {
				t.Fatal("install replaced a definition for another binary")
			}
			commands = nil
			if err := Reinstall(t.Context(), moved); err != nil {
				t.Fatal(err)
			}
			files, err := Files(moved)
			if err != nil {
				t.Fatal(err)
			}
			for _, file := range files {
				if raw, err := os.ReadFile(file.Path); err != nil || string(raw) != file.Content {
					t.Fatalf("definition not rewritten for the current binary: %s %v", file.Path, err)
				}
			}
			joined := strings.Join(commands, "\n")
			first, second := strings.Index(joined, unregister[platform]), strings.Index(joined, register[platform])
			if first < 0 || second < first {
				t.Fatalf("job not reloaded:\n%s", joined)
			}
		})
	}
}

func TestReinstallRefusesWhileOldJobStaysRegistered(t *testing.T) {
	for _, platform := range []string{"darwin", "linux", "windows"} {
		t.Run(platform, func(t *testing.T) {
			old := Config{OS: platform, UserHome: t.TempDir(), Home: t.TempDir(), Binary: hostPath("/opt/acme/secruna"), UID: "501", Run: func(context.Context, string, ...string) error { return nil }}
			if err := Install(t.Context(), old); err != nil {
				t.Fatal(err)
			}
			moved := old
			moved.Binary = hostPath("/usr/local/bin/secruna")
			// Unloading fails while every query still finds the job.
			moved.Run = func(_ context.Context, _ string, args ...string) error {
				if slices.ContainsFunc(args, func(a string) bool { return a == "bootout" || a == "disable" || a == "/delete" }) {
					return errors.New("job operation failed")
				}
				return nil
			}
			if err := Reinstall(t.Context(), moved); err == nil {
				t.Fatal("reinstall hid a job that could not be unloaded")
			}
			files, err := Files(old)
			if err != nil {
				t.Fatal(err)
			}
			for _, file := range files {
				if raw, err := os.ReadFile(file.Path); err != nil || string(raw) != file.Content {
					t.Fatalf("registered definition replaced: %s %v", file.Path, err)
				}
			}
		})
	}
}
