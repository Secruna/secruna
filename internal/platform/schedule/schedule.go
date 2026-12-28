// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package schedule

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Config locates the per-user job and injects its bounded command runner.
type Config struct {
	OS, UserHome, Home, Binary, UID string
	Run                             func(context.Context, string, ...string) error
}

// File is one owned job definition in the protected set (§2.7).
type File struct{ Path, Content string }

func xmlText(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// drivePath reports whether path starts at the root of a Windows drive, with either separator.
func drivePath(path string) bool {
	return len(path) >= 3 && (path[0]|0x20 >= 'a' && path[0]|0x20 <= 'z') && path[1] == ':' && (path[2] == '\\' || path[2] == '/')
}

// windowsPath gives every spelling of a drive path one form: upper-case drive letter, backslashes.
func windowsPath(path string) string {
	if !drivePath(path) {
		return path
	}
	return strings.ToUpper(path[:1]) + strings.ReplaceAll(path[1:], "/", `\`)
}

// Files renders the scheduled command without invoking a shell.
func Files(c Config) ([]File, error) {
	if c.OS == "windows" {
		c.Binary, c.Home, c.UserHome = windowsPath(c.Binary), windowsPath(c.Home), windowsPath(c.UserHome)
	}
	for _, path := range []string{c.Binary, c.Home, c.UserHome} {
		absolute := filepath.IsAbs(path) || c.OS == "windows" && drivePath(path)
		if !absolute || strings.ContainsAny(path, "\x00\r\n\"`$%;") || len(path) > 4096 {
			return nil, errors.New("schedule: invalid path")
		}
	}
	args := []string{c.Binary, "sync", "--background", "--reason", "timer", "--home", c.Home}
	switch c.OS {
	case "darwin":
		var b strings.Builder
		for _, arg := range args {
			b.WriteString("<string>" + xmlText(arg) + "</string>")
		}
		return []File{{filepath.Join(c.UserHome, "Library/LaunchAgents/com.secruna.sync.plist"), `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>com.secruna.sync</string><key>ProgramArguments</key><array>` + b.String() + `</array><key>StartInterval</key><integer>300</integer><key>RunAtLoad</key><true/><key>ProcessType</key><string>Background</string></dict></plist>`}}, nil
	case "linux":
		quoted := make([]string, len(args))
		for i, arg := range args {
			quoted[i] = `"` + strings.ReplaceAll(arg, `\`, `\\`) + `"`
		}
		dir := filepath.Join(c.UserHome, ".config/systemd/user")
		return []File{{filepath.Join(dir, "secruna-sync.service"), "[Unit]\nDescription=Secruna sync\n[Service]\nType=oneshot\nExecStart=" + strings.Join(quoted, " ") + "\n"}, {filepath.Join(dir, "secruna-sync.timer"), "[Unit]\nDescription=Secruna sync timer\n[Timer]\nOnBootSec=1min\nOnUnitActiveSec=5min\n[Install]\nWantedBy=timers.target\n"}}, nil
	case "windows":
		return []File{{filepath.Join(c.Home, "control/sync-task.xml"), `<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task" version="1.2"><Triggers><TimeTrigger><Repetition><Interval>PT5M</Interval></Repetition><StartBoundary>2026-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers><Settings><Enabled>true</Enabled><StartWhenAvailable>true</StartWhenAvailable><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy></Settings><Actions Context="Author"><Exec><Command>` + xmlText(c.Binary) + `</Command><Arguments>sync --background --reason timer --home &quot;` + xmlText(c.Home) + `&quot;</Arguments></Exec></Actions></Task>`}}, nil
	default:
		return nil, errors.New("schedule: unsupported operating system")
	}
}

func run(ctx context.Context, c Config, name string, args ...string) error {
	if c.Run == nil {
		return errors.New("schedule: command runner unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if c.Run(ctx, name, args...) != nil {
		return errors.New("schedule: job operation failed")
	}
	return nil
}

// Install registers the owned job. Any error is reported as unavailable by login.
// A definition identical to ours (an earlier interrupted install) is reused; a
// changed one is refused. On failure, the definitions written by this call are removed.
func Install(ctx context.Context, c Config) error {
	files, err := Files(c)
	if err != nil {
		return err
	}
	var written []string
	if err = install(ctx, c, files, &written); err != nil {
		for _, path := range written {
			_ = os.Remove(path)
		}
	}
	return err
}

func install(ctx context.Context, c Config, files []File, written *[]string) error {
	for _, file := range files {
		if err := os.MkdirAll(filepath.Dir(file.Path), 0o700); err != nil {
			return errors.New("schedule: job directory unavailable")
		}
		f, err := os.OpenFile(file.Path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if errors.Is(err, os.ErrExist) {
			if raw, readErr := os.ReadFile(file.Path); readErr == nil && string(raw) == file.Content {
				continue
			}
			return errors.New("schedule: a different job definition exists")
		}
		if err != nil {
			return errors.New("schedule: job file unavailable")
		}
		*written = append(*written, file.Path)
		_, writeErr := f.WriteString(file.Content)
		closeErr := f.Close()
		if writeErr != nil || closeErr != nil {
			return errors.New("schedule: job write failed")
		}
	}
	var err error
	switch c.OS {
	case "darwin":
		return run(ctx, c, "launchctl", "bootstrap", "gui/"+c.UID, files[0].Path)
	case "linux":
		if err = run(ctx, c, "systemctl", "--user", "daemon-reload"); err != nil {
			return err
		}
		return run(ctx, c, "systemctl", "--user", "enable", "--now", "secruna-sync.timer")
	case "windows":
		return run(ctx, c, "schtasks", "/create", "/tn", `\Secruna\Sync`, "/xml", files[0].Path)
	}
	return errors.New("schedule: unsupported operating system")
}

// Status preserves the user's choice and queries the operating-system scheduler.
// Job definitions may name another installation or be reserialized; their bytes
// do not indicate whether the scheduler has the job loaded.
func Status(ctx context.Context, c Config, persisted string) string {
	if persisted == "declined" || persisted == "unavailable" {
		return persisted
	}
	if persisted != "installed" {
		return "missing"
	}
	var err error
	switch c.OS {
	case "darwin":
		err = run(ctx, c, "launchctl", "print", "gui/"+c.UID+"/com.secruna.sync")
	case "linux":
		err = run(ctx, c, "systemctl", "--user", "is-active", "--quiet", "secruna-sync.timer")
		if err == nil {
			err = run(ctx, c, "systemctl", "--user", "is-enabled", "--quiet", "secruna-sync.timer")
		}
	case "windows":
		err = run(ctx, c, "schtasks", "/query", "/tn", `\Secruna\Sync`)
	default:
		return "missing"
	}
	if err != nil {
		return "missing"
	}
	return "installed"
}

// registered reports whether the scheduler still knows the job. Without a
// command runner the answer is unknown, which counts as registered.
func registered(ctx context.Context, c Config) bool {
	if c.Run == nil {
		return true
	}
	switch c.OS {
	case "darwin":
		return run(ctx, c, "launchctl", "print", "gui/"+c.UID+"/com.secruna.sync") == nil
	case "linux":
		return run(ctx, c, "systemctl", "--user", "is-enabled", "--quiet", "secruna-sync.timer") == nil ||
			run(ctx, c, "systemctl", "--user", "is-active", "--quiet", "secruna-sync.timer") == nil
	case "windows":
		return run(ctx, c, "schtasks", "/query", "/tn", `\Secruna\Sync`) == nil
	}
	return true
}

// unregister unloads the job. A job the person already unloaded cannot be
// unloaded again; only a job that is still registered is an error.
func unregister(ctx context.Context, c Config) error {
	var err error
	switch c.OS {
	case "darwin":
		err = run(ctx, c, "launchctl", "bootout", "gui/"+c.UID+"/com.secruna.sync")
	case "linux":
		err = run(ctx, c, "systemctl", "--user", "disable", "--now", "secruna-sync.timer")
	case "windows":
		err = run(ctx, c, "schtasks", "/delete", "/tn", `\Secruna\Sync`, "/f")
	}
	if err != nil && registered(ctx, c) {
		return err
	}
	return nil
}

// Reinstall replaces the owned job with one for c.Binary, for a binary that
// moved after login. The definitions sit at the job's fixed paths, so they are
// replaced whatever binary they name; a job that stays registered is not.
func Reinstall(ctx context.Context, c Config) error {
	files, err := Files(c)
	if err != nil {
		return err
	}
	if err = unregister(ctx, c); err != nil {
		return err
	}
	for _, file := range files {
		if err = os.Remove(file.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return errors.New("schedule: job definition not replaceable")
		}
	}
	return Install(ctx, c)
}

// Remove unregisters the job, then removes definitions only when bytes match.
func Remove(ctx context.Context, c Config) error {
	files, err := Files(c)
	if err != nil {
		return err
	}
	if err = unregister(ctx, c); err != nil {
		return err
	}
	for _, file := range files {
		raw, err := os.ReadFile(file.Path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || string(raw) != file.Content {
			return errors.New("schedule: job definition changed")
		}
		if err = os.Remove(file.Path); err != nil {
			return fmt.Errorf("schedule: remove job: %w", err)
		}
	}
	return nil
}
