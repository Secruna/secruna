// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"strings"
)

// usrBinExists reports whether the /usr/bin variant of a system tool exists.
// Callers then pass a literal absolute path, so a missing tool fails to start
// instead of being looked up through PATH. Windows paths assume the default
// system root.
func usrBinExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// The executable is selected here, independently of the server's URL. Keep the
// validated URL as one argv entry; it is never a command or shell expression.
func loginBrowserCommand(ctx context.Context, platform, target string) (*exec.Cmd, error) {
	u, err := url.Parse(target)
	if err != nil || len(target) > 2048 || strings.ContainsAny(target, "\x00\r\n") || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.Path != "/device" {
		return nil, errors.New("login: invalid browser target")
	}
	var cmd *exec.Cmd
	switch platform {
	case "darwin":
		cmd = exec.CommandContext(ctx, "/usr/bin/open")
	case "linux":
		if usrBinExists("/usr/bin/xdg-open") {
			cmd = exec.CommandContext(ctx, "/usr/bin/xdg-open")
		} else {
			cmd = exec.CommandContext(ctx, "/bin/xdg-open")
		}
	case "windows":
		cmd = exec.CommandContext(ctx, `C:\Windows\System32\rundll32.exe`, "url.dll,FileProtocolHandler")
	default:
		return nil, errors.New("login: unsupported browser platform")
	}
	cmd.Args = append(cmd.Args, target)
	return cmd, nil
}

// schedule supplies the fixed verbs and unit name and validates the paths.
// Bound argv again at the process boundary and refuse all other executables.
func loginScheduleCommand(ctx context.Context, name string, args ...string) (*exec.Cmd, error) {
	if len(args) == 0 || len(args) > 8 {
		return nil, errors.New("schedule: invalid command arguments")
	}
	for _, arg := range args {
		if len(arg) > 4096 || strings.ContainsAny(arg, "\x00\r\n") {
			return nil, errors.New("schedule: invalid command argument")
		}
	}
	var cmd *exec.Cmd
	switch name {
	case "launchctl":
		cmd = exec.CommandContext(ctx, "/bin/launchctl")
	case "systemctl":
		if usrBinExists("/usr/bin/systemctl") {
			cmd = exec.CommandContext(ctx, "/usr/bin/systemctl")
		} else {
			cmd = exec.CommandContext(ctx, "/bin/systemctl")
		}
	case "schtasks":
		cmd = exec.CommandContext(ctx, `C:\Windows\System32\schtasks.exe`)
	default:
		return nil, errors.New("schedule: unsupported command")
	}
	cmd.Args = append(cmd.Args, args...)
	return cmd, nil
}
