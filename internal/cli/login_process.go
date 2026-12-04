// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"net/url"
	"os/exec"
	"strings"
)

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
		cmd = exec.CommandContext(ctx, "xdg-open")
	case "windows":
		cmd = exec.CommandContext(ctx, "rundll32", "url.dll,FileProtocolHandler")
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
		cmd = exec.CommandContext(ctx, "launchctl")
	case "systemctl":
		cmd = exec.CommandContext(ctx, "systemctl")
	case "schtasks":
		cmd = exec.CommandContext(ctx, "schtasks")
	default:
		return nil, errors.New("schedule: unsupported command")
	}
	cmd.Args = append(cmd.Args, args...)
	return cmd, nil
}
