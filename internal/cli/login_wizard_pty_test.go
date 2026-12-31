// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || linux

package cli_test

import (
	"context"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// loginScreen wakes the driver when a prompt arrives, without polling a clock.
type loginScreen struct {
	ptyScreen
	changed chan struct{}
}

func (s *loginScreen) Write(p []byte) (int, error) {
	n, err := s.ptyScreen.Write(p)
	select {
	case s.changed <- struct{}{}:
	default:
	}
	return n, err
}

// TestLoginWizardOnPseudoTerminal drives the real terminal boundary with a fake Control,
// a fake installed client, and recorded timer installation in the child process.
func TestLoginWizardOnPseudoTerminal(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"defaults", "no scan", "decline all", "retry Control", "flags", "blind yes"} {
		t.Run(scenario, func(t *testing.T) {
			master, slaveName := openPTY(t)
			defer func() { _ = master.Close() }()
			slave, err := os.OpenFile(slaveName, os.O_RDWR|syscall.O_NOCTTY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = slave.Close() }()
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second) // bounds a hung child only
			defer cancel()
			cmd := exec.CommandContext(ctx, executable, "-test.v", "-test.run=^TestLoginWizardTerminalChild$", "login-terminal-child", scenario)
			cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			_ = slave.Close()
			screen := &loginScreen{changed: make(chan struct{}, 1)}
			drained := make(chan struct{})
			go func() { _, _ = io.Copy(screen, master); close(drained) }()
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			prompts := []string{"type this code:"}
			answers := []string{"{code}"}
			if scenario == "blind yes" {
				answers[0] = "y"
			} else if scenario != "flags" {
				prompts = append(prompts, "Control [https://app.secruna.com]")
				answers = append(answers, "")
				if scenario == "retry Control" {
					answers[1] = "http://control.example.com"
					prompts = append(prompts, "Control [https://app.secruna.com]")
					answers = append(answers, "")
				}
				prompts = append(prompts, "Install Guard for claude-code (observe mode)? [Y/n]", "Keep policy and events in sync every 5 minutes? [Y/n]", "Send each scan result from this device to acme? [Y/n]")
				answers = append(answers, "", "", "")
				if scenario == "no scan" {
					answers[len(answers)-1] = "n"
				}
				if scenario == "decline all" {
					for i := 2; i < len(answers); i++ {
						answers[i] = "n"
					}
				}
			}
			next, offset := 0, 0
		drive:
			for {
				select {
				case err = <-done:
					break drive
				case <-screen.changed:
					text := screen.String()
					if next == len(prompts) || !strings.Contains(text[offset:], prompts[next]) {
						continue
					}
					answer := answers[next]
					if answer == "{code}" {
						code := approveCode.FindStringSubmatch(text[offset:])
						if code == nil {
							continue
						}
						answer = code[1]
					}
					if _, writeErr := io.WriteString(master, answer+"\n"); writeErr != nil {
						cancel()
						t.Errorf("write terminal answer: %v", writeErr)
					}
					next, offset = next+1, len(text)
				}
			}
			select {
			case <-drained:
			case <-ctx.Done():
			case <-time.After(5 * time.Second): // some terminals do not report EOF when the child exits
			}
			_ = master.Close()
			<-drained
			text := screen.String()
			if err != nil || next != len(prompts) || !strings.Contains(text, "--- PASS: TestLoginWizardTerminalChild") {
				t.Fatalf("child: %v, answered %d/%d prompts\n%s", err, next, len(prompts), text)
			}
			if scenario != "blind yes" {
				for _, want := range []string{"Open https://app.secruna.com/device and enter code  BCDF-GHJK ", "What this device sends to acme at app.secruna.com"} {
					if !strings.Contains(text, want) {
						t.Errorf("terminal missing %q", want)
					}
				}
			}
			if scenario == "flags" && (strings.Contains(text, "[Y/n]") || strings.Contains(text, "Control [")) {
				t.Error("fully flagged login asked an optional question")
			}
		})
	}
}
