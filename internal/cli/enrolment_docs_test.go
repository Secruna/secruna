// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

// The pages keep the commands that need an enrolment or a live Control in ```text blocks, which the console-block
// tests do not run. The tests below read those commands from the page and run them in-process on a fixture home with
// a fake Control.

func docPage(t *testing.T, page string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", filepath.FromSlash(page)))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// docCommands returns the lines of the ```text blocks of page that start with secruna, in document order.
func docCommands(t *testing.T, page string) []string {
	t.Helper()
	var out []string
	fence := ""
	for line := range strings.SplitSeq(docPage(t, page), "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "```") && fence == "":
			fence = trimmed
		case strings.HasPrefix(trimmed, "```"):
			fence = ""
		case fence == "```text" && strings.HasPrefix(trimmed, "secruna "):
			out = append(out, trimmed)
		}
	}
	return out
}

// TestScanGuideEnrolledCommands runs the enrolled-device commands of docs/scan/README.md in document order on one
// enrolled home: the output of each, the scans that it sends, and the scans that a plain secruna scan sends after it.
func TestScanGuideEnrolledCommands(t *testing.T) {
	steps := []struct {
		command, stdout string
		sent, after     int
	}{
		{"secruna config set control.scan_upload off", "control.scan_upload: off (user)", 0, 0},
		{"secruna config get control.scan_upload", "off (user)", 0, 0},
		{"secruna config list", "control.scan_upload: off (user)", 0, 0},
		{"secruna config unset control.scan_upload", "control.scan_upload: on (default)", 0, 1},
		{"secruna scan --no-upload", "", 0, 1},
		{"secruna scan --upload", "", 1, 1},
		{"secruna status", "scan upload   on (default)", 0, 1},
		{"secruna status --format json", `"schema": "secruna.status/v1"`, 0, 1},
	}
	var want []string
	for _, s := range steps {
		want = append(want, s.command)
	}
	if diff := cmp.Diff(want, docCommands(t, "scan/README.md")); diff != "" {
		t.Fatalf("commands of docs/scan/README.md (-tested +page):\n%s", diff)
	}

	dir := statusHome(t)
	enrolledHome(t, dir)
	repo := uploadRepo(t)
	scan := func(args ...string) int {
		control := &fakeControl{}
		if code, stderr := scanWith(t, dir, control, time.Second, append(args, repo)...); code != ExitOK && code != ExitFindings {
			t.Fatalf("secruna scan %v: exit %d: %s", args, code, stderr)
		}
		return len(control.scans)
	}
	for _, s := range steps {
		args := strings.Fields(s.command)[1:]
		sent := 0
		if args[0] == "scan" {
			sent = scan(args[1:]...)
		} else {
			code, stdout, stderr := runCLI(t.Context(), t, args...)
			if code != ExitOK || !strings.Contains(stdout, s.stdout) {
				t.Errorf("%s: exit %d, want 0 and %q\nstdout:\n%s\nstderr:\n%s", s.command, code, s.stdout, stdout, stderr)
			}
			if strings.HasSuffix(s.command, "json") {
				if err := validateStatus([]byte(stdout)); err != nil {
					t.Errorf("%s: %v", s.command, err)
				}
			}
		}
		if sent != s.sent {
			t.Errorf("%s sent %d scans, want %d", s.command, sent, s.sent)
		}
		if after := scan(); after != s.after {
			t.Errorf("after %s a plain secruna scan sent %d scans, want %d", s.command, after, s.after)
		}
	}
}

// TestScanGuideStatusSources compares the table of upload sources in docs/scan/README.md with what secruna status
// reports for each device state that the table names.
func TestScanGuideStatusSources(t *testing.T) {
	documented := map[string]bool{}
	for line := range strings.SplitSeq(docPage(t, "scan/README.md"), "\n") {
		if strings.HasPrefix(line, "| `") {
			documented[line] = true
		}
	}
	for _, tc := range []struct{ name, membership, config string }{
		{"default", "user_choice", ""},
		{"user on", "user_choice", "control:\n  scan_upload: on\n"},
		{"user off", "user_choice", "control:\n  scan_upload: off\n"},
		{"organisation", "enforced", ""},
		{"organisation over user", "enforced", "control:\n  scan_upload: off\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := enforcedHome(t, statusHome(t), tc.membership, false)
			if tc.config != "" {
				statusWrite(t, filepath.Join(home, "config.yaml"), []byte(tc.config))
			}
			code, stdout, stderr := runCLI(t.Context(), t, "status", "--format", "json")
			if code != ExitOK {
				t.Fatalf("exit %d: %s", code, stderr)
			}
			var r statusReport
			if err := json.Unmarshal([]byte(stdout), &r); err != nil {
				t.Fatal(err)
			}
			row := "| `" + r.ScanUpload.Source + "` | `" + r.ScanUpload.Mode + "` | `" + r.ScanUpload.Summary + "` |"
			if !documented[row] {
				t.Errorf("docs/scan/README.md has no row %s", row)
			}
		})
	}
}

// documentedLoginFlags parses the arguments of a documented secruna login command with the flags of the command.
func documentedLoginFlags(t *testing.T, command string) loginFlags {
	t.Helper()
	code := ExitOK
	c := newLogin(t.Context(), io.Discard, io.Discard, Build{Version: "0.1.0"}, &code)
	if err := c.ParseFlags(strings.Fields(command)[2:]); err != nil {
		t.Fatalf("%s: %v", command, err)
	}
	var f loginFlags
	var errs [7]error
	f.origin, errs[0] = c.Flags().GetString("control-url")
	f.label, errs[1] = c.Flags().GetString("label")
	f.guard, errs[2] = c.Flags().GetString("guard")
	f.guardClients, errs[3] = c.Flags().GetStringSlice("guard-clients")
	f.noTimer, errs[4] = c.Flags().GetBool("no-timer")
	f.noScanUpload, errs[5] = c.Flags().GetBool("no-scan-upload")
	f.yes, errs[6] = c.Flags().GetBool("yes")
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// TestGuardQuickstartEnrolment runs the browser-enrolment command of docs/guard/quickstart.md as a person who types
// the confirmation code and accepts the default of every question that is left: Control, label, sync and scan results.
// Guard is applied without a question, as the page says.
func TestGuardQuickstartEnrolment(t *testing.T) {
	commands := docCommands(t, "guard/quickstart.md")
	if diff := cmp.Diff([]string{"secruna login --guard apply --guard-clients claude-code"}, commands); diff != "" {
		t.Fatalf("commands of docs/guard/quickstart.md (-tested +page):\n%s", diff)
	}
	fx := newWizardFixture(t, "{code}", "", "", "", "")
	code, out, errOut := fx.run(t, documentedLoginFlags(t, commands[0]))
	if code != ExitOK {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s\nterminal:\n%s", code, out, errOut, fx.term.written())
	}
	if len(fx.term.prompts) != 5 || strings.Contains(fx.term.written(), "Install Guard") {
		t.Errorf("%d prompts, want 5 without the Guard question: %q", len(fx.term.prompts), fx.term.prompts)
	}
	device, choices := fx.device(t)
	if device.ControlURL != hostedControl || !fx.guardApplied(t) || !fx.installed || fx.scanUpload(t) != "on (default)" {
		t.Errorf("Control %s, guard applied %t, timer installed %t, scan upload %s", device.ControlURL, fx.guardApplied(t), fx.installed, fx.scanUpload(t))
	}
	if diff := cmp.Diff(loginChoices{Guard: "applied", GuardClients: []string{"claude-code"}, ScanUpload: "on"}, choices); diff != "" {
		t.Errorf("choices (-want +got):\n%s", diff)
	}
}
