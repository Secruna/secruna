// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParseArgsAcceptsExactlyTheRegisteredFlags(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{
		{"--client", "claude-code", "--event", "PreToolUse", "--home", testHome},
		{"--home", testHome, "--event", "beforeShellExecution", "--client", "cursor"},
		{"--event", "PreToolUse", "--client", "codex", "--home", testHome},
	} {
		inv, ok := parseArgs(args)
		if !ok {
			t.Errorf("parseArgs(%q) refused a valid registration", args)

			continue
		}

		want := Invocation{
			Client: args[slices.Index(args, "--client")+1],
			Event:  args[slices.Index(args, "--event")+1],
			Home:   args[slices.Index(args, "--home")+1],
		}
		if inv != want {
			t.Errorf("parseArgs(%q) = %+v, want %+v", args, inv, want)
		}
	}
}

// invalidArgs are argument lists that must end in failure kind input_invalid.
func invalidArgs() map[string][]string {
	return map[string][]string{
		"no arguments":         nil,
		"extra flag (card)":    {"--client", "claude-code", "--event", "PreToolUse", "--extra"},
		"extra flag":           {"--client", "claude-code", "--event", "PreToolUse", "--home", testHome, "--extra"},
		"extra flag and value": {"--client", "claude-code", "--event", "PreToolUse", "--home", testHome, "--extra", "x"},
		"unknown flag":         {"--client", "claude-code", "--event", "PreToolUse", "--mode", "observe"},
		"positional":           {"--client", "claude-code", "--event", "PreToolUse", "--home", testHome, "now"},
		"without --home":       {"--client", "claude-code", "--event", "PreToolUse"},
		"without --client":     {"--event", "PreToolUse", "--home", testHome},
		"without --event":      {"--client", "claude-code", "--home", testHome},
		"duplicate flag":       {"--client", "claude-code", "--client", "cursor", "--home", testHome},
		"value missing":        {"--client", "claude-code", "--event", "PreToolUse", "--home"},
		"flag as value":        {"--client", "claude-code", "--event", "--home", "--home", testHome},
		"empty client":         {"--client", "", "--event", "PreToolUse", "--home", testHome},
		"empty event":          {"--client", "claude-code", "--event", "", "--home", testHome},
		"unknown client":       {"--client", "copilot", "--event", "PreToolUse", "--home", testHome},
		"relative home":        {"--client", "claude-code", "--event", "PreToolUse", "--home", "state"},
		"equals form":          {"--client=claude-code", "--event=PreToolUse", "--home=" + testHome},
		"single dash":          {"-client", "claude-code", "-event", "PreToolUse", "-home", testHome},
		"help":                 {"--help"},
	}
}

func TestParseArgsRefusesEverythingElse(t *testing.T) {
	t.Parallel()

	for name, args := range invalidArgs() {
		if inv, ok := parseArgs(args); ok || inv != (Invocation{}) {
			t.Errorf("%s: parseArgs(%q) = %+v, %v; want the zero value and false", name, args, inv, ok)
		}
	}
}

// TestInvalidArgsFailClosedAsInputInvalid: the fast path answers a bad command
// line itself (criterion 2); the pipeline is not entered.
func TestInvalidArgsFailClosedAsInputInvalid(t *testing.T) {
	t.Parallel()

	for name, args := range invalidArgs() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rec, out := newRecorder()

			run(args, out, nil, func(Invocation) answer {
				t.Error("the pipeline ran for an invalid command line")

				return answer{code: 0}
			})

			if codes := rec.codes(); !slices.Equal(codes, []int{exitFailClosed}) {
				t.Errorf("exit codes = %v, want exactly [%d]", codes, exitFailClosed)
			}

			if want := failClosedText + "\n"; rec.stderr.String() != want {
				t.Errorf("stderr = %q, want exactly %q", rec.stderr.String(), want)
			}

			if rec.stdout.Len() != 0 {
				t.Errorf("stdout = %q, want nothing", rec.stdout.String())
			}
		})
	}
}

// TestPipelineMissingInputFailsClosed: a valid registration with absent input
// must not be answered with "no objection".
func TestPipelineMissingInputFailsClosed(t *testing.T) {
	t.Parallel()

	rec, out := newRecorder()

	run(validArgs(), out, nil, func(inv Invocation) answer {
		return runPipeline(t.Context(), inv, strings.NewReader(""), pipelineInputs{
			env: func(string) string { return "" }, version: "0.0.0-test", now: func() time.Time { return time.Time{} },
		})
	})

	if codes := rec.codes(); !slices.Equal(codes, []int{exitFailClosed}) {
		t.Errorf("exit codes = %v, want exactly [%d]", codes, exitFailClosed)
	}

	if rec.stdout.Len() != 0 || rec.stderr.Len() == 0 {
		t.Errorf("output = (%q, %q), want nothing on stdout and a message on stderr", rec.stdout.String(), rec.stderr.String())
	}
}

// FuzzParseArgs: the parser never panics, and what it accepts is a complete
// registration with a known client and an absolute home.
func FuzzParseArgs(f *testing.F) {
	for _, args := range invalidArgs() {
		f.Add(strings.Join(args, "\x00"))
	}

	f.Add(strings.Join(validArgs(), "\x00"))

	f.Fuzz(func(t *testing.T, joined string) {
		args := strings.Split(joined, "\x00")

		inv, ok := parseArgs(args)
		if !ok {
			if inv != (Invocation{}) {
				t.Fatalf("parseArgs(%q) refused the input but returned %+v", args, inv)
			}

			return
		}

		if len(args) != 6 || !slices.Contains([]string{"claude-code", "cursor", "codex"}, inv.Client) ||
			inv.Event == "" || strings.HasPrefix(inv.Event, "-") || !filepath.IsAbs(inv.Home) {
			t.Fatalf("parseArgs(%q) accepted %+v", args, inv)
		}
	})
}
