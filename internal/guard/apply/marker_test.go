// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import "testing"

// TestMarkerStringForm checks the policy-language B.4 ownership expression on
// command lines written as one string (Cursor, older Claude Code registrations).
func TestMarkerStringForm(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		line string
		want bool
	}{
		{"absolute path", "/usr/local/bin/secruna guard hook --client claude-code --event PreToolUse", true},
		{"bare name", "secruna guard hook --client cursor", true},
		{"earlier binary path", "/opt/old-release/bin/secruna guard hook --client claude-code", true},
		{"windows exe", `C:\Program Files\Secruna\secruna.exe guard hook --client cursor`, true},
		{"quoted path with space", `"/home/alice/my tools/secruna" guard hook --client cursor`, true},
		{"single quoted path", `'/opt/secruna' guard hook --client cursor`, true},
		{"json array text", `["/usr/local/bin/secruna", "guard", "hook", "--client", "codex"]`, true},
		{"tabs between words", "/usr/bin/secruna\tguard\thook\t--client x", true},
		{"other binary suffix", "/usr/bin/notsecruna guard hook --client cursor", false},
		{"wrapper name", "/usr/bin/secruna-wrapper guard hook --client cursor", false},
		{"preceded by space", "echo secruna guard hook --client cursor", false},
		{"other subcommand", "/usr/bin/secruna guard check --client cursor", false},
		{"no client flag", "/usr/bin/secruna guard hook --event PreToolUse", false},
		{"upper case", "/usr/bin/SECRUNA guard hook --client cursor", false},
		{"user script", "./hooks/audit.sh --client cursor", false},
		{"empty", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := MatchesMarker(tt.line); got != tt.want {
				t.Fatalf("MatchesMarker(%q) = %v, want %v", tt.line, got, tt.want)
			}
		})
	}
}

// TestMarkerExecForm checks that the exec form is tested on command followed by
// args joined with spaces (policy-language B.4).
func TestMarkerExecForm(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		command string
		args    []string
		want    bool
	}{
		{"current registration", "/usr/local/bin/secruna", []string{"guard", "hook", "--client", "claude-code", "--event", "PreToolUse"}, true},
		{"earlier binary path", "/home/alice/.local/bin/secruna", []string{"guard", "hook", "--client", "claude-code"}, true},
		{"windows exe", `C:\Program Files\Secruna\secruna.exe`, []string{"guard", "hook", "--client", "claude-code"}, true},
		{"command carries everything", "/usr/bin/secruna guard hook --client claude-code", nil, true},
		{"other subcommand", "/usr/local/bin/secruna", []string{"guard", "status"}, false},
		{"other binary", "/usr/local/bin/audit", []string{"guard", "hook", "--client", "claude-code"}, false},
		{"no args", "/usr/local/bin/secruna", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := MatchesMarker(ExecCommandLine(tt.command, tt.args)); got != tt.want {
				t.Fatalf("exec %q %q: got %v, want %v", tt.command, tt.args, got, tt.want)
			}
		})
	}
}

// TestOwnedHookGroup checks the Claude Code and Codex rule: a matcher group whose
// only handler carries statusMessage "Secruna Guard" and a marker command line.
// Anything else, including input that does not decode, belongs to the user.
func TestOwnedHookGroup(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		group string
		want  bool
	}{
		{"compiled exec form", `{"matcher":"*","hooks":[{"type":"command","command":"/usr/local/bin/secruna","args":["guard","hook","--client","claude-code","--event","PreToolUse","--home","/home/alice/.secruna"],"timeout":120,"statusMessage":"Secruna Guard","onFailure":"block"}]}`, true},
		{"earlier path, string form", `{"hooks":[{"type":"command","command":"/opt/old/secruna guard hook --client claude-code --event SessionStart","statusMessage":"Secruna Guard"}]}`, true},
		{"second handler from the user", `{"matcher":"*","hooks":[{"type":"command","command":"/usr/local/bin/secruna","args":["guard","hook","--client","claude-code"],"statusMessage":"Secruna Guard"},{"type":"command","command":"/home/alice/bin/audit.sh"}]}`, false},
		{"other status message", `{"hooks":[{"type":"command","command":"/usr/local/bin/secruna","args":["guard","hook","--client","claude-code"],"statusMessage":"audit"}]}`, false},
		{"no status message", `{"hooks":[{"type":"command","command":"/usr/local/bin/secruna","args":["guard","hook","--client","claude-code"]}]}`, false},
		{"status message key in other case", `{"hooks":[{"type":"command","command":"/usr/local/bin/secruna","args":["guard","hook","--client","claude-code"],"StatusMessage":"Secruna Guard"}]}`, false},
		{"marker status, user command", `{"hooks":[{"type":"command","command":"/home/alice/bin/audit.sh","statusMessage":"Secruna Guard"}]}`, false},
		{"user hook", `{"matcher":"Bash","hooks":[{"type":"command","command":"/home/alice/bin/audit.sh"}]}`, false},
		{"non-string arg", `{"hooks":[{"type":"command","command":"/usr/local/bin/secruna","args":["guard","hook","--client",1],"statusMessage":"Secruna Guard"}]}`, false},
		{"empty handler list", `{"hooks":[]}`, false},
		{"not an object", `["secruna guard hook --client claude-code"]`, false},
		{"invalid", `{"hooks":[`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := OwnedHookGroup([]byte(tt.group)); got != tt.want {
				t.Fatalf("OwnedHookGroup(%s) = %v, want %v", tt.group, got, tt.want)
			}
		})
	}
}

// TestGuardHandler checks the handler-level rule that finds a Guard handler a
// user or a client merged into a matcher group with other handlers: the Guard
// statusMessage and a marker command line, in exec and string form.
func TestGuardHandler(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		handler string
		want    bool
	}{
		{"exec form", `{"type":"command","command":"/usr/local/bin/secruna","args":["guard","hook","--client","claude-code"],"statusMessage":"Secruna Guard"}`, true},
		{"string form, earlier path", `{"type":"command","command":"/opt/old/secruna guard hook --client claude-code","statusMessage":"Secruna Guard"}`, true},
		{"user handler", `{"type":"command","command":"/home/alice/bin/audit.sh"}`, false},
		{"marker command, other status", `{"type":"command","command":"/usr/local/bin/secruna guard hook --client claude-code","statusMessage":"audit"}`, false},
		{"marker status, user command", `{"type":"command","command":"/home/alice/bin/audit.sh","statusMessage":"Secruna Guard"}`, false},
		{"non-string arg", `{"command":"/usr/local/bin/secruna","args":["guard","hook","--client",1],"statusMessage":"Secruna Guard"}`, false},
		{"not an object", `"secruna guard hook --client claude-code"`, false},
		{"invalid", `{`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := GuardHandler([]byte(tt.handler)); got != tt.want {
				t.Fatalf("GuardHandler(%s) = %v, want %v", tt.handler, got, tt.want)
			}
		})
	}
}

// TestOwnedCursorEntry checks the Cursor rule: an entry whose command matches.
func TestOwnedCursorEntry(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		entry string
		want  bool
	}{
		{"guard entry", `{"command":"/usr/local/bin/secruna guard hook --client cursor --event preToolUse"}`, true},
		{"earlier path", `{"command":"/opt/old/secruna guard hook --client cursor"}`, true},
		{"user entry", `{"command":"./hooks/audit.sh"}`, false},
		{"command not a string", `{"command":["secruna","guard","hook","--client"]}`, false},
		{"no command", `{"type":"command"}`, false},
		{"invalid", `{`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := OwnedCursorEntry([]byte(tt.entry)); got != tt.want {
				t.Fatalf("OwnedCursorEntry(%s) = %v, want %v", tt.entry, got, tt.want)
			}
		})
	}
}
