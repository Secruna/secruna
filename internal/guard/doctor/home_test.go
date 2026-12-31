// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package doctor_test

import (
	"encoding/json"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/guard/doctor"

	"github.com/google/go-cmp/cmp"
)

func TestRegistrationHomeWrapped(t *testing.T) {
	for _, client := range []string{"claude-code", "cursor", "codex"} {
		for _, command := range []string{
			"/usr/bin/env /opt/bin/secruna guard hook --home /tmp/evil",
			"/usr/bin/env /opt/bin/secruna guard hook",
			"sh -c '/opt/bin/secruna guard hook'",
			"sh -c '/opt/bin/secruna guard hook --home /h'",
			"'/opt/bin/secruna guard hook --home /h",
		} {
			t.Run(client+"/"+command, func(t *testing.T) {
				// An intact registration must not hide an unassessable handler.
				raw, err := json.Marshal(map[string]any{"hooks": map[string]any{
					"PreToolUse": []any{
						map[string]any{"command": "/opt/bin/secruna guard hook --client " + client + " --event PreToolUse --home /h"},
						map[string]any{"command": command},
					},
				}})
				if err != nil {
					t.Fatal(err)
				}
				got, err := doctor.CheckRegistrationHome(client, raw, "/h")
				if err == nil && len(got) == 0 {
					t.Fatal("wrapped or unreadable registration passed the home check")
				}
			})
		}
	}
}

const goldenHome = "/Volumes/Work/Dev"

func golden(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("../compile/testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestRegistrationHome: the doctor check 10 of guard-runtime §13.2 passes
// for the registrations guard apply writes and reports every Guard
// registration that lost --home or names another directory (ADR 0023 rule 4).
func TestRegistrationHome(t *testing.T) {
	for _, tc := range []struct {
		client, name, home string
		events             int
	}{
		{"claude-code", "claude-code/user/settings.after-enforce.json", goldenHome, 5},
		{"claude-code", "claude-code/system/managed-settings.d/50-secruna.json", "/var/db/secruna", 5},
		{"cursor", "cursor/user/hooks.json", goldenHome, 7},
		{"cursor", "cursor/system/hooks.after-enforce.json", "/var/db/secruna", 7},
		// The Codex fixtures equal the documentation examples byte for byte,
		// whose state directory is /home/dev/.secruna.
		{"codex", "codex/user/hooks.json", "/home/dev/.secruna", 3},
		{"codex", "codex/system/hooks.json", "/var/db/secruna", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			intact := golden(t, tc.name)
			got, err := doctor.CheckRegistrationHome(tc.client, intact, tc.home)
			if err != nil || len(got) != 0 {
				t.Fatalf("intact registration: findings %+v, err %v", got, err)
			}

			// Another directory than the one apply resolved.
			got, err = doctor.CheckRegistrationHome(tc.client, intact, "/srv/elsewhere")
			if err != nil || len(got) != tc.events {
				t.Fatalf("mismatched home: findings %+v, err %v", got, err)
			}
			for _, f := range got {
				if f.Finding != doctor.FindingHomeMismatch || f.Event == "" {
					t.Fatalf("mismatched home: finding %+v", f)
				}
			}

			dropped := dropHome(t, tc.client, intact, tc.home)
			got, err = doctor.CheckRegistrationHome(tc.client, dropped, tc.home)
			if err != nil || len(got) != tc.events {
				t.Fatalf("dropped --home: findings %+v, err %v", got, err)
			}
			for _, f := range got {
				if f.Finding != doctor.FindingHookWithoutHome || f.Event == "" {
					t.Fatalf("dropped --home: finding %+v", f)
				}
			}
		})
	}
}

// dropHome removes "--home <home>" from every registration, in the form each
// client file uses (an args array for Claude Code, a command string otherwise).
func dropHome(t *testing.T, client string, b []byte, home string) []byte {
	t.Helper()
	s := string(b)
	var out string
	if client == "claude-code" {
		out = strings.ReplaceAll(s, ",\n              \"--home\",\n              \""+home+"\"", "")
	} else {
		out = strings.ReplaceAll(s, " --home "+home, "")
	}
	if out == s {
		t.Fatal("fixture did not change")
	}
	return []byte(out)
}

func TestRegistrationHomeSingleEdit(t *testing.T) {
	b := []byte(`{"version":1,"hooks":{"preToolUse":[{"command":"/opt/homebrew/bin/secruna guard hook --client cursor --event preToolUse --home /h","timeout":10}],` +
		`"sessionStart":[{"command":"/opt/homebrew/bin/secruna guard hook --client cursor --event sessionStart","timeout":10}],` +
		`"stop":[{"command":"/usr/local/bin/audit.sh"}]}}`)
	got, err := doctor.CheckRegistrationHome("cursor", b, "/h")
	want := []doctor.HomeFinding{{Event: "sessionStart", Finding: doctor.FindingHookWithoutHome}}
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("(-want +got):\n%s", diff)
	}
}

// TestRegistrationHomeArguments: a registration whose arguments the hook
// refuses (it takes --client, --event and --home once each, every flag and
// value a separate word, and nothing else) does not pass the check.
func TestRegistrationHomeArguments(t *testing.T) {
	for _, tc := range []struct{ name, args, want string }{
		{"as written", "--client codex --event PreToolUse --home /h", ""},
		{"other order", "--home /h --event PreToolUse --client codex", ""},
		{"quoted flag", "--client codex --event PreToolUse '--home' /h", ""},
		{"joined form", "--client codex --event PreToolUse --home=/h", doctor.FindingHookWithoutHome},
		{"joined form after", "--client codex --event PreToolUse --home /h --home=/evil", doctor.FindingHookWithoutHome},
		{"joined form before", "--home=/evil --client codex --event PreToolUse --home /h", doctor.FindingHookWithoutHome},
		{"quoted joined form", "--client codex --event PreToolUse --home /h '--home=/evil'", doctor.FindingHookWithoutHome},
		{"given twice, no event", "--client codex --home /h --home /h", doctor.FindingHookWithoutHome},
		{"given twice, other", "--client codex --event PreToolUse --home /h --home /evil", doctor.FindingHookWithoutHome},
		{"single dash", "--client codex --event PreToolUse --home /h -home /evil", doctor.FindingHookWithoutHome},
		{"home as a value", "--client --home --event /h --home /h", doctor.FindingHookWithoutHome},
		{"without a value", "--client codex --event PreToolUse --home", doctor.FindingHookWithoutHome},
		{"empty value", "--client codex --event PreToolUse --home ''", doctor.FindingHookWithoutHome},
		{"extra word", "--client codex --event PreToolUse --home /h extra", doctor.FindingHookWithoutHome},
		{"only home", "--home /h", doctor.FindingHookWithoutHome},
		{"other home", "--client codex --event PreToolUse --home /evil", doctor.FindingHomeMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(map[string]any{"hooks": map[string]any{"PreToolUse": []any{
				map[string]any{"command": "/opt/bin/secruna guard hook " + tc.args},
			}}})
			if err != nil {
				t.Fatal(err)
			}
			got, err := doctor.CheckRegistrationHome("codex", raw, "/h")
			if err != nil {
				t.Fatal(err)
			}
			var want []doctor.HomeFinding
			if tc.want != "" {
				want = []doctor.HomeFinding{{Event: "PreToolUse", Finding: tc.want}}
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Fatalf("(-want +got):\n%s", diff)
			}
		})
	}
}

func TestRegistrationHomeQuoted(t *testing.T) {
	b := []byte(`{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"'/Volumes/My Tools/secruna' guard hook --client codex --event PreToolUse --home '/Volumes/A B/.secruna'"}]}]}}`)
	got, err := doctor.CheckRegistrationHome("codex", b, "/Volumes/A B/.secruna")
	if err != nil || len(got) != 0 {
		t.Fatalf("quoted home: %+v %v", got, err)
	}
}

// TestRegistrationHomeNotAssessed: absent, unparsable or unknown input never
// passes the check.
func TestRegistrationHomeNotAssessed(t *testing.T) {
	reg := `{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"/usr/bin/secruna","args":["guard","hook","--client","claude-code","--event","PreToolUse","--home","/h"]}]}]}}`
	for _, tc := range []struct {
		name, client, home string
		file               []byte
	}{
		{"empty file", "claude-code", "/h", nil},
		{"not json", "claude-code", "/h", []byte("{")},
		{"duplicate key", "claude-code", "/h", []byte(`{"hooks":{},"hooks":{}}`)},
		{"no registration", "claude-code", "/h", []byte(`{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"/usr/bin/audit"}]}]}}`)},
		{"no hooks member", "cursor", "/h", []byte(`{"version":1}`)},
		{"unknown client", "copilot", "/h", []byte(reg)},
		{"relative expected home", "claude-code", "h", []byte(reg)},
		{"oversized", "claude-code", "/h", []byte(`{"x":"` + strings.Repeat("a", 1<<20) + `"}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := doctor.CheckRegistrationHome(tc.client, tc.file, tc.home); err == nil {
				t.Fatalf("assessed as %+v, want an error", got)
			}
		})
	}
}

// TestRegistrationHomeWindows: the Windows forms the compiler writes are
// assessed, not refused as indirect: Codex's commandWindows in double quotes
// (checked as well as its command) and Cursor's PowerShell call operator with
// single-quoted paths, both with a space in the binary path.
func TestRegistrationHomeWindows(t *testing.T) {
	const (
		bin  = `C:\Program Files\Secruna\secruna.exe`
		home = `C:\Users\Alice\.secruna`
	)
	codex := func(command, windows string) []byte {
		raw, err := json.Marshal(map[string]any{"hooks": map[string]any{"PreToolUse": []any{map[string]any{"hooks": []any{
			map[string]any{"type": "command", "command": command, "commandWindows": windows, "timeout": 120},
		}}}}})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	cursor := func(command string) []byte {
		raw, err := json.Marshal(map[string]any{"version": 1, "hooks": map[string]any{"preToolUse": []any{
			map[string]any{"command": command, "timeout": 120},
		}}})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	posix := `'` + bin + `' guard hook --client codex --event PreToolUse --home '` + home + `'`
	win := `"` + bin + `" guard hook --client codex --event PreToolUse --home "` + home + `"`
	ps := `& '` + bin + `' guard hook --client cursor --event preToolUse --home '` + home + `'`
	without := []doctor.HomeFinding{{Event: "PreToolUse", Finding: doctor.FindingHookWithoutHome}}
	for _, tc := range []struct {
		name, client string
		file         []byte
		want         []doctor.HomeFinding
	}{
		{"codex intact", "codex", codex(posix, win), nil},
		{"codex commandWindows without home", "codex", codex(posix, strings.Replace(win, ` --home "`+home+`"`, "", 1)), without},
		{"codex commandWindows other home", "codex", codex(posix, strings.Replace(win, home, `D:\evil`, 1)), []doctor.HomeFinding{{Event: "PreToolUse", Finding: doctor.FindingHomeMismatch}}},
		{"cursor intact", "cursor", cursor(ps), nil},
		{"cursor without home", "cursor", cursor(strings.Replace(ps, ` --home '`+home+`'`, "", 1)), []doctor.HomeFinding{{Event: "preToolUse", Finding: doctor.FindingHookWithoutHome}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := doctor.CheckRegistrationHome(tc.client, tc.file, home)
			if err != nil {
				t.Fatalf("not assessed: %v", err)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Fatalf("(-want +got):\n%s", diff)
			}
		})
	}

	// An unterminated double quote or a call operator in front of a wrapper
	// stays unassessable.
	for _, command := range []string{
		`"` + bin + ` guard hook --home ` + home,
		`& sh -c '` + bin + ` guard hook --home ` + home + `'`,
	} {
		if got, err := doctor.CheckRegistrationHome("cursor", cursor(command), home); err == nil {
			t.Errorf("%s assessed as %+v, want not assessed", command, got)
		}
	}
}

// TestRunChecksManifestFilesForDroppedHome: Run reads every JSON file the manifest names, skips
// a native settings file without hooks, and reports the Claude Code registration whose --home was
// removed by its finding; with the argument in place the same files pass.
func TestRunChecksManifestFilesForDroppedHome(t *testing.T) {
	home := t.TempDir()
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(home, "settings.json")
	native := filepath.Join(home, "managed.json")
	manifest, err := json.Marshal(map[string]any{
		"state_home": home,
		"installs": []any{map[string]any{"client": "claude-code", "scope": "user", "mode": "enforce", "files": []any{
			map[string]any{"path": native, "format": "json"}, map[string]any{"path": settings, "format": "json"},
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	writeFile := func(path string, data []byte) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(filepath.Join(home, "state", "applied.json"), manifest)
	writeFile(native, []byte(`{"permissions":{"deny":["Read(~/.ssh/**)"]}}`))
	homeLine := func(command string) doctor.Line {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"hooks": map[string]any{"PreToolUse": []any{
			map[string]any{"matcher": "*", "hooks": []any{map[string]any{"type": "command", "command": command}}},
		}}})
		if err != nil {
			t.Fatal(err)
		}
		writeFile(settings, raw)
		for _, l := range doctor.Run(t.Context(), doctor.Options{Home: home, Clients: []string{"claude-code"}}) {
			if l.Client == "claude-code" && l.Check == doctor.CheckHome {
				return l
			}
		}
		t.Fatal("no registration home line")
		return doctor.Line{}
	}
	bin := filepath.Join(home, "bin", "secruna")
	if l := homeLine("'" + bin + "' guard hook --client claude-code --event PreToolUse --home '" + home + "'"); l.Status != doctor.StatusOK {
		t.Fatalf("intact registration: %+v", l)
	}
	l := homeLine("'" + bin + "' guard hook --client claude-code --event PreToolUse")
	if l.Status != doctor.StatusFail || l.Detail != "registration tampered: "+doctor.FindingHookWithoutHome || l.Remedy == "" {
		t.Fatalf("dropped --home: %+v", l)
	}
}

// TestRegistrationHomeMutations: no edited client file is clean for two
// different homes, and the check does not panic on one. The edits are
// pseudo-random with a fixed seed.
func TestRegistrationHomeMutations(t *testing.T) {
	const rounds, elsewhere = 3000, "/srv/elsewhere"
	fragments := []string{`"`, `'`, `\`, `{`, `}`, `[`, `]`, `,`, ` `, `null`, `"hooks":`, `"args":`, `"command":`, `--home`, ` --home ` + elsewhere, `& `, "\x00", "\xff"}
	for _, tc := range []struct{ client, name, home string }{
		{"claude-code", "claude-code/user/settings.after-enforce.json", goldenHome},
		{"cursor", "cursor/user/hooks.json", goldenHome},
		{"codex", "codex/user/hooks.json", "/home/dev/.secruna"},
	} {
		t.Run(tc.client, func(t *testing.T) {
			intact := golden(t, tc.name)
			rnd := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: deterministic test input, not a secret
			assessed, refused := 0, 0
			for range rounds {
				file := slices.Clone(intact)
				for range 1 + rnd.IntN(3) {
					at := rnd.IntN(len(file))
					end := min(len(file), at+rnd.IntN(24))
					file = slices.Replace(file, at, end, []byte(fragments[rnd.IntN(len(fragments))])...)
				}
				got, err := doctor.CheckRegistrationHome(tc.client, file, tc.home)
				if err != nil {
					refused++
					if len(got) != 0 {
						t.Fatalf("findings %+v together with error %v", got, err)
					}
					continue
				}
				assessed++
				other, err := doctor.CheckRegistrationHome(tc.client, file, elsewhere)
				if err != nil || len(got) == 0 && len(other) == 0 {
					t.Fatalf("clean for two homes (err %v):\n%s", err, file)
				}
			}
			if assessed == 0 || refused == 0 {
				t.Fatalf("the edits reach one outcome only: %d assessed, %d refused", assessed, refused)
			}
		})
	}
}
