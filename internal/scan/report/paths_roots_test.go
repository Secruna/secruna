// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"errors"
	"testing"

	"github.com/secruna/secruna/pkg/schema"
)

// TestWindowsRoots: Windows file names have no case, and both separators are
// one, in a path and in free text.
func TestWindowsRoots(t *testing.T) {
	pm := PathMap{Home: `C:\Users\Alice`, System: []string{"C:/ProgramData/OpenAI/Codex/config.toml"}}
	for in, want := range map[string]string{
		`c:\users\ALICE\.claude\settings.json`:    "~/.claude/settings.json",
		`C:/Users/Alice`:                          "~",
		`c:\programdata\openai\codex\config.toml`: "c:/programdata/openai/codex/config.toml",
		`C:\Users\Alicette\a`:                     "",
		`D:\Users\Alice\a`:                        "",
	} {
		if got, err := pm.Logical(in); got != want || (want == "") != errors.Is(err, ErrInvalid) {
			t.Errorf("Logical(%q) = %q, %v; want %q", in, got, err, want)
		}
	}

	text := `node c:\users/alice\a.js C:\USERS\ALICE; C:\Users\Alicette\b`
	if got, want := pm.scrub(text), `node ~\a.js ~; C:\Users\Alicette\b`; got != want {
		t.Errorf("scrub = %q, want %q", got, want)
	}

	if !pm.leaks([]byte(`{"a":"c:\\USERS\\alice\\b"}`)) {
		t.Error("a root in another case passed the check")
	}
}

// TestVolumeRoot: a home directory or unit at the root of a volume still gives
// logical paths, and does not turn every path in free text into one.
func TestVolumeRoot(t *testing.T) {
	system := []string{"/etc/codex/config.toml"}
	for _, tc := range []struct {
		pm       PathMap
		in, want string
	}{
		{PathMap{Home: "/", System: system}, "/.claude/settings.json", "~/.claude/settings.json"},
		{PathMap{Home: "/", System: system}, "/", "~"},
		{PathMap{Home: "/", System: system}, "/etc/codex/config.toml", "/etc/codex/config.toml"},
		{PathMap{Home: "/", Units: []UnitRoot{{ID: acmeUnit, Root: "/work"}}}, "/work/.mcp.json", ".mcp.json"},
		{PathMap{Units: []UnitRoot{{ID: acmeUnit, Root: "/"}}}, "/.mcp.json", ".mcp.json"},
		{PathMap{Home: `C:\`}, `C:\.claude\settings.json`, "~/.claude/settings.json"},
	} {
		if got, err := tc.pm.Logical(tc.in); err != nil || got != tc.want {
			t.Errorf("Logical(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}

		if text := "run /usr/bin/node C:/x"; tc.pm.scrub(text) != text || tc.pm.leaks([]byte(`"/usr/bin/node"`)) {
			t.Errorf("%+v: a volume root matched an unrelated path", tc.pm)
		}
	}
}

// TestVolumeRootResult: a home directory at the root of the volume does not
// refuse the result, although every absolute path is below it.
func TestVolumeRootResult(t *testing.T) {
	in := skeletonInput()
	in.Paths = PathMap{Home: "/"}
	id := in.Findings[0].ID
	in.Findings[0].Location.Path = "/.claude/settings.json"
	in.Findings[0].Message = "the hook runs /usr/bin/node"

	res, err := Assemble(in)
	if err != nil {
		t.Fatal(err)
	}

	for _, f := range res.Findings {
		if f.ID == id && (f.Location.Path != "~/.claude/settings.json" || f.Message != "the hook runs /usr/bin/node") {
			t.Errorf("path %q, message %q", f.Location.Path, f.Message)
		}
	}
}

// TestSuppressionTextHidesHostRoots: the reason of a suppression may name a
// host path; it is made logical and does not refuse the result.
func TestSuppressionTextHidesHostRoots(t *testing.T) {
	in := skeletonInput()
	in.Paths = homePaths()
	in.Suppressed = []schema.Suppressed{{
		Finding:     in.Findings[0],
		Suppression: schema.Suppression{Rule: in.Findings[0].RuleID, Reason: "see /tmp/x/home/notes", Source: ".secruna/scan.yaml"},
	}}
	in.Findings = in.Findings[1:]

	res, err := Assemble(in)
	if err != nil {
		t.Fatal(err)
	}

	if got := res.Suppressed[0].Suppression.Reason; got != "see ~/notes" {
		t.Errorf("reason = %q, want the logical path", got)
	}
}

// TestRelativeRootIgnored: a relative or unknown home directory is no host
// root, so a common word in free text is not replaced.
func TestRelativeRootIgnored(t *testing.T) {
	for _, home := range []string{"", "home", "."} {
		pm := PathMap{Home: home}
		if text := "see home . /home"; pm.scrub(text) != text || pm.leaks([]byte(`"home"`)) {
			t.Errorf("home %q was matched in free text", home)
		}
	}
}

// TestSystemPatterns: a system location of the discovery table may be a
// pattern; a file it matches and a directory on the way to it are fixed paths.
func TestSystemPatterns(t *testing.T) {
	pm := PathMap{System: []string{"/etc/claude-code/managed-settings.d/*.json", "/etc/codex/skills/**/SKILL.md"}}
	for in, ok := range map[string]bool{
		"/etc/claude-code/managed-settings.d/10-a.json": true,
		"/etc/claude-code/managed-settings.d":           true,
		"/etc/codex/skills/a/b/SKILL.md":                true,
		"/etc/claude-code/other.json":                   false,
		"/etc/claude-code/managed-settings.d/a.json/b":  false,
		"/etc/passwd": false,
		"/":           false,
	} {
		if got, err := pm.Logical(in); ok != (err == nil) || ok && got != in {
			t.Errorf("Logical(%q) = %q, %v; want accepted %t", in, got, err, ok)
		}
	}
}

// TestKeyPointers: a host root is found in a JSON pointer in its escaped form;
// a pointer that only looks like a host path stays as it is.
func TestKeyPointers(t *testing.T) {
	in := skeletonInput()
	in.Paths = PathMap{Home: "/home/alice", Units: []UnitRoot{{ID: acmeUnit, Root: "/hooks"}}}
	in.Findings[0].Location.Key = "/projects/~1home~1alice~1app/mcpServers/a"
	in.Findings[1].Location.Key = "/hooks/PreToolUse/0"
	in.Diagnostics[0].Key = "/projects/~1home~1alice"

	res, err := Assemble(in)
	if err != nil {
		t.Fatal(err)
	}

	keys := map[string]bool{}
	for _, f := range res.Findings {
		keys[f.Location.Key] = true
	}

	for _, d := range res.Diagnostics {
		keys[d.Key] = true
	}

	for _, want := range []string{"/projects/~0~1app/mcpServers/a", "/hooks/PreToolUse/0", "/projects/~0"} {
		if !keys[want] {
			t.Errorf("no key %q in %v", want, keys)
		}
	}
}
