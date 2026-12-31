// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"strings"
	"testing"
)

// TestCodeownersOwned checks the GitHub CODEOWNERS pattern semantics of
// scan-engine §3.4 (assumption A-10): gitignore-like patterns, the last
// matching line wins, and a matching line without an owner leaves the path
// unowned (acceptance criterion 2).
func TestCodeownersOwned(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, rules, path string
		want              bool
	}{
		{"star owns everything", "* @acme/devs\n", "a/b/c.go", true},
		{"no matching line", "/docs/ @alice\n", "src/main.go", false},
		{"comments and blank lines", "# owners\n\n* @alice\n", "x.go", true},
		{"last match without owner", "* @acme/devs\n/docs/\n", "docs/a.md", false},
		{"last match re-owns", "* @acme/devs\n/docs/\n*.md @bob\n", "docs/a.md", true},
		{"earlier owner lost to later empty line", "*.md @bob\n/docs/\n", "docs/a.md", false},
		{"unowned line does not reach other paths", "* @acme/devs\n/docs/\n", "docs.md", true},
		{"extension at any depth", "*.js @alice\n", "a/b/c.js", true},
		{"extension is not a prefix", "*.js @alice\n", "a/b/c.jsx", false},
		{"anchored directory", "/build/logs/ @bob\n", "build/logs/x/y.txt", true},
		{"anchored directory not nested", "/build/logs/ @bob\n", "a/build/logs/y.txt", false},
		{"unanchored directory anywhere", "apps/ @acme/apps\n", "x/apps/y.go", true},
		{"directory pattern does not match a file", "apps/ @acme/apps\n", "apps", false},
		{"dir star direct child", "docs/* @alice\n", "docs/a.md", true},
		{"dir star not nested", "docs/* @alice\n", "docs/b/c.md", false},
		{"middle slash anchors", "docs/* @alice\n", "x/docs/a.md", false},
		{"double star prefix at root", "**/logs @bob\n", "logs/c", true},
		{"double star prefix nested", "**/logs @bob\n", "a/b/logs/c", true},
		{"double star middle zero dirs", "/a/**/z @alice\n", "a/z", true},
		{"double star middle many dirs", "/a/**/z @alice\n", "a/b/c/z", true},
		{"double star middle exact segment", "/a/**/z @alice\n", "a/b/zz", false},
		{"trailing double star", "/docs/** @alice\n", "docs/a/b", true},
		{"trailing double star nested", "/docs/** @alice\n", "docs/a/b/c", true},
		{"trailing double star is not the name itself", "/docs/** @alice\n", "docs", false},
		{"double star alone", "** @alice\n", "a.md", true},
		{"star directory owns nested files", "docs/*/ @alice\n", "docs/b/c.md", true},
		{"star directory owns deep files", "docs/*/ @alice\n", "docs/b/c/d.md", true},
		{"star directory does not match a file", "docs/*/ @alice\n", "docs/a.md", false},
		// Without the match the path would keep the owner of the first line.
		{"star directory without an owner", "* @acme/devs\ndocs/*/\n", "docs/b/c.md", false},
		{"any directory", "*/ @alice\n", "a/b.md", true},
		{"any directory does not match a root file", "*/ @alice\n", "b.md", false},
		{"double star directory owns nested files", "/docs/**/ @alice\n", "docs/b/c.md", true},
		{"double star directory does not match a file", "/docs/**/ @alice\n", "docs/a.md", false},
		{"root star does not reach a directory", "/* @alice\n", "docs/a.md", false},
		{"directory without slash owns contents", "/.claude @acme/sec\n", ".claude/settings.json", true},
		{"anchored file", "/.mcp.json @alice\n", ".mcp.json", true},
		{"anchored file not nested", "/.mcp.json @alice\n", "x/.mcp.json", false},
		{"unanchored file nested", ".mcp.json @alice\n", "x/.mcp.json", true},
		{"question mark one char", "/a?.txt @alice\n", "ab.txt", true},
		{"question mark not two chars", "/a?.txt @alice\n", "abc.txt", false},
		{"case sensitive", "/Docs/ @alice\n", "docs/a.md", false},
		{"case sensitive file name", "claude.md @alice\n", "CLAUDE.md", false},
		{"email owner", "* alice@example.com\n", "a.go", true},
		{"inline comment after owner", "* @alice # team\n", "a.go", true},
		// GitHub documents that escaping a leading "#" does not work, as it
		// does for "!" and "[ ]", so the line owns nothing.
		{"escaped hash line is skipped", "\\#notes @alice\n", "#notes", false},
		{"escaped hash without an owner is skipped", "* @alice\n\\#notes\n", "#notes", true},
		{"hash inside a pattern", "/a#b @alice\n", "a#b", true},
		// Without the "!" check the line "!x.md" would match the literal
		// path "!x.md" and, having no owner, make it unowned.
		{"negation line is skipped", "* @alice\n!x.md\n", "!x.md", true},
		// Without the owner check these lines would own docs/a.md.
		{"invalid owner line is skipped", "/docs/ alice\n", "docs/a.md", false},
		{"bare at sign is not an owner", "/docs/ @\n", "docs/a.md", false},
		{"trailing at sign is not an owner", "/docs/ foo@\n", "docs/a.md", false},
		{"two at signs are not an owner", "/docs/ a@b@c\n", "docs/a.md", false},
		{"empty team is not an owner", "/docs/ @acme/\n", "docs/a.md", false},
		{"one invalid owner skips the line", "/docs/ @alice bob\n", "docs/a.md", false},
		{"team owner", "/docs/ @acme/devs\n", "docs/a.md", true},
		// Without the character check these lines would own docs/a.md.
		{"comma after an owner is invalid", "/docs/ @alice, @bob\n", "docs/a.md", false},
		{"semicolon after a team is invalid", "/docs/ @acme/devs;\n", "docs/a.md", false},
		{"placeholder owner is invalid", "/docs/ @<team>\n", "docs/a.md", false},
		{"comment without a space is invalid", "/docs/ @alice#lead\n", "docs/a.md", false},
		{"comma after an email is invalid", "/docs/ alice@example.com,\n", "docs/a.md", false},
		{"quoted email is invalid", "/docs/ <alice@example.com>\n", "docs/a.md", false},
		{"hyphen, digit and underscore in a user", "/docs/ @alice-2_acme\n", "docs/a.md", true},
		{"hyphen, digit and underscore in a team", "/docs/ @acme-2/dev_ops-3\n", "docs/a.md", true},
		{"tagged email owner", "/docs/ alice.b+docs@mail-1.example.com\n", "docs/a.md", true},
		{"bracket line is skipped", "* @alice\n/doc[s]/\n", "docs/a.md", true},
		{"crlf line ends", "* @alice\r\n", "a.go", true},
		{"escaped space in a directory", "/my\\ docs/ @alice\n", "my docs/a.md", true},
		{"escaped space matches a space only", "/my\\ docs/ @alice\n", "my/docs/a.md", false},
		// Without the escape this line would be skipped and the path would
		// keep the owner of the first line.
		{"escaped space without an owner", "* @acme/devs\n/my\\ docs/\n", "my docs/a.md", false},
		{"escaped space at the pattern end", "* @acme/devs\n/docs\\ \n", "docs ", false},
		{"escaped tab", "/a\\\tb @alice\n", "a\tb", true},
		{"escaped backslash ends the pattern at the space", "/a\\\\ @alice\n", "a\\", true},
		{"tab between pattern and owner", "/docs/\t@alice\n", "docs/a.md", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			co, ok := ReadCodeowners([]byte(tt.rules))
			if !ok {
				t.Fatal("ReadCodeowners refused a small file")
			}
			if got := co.Owned(tt.path); got != tt.want {
				t.Errorf("Owned(%q) with %q = %v, want %v", tt.path, tt.rules, got, tt.want)
			}
		})
	}
}

// TestCodeownersTooLarge: a file over GitHub's size limit is not read, so
// that ownership is Unknown rather than false or true.
func TestCodeownersTooLarge(t *testing.T) {
	t.Parallel()
	data := []byte(strings.Repeat("# padding line\n", MaxCodeownersBytes/15+1))
	if co, ok := ReadCodeowners(data); ok || co != nil {
		t.Errorf("ReadCodeowners accepted %d bytes", len(data))
	}
}

// TestCodeownersWorkLimit: a file whose patterns together exceed
// MaxCodeownersSegments is refused, so ownership is Unknown and the matching
// cost per path stays bounded.
func TestCodeownersWorkLimit(t *testing.T) {
	t.Parallel()
	line := "/" + strings.Repeat("a/", 63) + "b @alice\n" // 64 segments
	atLimit := strings.Repeat(line, MaxCodeownersSegments/64)
	if co, ok := ReadCodeowners([]byte(atLimit)); !ok || co == nil {
		t.Fatal("ReadCodeowners refused a file at the limit")
	}
	if co, ok := ReadCodeowners([]byte(atLimit + "/c @alice\n")); ok || co != nil {
		t.Error("ReadCodeowners accepted a file over the segment limit")
	}
}

// BenchmarkCodeownersOwnedAtLimit measures one Owned call against a file at
// the segment limit whose rules never match, the worst case per path.
func BenchmarkCodeownersOwnedAtLimit(b *testing.B) {
	line := "/a/**/" + strings.Repeat("x/**/", 30) + "z @alice\n"
	co, ok := ReadCodeowners([]byte(strings.Repeat(line, MaxCodeownersSegments/64)))
	if !ok {
		b.Fatal("refused")
	}
	p := strings.Repeat("a/", 15) + "settings.json"
	b.ResetTimer()
	for range b.N {
		if co.Owned(p) {
			b.Fatal("owned")
		}
	}
}

// FuzzCodeowners: any input is either refused with no rules (so ownership
// stays Unknown) or parsed, and Owned never panics.
func FuzzCodeowners(f *testing.F) {
	f.Add([]byte("* @acme/devs\n/docs/\n/a/**/**/**/z @alice\n"), "a/b/c/z")
	f.Add([]byte("\\#x @a\n!neg @a\n[x] @a\n"), "#x")
	f.Fuzz(func(t *testing.T, data []byte, p string) {
		co, ok := ReadCodeowners(data)
		if !ok {
			if co != nil {
				t.Fatal("refused input returned rules")
			}
			return
		}
		_ = co.Owned(p)
	})
}
