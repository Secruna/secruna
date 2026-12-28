// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpid

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// entryOf writes the canonical object of a launch back as an entry: the launcher's own command
// words, its options, the package, the bin and the server arguments.
func entryOf(tb testing.TB, canonical []byte) Entry {
	tb.Helper()
	var o struct {
		stdioObject
		URL        string   `json:"url"`
		HeaderKeys []string `json:"header_keys"`
	}
	if err := json.Unmarshal(canonical, &o); err != nil {
		tb.Fatalf("decode canonical bytes: %v", err)
	}
	if o.T != "stdio" {
		return Entry{Transport: o.T, URL: o.URL, HeaderKeys: o.HeaderKeys}
	}
	e := Entry{Transport: o.T, EnvKeys: o.EnvKeys, Cwd: o.Cwd}
	if o.Pkg == "" {
		e.Command, e.Args = o.Cmd, o.Args
		if o.CmdDir != "" {
			e.Command = strings.TrimSuffix(o.CmdDir, "/") + "/" + o.Cmd
		}
		return e
	}
	words := map[string][]string{
		"npx": {"npx"}, "bunx": {"bunx"}, "uvx": {"uvx"}, "dnx": {"dnx"},
		"pipx-run": {"pipx", "run"}, "docker-run": {"docker", "run"},
	}[o.Cmd]
	if words == nil {
		tb.Fatalf("no command words for launcher %q", o.Cmd)
	}
	_, spec, _ := strings.Cut(o.Pkg, ":")
	pkg := []string{spec}
	if o.Bin != "" {
		flag := map[string]string{"uvx": "--from", "pipx-run": "--spec"}[o.Cmd]
		if flag == "" {
			flag = "--package"
		}
		pkg = []string{flag, spec, o.Bin}
	}
	e.Command, e.Args = words[0], slices.Concat(words[1:], o.LauncherArgs, pkg, o.Args)
	return e
}

// idempotenceMismatch returns "" when the normalised form of e, given to id as an entry, has
// the identity and the canonical bytes of e.
func idempotenceMismatch(tb testing.TB, id launchFunc, e Entry, c Context) string {
	tb.Helper()
	first, err := id(e, c)
	if err != nil {
		return "LaunchID: " + err.Error()
	}
	again, err := id(entryOf(tb, first.Canonical), c)
	if err != nil {
		return "LaunchID of the normalised form: " + err.Error()
	}
	if again.ID != first.ID || string(again.Canonical) != string(first.Canonical) {
		return "normalised form changed\nfirst " + string(first.Canonical) + "\nagain " + string(again.Canonical)
	}
	return ""
}

func pick(rng *permuter, from []string) string { return from[rng.next()%uint64(len(from))] }

// generatedEntry is a random entry of well-formed parts: a direct command, an npx launch or a
// remote URL. Malformed parts are left to the fuzz targets, because sl1 is not idempotent
// there and its values never change: step 8 trims one slash of "//" and decodes "%%341" to "%41".
func generatedEntry(rng *permuter) Entry {
	args := make([]string, 0, 5)
	for range rng.next() % 5 {
		args = append(args, pick(rng, []string{
			"--stdio", "--api-key", "abc", "--token=abc", "DB_PASSWORD=x", "${env:DOCS_URL}", "$HOME/x/../y", `%APPDATA%\y`,
			"~/z", "/home/alice/src/app/./a", "/home/alice/src/app/../b", "../up/./c", `C:\Tools\.\d`, "é", "",
			"postgres://app:pw@db.example.com/x", "DATABASE_URL=postgres://u:pw@h.example.com/db",
		}))
	}
	switch rng.next() % 3 {
	case 0:
		return Entry{Command: pick(rng, []string{
			"server", "/usr/bin/node", "/opt/acme/bin/server", "~/bin/server", "./run.sh", "${workspaceFolder}/bin/server",
			`C:\Tools\Srv.EXE`, "/server",
		}), Args: args, EnvKeys: []string{"B", "A"}, Cwd: pick(rng, []string{"", "${workspaceFolder}", "/srv/./x"})}
	case 1:
		return Entry{Command: "npx", Args: append(pickList(rng, [][]string{
			{"-y", "@acme/docs-mcp@1.4.2"},
			{"Docs-MCP@^1.0.0"},
			{"-p", "@acme/tools@v2.0.0", "acme-mcp"},
			{"--registry", "https://u:pw@npm.example.com", "docs-mcp"},
			{"github:acme/mcp#main"},
		}), args...)}
	}
	return Entry{
		Transport: pick(rng, []string{"http", "sse", "ws"}),
		URL: pick(rng, []string{"https://", "HTTP://", "wss://", "https://user:pw@"}) +
			pick(rng, []string{"MCP.example.com", "bücher.example", "h.example.com.", "[::1]", "${env:MCP_HOST}"}) +
			pick(rng, []string{"", ":443", ":080", ":8443"}) +
			pick(rng, []string{"", "/", "/mcp/", "/a/./b/../c", "/%7ea/%2fb", "/${env:TENANT}/mcp"}) +
			pick(rng, []string{"", "?", "?b=2&a=1&a=0", "?token=x&region=eu", "?q=%7e%2f&flag"}) +
			pick(rng, []string{"", "#frag"}),
		HeaderKeys: []string{"X-Team", "authorization"},
	}
}

func pickList(rng *permuter, from [][]string) []string {
	return slices.Clone(from[rng.next()%uint64(len(from))])
}

// TestPropertyIdempotent: LaunchID over its own normalised output gives the same canonical
// bytes and identity, for every vector and for generated well-formed entries.
func TestPropertyIdempotent(t *testing.T) {
	t.Parallel()
	for _, v := range loadVectors(t).LaunchID {
		e, c := v.entry()
		if msg := idempotenceMismatch(t, LaunchID, e, c); msg != "" {
			t.Errorf("%s: %s", v.ID, msg)
		}
	}
	c := Context{Home: "/home/alice", Workspace: "/home/alice/src/app"}
	rng := newPermuter(20, 2026)
	for range 5000 {
		e := generatedEntry(rng)
		if msg := idempotenceMismatch(t, LaunchID, e, c); msg != "" {
			t.Fatalf("%+v: %s", e, msg)
		}
	}
	// Negative control: the doubled slash that generatedEntry leaves out is reported.
	if idempotenceMismatch(t, LaunchID, Entry{Transport: "http", URL: "https://mcp.example.com//"}, c) == "" {
		t.Error("an entry whose normalised form changes again was not detected")
	}
}

// nestedEscapeRe matches an escape inside another one, such as "%%36b" or "%6%62": both decode
// to "%6b".
var nestedEscapeRe = regexp.MustCompile(`%[0-9A-Fa-f]?%[0-9A-Fa-f]{2}`)

// urlProblem returns "" when canonical(raw) carries no credential that step 8 removes: no
// fragment and no userinfo in a parsed URL, and no unredacted password or credential query
// value in either form.
func urlProblem(canonical func(string) (string, bool), raw string) string {
	u, parsed := canonical(raw)
	// In a parsed URL the authority is checked below; userinfoRe also matches an "@" in the query.
	if m := userinfoRe.FindStringSubmatch(u); !parsed && m != nil && m[2] != redacted && !refFullRe.MatchString(m[2]) {
		return "userinfo password kept"
	}
	// Step 8 decodes once. Decoding its result again catches an escape that it left, except where
	// the first decoding built a new escape.
	decode := pctNormalise
	if parsed && nestedEscapeRe.MatchString(raw) {
		decode = func(s string) string { return s }
	}
	head, query, _ := strings.Cut(u, "?")
	if parsed {
		_, authority, _ := strings.Cut(head, "://")
		authority, _, _ = strings.Cut(authority, "/")
		if strings.Contains(authority, "@") || strings.Contains(u, "#") {
			return "userinfo or fragment kept in a parsed URL"
		}
	} else {
		query, _, _ = strings.Cut(query, "#")
	}
	for _, p := range strings.Split(query, "&") {
		k, v, _ := strings.Cut(p, "=")
		if v == "" || !queryPairIsCredential(decode(k), decode(v)) {
			continue
		}
		if parsed || (v != redacted && !refFullRe.MatchString(v)) {
			return "credential query value kept"
		}
	}
	return ""
}

// uncredentialedURLs returns URLs that seem to carry a credential and carry none: an "@" in the query is not
// userinfo, and "to%%36ben" decodes once, to "to%6ben", which is not "token".
func uncredentialedURLs() []string {
	return []string{
		"A://?:0@",
		"http://[::1]:80/?@",
		"https://mcp.example.com:8443?a@b",
		"https://mcp.example.com/mcp?to%%36ben=x",
		"https://mcp.example.com/mcp?to%6%62en=x",
	}
}

// TestURLProblem: the check of the fuzz target passes the real canonicalisation and catches
// one that keeps the URL as written.
func TestURLProblem(t *testing.T) {
	t.Parallel()
	asWritten := func(parsed bool) func(string) (string, bool) {
		return func(raw string) (string, bool) { return raw, parsed }
	}
	for _, raw := range []string{
		"https://user:pw@mcp.example.com/mcp",
		"https://mcp.example.com/mcp?token=x",
		"https://mcp.example.com/mcp?%74oken=x&a=1",
	} {
		if msg := urlProblem(canonicalURL, raw); msg != "" {
			t.Errorf("%s: %s", raw, msg)
		}
		for _, parsed := range []bool{true, false} {
			if urlProblem(asWritten(parsed), raw) == "" {
				t.Errorf("%s: a kept credential was not detected (parsed %t)", raw, parsed)
			}
		}
	}
	if urlProblem(asWritten(true), "https://mcp.example.com/mcp#frag") == "" {
		t.Error("a kept fragment was not detected")
	}
	for _, raw := range uncredentialedURLs() {
		if msg := urlProblem(canonicalURL, raw); msg != "" {
			t.Errorf("%s: %s", raw, msg)
		}
	}
	// The relaxed cases still report userinfo in the authority and a credential decoded once.
	for _, u := range []string{"https://user:pw@mcp.example.com/mcp?a@b", "https://mcp.example.com/mcp?token=x&a=%%36b"} {
		if urlProblem(asWritten(true), u) == "" {
			t.Errorf("%s: a kept credential was not detected", u)
		}
	}
}
