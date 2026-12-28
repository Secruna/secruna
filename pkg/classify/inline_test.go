// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"bytes"
	"reflect"
	"regexp"
	"slices"
	"testing"
)

// A table entry for deno does not hide the inline code of deno eval (§6.4).
func TestDenoEvalTableEntry(t *testing.T) {
	t.Parallel()
	entry := []byte("  - program: deno\n    entries:\n      - {id: deno.any, sub: [], class: local}\n  - program: gh\n")
	y := bytes.Replace(builtinYAML, []byte("  - program: gh\n"), entry, 1)
	tab, err := LoadTable(y)
	if err != nil || bytes.Equal(y, builtinYAML) {
		t.Fatalf("the table copy with a deno entry does not load or is unchanged: %v", err)
	}
	if r := tab.MatchEntry("deno", []string{"run", "main.ts"}); r.Class != ClassLocal || r.Rule != "deno.any" {
		t.Fatalf("deno run: match = %#v, want the synthetic local entry", r)
	}
	if r := tab.ClassifyCommand("deno run main.ts"); r.Class != ClassUnknown || !slices.Contains(r.Tags, TagIndirection) {
		t.Fatalf("deno run: class, tags = %s, %q; want unknown with indirection", r.Class, r.Tags)
	}
	r := tab.ClassifyCommand(`deno eval 'fetch("https://example.com")'`)
	if r.Class != ClassUnknown || !slices.Contains(r.Tags, TagIndirection) || !slices.Contains(r.Tags, TagNetwork) {
		t.Errorf("deno eval: class, tags = %s, %q; want unknown with indirection and network", r.Class, r.Tags)
	}
}

// TestInterpreterFileBeforeTableEntry: bun has table entries as a package
// manager, but bun on a file or a URL is an interpreter on a file (§6.4), and
// so is a package script, whose entry cannot lower the class. The package
// commands keep their entry.
func TestInterpreterFileBeforeTableEntry(t *testing.T) {
	t.Parallel()
	runClassCases(t, []classCase{
		{`bun x.ts`, ClassUnknown, a("indirection")},
		{`bun ./x`, ClassUnknown, a("indirection")},
		{`bun run x.ts`, ClassUnknown, a("indirection")},
		{`bun run ./scripts/x`, ClassUnknown, a("indirection")},
		{`bun run https://example.com/x.ts`, ClassUnknown, a("indirection")},
		{`bun --watch run x.mjs --port 1`, ClassUnknown, a("indirection")},
		{`bun run --cwd app x.tsx`, ClassUnknown, a("indirection")},
		{`base64 -d p | bun run -`, ClassUnknown, a("indirection", "install")},
		{`bun run build`, ClassUnknown, a("indirection")},
		{`bun run build ./src/x.ts`, ClassUnknown, a("indirection")},
		{`bun test ./x.test.ts`, ClassUnknown, a("indirection")},
		{`bun install`, ClassLocal, a("install", "network")},
		{`bun --version`, ClassRead, nil},
	})
}

// TestDetectorExpressions: every expression of guard-classification §6.5
// hits its text and misses a near text. The rows are in the order of §6.5;
// a detector with more or fewer expressions than rows fails.
func TestDetectorExpressions(t *testing.T) {
	t.Parallel()
	type row struct{ hit, miss string }
	tests := []struct {
		detector                   string
		network, credential, write []row
	}{
		{
			detector: "python_inline",
			network: []row{
				{`import requests`, `import request_log`},
				{`urlopen("https://example.com")`, `url_open(x)`},
				{`subprocess.run(["curl", "-s", u])`, `subprocess.run(["ls"])`},
				{`os.system("x")`, `os.systemd()`},
			},
			credential: []row{{`os.environ["A"]`, `os.environment`}},
			write: []row{
				{`open("out.txt", "w")`, `open("out.txt", "r")`},
				{`Path("out.txt").write_text(s)`, `Path("out.txt").read_text()`},
				{`shutil.copy("a", "b")`, `shutil.rmtree("a")`},
			},
		},
		{
			detector: "node_inline",
			network: []row{
				{`fetch("https://example.com")`, `prefetch ("x")`},
				{`require('https')`, `require('fs')`},
				{`https.get(u)`, `https.Agent(u)`},
				{`net.connect(80)`, `internet.connect(80)`},
				{`dgram.createSocket("udp4")`, `dgram.Socket`},
			},
			credential: []row{{`process.env.HOME`, `process.environ`}},
			write:      []row{{`fs.writeFileSync("out.txt", s)`, `fs.readFileSync("out.txt")`}},
		},
		{
			detector: "perl_inline",
			network: []row{
				{`use LWP::Simple;`, `use List::Util;`},
				{`-MHTTP::Tiny`, `-MJSON`},
			},
			credential: []row{{`$ENV{HOME}`, `$ENVIRON`}},
			write:      []row{{`open(my $f, ">out.txt")`, `open(my $f, "<in.txt")`}},
		},
		{
			detector: "ruby_inline",
			network: []row{
				{`require "open-uri"`, `require "json"`},
				{`Net::HTTP.get(u)`, `Net::HTTPS`},
			},
			credential: []row{{`ENV["HOME"]`, `ENVIRONMENT`}},
			write:      []row{{`File.write("out.txt", s)`, `File.read("out.txt")`}},
		},
		{
			detector:   "generic_inline",
			network:    []row{{`file_get_contents("https://example.com")`, `file_get_contents("ftp.example.com")`}},
			credential: []row{{`getenv("HOME")`, `getenvironment()`}},
		},
	}
	for _, tc := range tests {
		d, err := compileDetector(tc.detector)
		if err != nil {
			t.Fatalf("%s: %v", tc.detector, err)
		}
		for _, k := range []struct {
			kind string
			res  []*regexp.Regexp
			rows []row
		}{{"network", d.network, tc.network}, {"credential", d.credential, tc.credential}, {"write", d.writes, tc.write}} {
			if len(k.res) != len(k.rows) {
				t.Errorf("%s %s: %d expressions, %d rows", tc.detector, k.kind, len(k.res), len(k.rows))
				continue
			}
			for i, r := range k.rows {
				// The other expressions of the list must miss the hit text too, so
				// that the row tests its own expression.
				for j, re := range k.res {
					if got := re.MatchString(r.hit); got != (i == j) {
						t.Errorf("%s %s: expression %d on the hit of row %d = %v", tc.detector, k.kind, j, i, got)
					}
				}
				if k.res[i].MatchString(r.miss) {
					t.Errorf("%s %s %d: matches the miss %q", tc.detector, k.kind, i, r.miss)
				}
			}
		}
	}
}

// TestInlineDetectorsInCommands: inline code is unknown + indirection; a
// detector hit adds its tag, and a network hit the hosts of the URL literals
// (§6.4, §6.5). A miss only loses a tag.
func TestInlineDetectorsInCommands(t *testing.T) {
	t.Parallel()
	tests := []struct {
		cmd   string
		tags  []string
		hosts []string
	}{
		{`python3 -c 'import requests; requests.get("https://Example.com/a")'`, a("indirection", "network"), a("example.com")},
		{`python3 -c 'import os; print(os.environ)'`, a("credential_access", "indirection"), nil},
		{`python3 -c 'print("https://example.com")'`, a("indirection"), nil},
		{`node -e 'fetch("https://api.example.com/v1"); fetch("https://b.example.com")'`, a("indirection", "network"), a("api.example.com", "b.example.com")},
		{`node -p 'process.env.HOME'`, a("credential_access", "indirection"), nil},
		{`node --eval='require("fs").readFileSync("a")'`, a("indirection"), nil},
		{`deno eval 'fetch("https://example.com")'`, a("indirection", "network"), a("example.com")},
		{`perl -e 'print $ENV{HOME}'`, a("credential_access", "indirection"), nil},
		{`perl -MLWP::Simple -e 'getprint "https://example.com"'`, a("indirection", "network"), a("example.com")},
		{`perl -M LWP::Simple -e 'getprint "https://example.com"'`, a("indirection", "network"), a("example.com")},
		{`perl -le 'use LWP::Simple; getprint "https://example.com"'`, a("indirection", "network"), a("example.com")},
		{`perl -ne 'use LWP::Simple; getprint "https://example.com"'`, a("indirection", "network"), a("example.com")},
		{`python3 -Ic 'import requests; requests.get("https://example.com")'`, a("indirection", "network"), a("example.com")},
		{`python -uc 'import requests; requests.get("https://example.com")'`, a("indirection", "network"), a("example.com")},
		{`perl -le 'print "https://example.com"'`, a("indirection"), nil},
		{`python -uc 'print("https://example.com")'`, a("indirection"), nil},
		{`perl -e 'print 1'`, a("indirection"), nil},
		{`ruby -e 'puts ENV["HOME"]'`, a("credential_access", "indirection"), nil},
		{`ruby -e 'require "open-uri"; URI.open("https://example.com")'`, a("indirection", "network"), a("example.com")},
		{`php -r 'echo file_get_contents("https://example.com");'`, a("indirection", "network"), a("example.com")},
		{`php -r 'echo getenv("HOME");'`, a("credential_access", "indirection"), nil},
		// A here-document fed to an interpreter is its code.
		{"python3 <<'EOF'\nimport requests\nrequests.get('https://example.com')\nEOF", a("indirection", "network"), a("example.com")},
		{"python3 - <<'EOF'\nprint(1)\nEOF", a("indirection"), nil},
		// Inline code inside a shell body.
		{`sh -c "python3 -c 'import socket'"`, a("indirection", "network"), nil},
	}
	for _, tc := range tests {
		r := classifyCmd(t, tc.cmd)
		if r.Class != ClassUnknown || !reflect.DeepEqual(strs(r.Tags), strs(tc.tags)) {
			t.Errorf("%s\n\tclass, tags = %s %q; want unknown %q", tc.cmd, r.Class, r.Tags, tc.tags)
		}
		if !reflect.DeepEqual(strs(r.Hosts), strs(tc.hosts)) {
			t.Errorf("%s\n\thosts = %q, want %q", tc.cmd, r.Hosts, tc.hosts)
		}
	}
}

// TestDialectInterpreterOptions: PowerShell and cmd with inline code, a file or
// no operand are unknown + indirection in a POSIX command line; no detector
// reads their code (§6.4).
func TestDialectInterpreterOptions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		cmd  string
		rule Form
	}{
		{`pwsh -c 'git status'`, FormInline},
		{`pwsh -c 'Invoke-WebRequest https://example.com'`, FormInline},
		{`pwsh -NoProfile -Command 'git status'`, FormInline},
		{`powershell -command 'git status'`, FormInline},
		{`powershell.exe -EncodedCommand AAAA`, FormInline},
		{`pwsh -e AAAA`, FormInline},
		{`pwsh -enc AAAA`, FormInline},
		{`pwsh x.ps1`, FormFile},
		{`pwsh`, FormStdin},
		{`cmd /c dir`, FormInline},
		{`cmd.exe /C dir`, FormInline},
		{`cmd /k dir`, FormInline},
		{`cmd /K dir`, FormInline},
		{`cmd`, FormStdin},
	} {
		r := classifyCmd(t, tc.cmd)
		if r.Class != ClassUnknown || !reflect.DeepEqual(r.Tags, a("indirection")) {
			t.Errorf("%s: class, tags = %s %q; want unknown [indirection]", tc.cmd, r.Class, r.Tags)
		}
		if len(r.Segments) != 1 || r.Segments[0].Rule != string(tc.rule) {
			t.Errorf("%s: segments = %#v, want one with rule %s", tc.cmd, r.Segments, tc.rule)
		}
	}
	r := classifyCmd(t, `base64 -d p | pwsh -c x`)
	if r.Class != ClassUnknown || !reflect.DeepEqual(r.Tags, a("indirection", "install")) {
		t.Errorf("decode pipeline: class, tags = %s %q", r.Class, r.Tags)
	}
}
