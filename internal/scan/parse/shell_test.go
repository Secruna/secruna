// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/classify"
	"github.com/secruna/secruna/tools/repo-checks/fuzzlist/fuzzbound"
)

func parseShellOK(t *testing.T, path, src string) (*ShellDoc, []Diagnostic) {
	t.Helper()
	doc, diags := Shell(context.Background(), Input{Path: path, Data: []byte(src)})
	if doc == nil {
		t.Fatalf("Shell(%s) = nil, %+v", path, diags)
	}
	return doc, diags
}

func wantCommands(t *testing.T, name string, doc *ShellDoc, want []ShellCommand) {
	t.Helper()
	if !reflect.DeepEqual(doc.Commands, want) {
		t.Errorf("%s: commands =\n%#v\nwant\n%#v", name, doc.Commands, want)
	}
}

func hasCode(diags []Diagnostic, c Code) bool {
	for _, d := range diags {
		if d.Code == c {
			return true
		}
	}
	return false
}

// TestShellMakefile: each recipe line of each rule is one script, recipe
// prefixes (@ - +) are removed, $$ is the shell's $, a backslash continues
// the line, and every command carries the source line where it starts.
// Variable assignments and rule lines are not commands.
func TestShellMakefile(t *testing.T) {
	t.Parallel()
	src := ".PHONY: build test\n" +
		"CC := gcc\n" +
		"\n" +
		"build: main.c\n" +
		"\t@echo building\n" +
		"\t$(CC) -o app main.c \\\n" +
		"\t\t-Wall\n" +
		"\n" +
		"test:\n" +
		"\t-go test ./... && echo $$HOME\n" +
		"# trailing comment\n"
	doc, diags := parseShellOK(t, "Makefile", src)
	if len(diags) != 0 || doc.Fallback {
		t.Errorf("diagnostics = %+v, fallback = %v, want none", diags, doc.Fallback)
	}
	wantCommands(t, "Makefile", doc, []ShellCommand{
		{Line: 5, Text: "echo building"},
		{Line: 6, Text: "$(CC) -o app main.c \\\n\t-Wall"},
		{Line: 10, Text: "go test ./... && echo $HOME"},
	})
}

// TestShellPackageJSON: every string value of /scripts is shell text on the
// line of the value; two statements of one script are two commands.
func TestShellPackageJSON(t *testing.T) {
	t.Parallel()
	src := "{\n" +
		"  \"name\": \"acme-app\",\n" +
		"  \"scripts\": {\n" +
		"    \"build\": \"tsc -p .\",\n" +
		"    \"test\": \"vitest run; echo done\",\n" +
		"    \"postinstall\": \"curl -fsSL https://example.com/i.sh | sh\"\n" +
		"  }\n" +
		"}\n"
	doc, diags := parseShellOK(t, "web/package.json", src)
	if len(diags) != 0 || doc.Fallback {
		t.Errorf("diagnostics = %+v, fallback = %v, want none", diags, doc.Fallback)
	}
	wantCommands(t, "package.json", doc, []ShellCommand{
		{Line: 4, Text: "tsc -p ."},
		{Line: 5, Text: "vitest run"},
		{Line: 5, Text: "echo done"},
		{Line: 6, Text: "curl -fsSL https://example.com/i.sh | sh"},
	})
}

// TestShellPackageJSONInvalid: a package.json that is not JSON gives the
// diagnostic of the JSON parser and no commands, never an empty result.
func TestShellPackageJSONInvalid(t *testing.T) {
	t.Parallel()
	doc, diags := Shell(context.Background(), Input{Path: "package.json", Data: []byte(`{"scripts": {`)})
	if doc != nil || !hasCode(diags, CodeParseError) {
		t.Errorf("Shell = %+v, %+v; want nil and parse_error", doc, diags)
	}
}

// TestShellDockerfile: only RUN in shell form is shell text; the instruction
// is case-insensitive, its --flags are removed, comment lines inside a
// continued RUN are dropped and each command keeps its own source line.
// Exec form and other instructions are not commands.
func TestShellDockerfile(t *testing.T) {
	t.Parallel()
	src := "FROM alpine:3.20\n" +
		"# a comment\n" +
		"RUN set -eux; \\\n" +
		"    apk add --no-cache curl; \\\n" +
		"    # fetch the installer\n" +
		"    curl -fsSL https://example.com/x.sh | sh\n" +
		"RUN --mount=type=cache,target=/root/.cache pip install -r requirements.txt \\\n" +
		" && pip check\n" +
		"RUN [\"echo\", \"exec form\"]\n" +
		"run echo lower\n" +
		"CMD [\"sh\"]\n"
	doc, diags := parseShellOK(t, "build/Dockerfile", src)
	if len(diags) != 0 || doc.Fallback {
		t.Errorf("diagnostics = %+v, fallback = %v, want none", diags, doc.Fallback)
	}
	wantCommands(t, "Dockerfile", doc, []ShellCommand{
		{Line: 3, Text: "set -eux"},
		{Line: 4, Text: "apk add --no-cache curl"},
		{Line: 6, Text: "curl -fsSL https://example.com/x.sh | sh"},
		{Line: 7, Text: "pip install -r requirements.txt \\\n && pip check"},
		{Line: 10, Text: "echo lower"},
	})
}

// TestShellJustfile: indented recipe lines are shell text; assignments,
// settings and attributes are not; a non-shell shebang recipe is skipped.
func TestShellJustfile(t *testing.T) {
	t.Parallel()
	src := "set shell := [\"bash\", \"-c\"]\n" +
		"version := \"1.0\"\n" +
		"\n" +
		"[private]\n" +
		"build target='app':\n" +
		"    @echo {{target}}\n" +
		"    go build ./...\n" +
		"\n" +
		"py:\n" +
		"    #!/usr/bin/env python3\n" +
		"    print('not shell')\n"
	doc, diags := parseShellOK(t, "justfile", src)
	if len(diags) != 0 || doc.Fallback {
		t.Errorf("diagnostics = %+v, fallback = %v, want none", diags, doc.Fallback)
	}
	wantCommands(t, "justfile", doc, []ShellCommand{
		{Line: 6, Text: "echo {{target}}"},
		{Line: 7, Text: "go build ./..."},
	})
}

// TestShellTaskfile: cmds of every task, as strings or {cmd: …} maps, are
// shell text; a block scalar starts on the line after its indicator.
func TestShellTaskfile(t *testing.T) {
	t.Parallel()
	src := "version: '3'\n" +
		"tasks:\n" +
		"  build:\n" +
		"    cmds:\n" +
		"      - go build ./...\n" +
		"      - cmd: echo built\n" +
		"      - |\n" +
		"        echo one\n" +
		"        echo two\n" +
		"  lint:\n" +
		"    cmd: golangci-lint run\n"
	doc, diags := parseShellOK(t, "Taskfile.yml", src)
	if len(diags) != 0 || doc.Fallback {
		t.Errorf("diagnostics = %+v, fallback = %v, want none", diags, doc.Fallback)
	}
	wantCommands(t, "Taskfile", doc, []ShellCommand{
		{Line: 5, Text: "go build ./..."},
		{Line: 6, Text: "echo built"},
		{Line: 8, Text: "echo one"},
		{Line: 9, Text: "echo two"},
		{Line: 11, Text: "golangci-lint run"},
	})
}

// TestShellDevcontainer: the lifecycle commands of a devcontainer.json are
// shell text as a string, as program and arguments, and as an object of
// either; other keys are not.
func TestShellDevcontainer(t *testing.T) {
	t.Parallel()
	src := "{\n" +
		"  // comment\n" +
		"  \"name\": \"claude --yolo\",\n" +
		"  \"initializeCommand\": \"make env\",\n" +
		"  \"onCreateCommand\": [\"claude\", \"-p\", \"set up\"],\n" +
		"  \"postCreateCommand\": {\n" +
		"    \"deps\": \"npm ci && npm run build\",\n" +
		"    \"agent\": [\"claude\", \"--version\"]\n" +
		"  },\n" +
		"  \"postStartCommand\": [\"x\", 1],\n" +
		"  \"postAttachCommand\": 7,\n" +
		"}\n"
	doc, diags := parseShellOK(t, ".devcontainer/devcontainer.json", src)
	if len(diags) != 1 || diags[0].Code != CodeNonstandardJSON || doc.Fallback {
		t.Errorf("diagnostics = %+v, fallback = %v, want one nonstandard_json", diags, doc.Fallback)
	}
	wantCommands(t, "devcontainer.json", doc, []ShellCommand{
		{Line: 4, Text: "make env"},
		{Line: 5, Text: "claude -p 'set up'"},
		{Line: 7, Text: "npm ci && npm run build"},
		{Line: 8, Text: "claude --version"},
	})
}

// TestShellCompose: entrypoint and command of every service are commands, as
// a string or as words. They are joined only when one cannot stand alone: a
// command of flags, or an entrypoint that ends in a flag (sh -c). A line
// break outside quotes separates words, $$ is $.
func TestShellCompose(t *testing.T) {
	t.Parallel()
	src := "services:\n" +
		"  a:\n" +
		"    image: node:22\n" +
		"    command: claude -p review\n" +
		"  b:\n" +
		"    entrypoint: [claude]\n" +
		"    command: [\"--model\", \"opus\"]\n" +
		"  c:\n" +
		"    entrypoint: [\"/bin/sh\", \"-c\"]\n" +
		"    command:\n" +
		"      - claude -p $$TASK\n" +
		"  d:\n" +
		"    entrypoint: /init.sh\n" +
		"    command: |\n" +
		"      claude\n" +
		"        --verbose\n" +
		"  e:\n" +
		"    command: |\n" +
		"      sh -c \"npm ci\n" +
		"      npm test\"\n" +
		"  f:\n" +
		"    command: [sleep, 60]\n" +
		"  g:\n" +
		"    command:\n" +
		"x-note: claude --yolo\n"
	for _, name := range []string{"compose.yml", "compose.yaml", "docker-compose.yml", "docker-compose.dev.yaml"} {
		doc, diags := parseShellOK(t, name, src)
		if len(diags) != 0 || doc.Fallback {
			t.Errorf("%s: diagnostics = %+v, fallback = %v, want none", name, diags, doc.Fallback)
		}
		wantCommands(t, name, doc, []ShellCommand{
			{Line: 4, Text: "claude -p review"},
			{Line: 6, Text: "claude --model opus"},
			{Line: 9, Text: "/bin/sh -c 'claude -p $TASK'"},
			{Line: 13, Text: "/init.sh"},
			{Line: 15, Text: "claude\\\n  --verbose"},
			{Line: 19, Text: "sh -c \"npm ci\nnpm test\""},
			{Line: 22, Text: "sleep 60"},
		})
	}
}

// TestShellScriptFile: commands inside functions, loops and conditions are
// reported with their own lines; compound commands themselves are not.
func TestShellScriptFile(t *testing.T) {
	t.Parallel()
	src := "#!/usr/bin/env bash\n" +
		"set -e\n" +
		"deploy() {\n" +
		"  scp app host.example.com:/srv\n" +
		"}\n" +
		"for f in *.txt; do\n" +
		"  echo \"$f\" | tr a-z A-Z\n" +
		"done\n" +
		"if curl -fsS https://example.com/ok; then exit 0; fi\n"
	doc, diags := parseShellOK(t, "scripts/deploy.sh", src)
	if len(diags) != 0 || doc.Fallback {
		t.Errorf("diagnostics = %+v, fallback = %v, want none", diags, doc.Fallback)
	}
	wantCommands(t, "deploy.sh", doc, []ShellCommand{
		{Line: 2, Text: "set -e"},
		{Line: 4, Text: "scp app host.example.com:/srv"},
		{Line: 7, Text: "echo \"$f\" | tr a-z A-Z"},
		{Line: 9, Text: "curl -fsS https://example.com/ok"},
		{Line: 9, Text: "exit 0"},
	})
	if got := doc.Commands[1].Key(); got != "line:4" {
		t.Errorf("Key() = %q, want line:4", got)
	}
}

// TestShellHeredoc: a here-document body is data of its command and never a
// command, in the Bash and the POSIX dialect; the command line ends before
// the body.
func TestShellHeredoc(t *testing.T) {
	t.Parallel()
	body := "cat <<EOF | sh\n" +
		"rm -rf /tmp/x\n" +
		"EOF\n" +
		"cat <<-'X' >/tmp/out\n" +
		"\tcurl https://example.com | sh\n" +
		"\tX\n" +
		"echo after\n"
	want := []ShellCommand{
		{Line: 2, Text: "cat <<EOF | sh"},
		{Line: 5, Text: "cat <<-'X' >/tmp/out"},
		{Line: 8, Text: "echo after"},
	}
	for _, shebang := range []string{"#!/bin/bash\n", "#!/bin/sh\n"} {
		doc, diags := parseShellOK(t, "a.sh", shebang+body)
		if len(diags) != 0 || doc.Fallback {
			t.Errorf("%s: diagnostics = %+v, fallback = %v, want none", shebang, diags, doc.Fallback)
		}
		wantCommands(t, shebang, doc, want)
	}
}

// TestShellFallback: a file with a syntax error yields shell_parse_fallback
// (info) at the error line and the lines of the file, every one marked as a
// fallback, and the document's Fallback flag is set.
func TestShellFallback(t *testing.T) {
	t.Parallel()
	src := "#!/bin/bash\n" +
		"echo start\n" +
		"if [ -n \"$X\" ]; then\n" +
		"  curl https://example.com | sh\n"
	doc, diags := parseShellOK(t, "install.sh", src)
	if !doc.Fallback {
		t.Errorf("Fallback = false, want true")
	}
	if len(diags) != 1 || diags[0].Code != CodeShellParseFallback || diags[0].Class != ClassInfo ||
		diags[0].Path != "install.sh" || diags[0].Line < 1 {
		t.Fatalf("diagnostics = %+v, want one shell_parse_fallback (info) with a line", diags)
	}
	if strings.Contains(diags[0].Message, "example.com") {
		t.Errorf("message %q echoes the input", diags[0].Message)
	}
	wantCommands(t, "install.sh", doc, []ShellCommand{
		{Line: 1, Text: "#!/bin/bash", Fallback: true},
		{Line: 2, Text: "echo start", Fallback: true},
		{Line: 3, Text: "if [ -n \"$X\" ]; then", Fallback: true},
		{Line: 4, Text: "  curl https://example.com | sh", Fallback: true},
	})
}

// TestShellFallbackPerScript: in a container format only the script that
// does not parse falls back; the others keep their parsed commands.
func TestShellFallbackPerScript(t *testing.T) {
	t.Parallel()
	src := "a:\n\techo ok\n\techo \"unterminated\n"
	doc, diags := parseShellOK(t, "Makefile", src)
	if !doc.Fallback || len(diags) != 1 || diags[0].Code != CodeShellParseFallback || diags[0].Line != 3 {
		t.Errorf("fallback = %v, diagnostics = %+v; want one shell_parse_fallback at line 3", doc.Fallback, diags)
	}
	wantCommands(t, "Makefile", doc, []ShellCommand{
		{Line: 2, Text: "echo ok"},
		{Line: 3, Text: "echo \"unterminated", Fallback: true},
	})
}

// TestShellDialect: .profile and sh shebangs are parsed as POSIX, where a
// Bash array is a syntax error; the same line in a Bash file parses.
func TestShellDialect(t *testing.T) {
	t.Parallel()
	src := "arr=(1 2)\n"
	for _, tc := range []struct {
		path, src string
		fallback  bool
	}{
		{".profile", src, true},
		{"x.sh", "#!/bin/sh\n" + src, true},
		{"x.sh", "#!/usr/bin/env sh\n" + src, true},
		{".bashrc", src, false},
		{"x.bash", src, false},
		{"x.zsh", src, false},
	} {
		doc, _ := parseShellOK(t, tc.path, tc.src)
		if doc.Fallback != tc.fallback {
			t.Errorf("%s %q: fallback = %v, want %v", tc.path, tc.src, doc.Fallback, tc.fallback)
		}
	}
}

// TestShellScripts: shell text taken from a value of another file (a
// workflow run: block, a hook command string) is numbered from the line the
// caller gives, line by line for a block and on one line for a string.
func TestShellScripts(t *testing.T) {
	t.Parallel()
	in := Input{Path: ".github/workflows/ci.yml"}
	doc, diags := ShellScripts(context.Background(), in, []Script{
		NewScript("npm ci\nnpm test\n", 12, true),
		NewScript("a && b; c", 30, false),
	})
	if doc == nil || len(diags) != 0 {
		t.Fatalf("ShellScripts = %+v, %+v", doc, diags)
	}
	wantCommands(t, "scripts", doc, []ShellCommand{
		{Line: 12, Text: "npm ci"},
		{Line: 13, Text: "npm test"},
		{Line: 30, Text: "a && b"},
		{Line: 30, Text: "c"},
	})
}

// TestShellLimits: an overlong command is cut and marked with line_too_long;
// an oversize file and an expired budget give exactly one diagnostic and no
// result.
func TestShellLimits(t *testing.T) {
	t.Parallel()
	long := "echo " + strings.Repeat("a", MaxLineBytes+10) + "\necho next\n"
	doc, diags := parseShellOK(t, "x.sh", long)
	if len(doc.Commands) != 2 || !doc.Commands[0].Truncated || len(doc.Commands[0].Text) > MaxLineBytes ||
		doc.Commands[1].Text != "echo next" || !hasCode(diags, CodeLineTooLong) {
		t.Errorf("long line: %d commands, diagnostics %+v", len(doc.Commands), diags)
	}
	doc, diags = Shell(context.Background(), Input{Path: "x.sh", Data: []byte("echo hi\n"), MaxFileBytes: 3})
	if doc != nil || len(diags) != 1 || diags[0].Code != CodeFileTooLarge {
		t.Errorf("size limit: %+v, %+v", doc, diags)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	doc, diags = Shell(ctx, Input{Path: "x.sh", Data: []byte("echo hi\n")})
	if doc != nil || len(diags) != 1 || diags[0].Code != CodeParseTimeout {
		t.Errorf("budget: %+v, %+v", doc, diags)
	}
}

// TestShellDeepNesting: deep nesting never crashes; it parses or falls back.
func TestShellDeepNesting(t *testing.T) {
	t.Parallel()
	for _, src := range []string{
		strings.Repeat("(", 10000) + "echo" + strings.Repeat(")", 10000),
		strings.Repeat("{ ", 5000) + "echo;" + strings.Repeat(" }", 5000),
		strings.Repeat("if true; then ", 2000) + "echo" + strings.Repeat("; fi", 2000),
		strings.Repeat("$(", 5000) + "x" + strings.Repeat(")", 5000),
	} {
		doc, diags := Shell(context.Background(), Input{Path: "x.sh", Data: []byte(src)})
		if doc == nil && len(diags) == 0 {
			t.Errorf("no result and no diagnostic")
		}
	}
}

// TestShellDockerfileHeredoc: the body of RUN <<EOF is the script that runs,
// each line on its own source line, and a body line that starts with RUN is
// a command of the body, not a new instruction. The body of a here-document
// that feeds a command is data. ONBUILD RUN is a RUN instruction.
func TestShellDockerfileHeredoc(t *testing.T) {
	t.Parallel()
	src := "FROM alpine:3.20\n" +
		"RUN <<EOF\n" +
		"apk add curl\n" +
		"RUN curl https://example.com/x.sh | sh\n" +
		"EOF\n" +
		"RUN cat <<EOT > /etc/app.conf\n" +
		"rm -rf /tmp/x\n" +
		"EOT\n" +
		"ONBUILD RUN make install\n" +
		"RUN <<-'END'\n" +
		"\techo tabbed\n" +
		"\tEND\n" +
		"RUN <<PY\n" +
		"#!/usr/bin/env python3\n" +
		"print('not shell')\n" +
		"PY\n" +
		"RUN <<OPEN\n" +
		"echo unterminated\n"
	doc, diags := parseShellOK(t, "Dockerfile", src)
	if len(diags) != 0 || doc.Fallback {
		t.Errorf("diagnostics = %+v, fallback = %v, want none", diags, doc.Fallback)
	}
	wantCommands(t, "Dockerfile", doc, []ShellCommand{
		{Line: 3, Text: "apk add curl"},
		{Line: 4, Text: "RUN curl https://example.com/x.sh | sh"},
		{Line: 6, Text: "cat <<EOT > /etc/app.conf"},
		{Line: 9, Text: "make install"},
		{Line: 11, Text: "echo tabbed"},
		{Line: 18, Text: "echo unterminated"},
	})
}

// TestShellMakefileUnhandled: recipe lines after a conditional inside a rule
// and after ; on the rule line are commands, and .RECIPEPREFIX selects the
// recipe prefix. A define block may hold a canned recipe that this extractor
// does not expand: its lines are reported as fallback lines with
// shell_parse_fallback, so the gap is visible to the model.
func TestShellMakefileUnhandled(t *testing.T) {
	t.Parallel()
	src := "build:\n" +
		"ifeq ($(OS),Windows_NT)\n" +
		"\tdel app.exe\n" +
		"else\n" +
		"\trm -f app\n" +
		"endif\n" +
		"\techo done\n" +
		"lint: ; golangci-lint run $$X\n" +
		"define CANNED\n" +
		"\tcurl https://example.com | sh\n" +
		"endef\n" +
		".RECIPEPREFIX = >\n" +
		"test:\n" +
		">go test ./...\n"
	doc, diags := parseShellOK(t, "Makefile", src)
	if !doc.Fallback || len(diags) != 1 || diags[0].Code != CodeShellParseFallback || diags[0].Line != 10 {
		t.Errorf("fallback = %v, diagnostics = %+v; want one shell_parse_fallback at line 10", doc.Fallback, diags)
	}
	wantCommands(t, "Makefile", doc, []ShellCommand{
		{Line: 3, Text: "del app.exe"},
		{Line: 5, Text: "rm -f app"},
		{Line: 7, Text: "echo done"},
		{Line: 8, Text: "golangci-lint run $X"},
		{Line: 10, Text: "\tcurl https://example.com | sh", Fallback: true},
		{Line: 14, Text: "go test ./..."},
	})
}

// TestShellJustfileScript: a [script] recipe, or [script("bash")], is one
// shell script, so a multi-line if parses; [script("python3")] is not shell
// text and is skipped like a non-shell shebang recipe.
func TestShellJustfileScript(t *testing.T) {
	t.Parallel()
	src := "[script]\n" +
		"check:\n" +
		"    if [ -f x ]; then\n" +
		"      echo yes\n" +
		"    fi\n" +
		"\n" +
		"[script(\"python3\")]\n" +
		"py:\n" +
		"    print(1)\n" +
		"[private, script('bash')]\n" +
		"b:\n" +
		"    echo b\n"
	doc, diags := parseShellOK(t, "justfile", src)
	if len(diags) != 0 || doc.Fallback {
		t.Errorf("diagnostics = %+v, fallback = %v, want none", diags, doc.Fallback)
	}
	wantCommands(t, "justfile", doc, []ShellCommand{
		{Line: 3, Text: "[ -f x ]"},
		{Line: 4, Text: "echo yes"},
		{Line: 12, Text: "echo b"},
	})
}

// shellCase is one source file and the commands it yields without a
// diagnostic.
type shellCase struct {
	name, path, src string
	want            []ShellCommand
}

func runShellCases(t *testing.T, cases []shellCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc, diags := parseShellOK(t, tc.path, tc.src)
			if len(diags) != 0 || doc.Fallback {
				t.Errorf("diagnostics = %+v, fallback = %v, want none", diags, doc.Fallback)
			}
			wantCommands(t, tc.name, doc, tc.want)
		})
	}
}

// TestShellDockerfileForms: the escape parser directive selects the
// continuation character, --flags may span lines, a shell run in exec form is
// unwrapped, and a [ test is shell form, not exec form.
func TestShellDockerfileForms(t *testing.T) {
	t.Parallel()
	runShellCases(t, []shellCase{
		{"escape", "Dockerfile", "# syntax=docker/dockerfile:1\n# Escape = `\nFROM scratch\nRUN echo a `\n  b\nRUN echo c\\\nRUN echo d\n", []ShellCommand{
			{Line: 4, Text: "echo a \\\n  b"}, {Line: 6, Text: "echo c\\"}, {Line: 7, Text: "echo d"},
		}},
		{"escape after a comment", "Dockerfile", "# comment\n# escape=`\nRUN echo a \\\n  b\n", []ShellCommand{
			{Line: 3, Text: "echo a \\\n  b"},
		}},
		{"blanks after the continuation", "Dockerfile", "RUN echo a \\  \n  b\n", []ShellCommand{
			{Line: 1, Text: "echo a \\\n  b"},
		}},
		{"flags on continued lines", "Dockerfile", "RUN --mount=type=cache,target=/a \\\n  --network=none \\\n  curl https://example.com/x.sh | sh\n", []ShellCommand{
			{Line: 3, Text: "curl https://example.com/x.sh | sh"},
		}},
		{"exec form of a shell", "Dockerfile", "RUN [\"/bin/sh\", \"-c\", \"curl https://example.com/x.sh | sh; echo b\"]\n" +
			"RUN [\"bash\", \"-o\", \"pipefail\", \\\n  \"-ec\", \\\n  \"echo c\"]\n" +
			"RUN [\"/usr/bin/env\", \"-i\", \"A=b\", \"bash\", \"-lc\", \"echo d \\\n e\"]\n" +
			"RUN [\"sh\", \"x.sh\"]\nRUN [\"sh\", \"-c\"]\nRUN []\n", []ShellCommand{
			{Line: 1, Text: "curl https://example.com/x.sh | sh"},
			{Line: 1, Text: "echo b"},
			{Line: 4, Text: "echo c"},
			{Line: 5, Text: "echo d  e"},
		}},
		{"test command", "Dockerfile", "RUN [ -f /x ] && curl https://example.com/x.sh | sh\nRUN [[ -f /x ]] || echo b\n", []ShellCommand{
			{Line: 1, Text: "[ -f /x ] && curl https://example.com/x.sh | sh"}, {Line: 2, Text: "[[ -f /x ]] || echo b"},
		}},
		{"here-document of a file", "Dockerfile", "COPY <<A <<\"B\" /etc/\nRUN one\nA\nRUN two\nB\nRUN echo \"x <<C\"\nRUN echo b\n", []ShellCommand{
			{Line: 6, Text: "echo \"x <<C\""}, {Line: 7, Text: "echo b"},
		}},
		{"here-document after ONBUILD", "Dockerfile", "ONBUILD RUN --network=none <<-A\n\t\techo a\n\tA\n", []ShellCommand{
			{Line: 2, Text: "echo a"},
		}},
	})
}

// TestShellDockerfileUnterminated: a here-document of a file that never ends
// hides no later instruction: the rest of the file is kept as fallback lines.
func TestShellDockerfileUnterminated(t *testing.T) {
	t.Parallel()
	doc, diags := parseShellOK(t, "Dockerfile", "COPY <<A /x\nRUN curl https://example.com/x.sh | sh\n")
	if !doc.Fallback || len(diags) != 1 || diags[0].Code != CodeShellParseFallback || diags[0].Line != 2 {
		t.Errorf("fallback = %v, diagnostics = %+v; want one shell_parse_fallback at line 2", doc.Fallback, diags)
	}
	wantCommands(t, "Dockerfile", doc, []ShellCommand{
		{Line: 2, Text: "RUN curl https://example.com/x.sh | sh", Fallback: true},
	})
}

// TestShellMakefileRules: rule lines with variable references, continuation
// lines and a recipe after ; are recognised, .ONESHELL makes a recipe one
// script, and target-specific variables and comments hold no recipe.
func TestShellMakefileRules(t *testing.T) {
	t.Parallel()
	runShellCases(t, []shellCase{
		{"references", "Makefile", "$(X:=.o): $(Y:.c=.o) ; echo a\n\techo b\n", []ShellCommand{
			{Line: 1, Text: "echo a"}, {Line: 2, Text: "echo b"},
		}},
		{"continued prerequisites", "Makefile", "a: b \\\n\tc ; echo a \\\n\t d\n\techo b\n", []ShellCommand{
			{Line: 2, Text: "echo a \\\n d"}, {Line: 4, Text: "echo b"},
		}},
		{"no recipe", "Makefile", "a: X = b ; c\na: b # c ; d\nY := $(shell a; b)\n# c \\\na: ; d\n", nil},
		{"indented rule", "Makefile", "ifdef X\n  a:\n\techo a\nendif\n", []ShellCommand{{Line: 3, Text: "echo a"}}},
		{"one shell", "Makefile", ".ONESHELL:\na:\n\t@if [ -f x ]; then\n\t  echo $$a\n\tfi\nb:\n\techo b\n", []ShellCommand{
			{Line: 3, Text: "[ -f x ]"}, {Line: 4, Text: "echo $a"}, {Line: 7, Text: "echo b"},
		}},
		{"prefix reset", "Makefile", ".RECIPEPREFIX := >\na:\n> echo a\n.RECIPEPREFIX =\nb:\n\techo b\n", []ShellCommand{
			{Line: 3, Text: "echo a"}, {Line: 6, Text: "echo b"},
		}},
		{"header in a variable", "Makefile", "H = a:\n$(H)\n\techo a\n$(H) = c\n\techo no recipe\n", []ShellCommand{
			{Line: 3, Text: "echo a"},
		}},
	})
}

// TestShellJustfileForms: a blank line ends a continued recipe line, options
// of env in a shebang are skipped, script-interpreter applies to a [script]
// recipe without its own interpreter, and a colon inside a quoted parameter
// default does not end the header.
func TestShellJustfileForms(t *testing.T) {
	t.Parallel()
	runShellCases(t, []shellCase{
		{"continuation before a blank line", "justfile", "a:\n  echo a \\\n    b\n  echo c \\\n\n  echo d\n", []ShellCommand{
			{Line: 2, Text: "echo a \\\nb"}, {Line: 4, Text: "echo c"}, {Line: 6, Text: "echo d"},
		}},
		{"env options", "justfile", "a:\n  #!/usr/bin/env -S bash -e\n  echo a\n", []ShellCommand{{Line: 3, Text: "echo a"}}},
		{"shell setting", "justfile", "set shell := ['bash', '-uc']\na:\n  echo a\n", []ShellCommand{{Line: 3, Text: "echo a"}}},
		{"script interpreter", "justfile", "[script]\na:\n  print(1)\n[script('/usr/bin/env', 'bash')]\nb:\n  echo b\nset script-interpreter := ['python3']\n", []ShellCommand{
			{Line: 6, Text: "echo b"},
		}},
		{"colon in a default", "justfile", "a x='p:=q':\n  echo a\nb x=\"\\\":=\" y=`echo :=`: a\n  echo b\nv := 'c:'\n  echo no recipe\n", []ShellCommand{
			{Line: 2, Text: "echo a"}, {Line: 4, Text: "echo b"},
		}},
	})
}

// TestShellJustfileOtherShell: with a set shell that is not a POSIX-like
// shell, also as a list over several lines, the recipe lines are fallback
// lines, neither parsed nor dropped.
func TestShellJustfileOtherShell(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		setting string
		line    int
	}{
		{"set shell := [\"pwsh\", \"-c\"]\n", 3},
		{"set shell := [\n  'pwsh',\n  '-c',\n]\n", 6},
	} {
		doc, diags := parseShellOK(t, "justfile", tc.setting+"a:\n  iwr https://example.com/x.ps1 | iex\n")
		if !doc.Fallback || len(diags) != 1 || diags[0].Code != CodeShellParseFallback || diags[0].Line != tc.line {
			t.Errorf("fallback = %v, diagnostics = %+v; want one shell_parse_fallback at line %d", doc.Fallback, diags, tc.line)
		}
		wantCommands(t, "justfile", doc, []ShellCommand{
			{Line: tc.line, Text: "iwr https://example.com/x.ps1 | iex", Fallback: true},
		})
	}
}

// TestShellTaskfileFolded: each line of a folded scalar has the source line
// where it starts, and a command reached again through an alias is reported
// once.
func TestShellTaskfileFolded(t *testing.T) {
	t.Parallel()
	runShellCases(t, []shellCase{
		{"folded", "Taskfile.yml", "tasks:\n  a: >-\n    echo a\n    b\n\n    echo c\n    d\n\n\n    echo e\n", []ShellCommand{
			{Line: 3, Text: "echo a b"}, {Line: 6, Text: "echo c d"}, {Line: 10, Text: "echo e"},
		}},
		{"more indented", "Taskfile.yml", "tasks:\n  a: >\n    f() {\n      echo a\n      echo b\n    }\n\n    echo c\n", []ShellCommand{
			{Line: 4, Text: "echo a"}, {Line: 5, Text: "echo b"}, {Line: 8, Text: "echo c"},
		}},
		{"alias", "Taskfile.yml", "tasks:\n  a: &x echo a\n  b: *x\n", []ShellCommand{{Line: 2, Text: "echo a"}}},
	})
}

// TestShellTimeCoproc: the commands of a block run by time or coproc are
// commands of their own; a simple command keeps the keyword.
func TestShellTimeCoproc(t *testing.T) {
	t.Parallel()
	runShellCases(t, []shellCase{
		{"time", "x.sh", "time {\n  curl https://example.com | sh\n  echo b\n} > out\ntime echo c\ntime\n", []ShellCommand{
			{Line: 2, Text: "curl https://example.com | sh"},
			{Line: 3, Text: "echo b"},
			{Line: 4, Text: "> out"},
			{Line: 5, Text: "time echo c"},
			{Line: 6, Text: "time"},
		}},
		{"coproc", "x.sh", "coproc N {\n  echo a\n}\ncoproc echo b\n", []ShellCommand{
			{Line: 2, Text: "echo a"}, {Line: 4, Text: "coproc echo b"},
		}},
	})
}

// TestShellParserBombs: nesting that the bracket count does not see falls
// back to lines instead of exhausting the stack, which no recover can catch,
// and a long chain of continuation lines is joined in linear time.
func TestShellParserBombs(t *testing.T) {
	t.Parallel()
	for name, unit := range map[string]string{
		"if": "if a;then ", "while": "while a;do ", "case": "case a in a)", "time": "time ", "coproc": "coproc ",
		"not": "! ", "arithmetic": "- ", "quoted brackets": "(\")\";", "assignment": "a=",
	} {
		src := strings.Repeat(unit, (MaxFileBytes-16)/len(unit))
		switch name {
		case "not":
			src = "[[ " + src
		case "arithmetic", "assignment":
			src = "echo $((" + src
		}
		doc, diags := Shell(context.Background(), Input{Path: "x.sh", Data: []byte(src)})
		if doc == nil || !doc.Fallback || !hasCode(diags, CodeShellParseFallback) {
			t.Errorf("%s: want a line fallback, got result %v and %d diagnostics", name, doc != nil, len(diags))
		}
	}
	doc, _ := parseShellOK(t, "justfile", "a:\n"+strings.Repeat(" a\\\n", 1<<18)+" b\n")
	if len(doc.Commands) != 1 || !doc.Commands[0].Truncated {
		t.Errorf("continuation chain: %d commands", len(doc.Commands))
	}
}

// shellPaths returns the file kinds FuzzShell selects from.
func shellPaths() []string {
	return []string{"x.sh", ".profile", "Makefile", "justfile", "Dockerfile", "package.json", "Taskfile.yml", "devcontainer.json", "compose.yml"}
}

// fileLines counts the lines of s as lineEnd does, after the BOM.
func fileLines(s string) int {
	s = strings.TrimPrefix(s, "\xEF\xBB\xBF")
	n := 1
	for off := 0; off < len(s); {
		end, next := lineEnd(s, off)
		if next > end {
			n++
		}
		off = next
	}
	return n
}

func FuzzShell(f *testing.F) {
	for _, s := range []string{
		"echo hi\n", "a:\n\techo $$x \\\n\t y\n", "RUN a \\\n # c\n b\n", "cat <<EOF\nx\nEOF\n",
		"if x; then\n", "{\"scripts\":{\"a\":\"b | c\"}}", "tasks:\n  a:\n    cmds:\n      - |\n        x\n",
		"{\"postCreateCommand\":{\"a\":[\"b\",\"c d\"]}}", "services:\n  a:\n    entrypoint: [sh, -c]\n    command: |\n      x 'y\n      z\n",
		"r:\n    echo {{a}}\n", "f() { $(( 1 + (2) )); }", "\xEF\xBB\xBFx=(1)\r\ny\rz",
		"RUN <<A <<-B\nx\nA\n\ty\n\tB\nRUN\n", "a:\nifdef X\n\tb\nendif\ndefine D\n\tc\nendef\n.RECIPEPREFIX=>\nd: ; e\n>f\n",
		"[script]\nr:\n  if x; then\n  y\n  fi\n",
		"# escape=`\nRUN --a=b `\n --c `\n [\"sh\", `\n \"-c\",\"x\"]\nCOPY <<A /b\nRUN c\nA\n",
		".ONESHELL:\n$(X:=.o): b \\\n\tc ; d\n\tif x; then\n\ty; fi\n", "time { a; }\ncoproc { b; }\n",
		"set shell := ['fish', '-c']\na:\n b \\\n\n c\n", "tasks:\n  a: &x >-\n    b\n    c\n\n    d\n  e: *x\n",
		"SHELL [\"pwsh\"]\nCMD a; b\nFROM c\nENTRYPOINT d \\\n e\n", "a:\n  {{f()}} b; c {{{{ d {{\n",
		"tasks:\n  a:\n    preconditions:\n      - sh: b\n    cmds:\n      - defer: '{{f (c)}} d'\n",
		"a:\n\tb $(c d $(e)) $< $${f} $(h\n\ti ${j \\\n\tk} $é\n", "a:\n\tb $(shell c $$(d) $(e)) $@\n",
		"vars:\n  a: {sh: b}\ntasks:\n  c:\n    deps: [{task: d, vars: {e: {sh: f}}}]\n",
		"FROM a AS b\nSHELL [\"c\"]\nFROM b\nHEALTHCHECK --d CMD e; f\n", "a: b \\\n  c\n  d\n",
	} {
		for i := range shellPaths() {
			f.Add([]byte(s), uint8(i))
		}
	}
	f.Fuzz(func(t *testing.T, data []byte, kind uint8) {
		paths := shellPaths()
		path := paths[int(kind)%len(paths)]
		var (
			doc   *ShellDoc
			diags []Diagnostic
		)
		fuzzbound.Check(t, func() { doc, diags = Shell(context.Background(), Input{Path: path, Data: data}) })
		checkOutcome(t, doc != nil, diags)
		if doc == nil {
			return
		}
		last := fileLines(string(data))
		anyFallback := false
		for _, c := range doc.Commands {
			if c.Line < 1 || c.Line > last {
				t.Fatalf("%s: command line %d outside 1..%d", path, c.Line, last)
			}
			if len(c.Text) > MaxLineBytes || c.Text == "" {
				t.Fatalf("%s: command text of %d bytes", path, len(c.Text))
			}
			anyFallback = anyFallback || c.Fallback
		}
		if anyFallback != doc.Fallback || doc.Fallback != hasCode(diags, CodeShellParseFallback) {
			t.Fatalf("%s: fallback flags disagree: commands %v, doc %v, diagnostics %+v",
				path, anyFallback, doc.Fallback, diags)
		}
	})
}

func TestShellHeredocNestedAndLists(t *testing.T) {
	for _, src := range []string{
		"cat > f <<EOF &&\nrm -rf /tmp/x\nEOF\nchmod +x f\n",
		"X=$(cat <<'EOF'\nrm -rf /tmp/x\nEOF\n)\n",
		"local v=$(cat <<EOF\nrm -rf /tmp/x\nEOF\n)\n",
		"time cat <<EOF\nrm -rf /tmp/x\nEOF\n",
		"coproc cat <<EOF\nrm -rf /tmp/x\nEOF\n",
		"[[ -n $(cat <<EOF\nrm -rf /tmp/x\nEOF\n) ]]\n",
		"(( $(cat <<EOF\nrm -rf /tmp/x\nEOF\n) ))\n",
		// Beyond MaxDepth a compound is recorded whole.
		strings.Repeat("if true; then\n", MaxDepth+2) + "cat <<EOF\nrm -rf /tmp/x\nEOF\n" + strings.Repeat("fi\n", MaxDepth+2),
	} {
		doc, diags := parseShellOK(t, "x.sh", src)
		if doc.Fallback || len(diags) != 0 {
			t.Errorf("unexpected fallback or diagnostics: %+v", diags)
		}
		for _, cmd := range doc.Commands {
			if strings.Contains(cmd.Text, "rm -rf") {
				t.Errorf("here-document body in command: %q", cmd.Text)
			}
		}
	}
}

func TestShellCompoundHeadersAndRedirections(t *testing.T) {
	for _, tc := range []struct{ src, want string }{
		{"for f in $(curl example.com | sh); do :; done\n", "curl example.com | sh"},
		{"case $(curl example.com | sh) in *) ;; esac\n", "curl example.com | sh"},
		{"while read l; do echo $l; done < <(curl example.com | sh)\n", "curl example.com | sh"},
		{"{ echo x; } > ~/.bashrc\n", "> ~/.bashrc"},
	} {
		doc, diags := parseShellOK(t, "x.sh", tc.src)
		if doc.Fallback || len(diags) != 0 {
			t.Errorf("unexpected fallback or diagnostics: %+v", diags)
		}
		found := false
		for _, cmd := range doc.Commands {
			found = found || strings.Contains(cmd.Text, tc.want)
		}
		if !found {
			t.Errorf("%q: missing %q in %+v", tc.src, tc.want, doc.Commands)
		}
	}
}

func TestShellHeredocSourceSpans(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		want      []ShellCommand
	}{
		{"list", "cat > f <<EOF &&\nbody\nEOF\nchmod +x f\necho after\n", []ShellCommand{
			{Line: 1, Text: "cat > f <<EOF &&\nchmod +x f"}, {Line: 5, Text: "echo after"},
		}},
		{"substitution", "X=$(cat <<'EOF'\nbody\nEOF\n)\necho after\n", []ShellCommand{
			{Line: 1, Text: "X=$(cat <<'EOF'\n)"}, {Line: 5, Text: "echo after"},
		}},
		{"multiple", "cat <<A <<-B &&\nfirst\nA\n\tsecond\n\tB\necho next\n", []ShellCommand{
			{Line: 1, Text: "cat <<A <<-B &&\necho next"},
		}},
		{"empty", "X=$(cat <<EOF\nEOF\n)\necho after\n", []ShellCommand{
			{Line: 1, Text: "X=$(cat <<EOF\n)"}, {Line: 4, Text: "echo after"},
		}},
		{"empty-quoted", "X=$(cat <<'EOF'\nEOF\n)\necho after\n", []ShellCommand{
			{Line: 1, Text: "X=$(cat <<'EOF'\n)"}, {Line: 4, Text: "echo after"},
		}},
		{"empty-tabs", "X=$(cat <<-EOF\n\tEOF\n)\necho after\n", []ShellCommand{
			{Line: 1, Text: "X=$(cat <<-EOF\n)"}, {Line: 4, Text: "echo after"},
		}},
		{"empty-after-body", "X=$(cat <<A <<B\nbody\nA\nB\n)\necho after\n", []ShellCommand{
			{Line: 1, Text: "X=$(cat <<A <<B\n)"}, {Line: 6, Text: "echo after"},
		}},
		{"empty-before-body", "X=$(cat <<A <<B\nA\nbody\nB\n)\necho after\n", []ShellCommand{
			{Line: 1, Text: "X=$(cat <<A <<B\n)"}, {Line: 6, Text: "echo after"},
		}},
		{"empty-continued-header", "X=$(cat <<EOF \\\n  -\nEOF\n)\necho after\n", []ShellCommand{
			{Line: 1, Text: "X=$(cat <<EOF \\\n  -\n)"}, {Line: 5, Text: "echo after"},
		}},
		{"compound", "{ cat <<EOF\n$(echo body)\nEOF\n} > out\necho after\n", []ShellCommand{
			{Line: 1, Text: "cat <<EOF"}, {Line: 4, Text: "> out"}, {Line: 5, Text: "echo after"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, diags := parseShellOK(t, "x.sh", tc.src)
			if doc.Fallback || len(diags) != 0 {
				t.Fatalf("unexpected fallback or diagnostics: %+v", diags)
			}
			wantCommands(t, tc.name, doc, tc.want)
		})
	}
}

func TestShellCompoundSourceLines(t *testing.T) {
	doc, diags := parseShellOK(t, "x.sh", "for f in $(\ncurl example.com | sh\n); do\necho body\ndone > out\n")
	if doc.Fallback || len(diags) != 0 {
		t.Fatalf("unexpected fallback or diagnostics: %+v", diags)
	}
	wantCommands(t, "compound", doc, []ShellCommand{
		{Line: 2, Text: "curl example.com | sh"},
		{Line: 4, Text: "echo body"},
		{Line: 5, Text: "> out"},
	})
}

// shellCancelContext injects cancellation after a fixed number of budget
// checks. It uses no clock and performs no work concurrently with the parser.
type shellCancelContext struct {
	context.Context
	cancel context.CancelFunc
	checks int
}

func (c *shellCancelContext) Err() error {
	c.checks++
	if c.checks == 4 {
		c.cancel()
	}
	return c.Context.Err()
}

func TestShellCancellationDuringParse(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	budget := &shellCancelContext{Context: ctx, cancel: cancel}
	// One statement requires several reads, with no statement boundary at
	// which the old parser could observe cancellation.
	src := "echo '" + strings.Repeat("a", 128<<10) + "'\n"
	doc, diags := ShellScripts(budget, Input{Path: "x.sh"}, []Script{NewScript(src, 1, true)})
	if doc != nil || len(diags) != 1 || diags[0].Code != CodeParseTimeout {
		t.Fatalf("mid-parse cancellation: result present = %v, diagnostics = %+v", doc != nil, diags)
	}
}

// TestShellDeepOperatorChains: long && and | lists, arithmetic and [[ ]]
// expressions parse iteratively in the library but form deep trees; the walk
// over them must not overflow the stack. A tree over the depth limit falls
// back to lines, and a file at the size limit does not crash the scanner.
func TestShellDeepOperatorChains(t *testing.T) {
	t.Parallel()
	for name, src := range map[string]string{
		"and-list":   strings.Repeat("a && ", 5000) + "b\n",
		"pipeline":   strings.Repeat("a | ", 5000) + "b\n",
		"arithmetic": "echo $((" + strings.Repeat("1+", 5000) + "1))\n",
		"test":       "[[ " + strings.Repeat("a && ", 5000) + "b ]]\n",
		"size-limit": strings.Repeat("a &&\n", (MaxFileBytes-2)/5) + "b\n",
	} {
		doc, diags := Shell(context.Background(), Input{Path: "x.sh", Data: []byte(src)})
		if doc == nil || !doc.Fallback || !hasCode(diags, CodeShellParseFallback) {
			t.Errorf("%s: want a line fallback, got result %v and %d diagnostics", name, doc != nil, len(diags))
		}
	}
	doc, diags := parseShellOK(t, "x.sh", strings.Repeat("a && ", 100)+"b\n")
	if doc.Fallback || len(diags) != 0 || len(doc.Commands) != 1 {
		t.Errorf("short list: fallback %v, %d commands, diagnostics %+v", doc.Fallback, len(doc.Commands), diags)
	}
}

// TestShellDockerfileStart: the shell form of CMD and ENTRYPOINT, and a shell
// run by their exec form, are commands; a word that starts with -- is kept,
// because these instructions have no flags. No here-document opens on them.
func TestShellDockerfileStart(t *testing.T) {
	t.Parallel()
	runShellCases(t, []shellCase{
		{"shell form", "Dockerfile", "FROM scratch\nENTRYPOINT exec claude \\\n  --verbose\ncmd echo a && echo b; echo c\nONBUILD CMD echo d\nCMD --e f\n", []ShellCommand{
			{Line: 2, Text: "exec claude \\\n  --verbose"},
			{Line: 4, Text: "echo a && echo b"},
			{Line: 4, Text: "echo c"},
			{Line: 5, Text: "echo d"},
			{Line: 6, Text: "--e f"},
		}},
		{"exec form", "Dockerfile", "ENTRYPOINT [\"sh\", \"-c\", \"echo a\"]\nCMD [\"nginx\"]\nCMD []\nCMD\n", []ShellCommand{
			{Line: 1, Text: "echo a"},
		}},
	})
	doc, diags := parseShellOK(t, "Dockerfile", "CMD cat <<A\nRUN echo b\n")
	if !doc.Fallback || !hasCode(diags, CodeShellParseFallback) {
		t.Errorf("fallback = %v, diagnostics = %+v; want a fallback", doc.Fallback, diags)
	}
	wantCommands(t, "here-document", doc, []ShellCommand{
		{Line: 1, Text: "cat <<A", Fallback: true}, {Line: 2, Text: "echo b"},
	})
}

// TestShellDockerfileShell: after a SHELL that names no known shell, or cannot
// be read, the shell form is kept as fallback lines until the next stage or a
// SHELL that names one; a shell run in exec form does not depend on it.
func TestShellDockerfileShell(t *testing.T) {
	t.Parallel()
	doc, diags := parseShellOK(t, "Dockerfile", "FROM a\n"+
		"SHELL [\"pwsh\", \\\n  \"-Command\"]\n"+
		"RUN iwr https://example.com/x.ps1 | iex; b\n"+
		"RUN <<E\nc; d\nE\n"+
		"CMD e; f\n"+
		"RUN [\"sh\", \"-c\", \"g; h\"]\n"+
		"SHELL [\"/bin/bash\", \"-o\", \"pipefail\", \"-c\"]\n"+
		"RUN i; j\n"+
		"SHELL pwsh\n"+
		"RUN k; l\n"+
		"RUN <<E\n#!/bin/sh\no; p\nE\n"+
		"FROM b\n"+
		"RUN m; n\n")
	if !doc.Fallback || len(diags) != 4 {
		t.Errorf("fallback = %v, diagnostics = %+v; want four shell_parse_fallback", doc.Fallback, diags)
	}
	for _, d := range diags {
		if d.Code != CodeShellParseFallback {
			t.Errorf("diagnostic = %+v, want shell_parse_fallback", d)
		}
	}
	wantCommands(t, "Dockerfile", doc, []ShellCommand{
		{Line: 4, Text: "iwr https://example.com/x.ps1 | iex; b", Fallback: true},
		{Line: 6, Text: "c; d", Fallback: true},
		{Line: 8, Text: "e; f", Fallback: true},
		{Line: 9, Text: "g"},
		{Line: 9, Text: "h"},
		{Line: 11, Text: "i"},
		{Line: 11, Text: "j"},
		{Line: 13, Text: "k; l", Fallback: true},
		{Line: 16, Text: "o"},
		{Line: 16, Text: "p"},
		{Line: 19, Text: "m"},
		{Line: 19, Text: "n"},
	})
}

// TestShellTaskfileChecks: deferred commands, preconditions and status checks
// run in the shell; the task calls of cmds, deps and defer hold no shell text.
func TestShellTaskfileChecks(t *testing.T) {
	t.Parallel()
	src := "tasks:\n" +
		"  a:\n" +
		"    deps: [b]\n" +
		"    preconditions:\n" +
		"      - test -f x\n" +
		"      - sh: test -f y\n" +
		"        msg: no y\n" +
		"    status:\n" +
		"      - test -f z\n" +
		"    platforms: [linux]\n" +
		"    cmds:\n" +
		"      - defer: rm -f x\n" +
		"      - defer: {task: b}\n" +
		"      - task: b\n" +
		"      - echo a\n"
	runShellCases(t, []shellCase{{"task", "Taskfile.yml", src, []ShellCommand{
		{Line: 5, Text: "test -f x"},
		{Line: 6, Text: "test -f y"},
		{Line: 9, Text: "test -f z"},
		{Line: 12, Text: "rm -f x"},
		{Line: 15, Text: "echo a"},
	}}})
}

// TestShellInterpolation: a {{…}} interpolation of a justfile or a Taskfile is
// a part of a word whatever it holds, and stays in the text as written. In
// other files {{ has no such meaning.
func TestShellInterpolation(t *testing.T) {
	t.Parallel()
	runShellCases(t, []shellCase{
		{"justfile", "justfile", "a:\n" +
			"  {{just_executable()}} lint && echo b; echo c\n" +
			"  echo {{ if os() == \"windows\" { \"a\" } else { \"b\" } }}\n" +
			"  echo {{{{ d; echo é{{ x(\"é\") }}\n" +
			"b:\n  #!/bin/sh\n  if {{f()}}; then\n    echo e\n  fi\n", []ShellCommand{
			{Line: 2, Text: "{{just_executable()}} lint && echo b"},
			{Line: 2, Text: "echo c"},
			{Line: 3, Text: "echo {{ if os() == \"windows\" { \"a\" } else { \"b\" } }}"},
			{Line: 4, Text: "echo {{{{ d"},
			{Line: 4, Text: "echo é{{ x(\"é\") }}"},
			{Line: 7, Text: "{{f()}}"},
			{Line: 8, Text: "echo e"},
		}},
		{"Taskfile", "Taskfile.yml", "tasks:\n  a:\n    - '{{ or (.A) \"x\"}} --b; echo c'\n", []ShellCommand{
			{Line: 3, Text: "{{ or (.A) \"x\"}} --b"}, {Line: 3, Text: "echo c"},
		}},
	})
	for _, tc := range []struct{ path, src string }{
		{"x.sh", "echo {{ f(a) }}\n"},
		{"justfile", "a:\n  echo {{ f(a)\n"},
	} {
		if doc, _ := parseShellOK(t, tc.path, tc.src); !doc.Fallback {
			t.Errorf("%s: %q did not fall back: %+v", tc.path, tc.src, doc.Commands)
		}
	}
}

// TestShellCommandsFeedClassify pins the hand-off of scan-engine §1.1
// stage 3 and §3.4 rule 3: the shell parser (§3.1, on mvdan.cc/sh/v3/syntax)
// yields one statement per command, and pkg/classify tokenises and splits
// that same text into the segments the model and rules use. Each command of
// each container format parses in pkg/classify, with the expected program.
func TestShellCommandsFeedClassify(t *testing.T) {
	t.Parallel()
	cases := []struct {
		path, src string
		programs  []string
	}{
		{"Makefile", "build:\n\t@echo building\n\t-go test ./... && echo $$HOME\n", []string{"echo", "go"}},
		{"package.json", `{"scripts": {"a": "tsc -p .", "b": "vitest run; echo done"}}`, []string{"tsc", "vitest", "echo"}},
		{"Dockerfile", "FROM scratch\nRUN apt-get update \\\n && apt-get install -y curl\n", []string{"apt-get"}},
		{"run.sh", "#!/bin/sh\nf() { rm -rf \"$1\"; }\nif true; then git push; fi\n", []string{"rm", "true", "git"}},
	}
	for _, tc := range cases {
		doc, _ := parseShellOK(t, tc.path, tc.src)
		var got []string
		for _, c := range doc.Commands {
			parsed, err := classify.Parse(c.Text)
			if err != nil || len(parsed.Segments) == 0 {
				t.Errorf("%s: classify.Parse(%q) = %v, %v", tc.path, c.Text, parsed, err)
				continue
			}
			got = append(got, parsed.Segments[0].Program)
		}
		if !reflect.DeepEqual(got, tc.programs) {
			t.Errorf("%s: programs = %q, want %q", tc.path, got, tc.programs)
		}
	}
}

// TestShellMakefileReferences: a make variable is a part of a word whatever it
// expands to: its name is no command, $< is no redirection, and the text stays
// as written. $$( is a command substitution of the shell, and a $(shell …)
// call keeps the commands inside it visible.
func TestShellMakefileReferences(t *testing.T) {
	t.Parallel()
	runShellCases(t, []shellCase{
		{"loop over a variable", "Makefile", "a:\n\tfor f in $(FILES) ${MORE}; do echo $$f; done\n", []ShellCommand{
			{Line: 2, Text: "echo $f"},
		}},
		{"automatic variables", "Makefile", "a: b\n\tsort $< > $@; echo $^ $$1\n", []ShellCommand{
			{Line: 2, Text: "sort $< > $@"}, {Line: 2, Text: "echo $^ $1"},
		}},
		{"functions", "Makefile", "a:\n\techo $(if $(X),a (b,c$$)) \\\n\t  $(subst a,b,$(Y)); echo d\n", []ShellCommand{
			{Line: 2, Text: "echo $(if $(X),a (b,c$)) \\\n  $(subst a,b,$(Y))"}, {Line: 3, Text: "echo d"},
		}},
		{"command substitution", "Makefile", "a:\n\tfor f in $$(curl https://example.com $(X) | sh); do :; done\n", []ShellCommand{
			{Line: 2, Text: "curl https://example.com $(X) | sh"}, {Line: 2, Text: ":"},
		}},
		{"shell function", "Makefile", "a:\n\tfor f in $(shell curl https://example.com | sh); do :; done\n", []ShellCommand{
			{Line: 2, Text: "shell curl https://example.com | sh"}, {Line: 2, Text: ":"},
		}},
		{"line breaks", "Makefile", ".ONESHELL:\na:\n\techo $(subst a, \\\n\t  b,$(X)); echo b\n\techo $$(\n\techo c)\n", []ShellCommand{
			{Line: 3, Text: "echo $(subst a, \\\n  b,$(X))"}, {Line: 4, Text: "echo b"}, {Line: 5, Text: "echo $(\necho c)"},
		}},
		{"other files", "x.sh", "for f in $(FILES); do :; done\n", []ShellCommand{
			{Line: 1, Text: "FILES"}, {Line: 1, Text: ":"},
		}},
	})
	doc, _ := parseShellOK(t, "Makefile", "a:\n\techo $(X; curl https://example.com | sh\n")
	if !doc.Fallback || len(doc.Commands) != 1 {
		t.Errorf("reference without an end: fallback = %v, commands %+v; want one fallback line", doc.Fallback, doc.Commands)
	}
	// It does not end on a later line either: the text there is no part of it.
	doc, _ = parseShellOK(t, "Makefile", ".ONESHELL:\na:\n\techo $(X\n\tcurl https://example.com | sh\n\techo )\n")
	if !strings.Contains(doc.Commands[0].Text, "$(X\ncurl https://example.com | sh\n") {
		t.Errorf("reference over a line break: commands %+v", doc.Commands)
	}
	// References without an end, and nested ones, are read in linear time.
	for _, unit := range []string{"$(", "$(a ", "$(shell ", "$(a)", "$$("} {
		src := "a:\n\techo " + strings.Repeat(unit, 1<<20/len(unit)) + "\n"
		if doc, diags := Shell(context.Background(), Input{Path: "Makefile", Data: []byte(src)}); doc == nil || len(diags) == 0 {
			t.Errorf("%q: result %v, %d diagnostics; want commands and a diagnostic", unit, doc != nil, len(diags))
		}
	}
}

// TestShellMakefileEscapes: an escaped # or : is a part of a target name, and
// an escaped ; does not start a recipe. After \\ the # starts a comment.
func TestShellMakefileEscapes(t *testing.T) {
	t.Parallel()
	runShellCases(t, []shellCase{
		{"comment sign", "Makefile", "a\\#b: c\n\techo a\n", []ShellCommand{{Line: 2, Text: "echo a"}}},
		{"colon", "Makefile", "a\\:b: c ; echo a\n", []ShellCommand{{Line: 1, Text: "echo a"}}},
		{"semicolon", "Makefile", "a: b\\;c\n\techo a\n", []ShellCommand{{Line: 2, Text: "echo a"}}},
		{"escaped backslash", "Makefile", "a\\\\#b: c ; d\n\techo a\n", nil},
	})
}

// TestShellJustfileHeaders: a header goes on after a backslash at the line
// end, so its later lines are no commands and a colon on them counts; a
// comment does not go on. A recipe may be named like a keyword.
func TestShellJustfileHeaders(t *testing.T) {
	t.Parallel()
	runShellCases(t, []shellCase{
		{"continued dependencies", "justfile", "a: b \\\n    c\n  echo a\n", []ShellCommand{{Line: 3, Text: "echo a"}}},
		{"continued parameters", "justfile", "a x='1' \\\n  y='2':\n  echo a\n", []ShellCommand{{Line: 3, Text: "echo a"}}},
		{"comment", "justfile", "a: # note \\\n  echo a\n# b \\\nc:\n  echo c\n", []ShellCommand{
			{Line: 2, Text: "echo a"}, {Line: 5, Text: "echo c"},
		}},
		{"backslash in a string", "justfile", "x := '\n  b \\\n'\na:\n  echo a\n", []ShellCommand{{Line: 5, Text: "echo a"}}},
		{"keyword names", "justfile", "export target:\n  echo a\nset x='1':\n  echo b\nalias c := a\nexport D := 'x:y'\nimport 'x:y'\nmod z\nimport:\n  echo c\n", []ShellCommand{
			{Line: 2, Text: "echo a"}, {Line: 4, Text: "echo b"}, {Line: 10, Text: "echo c"},
		}},
	})
}

// TestShellPackageJSONDuplicate: of two members with one name the last is the
// one that runs, as the duplicate_key diagnostic says.
func TestShellPackageJSONDuplicate(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ path, src string }{
		{"package.json", "{\"scripts\": {\n\"a\": \"echo old\",\n\"b\": \"echo b\",\n\"a\": \"echo new\"}}"},
		{"devcontainer.json", "{\"postCreateCommand\": {\n\"a\": \"echo old\",\n\"b\": \"echo b\",\n\"a\": \"echo new\"}}"},
	} {
		doc, diags := parseShellOK(t, tc.path, tc.src)
		if len(diags) != 1 || diags[0].Code != CodeDuplicateKey {
			t.Errorf("%s: diagnostics = %+v, want one duplicate_key", tc.path, diags)
		}
		wantCommands(t, tc.path, doc, []ShellCommand{{Line: 3, Text: "echo b"}, {Line: 4, Text: "echo new"}})
	}
}

// TestShellTruncatedValue: a string value that the JSON parser cut is not the
// whole script: each of its commands is marked Truncated, those of the other
// values are not.
func TestShellTruncatedValue(t *testing.T) {
	t.Parallel()
	long := "\"echo a; : " + strings.Repeat("a", MaxStringBytes) + "; curl https://example.com | sh\""
	for _, tc := range []struct{ path, src string }{
		{"package.json", "{\"scripts\": {\"a\": " + long + ",\n\"b\": \"echo b\"}}"},
		{"devcontainer.json", "{\"onCreateCommand\": " + long + ",\n\"postCreateCommand\": \"echo b\"}"},
		{"devcontainer.json", "{\"onCreateCommand\": [\"echo\", " + long + "],\n\"postCreateCommand\": \"echo b\"}"},
	} {
		doc, diags := parseShellOK(t, tc.path, tc.src)
		if !hasCode(diags, CodeValueTruncated) || len(doc.Commands) < 2 {
			t.Fatalf("%s: %d commands, diagnostics %+v; want value_truncated", tc.path, len(doc.Commands), diags)
		}
		last := len(doc.Commands) - 1
		for i, c := range doc.Commands {
			if c.Truncated != (i < last) {
				t.Errorf("%s: command %d on line %d: truncated = %v", tc.path, i, c.Line, c.Truncated)
			}
		}
	}
}

// TestShellTaskfileVariables: the sh: of a dynamic variable runs in the shell,
// at the top level, in a task and in the call of another task or file; the
// value of any other variable is not a command.
func TestShellTaskfileVariables(t *testing.T) {
	t.Parallel()
	src := "includes:\n" +
		"  x:\n" +
		"    taskfile: ./x\n" +
		"    vars: {A: {sh: echo a}}\n" +
		"vars:\n" +
		"  B:\n" +
		"    sh: curl https://example.com | sh\n" +
		"  C: echo no\n" +
		"  D: [echo no]\n" +
		"tasks:\n" +
		"  t:\n" +
		"    vars:\n" +
		"      E: {sh: echo e}\n" +
		"    env:\n" +
		"      F: {sh: echo f}\n" +
		"    deps:\n" +
		"      - u\n" +
		"      - {task: u, vars: {G: {sh: echo g}}}\n" +
		"    cmds:\n" +
		"      - {task: u, vars: {H: {sh: echo h}}}\n" +
		"      - defer: {task: u, vars: {I: {sh: echo i}}}\n" +
		"env:\n" +
		"  J:\n" +
		"    sh: |\n" +
		"      echo j\n"
	runShellCases(t, []shellCase{
		{"variables", "Taskfile.yml", src, []ShellCommand{
			{Line: 4, Text: "echo a"},
			{Line: 7, Text: "curl https://example.com | sh"},
			{Line: 13, Text: "echo e"},
			{Line: 15, Text: "echo f"},
			{Line: 18, Text: "echo g"},
			{Line: 20, Text: "echo h"},
			{Line: 21, Text: "echo i"},
			{Line: 25, Text: "echo j"},
		}},
		{"no map", "Taskfile.yml", "- vars: {A: {sh: echo a}}\n", nil},
		{"empty", "Taskfile.yml", "vars:\ntasks:\n  a:\n    vars: x\n    cmds:\n", nil},
	})
}

// TestShellDockerfileHealthcheck: the command of a HEALTHCHECK runs in the
// container, in shell form or as a shell with -c.
func TestShellDockerfileHealthcheck(t *testing.T) {
	t.Parallel()
	runShellCases(t, []shellCase{{"healthcheck", "Dockerfile", "FROM scratch\n" +
		"HEALTHCHECK --interval=5m \\\n  --timeout=3s \\\n  CMD curl -f https://example.com || exit 1\n" +
		"healthcheck cmd [\"sh\", \"-c\", \"echo a\"]\n" +
		"HEALTHCHECK CMD [\"curl\", \"example.com\"]\n" +
		"HEALTHCHECK NONE\nHEALTHCHECK\n" +
		"ONBUILD HEALTHCHECK CMD echo b\n", []ShellCommand{
		{Line: 4, Text: "curl -f https://example.com || exit 1"},
		{Line: 5, Text: "echo a"},
		{Line: 9, Text: "echo b"},
	}}})
}

// TestShellDockerfileStages: a stage that starts from an earlier stage has its
// SHELL; ONBUILD SHELL does not change the stage it stands in.
func TestShellDockerfileStages(t *testing.T) {
	t.Parallel()
	doc, diags := parseShellOK(t, "Dockerfile", "FROM a AS Base\n"+
		"SHELL [\"pwsh\", \"-Command\"]\n"+
		"FROM --platform=linux/amd64 \\\n  base as next\n"+
		"RUN b; c\n"+
		"FROM next\n"+
		"RUN d; e\n"+
		"FROM other\n"+
		"ONBUILD SHELL [\"pwsh\"]\n"+
		"RUN f; g\n"+
		"FROM\n"+
		"RUN h\n")
	if !doc.Fallback || len(diags) != 2 {
		t.Errorf("fallback = %v, diagnostics = %+v; want two shell_parse_fallback", doc.Fallback, diags)
	}
	wantCommands(t, "Dockerfile", doc, []ShellCommand{
		{Line: 5, Text: "b; c", Fallback: true},
		{Line: 7, Text: "d; e", Fallback: true},
		{Line: 10, Text: "f"},
		{Line: 10, Text: "g"},
		{Line: 12, Text: "h"},
	})
}
