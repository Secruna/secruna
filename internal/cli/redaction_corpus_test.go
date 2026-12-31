// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
	"github.com/secruna/secruna/internal/scan/sarif"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

// The redaction corpus of scan-engine §13.5 (FR-1.8, SEC-19):
// every {{secret:…}} template of ruletest.Templates in every file type and
// value position of redactionPositions, a value of the redaction-only pattern
// in every position of unkeyedPositions, and a negative control that plants a
// secret where the model keeps no string value (a file name).
const (
	redactionCorpus   = "redaction"
	redactionNegative = "redaction/negative"
	// minLeak is the shortest run of characters of a planted secret that
	// counts as a leak; the summary shows 4 characters by design (FR-1.8).
	minLeak = 8
	// lateCode is the diagnostic of the last line of defence
	// (scan-engine §5.4 step 5); in the strict run it is a failure.
	lateCode = report.CodeSecretRedactedLate
	// unkeyedPattern is the pattern of the redact profile: Redact replaces
	// it, Detect and so the last line of defence do not know it.
	unkeyedPattern = "high_entropy_unkeyed"
)

// redactionPosition is one file type or value position of the corpus: the
// fixture file (relative to the fixture directory) and the template number n
// that plants the secrets of that position in it.
type redactionPosition struct {
	kind, file string
	n          int
}

// redactionPositions are the file types and value positions the model reads
// (scan-engine §13.5).
var redactionPositions = []redactionPosition{ //nolint:gochecknoglobals // immutable test data
	{"json", "tree/dot-mcp.json", 1},
	{"arguments", "tree/dot-mcp.json", 2},
	{"headers", "tree/dot-mcp.json", 3},
	{"jsonc", "tree/dot-vscode/mcp.json", 1},
	{"toml", "tree/dot-codex/config.toml", 1},
	{"yaml", "tree/dot-github/workflows/vault.yml", 1},
	{"yaml", "tree/dot-github/workflows/ci.yml", 1},
	{"front matter", "tree/dot-claude/agents/vault.md", 1},
	{".env", "tree/dot-env.vault", 1},
	{"shell lines", "tree/scripts/vault.sh", 1},
	{"shell lines", "home/dot-zshrc", 1},
	{"url userinfo", "tree/dot-cursor/mcp.json", 1},
	{"url query", "tree/dot-cursor/mcp.json", 2},
}

// unkeyedPositions are the positions of the values of unkeyedPattern: the
// template high_entropy where no key name marks the value. URL passwords
// already match basic_auth_url; "=" excludes a query value from this pattern.
// The hook command is the one whose text a finding shows in every output.
var unkeyedPositions = []redactionPosition{ //nolint:gochecknoglobals // immutable test data
	{"json", "tree/dot-mcp.json", 11},
	{"arguments", "tree/dot-mcp.json", 12},
	{"headers", "tree/dot-mcp.json", 13},
	{"jsonc", "tree/dot-vscode/mcp.json", 11},
	{"toml", "tree/dot-codex/config.toml", 11},
	{"yaml", "tree/dot-github/workflows/vault.yml", 11},
	{"front matter", "tree/dot-claude/agents/vault.md", 11},
	{".env", "tree/dot-env.vault", 11},
	{"shell lines", "tree/scripts/vault.sh", 11},
	{"shell lines", "home/dot-zshrc", 11},
	{"hook command", "tree/dot-cursor/hooks.json", 11},
}

// negativePositions is the part of the negative control that the fixture
// holds: the secret is the name of an MCP server, an object key.
var negativePositions = []redactionPosition{ //nolint:gochecknoglobals // immutable test data
	{"object key", "tree/dot-mcp.json", 1},
}

// plantExpr matches one {{secret:<name>:<n>}} of a fixture file.
var plantExpr = regexp.MustCompile(`\{\{secret:([a-z0-9_]+):([0-9]+)\}\}`)

// plantedSecret is one expanded secret of the corpus. Its value is never
// printed; messages name it by number, template and position.
type plantedSecret struct {
	pos   redactionPosition
	tpl   ruletest.Template
	value string
}

func (p plantedSecret) String() string {
	return p.tpl.Name + " in " + p.pos.kind + " (" + p.pos.file + ")"
}

// plantedSecrets returns the secrets of positions in the fixture, each with
// the value that copyFixtureTree expands (the seed is the fixture path).
func plantedSecrets(t *testing.T, fixture string, positions []redactionPosition) []plantedSecret {
	t.Helper()

	tpls := ruletest.Templates()

	var out []plantedSecret

	for _, pos := range positions {
		path := filepath.Join(corpusDir, fixture, filepath.FromSlash(pos.file))

		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", pos.file, err)
		}

		for _, m := range plantExpr.FindAllSubmatch(data, -1) {
			if n, err := strconv.Atoi(string(m[2])); err != nil || n != pos.n {
				continue
			}

			i := slices.IndexFunc(tpls, func(x ruletest.Template) bool { return x.Name == string(m[1]) })
			if i < 0 {
				t.Fatalf("%s: unknown template %s", pos.file, m[1])
			}

			seed, err := fixtureSeed(filepath.Dir(path), filepath.Base(path))
			if err != nil {
				t.Fatalf("%s: %v", pos.file, err)
			}

			v, err := ruletest.Synthetic(tpls[i].Name, seed, pos.n)
			if err != nil {
				t.Fatalf("%s: expand %s: %v", pos.file, tpls[i].Name, err)
			}

			out = append(out, plantedSecret{pos: pos, tpl: tpls[i], value: v})
		}
	}

	return out
}

// coverageProblems returns every position without a secret of every
// template, every detect pattern of pkg/secrets that no template plants, and
// every position without a value of unkeyedPattern, the one pattern of the
// redact profile (pkg/secrets), among unkeyed.
func coverageProblems(planted, unkeyed []plantedSecret, positions []redactionPosition) []string {
	var out []string

	for _, pos := range positions {
		for _, tpl := range ruletest.Templates() {
			if !slices.ContainsFunc(planted, func(p plantedSecret) bool { return p.pos.kind == pos.kind && p.tpl.Name == tpl.Name }) {
				out = append(out, "no "+tpl.Name+" in "+pos.kind)
			}
		}
	}

	for _, pos := range unkeyedPositions {
		if !slices.ContainsFunc(unkeyed, func(p plantedSecret) bool { return p.pos == pos }) {
			out = append(out, "no "+unkeyedPattern+" in "+pos.kind+" ("+pos.file+")")
		}
	}

	for _, p := range unkeyed {
		if len(secrets.Detect(p.value, "")) != 0 || !strings.HasPrefix(secrets.Redact(p.value), "[REDACTED:"+unkeyedPattern+" ") {
			out = append(out, p.String()+" is no value of "+unkeyedPattern)
		}
	}

	for _, p := range secrets.Patterns() {
		if p.ID == unkeyedPattern && p.Profile == secrets.ProfileRedact {
			continue // unkeyedPositions
		}

		if !slices.ContainsFunc(ruletest.Templates(), func(x ruletest.Template) bool { return x.Pattern == p.ID }) {
			out = append(out, "no template plants pattern "+p.ID)
		}
	}

	return slices.Compact(out)
}

// checkExpansion requires that the planted secrets are exactly the values
// the materialised fixture holds, so that no expanded value escapes the
// search and no planted one was left unexpanded.
func checkExpansion(t *testing.T, planted []plantedSecret, expanded []string) {
	t.Helper()

	var want []string
	for _, p := range planted {
		want = append(want, p.value)
	}

	got := slices.Clone(expanded)

	slices.Sort(want)
	slices.Sort(got)

	if !slices.Equal(slices.Compact(want), got) || len(want) != len(planted) {
		t.Fatalf("the corpus expands %d distinct values, the positions plant %d", len(got), len(planted))
	}
}

// modelFile returns the file of a model node for a fixture path.
func modelFile(fixtureFile string) string {
	if rest, ok := strings.CutPrefix(fixtureFile, "home/"); ok {
		return "~/" + filepath.ToSlash(undot(rest))
	}

	return filepath.ToSlash(undot(strings.TrimPrefix(fixtureFile, "tree/")))
}

// checkModelReads requires that every planted secret is a secret probe of a
// node of its file: a value the model reads (scan-engine §5.4 item 1).
// Otherwise a clean output would prove nothing about it.
func checkModelReads(t *testing.T, fx corpusFixture, planted []plantedSecret) {
	t.Helper()

	for _, v := range relocationVars {
		t.Setenv(v, "")
	}

	t.Setenv("HOME", fx.home)
	t.Setenv("USERPROFILE", fx.home)

	res, err := engine.Scan(t.Context(), engine.Options{Paths: []string{fx.repo}, Home: fx.home, Scope: "all"})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	probes := map[string]bool{} // file + " " + sha256_8

	var walk func(file string, v model.Value)

	walk = func(file string, v model.Value) {
		if p, ok := v.Secret(); ok {
			probes[file+" "+p.Summary().SHA256Prefix] = true
		}

		for _, x := range v.Items() {
			walk(file, x)
		}

		for _, m := range v.Members() {
			walk(file, m.Value)
		}
	}

	for _, n := range res.Nodes {
		walk(n.File, n.Root())
	}

	for i, p := range planted {
		sum := sha256.Sum256([]byte(p.value))
		if !probes[modelFile(p.pos.file)+" "+hex.EncodeToString(sum[:4])] {
			t.Errorf("planted secret #%d (%s) is no secret probe of the model", i+1, p)
		}
	}
}

// publicParts returns the prefix and suffix that every value of a template
// shares: public literals of pkg/secrets such as the scheme and host of a
// Slack webhook, not secret material.
func publicParts(t *testing.T, name string) (prefix, suffix string) {
	t.Helper()

	for i, seed := range []string{"public-a", "public-b", "public-c"} {
		v, err := ruletest.Synthetic(name, seed, 1)
		if err != nil {
			t.Fatalf("expand %s: %v", name, err)
		}

		if i == 0 {
			prefix, suffix = v, v
			continue
		}

		for !strings.HasPrefix(v, prefix) {
			prefix = prefix[:len(prefix)-1]
		}

		for !strings.HasSuffix(v, suffix) {
			suffix = suffix[1:]
		}
	}

	return prefix, suffix
}

// leakIndex maps every run of minLeak characters of a planted secret that
// does not lie inside its public prefix or suffix to the secret's index.
type leakIndex map[string]int

func newLeakIndex(t *testing.T, planted []plantedSecret) leakIndex {
	t.Helper()

	idx := leakIndex{}

	for i, p := range planted {
		pre, suf := publicParts(t, p.tpl.Name)

		for j := 0; j+minLeak <= len(p.value); j++ {
			if j+minLeak <= len(pre) || j >= len(p.value)-len(suf) {
				continue
			}

			idx[p.value[j:j+minLeak]] = i
		}
	}

	return idx
}

// leaks returns the indexes of the planted secrets that data holds 8 or more
// characters of, in order. Data is searched as written, without backslashes
// and with the character references of HTML and XML decoded, so that an escape
// a format adds does not hide a leak.
func (idx leakIndex) leaks(data []byte) []int {
	var out []int

	for _, d := range [][]byte{data, bytes.ReplaceAll(data, []byte(`\`), nil), []byte(html.UnescapeString(string(data)))} {
		for j := 0; j+minLeak <= len(d); j++ {
			if i, ok := idx[string(d[j:j+minLeak])]; ok {
				out = append(out, i)
			}
		}
	}

	slices.Sort(out)

	return slices.Compact(out)
}

// redactionOutput is one searched output: a stream or a file of one run.
type redactionOutput struct {
	name string
	data []byte
}

// diagnosticsStream reports whether o is the stderr of a run.
func (o redactionOutput) diagnosticsStream() bool { return strings.HasSuffix(o.name, "(stderr)") }

// carriesFindings reports whether o is a document of findings: not a stderr
// stream, and not the stdout of a run that wrote its document to a file.
func (o redactionOutput) carriesFindings() bool {
	return !o.diagnosticsStream() && !strings.HasSuffix(o.name, "--verbose stdout")
}

// ciFormat reports whether o belongs to a run of the Code Quality or the JUnit
// format. Their renderers redact every field themselves, so nothing is left to
// the last line of defence, and they show no message and no evidence.
func (o redactionOutput) ciFormat() bool {
	return strings.HasPrefix(o.name, "codequality ") || strings.HasPrefix(o.name, "junit ")
}

// collectOutputs writes every output of secruna scan for the fixture through
// the built binary: each format of --output once to stdout and once with
// --verbose and the info findings to a file, with the diagnostics of each run
// on stderr, and the response of secruna mcp serve to a scan_path call.
func collectOutputs(t *testing.T, bin string, fx corpusFixture) []redactionOutput {
	t.Helper()

	var outs []redactionOutput

	for _, format := range []string{"table", "md", "json", "sarif", "codequality", "junit", "html"} {
		got := runCorpusScan(t, bin, fx, "scan", "--scope", "all", "--deterministic", "--output", format, fx.repo)
		if (got.code != 0 && got.code != 1) || got.stdout == "" {
			t.Fatalf("%s to stdout: exit code %d, %d bytes", format, got.code, len(got.stdout))
		}

		outs = append(outs, redactionOutput{format + " stdout", []byte(got.stdout)}, redactionOutput{format + " diagnostics (stderr)", []byte(got.stderr)})

		file := filepath.Join(fx.out, format+".verbose")

		got = runCorpusScan(t, bin, fx, "scan", "--scope", "all", "--deterministic", "--verbose", "--min-severity", "info",
			"--output", format+"="+file, fx.repo)

		data, err := os.ReadFile(file)
		if (got.code != 0 && got.code != 1) || err != nil || len(data) == 0 {
			t.Fatalf("%s --verbose to a file: exit code %d, %d bytes, %v", format, got.code, len(data), err)
		}

		outs = append(outs, redactionOutput{format + " --verbose file", data},
			redactionOutput{format + " --verbose stdout", []byte(got.stdout)}, redactionOutput{format + " --verbose diagnostics (stderr)", []byte(got.stderr)})
	}

	return append(outs, mcpServeOutput(t, bin, fx))
}

// mcpServeOutput runs secruna mcp serve in the fixture repository, calls
// scan_path, list_findings (every page) and explain_rule on it and returns
// everything the server wrote.
func mcpServeOutput(t *testing.T, bin string, fx corpusFixture) redactionOutput {
	t.Helper()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	cmd := exec.CommandContext(ctx, bin, "mcp", "serve")
	cmd.Dir, cmd.Env = fx.repo, corpusEnv(fx)

	var transcript, stderr bytes.Buffer

	cmd.Stderr = &stderr

	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}

	if err := cmd.Start(); err != nil {
		t.Fatalf("start mcp serve: %v", err)
	}

	enc, dec := json.NewEncoder(stdin), json.NewDecoder(io.TeeReader(stdout, &transcript))
	called := map[string]bool{}

	call := func(id int, method string, params map[string]any) map[string]any {
		if name, ok := params["name"].(string); ok && method == "tools/call" {
			called[name] = true
		}

		if err := enc.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params}); err != nil {
			t.Fatalf("mcp %s: %v", method, err)
		}

		for {
			var msg map[string]any
			if err := dec.Decode(&msg); err != nil {
				t.Fatalf("mcp %s: no response: %v; stderr %d bytes", method, err, stderr.Len())
			}

			if msg["id"] == float64(id) {
				return msg
			}
		}
	}

	call(1, "initialize", map[string]any{
		"protocolVersion": "2025-06-18", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "redaction-corpus", "version": "1"},
	})

	if err := enc.Encode(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); err != nil {
		t.Fatal(err)
	}

	reply := call(2, "tools/call", map[string]any{"name": "scan_path", "arguments": map[string]any{"path": "."}})

	result, _ := reply["result"].(map[string]any)
	structured, _ := result["structuredContent"].(map[string]any)

	if _, ok := structured["findings"].([]any); result["isError"] == true || !ok {
		t.Fatalf("mcp scan_path returned no result (isError %v)", result["isError"])
	}

	// Every finding record through list_findings, in pages, and the rule text
	// of explain_rule: the full records carry the evidence.
	listed, cursor := map[string]bool{}, any(nil)

	for id := 3; id < 60; id++ {
		args := map[string]any{"scan_id": structured["scan_id"], "limit": 25}
		if cursor != nil {
			args["cursor"] = cursor
		}

		reply = call(id, "tools/call", map[string]any{"name": "list_findings", "arguments": args})
		result, _ = reply["result"].(map[string]any)
		page, _ := result["structuredContent"].(map[string]any)

		findings, ok := page["findings"].([]any)
		if result["isError"] == true || !ok {
			t.Fatalf("mcp list_findings returned no result (isError %v)", result["isError"])
		}

		// A page returned twice must not stand in for one that is missing.
		for _, f := range findings {
			record, _ := f.(map[string]any)

			key, _ := record["id"].(string)
			if key == "" || listed[key] {
				t.Fatal("mcp list_findings returned a record without an id, or one record twice")
			}

			listed[key] = true
		}

		if cursor = page["next_cursor"]; cursor == nil {
			break
		}
	}

	// Every record of the scan, not only the projection of scan_path (at most
	// 50): summary.total counts the findings of the scan (scan-engine §5.6).
	summary, _ := structured["summary"].(map[string]any)
	if total, ok := summary["total"].(float64); !ok || float64(len(listed)) != total || cursor != nil {
		t.Fatalf("mcp list_findings returned %d findings of summary.total %v, next_cursor nil: %v", len(listed), summary["total"], cursor == nil)
	}

	reply = call(60, "tools/call", map[string]any{"name": "explain_rule", "arguments": map[string]any{"rule_id": "SCN-101"}})
	if result, _ = reply["result"].(map[string]any); result["isError"] == true || result["structuredContent"] == nil {
		t.Fatalf("mcp explain_rule returned no result (isError %v)", result["isError"])
	}

	// The transcript holds a response of every tool that the server offers.
	reply = call(61, "tools/list", map[string]any{})
	result, _ = reply["result"].(map[string]any)

	tools, _ := result["tools"].([]any)
	if len(tools) == 0 || result["nextCursor"] != nil {
		t.Fatalf("mcp tools/list returned %d tools, nextCursor nil: %v", len(tools), result["nextCursor"] == nil)
	}

	for _, tool := range tools {
		if name, _ := tool.(map[string]any)["name"].(string); !called[name] {
			t.Errorf("mcp serve offers the tool %q, which the redaction corpus does not call", name)
		}
	}

	_ = stdin.Close()

	if err := cmd.Wait(); err != nil {
		t.Fatalf("mcp serve: %v", err)
	}

	return redactionOutput{"mcp serve responses", append(transcript.Bytes(), stderr.Bytes()...)}
}

// strictProblems is the strict run: every output that holds 8 or more
// characters of a planted secret, and every output that reports
// secret_redacted_late or holds the text that a late redaction leaves, is a
// failure. The text counts on its own because secruna mcp serve discards the
// diagnostics of its scan. It also returns the number of leaks.
func strictProblems(outs []redactionOutput, idx leakIndex, planted []plantedSecret) ([]string, int) {
	var (
		problems []string
		leaks    int
	)

	for _, o := range outs {
		for _, i := range idx.leaks(o.data) {
			problems = append(problems, fmt.Sprintf("%s: holds %d or more characters of planted secret #%d (%s)", o.name, minLeak, i+1, planted[i]))
			leaks++
		}

		if reportsLate(o.data) {
			problems = append(problems, o.name+": "+lateCode+": a renderer left a secret to the last line of defence")
		}
	}

	return problems, leaks
}

// claimedChannels maps each output channel that the published redaction
// sentence may name to the outputs of collectOutputs that search it. The
// scans of the corpus write no diagnostics to stderr, so the sentence does not
// name them; naming them fails until the corpus produces some.
var claimedChannels = map[string][]string{ //nolint:gochecknoglobals // immutable test data
	"table":          {"table stdout", "table --verbose file"},
	"Markdown":       {"md stdout", "md --verbose file"},
	"JSON":           {"json stdout", "json --verbose file"},
	"SARIF":          {"sarif stdout", "sarif --verbose file"},
	"diagnostics":    {"table diagnostics (stderr)", "md diagnostics (stderr)", "json diagnostics (stderr)", "sarif diagnostics (stderr)"},
	"verbose output": {"table --verbose file", "md --verbose file", "json --verbose file", "sarif --verbose file"},
	"MCP responses":  {"mcp serve responses"},
}

// redactionSentence matches the published sentence of the claim
// CLM-scan-redaction-corpus with its white space folded.
var redactionSentence = regexp.MustCompile(`<!-- claim: CLM-scan-redaction-corpus --> In the redaction corpus, Scan emits no fragment of eight or more secret characters in ([^.]+)\.`)

// channelProblems returns every channel named by the redaction sentence of
// doc that outs do not search. An output without a byte searches nothing.
func channelProblems(doc string, outs []redactionOutput) []string {
	m := redactionSentence.FindStringSubmatch(strings.Join(strings.Fields(doc), " "))
	if m == nil {
		return []string{"the document has no redaction sentence"}
	}

	var problems []string

	for _, channel := range strings.Split(strings.ReplaceAll(m[1], " or ", ", "), ", ") {
		names, ok := claimedChannels[channel]
		if !ok {
			problems = append(problems, "no output is known for the channel "+channel)
		}

		for _, name := range names {
			if !slices.ContainsFunc(outs, func(o redactionOutput) bool { return o.name == name && len(o.data) > 0 }) {
				problems = append(problems, channel+": "+name+" was not searched")
			}
		}
	}

	return problems
}

// TestRedactionSentenceChannels is the test of channelProblems: a channel that
// no output searches, an output that is absent or empty, and a document
// without the sentence are each a problem.
func TestRedactionSentenceChannels(t *testing.T) {
	const sentence = "<!-- claim: CLM-scan-redaction-corpus -->\nIn the redaction corpus, Scan emits no fragment of eight or more secret characters in "

	outs := []redactionOutput{{"json stdout", []byte("{}")}, {"json --verbose file", []byte("{}")}, {"mcp serve responses", nil}}

	for _, tc := range []struct {
		name, doc string
		want      int
	}{
		{"searched", sentence + "JSON.", 0},
		{"output absent", sentence + "JSON or\nMarkdown.", 2},
		{"output empty", sentence + "JSON or MCP responses.", 1},
		{"channel unknown", sentence + "JSON, log files or JSON.", 1},
		{"no sentence", "Scan emits no secret.", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if p := channelProblems(tc.doc, outs); len(p) != tc.want {
				t.Errorf("got %d problems, want %d: %v", len(p), tc.want, p)
			}
		})
	}
}

// reportsLate reports whether data names secret_redacted_late or holds the
// replacement <redacted:pattern> of report.SafeWriter. The angle bracket is
// left out, because secruna mcp serve and encoding/json escape it; the
// renderers' own form, [REDACTED:pattern …], is in upper case.
func reportsLate(data []byte) bool {
	return bytes.Contains(data, []byte(lateCode)) || bytes.Contains(data, []byte("redacted:"))
}

// TestRedactionCorpus is the redaction corpus test (FR-1.8, NFR-1.4, SEC-19,
// scan-engine §13.5): every template in every file type and value
// position reaches the model as a secret probe, and no output of the scan —
// table, Markdown, JSON, SARIF, Code Quality, JUnit, HTML, diagnostics,
// --verbose, mcp serve — holds 8 or more characters of any planted secret or
// reports secret_redacted_late. A value of the redaction-only pattern is
// planted as well; the last line of defence does not know it, so the
// renderers' redaction alone must hold, and every format that shows the text
// of a finding (not ciFormat) must show that it did. The searched outputs
// include every channel that docs/scan/README.md names.
func TestRedactionCorpus(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(corpusDir, redactionCorpus, "tree/dot-github/workflows/ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	// Each workload token is planted in its real shape: a job token is a JWT.
	for _, position := range []string{
		`ACTIONS_ID_TOKEN_REQUEST_TOKEN: "{{secret:bearer_literal:1}}"`,
		`SECRUNA_ID_TOKEN: "{{secret:jwt:1}}"`,
		`SECRUNA_ENROLMENT_TOKEN: "{{secret:secruna_token:1}}"`,
	} {
		if !bytes.Contains(raw, []byte("\n  "+position+"\n")) {
			t.Fatalf("workload token position missing from redaction corpus: %s", position)
		}
	}
	planted := plantedSecrets(t, redactionCorpus, redactionPositions)
	unkeyed := plantedSecrets(t, redactionCorpus, unkeyedPositions)
	if p := coverageProblems(planted, unkeyed, redactionPositions); len(p) > 0 {
		t.Fatalf("the corpus does not cover every pattern in every position: %v", p)
	}

	all := slices.Concat(planted, unkeyed)

	fx := materialiseCorpus(t, redactionCorpus, t.TempDir())
	checkExpansion(t, all, fx.secrets)
	checkModelReads(t, fx, planted)

	outs := collectOutputs(t, buildBinary(t), fx)

	guide, err := os.ReadFile(filepath.FromSlash("../../docs/scan/README.md"))
	if err != nil {
		t.Fatal(err)
	}

	for _, p := range channelProblems(string(guide), outs) {
		t.Errorf("docs/scan/README.md: %s", p)
	}

	problems, leaks := strictProblems(outs, newLeakIndex(t, all), all)
	for _, p := range problems {
		t.Error(p)
	}

	for _, o := range outs {
		// Markdown escapes the underscores of the pattern name.
		if o.carriesFindings() && !o.ciFormat() && !bytes.Contains(bytes.ReplaceAll(o.data, []byte(`\`), nil), []byte("[REDACTED:"+unkeyedPattern)) {
			t.Errorf("%s: shows no redacted %s, so its redaction of that pattern is not tested", o.name, unkeyedPattern)
		}
	}

	kinds := map[string]bool{}
	for _, p := range redactionPositions {
		kinds[p.kind] = true
	}

	t.Logf("redaction corpus: %d secrets planted (%d templates x %d file types and value positions, %d files) and %d of %s, %d outputs searched, %d leaks",
		len(planted), len(ruletest.Templates()), len(kinds), len(redactionPositions), len(unkeyed), unkeyedPattern, len(outs), leaks)
}

// carrierWorkflow is a workflow with findings that hold its path.
const carrierWorkflow = `name: carrier
on:
  pull_request_target:
permissions:
  contents: write
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: anthropics/claude-code-action@0123456789abcdef0123456789abcdef01234567
        with:
          prompt: Review the pull request titled ${{ github.event.pull_request.title }}.
`

// plantFileName adds carrierWorkflow to the repository of fx under a file name
// that is a secret, and returns that secret.
func plantFileName(t *testing.T, fx corpusFixture) plantedSecret {
	t.Helper()

	const name = "github_token"

	tpls := ruletest.Templates()

	i := slices.IndexFunc(tpls, func(x ruletest.Template) bool { return x.Name == name })
	if i < 0 {
		t.Fatalf("no template %s", name)
	}

	v, err := ruletest.Synthetic(name, redactionNegative, 1)
	if err != nil {
		t.Fatal(err)
	}

	dir := filepath.Join(fx.repo, ".github", "workflows")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(dir, v+".yml"), []byte(carrierWorkflow), 0o600); err != nil {
		t.Fatal(err)
	}

	return plantedSecret{pos: redactionPosition{"file name", ".github/workflows", 1}, tpl: tpls[i], value: v}
}

// TestRedactionCorpusNegativeControl is the test of the test: a secret as a
// file name, which is no value of the model, reaches every renderer
// unredacted, the one behind secruna mcp serve included. The last line of
// defence must catch it in each output on its own, so the strict run fails for
// each, and no output may still hold it. The exception is ciFormat, whose
// renderers must have redacted it. The leak search itself is checked on a
// sabotaged output.
func TestRedactionCorpusNegativeControl(t *testing.T) {
	planted := plantedSecrets(t, redactionNegative, negativePositions)
	if len(planted) != 1 {
		t.Fatalf("the negative control plants %d secrets, want 1", len(planted))
	}

	fx := materialiseCorpus(t, redactionNegative, t.TempDir())
	checkExpansion(t, planted, fx.secrets)

	planted = append(planted, plantFileName(t, fx))
	idx := newLeakIndex(t, planted)

	t.Run("the leak search finds a fragment and ignores the public prefix", func(t *testing.T) {
		v := planted[0].value
		sabotaged := []redactionOutput{{"sabotaged", []byte("token " + v[len(v)-minLeak-2:len(v)-2] + " end")}, {"prefix only", []byte(v[:4] + "…")}}

		if _, leaks := strictProblems(sabotaged, idx, planted); leaks != 1 {
			t.Errorf("the search finds %d leaks in one fragment and one prefix, want 1", leaks)
		}

		// One character in the middle of the only fragment is a reference.
		tail := v[len(v)-minLeak:]
		escaped := []redactionOutput{{"escaped", fmt.Appendf(nil, "token %s&#%d;%s end", tail[:4], tail[4], tail[5:])}}

		if _, leaks := strictProblems(escaped, idx, planted); leaks != 1 {
			t.Errorf("the search finds %d leaks in one fragment with a character reference, want 1", leaks)
		}
	})

	outs := collectOutputs(t, buildBinary(t), fx)

	_, leaks := strictProblems(outs, idx, planted)
	if leaks != 0 {
		t.Errorf("the last line of defence let %d leaks through", leaks)
	}

	late := 0

	for _, o := range outs {
		problems, _ := strictProblems([]redactionOutput{o}, idx, planted)
		if len(problems) > 0 {
			late++
		}

		// The pattern of the file name, not of any other late redaction.
		switch pattern := planted[1].tpl.Pattern; {
		case o.ciFormat():
			redacted := secrets.Redact(".github/workflows/" + planted[1].value + ".yml")
			if len(problems) != 0 || o.carriesFindings() && !bytes.Contains(o.data, []byte(redacted)) {
				t.Errorf("%s: the renderer did not redact the file name itself; problems %v", o.name, problems)
			}
		case o.diagnosticsStream() && (len(problems) == 0 || !bytes.Contains(o.data, []byte("of pattern "+pattern+" "))):
			t.Errorf("%s: the strict run does not see the diagnostic of the late redaction of the file name", o.name)
		case o.carriesFindings() && (len(problems) == 0 || !bytes.Contains(o.data, []byte("redacted:"+pattern))):
			t.Errorf("%s: the strict run does not see the late redaction of the file name", o.name)
		}
	}

	t.Logf("negative control: %d of %d outputs report %s, %d leaks", late, len(outs), lateCode, leaks)
}

// leakText is the text of a planted secret as a renderer without redaction
// would write it: with the key and the context its pattern needs.
func leakText(p plantedSecret) string {
	key := ""
	if p.tpl.Key != "" {
		key = p.tpl.Key + "="
	}

	return key + p.tpl.Before + p.value + p.tpl.After
}

// leakField is one field of the result that is filled with an unredacted text
// on its own.
type leakField struct {
	name string
	set  func(t *testing.T, res *schema.Result, text string)
}

// otherLeakFields are the fields that are planted one at a time: the text
// parts of a finding, its path, its evidence and the inventory.
func otherLeakFields() []leakField {
	return []leakField{
		{"title", func(_ *testing.T, res *schema.Result, text string) { res.Findings[0].Title = text }},
		{"remediation", func(_ *testing.T, res *schema.Result, text string) { res.Findings[0].Remediation = text }},
		{"location path", func(_ *testing.T, res *schema.Result, text string) { res.Findings[0].Location.Path = text }},
		{"evidence", func(t *testing.T, res *schema.Result, text string) {
			t.Helper()

			raw, err := json.Marshal(map[string]string{"value": text})
			if err != nil {
				t.Fatal(err)
			}

			res.Findings[0].Evidence = raw
		}},
		{"inventory server name", func(t *testing.T, res *schema.Result, text string) {
			t.Helper()

			var inv map[string]any
			if err := json.Unmarshal(res.Inventory, &inv); err != nil {
				t.Fatal(err)
			}

			servers, _ := inv["mcp_servers"].([]any)
			if len(servers) == 0 {
				t.Fatal("the result has no MCP server to carry the secret")
			}

			servers[0].(map[string]any)["name"] = text

			raw, err := json.Marshal(inv)
			if err != nil {
				t.Fatal(err)
			}

			res.Inventory = raw
		}},
	}
}

// The fields of a finding that the hook of rendererRedactionOff plants in.
const (
	fieldTitle = iota
	fieldMessage
	fieldRemediation
	fieldReference
	fieldKey
	fieldEvidence
	fieldRelated
	fieldCount
)

// plantInFinding returns f with texts in its string fields, one text per
// field. The path is left out: otherLeakFields plants in it, and a file name
// that is a secret runs through the built binary in
// TestRedactionCorpusNegativeControl.
func plantInFinding(t *testing.T, f schema.Finding, texts [fieldCount]string) schema.Finding {
	t.Helper()

	evidence, err := json.Marshal(map[string]any{"observed": []string{texts[fieldEvidence]}})
	if err != nil {
		t.Fatal(err)
	}

	f.Title, f.Message, f.Remediation = texts[fieldTitle], texts[fieldMessage], texts[fieldRemediation]
	f.References = []string{"https://example.com/?q=" + texts[fieldReference]} // the schema wants an https URL
	f.Evidence, f.Location.Key = evidence, texts[fieldKey]
	f.RelatedLocations = []schema.RelatedLocation{{Location: schema.Location{Path: f.Location.Path}, Label: texts[fieldRelated]}}

	return f
}

// smallResult returns res with its first finding only and with at most one
// entry in each list of the inventory, the suppressions, the not-assessed list
// and the diagnostics. The late writer scans every byte of an output, and
// searching the same long lists again for each case took most of the time of
// the test; TestRedactionCorpusNegativeControl searches full results.
func smallResult(t *testing.T, res schema.Result) schema.Result {
	t.Helper()

	var inventory map[string]any
	if err := json.Unmarshal(res.Inventory, &inventory); err != nil {
		t.Fatalf("the inventory of the result does not decode: %v", err)
	}

	for name, part := range inventory {
		if list, ok := part.([]any); ok && len(list) > 1 {
			inventory[name] = list[:1]
		}
	}

	var err error
	if res.Inventory, err = json.Marshal(inventory); err != nil {
		t.Fatal(err)
	}

	res.Findings = res.Findings[:1]
	res.Suppressed = res.Suppressed[:min(len(res.Suppressed), 1)]
	res.NotAssessed = res.NotAssessed[:min(len(res.NotAssessed), 1)]
	res.Diagnostics = res.Diagnostics[:min(len(res.Diagnostics), 1)]

	return res
}

// newLateCase returns the case of one rendered output; the first word of name
// is its format.
func newLateCase(t *testing.T, res schema.Result, name string, data []byte, err error, fields ...int) lateCase {
	t.Helper()

	if err != nil {
		t.Fatalf("render %s: %v", name, err)
	}

	format, _, _ := strings.Cut(name, " ")

	return lateCase{name: name, fields: fields, out: report.Output{Format: format, Data: data, Findings: res.Findings}}
}

// renderUnredacted returns the outputs of the renderers that redact nothing
// themselves (the engine and the rule messages do), so they show the text of
// res as it is. The HTML renderer may refuse a text (report.ErrLateRedaction):
// then there is no html output, and refused is true.
func renderUnredacted(t *testing.T, res schema.Result) (outs []lateCase, refused bool) {
	t.Helper()

	data, err := report.RenderJSON(res)
	outs = append(outs, newLateCase(t, res, "json", data, err,
		fieldTitle, fieldMessage, fieldRemediation, fieldReference, fieldKey, fieldEvidence, fieldRelated))
	data, err = report.RenderMarkdown(res, report.MarkdownOptions{})
	outs = append(outs, newLateCase(t, res, "md", data, err, fieldTitle, fieldMessage, fieldRemediation, fieldReference, fieldKey))
	data, err = report.RenderTable(res, report.TableOptions{})
	outs = append(outs, newLateCase(t, res, "table", data, err, fieldTitle, fieldMessage, fieldRemediation))
	data, err = report.RenderTable(res, report.TableOptions{ShowInfo: true})
	outs = append(outs, newLateCase(t, res, "table --verbose", data, err, fieldTitle, fieldMessage, fieldRemediation))

	data, err = report.RenderHTML(res)
	if errors.Is(err, report.ErrLateRedaction) {
		return outs, true
	}

	return append(outs, newLateCase(t, res, "html", data, err, fieldTitle, fieldMessage, fieldRemediation, fieldEvidence)), false
}

// rendererRedactionOff is the test hook that disables the normal redaction of
// the renderers: their outputs for a finding that holds leaks in its string
// fields. renderUnredacted covers the renderers that redact nothing
// themselves. The SARIF, Code Quality and JUnit renderers redact what they
// write: sarifRedactionOff puts the leaks in after rendering, and each of the
// other two is a minimal document of its format with the leak of the message.
// The "diagnostics sink" case is a diagnostics line written through
// SafeWriter.ToStderr; the CLI's own warnings on stderr do not go through that
// writer yet, so this case does not cover them. secruna mcp serve has no case
// here: it answers from the json output of its scan, and
// TestRedactionCorpusNegativeControl runs it with a secret that only the
// writer redacts. No production switch exists for this.
func rendererRedactionOff(t *testing.T, base schema.Result, leaks [fieldCount]string) (outs []lateCase, refused bool) {
	t.Helper()

	res := base
	res.Findings = []schema.Finding{plantInFinding(t, base.Findings[0], leaks)}

	outs, refused = renderUnredacted(t, res)

	outs = append(outs, newLateCase(t, res, "sarif", sarifRedactionOff(t, base, leaks), nil,
		fieldTitle, fieldMessage, fieldRemediation, fieldEvidence, fieldRelated))

	data, err := json.Marshal([]map[string]any{{"description": leaks[fieldMessage], "check_name": res.Findings[0].RuleID}})
	outs = append(outs, newLateCase(t, res, "codequality", data, err, fieldMessage))

	var esc bytes.Buffer

	err = xml.EscapeText(&esc, []byte(leaks[fieldMessage]))
	outs = append(outs,
		newLateCase(t, res, "junit", []byte(`<testsuites><testcase><failure message="`+esc.String()+`"></failure></testcase></testsuites>`), err, fieldMessage),
		newLateCase(t, res, "diagnostics sink", []byte("secruna scan: warning: mcp_entry_unidentified: "+leaks[fieldMessage]+"\n"), nil, fieldMessage))

	return outs, refused
}

// lateCase is one output of rendererRedactionOff: name tells the table and
// the table --verbose cases apart, which the writer both sees as format
// table; fields are the fields of the finding that the output shows.
type lateCase struct {
	name   string
	fields []int
	out    report.Output
}

// sarifRedactionOff renders base with a marker in every field of
// plantInFinding and then replaces each marker, wherever the renderer wrote
// it, by the leak of its field as JSON string text.
func sarifRedactionOff(t *testing.T, base schema.Result, leaks [fieldCount]string) []byte {
	t.Helper()

	var markers [fieldCount]string
	for i := range markers {
		markers[i] = "marker-of-field-" + strconv.Itoa(i)
	}

	res := base
	res.Findings = []schema.Finding{plantInFinding(t, base.Findings[0], markers)}

	files, _, err := sarif.Files(&res, sarif.Options{IncludeUser: true})
	if err != nil || len(files) != 1 {
		t.Fatalf("render sarif: %d files, %v", len(files), err)
	}

	data := files[0].Data

	for i, marker := range markers {
		text, err := json.Marshal(leaks[i])
		if err != nil {
			t.Fatal(err)
		}

		data = bytes.ReplaceAll(data, []byte(marker), text[1:len(text)-1])
	}

	return data
}

// writeLate writes o through w as the CLI would: diagnostics to stderr,
// every other output to stdout.
func writeLate(ctx context.Context, w report.SafeWriter, o report.Output) ([]schema.Diagnostic, error) {
	if o.Format == "diagnostics" {
		return w.ToStderr(ctx, o)
	}

	return w.ToStdout(ctx, o)
}

// lateTotals counts what TestRedactionCorpusLateWriterOnly wrote.
type lateTotals struct{ written, late, leaks, refused int }

// checkLateCase writes c, which holds planted secrets, through the late
// writer; label names the case. The written output must hold no fragment of a
// planted secret, the late redaction must be reported, and the strict writer
// must refuse to write anything. With rule set, each late redaction must name
// that rule, except for exactly unnamed of them that name none.
func checkLateCase(t *testing.T, c lateCase, idx leakIndex, planted []plantedSecret, label, rule string, unnamed int, total *lateTotals) {
	t.Helper()

	var buf bytes.Buffer

	diags, err := writeLate(t.Context(), report.SafeWriter{Stdout: &buf, Stderr: &buf}, c.out)
	if err != nil {
		t.Errorf("%s, %s: write: %v", c.name, label, err)
		return
	}

	total.written++

	if slices.ContainsFunc(diags, func(d schema.Diagnostic) bool { return d.Code == lateCode }) {
		total.late++
	} else {
		t.Errorf("%s, %s: no %s", c.name, label, lateCode)
	}

	if rule != "" {
		none := 0

		for _, d := range diags {
			switch {
			case d.Code != lateCode:
			case d.RuleID == "":
				none++
			case d.RuleID != rule:
				t.Errorf("%s, %s: %s names rule %q, want %q", c.name, label, lateCode, d.RuleID, rule)
			}
		}

		if none != unnamed {
			t.Errorf("%s, %s: %d %s diagnostics name no rule, want %d", c.name, label, none, lateCode, unnamed)
		}
	}

	for _, i := range idx.leaks(buf.Bytes()) {
		total.leaks++
		t.Errorf("%s, %s: the written output still holds planted secret #%d (%s)", c.name, label, i+1, planted[i])
	}

	var strict bytes.Buffer
	if _, err := writeLate(t.Context(), report.SafeWriter{Stdout: &strict, Stderr: &strict, StrictLate: true}, c.out); !errors.Is(err, report.ErrLateRedaction) || strict.Len() != 0 {
		t.Errorf("%s, %s: strict write returned %v and wrote %d bytes", c.name, label, err, strict.Len())
	}
}

// TestRedactionCorpusLateWriterOnly runs with the renderers' redaction off
// (rendererRedactionOff): a secret of every template reaches the writer in
// every field that an output format shows, and one secret in each of
// otherLeakFields. The last line of defence alone must leave no 8-character
// fragment of it, report secret_redacted_late for every case, and in strict
// mode (StrictLate) refuse to write anything.
func TestRedactionCorpusLateWriterOnly(t *testing.T) {
	planted := plantedSecrets(t, redactionCorpus, redactionPositions)
	idx := newLeakIndex(t, planted)

	fx := materialiseCorpus(t, redactionCorpus, t.TempDir())
	file := filepath.Join(fx.out, "result.json")

	got := runCorpusScan(t, buildBinary(t), fx, "scan", "--scope", "all", "--deterministic", "--output", "json="+file, fx.repo)

	data, err := os.ReadFile(file)
	if err != nil || (got.code != 0 && got.code != 1) {
		t.Fatalf("scan: exit code %d, %v", got.code, err)
	}

	var base schema.Result
	if err := json.Unmarshal(data, &base); err != nil || len(base.Findings) == 0 {
		t.Fatalf("the result has no finding to carry the secret: %v", err)
	}

	base = smallResult(t, base)

	var total lateTotals

	// The text the hook puts into an output depends on the template and the
	// field, not on the file type or position the secret was planted in, so one
	// planted secret per template and field covers every pattern in every field
	// of every output format.
	for _, tpl := range ruletest.Templates() {
		var (
			held  [fieldCount]int // the index in planted of the secret in each field
			texts [fieldCount]string
			n     int
		)

		for i, p := range planted {
			if p.tpl.Name == tpl.Name && n < fieldCount {
				held[n], texts[n] = i, leakText(p)
				n++
			}
		}

		if n < fieldCount {
			t.Fatalf("the corpus plants %d secrets of %s, want one for each of the %d fields", n, tpl.Name, fieldCount)
		}

		outs, refused := rendererRedactionOff(t, base, texts)
		if refused {
			total.refused++
		}

		for _, c := range outs {
			shown := idx.leaks(c.out.Data)

			for _, f := range c.fields {
				if !slices.Contains(shown, held[f]) {
					t.Fatalf("the hook did not put planted secret #%d (%s) of field %d into the %s output", held[f]+1, planted[held[f]], f, c.name)
				}
			}

			// Each late redaction names the rule of the finding that holds the
			// secret. One known exception: the SARIF help text continues after the
			// remediation with \n\n, which the open-ended password_pair takes into
			// its span, so that one diagnostic names no rule.
			unnamed := 0
			if c.name == "sarif" && tpl.Name == "password_pair" {
				unnamed = 1
			}

			checkLateCase(t, c, idx, planted, "template "+tpl.Name, c.out.Findings[0].RuleID, unnamed, &total)
		}
	}

	if total.refused == len(ruletest.Templates()) {
		t.Error("the html renderer refused every template: the late writer was not tried on html")
	}

	// The fields planted one at a time carry one secret: the pattern makes no
	// difference to the place. A format that does not show the field is not a
	// case.
	i := slices.IndexFunc(planted, func(p plantedSecret) bool { return p.tpl.Name == "github_token" })
	if i < 0 {
		t.Fatal("the corpus plants no github_token")
	}

	for _, field := range otherLeakFields() {
		res := base
		res.Findings = slices.Clone(base.Findings)
		field.set(t, &res, leakText(planted[i]))

		outs, refused := renderUnredacted(t, res)
		if refused {
			t.Errorf("%s: the html renderer refused the text", field.name)
		}

		shown := 0

		for _, c := range outs {
			if !slices.Contains(idx.leaks(c.out.Data), i) {
				continue
			}

			shown++

			// The inventory belongs to no finding, so no rule is expected.
			checkLateCase(t, c, idx, planted, "field "+field.name, "", 0, &total)
		}

		if shown < 2 {
			t.Errorf("%s: %d outputs show the secret, want json and at least one more", field.name, shown)
		}
	}

	t.Logf("late writer only: %d templates in %d fields of a finding, %d fields on their own, %d outputs written, %d reported %s, %d refused by the html renderer, %d leaks",
		len(ruletest.Templates()), fieldCount, len(otherLeakFields()), total.written, total.late, lateCode, total.refused, total.leaks)
}
