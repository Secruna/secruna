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
// value position of redactionPositions, and a negative control that plants a
// secret where the model keeps no string value (an MCP server name).
const (
	redactionCorpus   = "redaction"
	redactionNegative = "redaction/negative"
	// minLeak is the shortest run of characters of a planted secret that
	// counts as a leak; the summary shows 4 characters by design (FR-1.8).
	minLeak = 8
	// lateCode is the diagnostic of the last line of defence
	// (scan-engine §5.4 step 5); in the strict run it is a failure.
	lateCode = report.CodeSecretRedactedLate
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

// negativePositions is the negative control: the secret is the name of an
// MCP server, an object key that the model does not detect as a value.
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
// template, and every detect pattern of pkg/secrets that no template plants.
// high_entropy_unkeyed is a redaction-only pattern (pkg/secrets profile
// redact) with no template; it is not required.
func coverageProblems(planted []plantedSecret, positions []redactionPosition) []string {
	var out []string

	for _, pos := range positions {
		for _, tpl := range ruletest.Templates() {
			if !slices.ContainsFunc(planted, func(p plantedSecret) bool { return p.pos.kind == pos.kind && p.tpl.Name == tpl.Name }) {
				out = append(out, "no "+tpl.Name+" in "+pos.kind)
			}
		}
	}

	for _, p := range secrets.Patterns() {
		if p.Profile == secrets.ProfileRedact {
			continue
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
// secret_redacted_late, is a failure. It also returns the number of leaks.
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

		if bytes.Contains(o.data, []byte(lateCode)) {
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

// TestRedactionCorpus is the redaction corpus test (FR-1.8, NFR-1.4, SEC-19,
// scan-engine §13.5): every template in every file type and value
// position reaches the model as a secret probe, and no output of the scan —
// table, Markdown, JSON, SARIF, Code Quality, JUnit, HTML, diagnostics,
// --verbose, mcp serve — holds 8 or more characters of any planted secret or reports secret_redacted_late.
// The searched outputs include every channel that docs/scan/README.md names.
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
	if p := coverageProblems(planted, redactionPositions); len(p) > 0 {
		t.Fatalf("the corpus does not cover every pattern in every position: %v", p)
	}

	fx := materialiseCorpus(t, redactionCorpus, t.TempDir())
	checkExpansion(t, planted, fx.secrets)
	checkModelReads(t, fx, planted)

	outs := collectOutputs(t, buildBinary(t), fx)

	guide, err := os.ReadFile(filepath.FromSlash("../../docs/scan/README.md"))
	if err != nil {
		t.Fatal(err)
	}

	for _, p := range channelProblems(string(guide), outs) {
		t.Errorf("docs/scan/README.md: %s", p)
	}

	problems, leaks := strictProblems(outs, newLeakIndex(t, planted), planted)
	for _, p := range problems {
		t.Error(p)
	}

	kinds := map[string]bool{}
	for _, p := range redactionPositions {
		kinds[p.kind] = true
	}

	t.Logf("redaction corpus: %d secrets planted (%d templates x %d file types and value positions, %d files), %d outputs searched, %d leaks",
		len(planted), len(ruletest.Templates()), len(kinds), len(redactionPositions), len(outs), leaks)
}

// TestRedactionCorpusNegativeControl is the test of the test: a secret as an
// MCP server name, which the model
// does not treat as a string value, reaches the renderers unredacted. The
// last line of defence must catch it, so the strict run fails, and no output
// may still hold it. The leak search itself is checked on a sabotaged output.
func TestRedactionCorpusNegativeControl(t *testing.T) {
	planted := plantedSecrets(t, redactionNegative, negativePositions)
	if len(planted) != 1 {
		t.Fatalf("the negative control plants %d secrets, want 1", len(planted))
	}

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

	fx := materialiseCorpus(t, redactionNegative, t.TempDir())
	checkExpansion(t, planted, fx.secrets)

	problems, leaks := strictProblems(collectOutputs(t, buildBinary(t), fx), idx, planted)

	late := 0
	lateFormats := map[string]bool{}

	for _, p := range problems {
		if strings.Contains(p, lateCode) {
			late++
			format, _, _ := strings.Cut(p, " ")
			lateFormats[format] = true
		}
	}

	// The formats that show the server name (the inventory of md, json and
	// html; the others show no inventory) must each bring their late
	// redaction to the strict search on their own.
	for _, format := range []string{"md", "json", "html"} {
		if !lateFormats[format] {
			t.Errorf("the strict run passes the %s output, whose secret only the last line of defence redacted; problems %v", format, problems)
		}
	}

	if leaks != 0 {
		t.Errorf("the last line of defence let %d leaks through: %v", leaks, problems)
	}

	t.Logf("negative control: %d outputs report %s, %d leaks", late, lateCode, leaks)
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

// leakField is one field of the result that rendererRedactionOff fills with
// an unredacted text.
type leakField struct {
	name string
	set  func(t *testing.T, res *schema.Result, text string)
}

// messageField is the field that carries every template through every format.
func messageField() leakField {
	return leakField{"message", func(_ *testing.T, res *schema.Result, text string) { res.Findings[0].Message = text }}
}

// otherLeakFields are further fields that a renderer shows: the text parts of
// a finding, its evidence and the inventory.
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

// rendererRedactionOff is the test hook of criterion 3: the outputs of the
// renderers with their normal redaction disabled. The field of the first
// finding, or of the inventory, is the unredacted text (the redaction of the
// engine and of the rule messages is off). The SARIF, Code Quality and JUnit
// renderers redact by themselves, so for the message their text is replaced
// after rendering, and for another field they are left out. The HTML renderer
// may refuse the text (report.ErrLateRedaction): then there is no output, and
// refused is true. The "diagnostics sink" case is a diagnostics line
// written through SafeWriter.ToStderr; the CLI's own warnings on stderr do
// not go through that writer yet, so this case does not cover them. No
// production switch exists for this.
func rendererRedactionOff(t *testing.T, base schema.Result, field leakField, leak string) (outs []lateCase, refused bool) {
	t.Helper()

	res := base
	res.Findings = []schema.Finding{base.Findings[0]}
	field.set(t, &res, leak)

	add := func(name string, data []byte, err error) {
		if err != nil {
			t.Fatalf("render %s: %v", name, err)
		}

		format, _, _ := strings.Cut(name, " ")
		outs = append(outs, lateCase{name: name, out: report.Output{Format: format, Data: data, Findings: res.Findings}})
	}

	data, err := report.RenderJSON(res)
	add("json", data, err)
	data, err = report.RenderMarkdown(res, report.MarkdownOptions{})
	add("md", data, err)
	data, err = report.RenderTable(res, report.TableOptions{})
	add("table", data, err)
	data, err = report.RenderTable(res, report.TableOptions{ShowInfo: true})
	add("table --verbose", data, err)

	if data, err = report.RenderHTML(res); errors.Is(err, report.ErrLateRedaction) {
		refused = true
	} else {
		add("html", data, err)
	}

	if field.name != messageField().name {
		return outs, refused
	}

	files, _, err := sarif.Files(&res, sarif.Options{IncludeUser: true})
	if err != nil || len(files) != 1 {
		t.Fatalf("render sarif: %d files, %v", len(files), err)
	}

	add("sarif", sarifWithMessage(t, files[0].Data, leak), nil)
	data, err = json.Marshal([]map[string]any{{"description": leak, "check_name": res.Findings[0].RuleID}})
	add("codequality", data, err)

	var esc bytes.Buffer

	err = xml.EscapeText(&esc, []byte(leak))
	add("junit", []byte(`<testsuites><testcase><failure message="`+esc.String()+`"></failure></testcase></testsuites>`), err)
	add("diagnostics sink", []byte("secruna scan: warning: mcp_entry_unidentified: "+leak+"\n"), nil)

	return outs, refused
}

// lateCase is one output of rendererRedactionOff: name tells the table and
// the table --verbose cases apart, which the writer both sees as format table.
type lateCase struct {
	name string
	out  report.Output
}

// sarifWithMessage returns the SARIF log with the message of its first
// result replaced by text.
func sarifWithMessage(t *testing.T, data []byte, text string) []byte {
	t.Helper()

	var log struct {
		Runs []map[string]json.RawMessage `json:"runs"`
	}

	var raw map[string]json.RawMessage
	if json.Unmarshal(data, &raw) != nil || json.Unmarshal(data, &log) != nil || len(log.Runs) == 0 {
		t.Fatal("the SARIF output does not decode")
	}

	var results []map[string]any
	if json.Unmarshal(log.Runs[0]["results"], &results) != nil || len(results) == 0 {
		t.Fatal("the SARIF output has no result")
	}

	results[0]["message"] = map[string]string{"text": text}

	var err error
	if log.Runs[0]["results"], err = json.Marshal(results); err != nil {
		t.Fatal(err)
	}

	if raw["runs"], err = json.Marshal(log.Runs); err != nil {
		t.Fatal(err)
	}

	out, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}

	return out
}

// writeLate writes o through w as the CLI would: diagnostics to stderr,
// every other output to stdout.
func writeLate(ctx context.Context, w report.SafeWriter, o report.Output) ([]schema.Diagnostic, error) {
	if o.Format == "diagnostics" {
		return w.ToStderr(ctx, o)
	}

	return w.ToStdout(ctx, o)
}

// smallCarrier returns res with one element in each list that the hook does
// not need whole. The late writer scans every byte of an output, so a carrier
// with the whole inventory of the corpus only costs time.
func smallCarrier(t *testing.T, res schema.Result) schema.Result {
	t.Helper()

	var inv map[string]any
	if err := json.Unmarshal(res.Inventory, &inv); err != nil {
		t.Fatal(err)
	}

	for k, v := range inv {
		if list, ok := v.([]any); ok && len(list) > 1 {
			inv[k] = list[:1]
		}
	}

	raw, err := json.Marshal(inv)
	if err != nil {
		t.Fatal(err)
	}

	res.Inventory = raw
	res.Findings = res.Findings[:1]
	res.NotAssessed = res.NotAssessed[:min(len(res.NotAssessed), 1)]
	res.Diagnostics = res.Diagnostics[:min(len(res.Diagnostics), 1)]

	return res
}

// lateTotals counts what TestRedactionCorpusLateWriterOnly wrote.
type lateTotals struct{ written, late, leaks, refused int }

// checkLateCase writes c, which holds planted secret i, through the late
// writer. The written output must hold no fragment of a planted secret, the
// late redaction must be reported and, with rule set, name that rule, and the
// strict writer must refuse to write anything.
func checkLateCase(t *testing.T, c lateCase, idx leakIndex, i int, p plantedSecret, rule string, total *lateTotals) {
	t.Helper()

	var buf bytes.Buffer

	diags, err := writeLate(t.Context(), report.SafeWriter{Stdout: &buf, Stderr: &buf}, c.out)
	if err != nil {
		t.Errorf("%s, secret #%d (%s): write: %v", c.name, i+1, p, err)
		return
	}

	total.written++

	if slices.ContainsFunc(diags, func(d schema.Diagnostic) bool { return d.Code == lateCode }) {
		total.late++
	} else {
		t.Errorf("%s, secret #%d (%s): no %s", c.name, i+1, p, lateCode)
	}

	for _, d := range diags {
		if rule != "" && d.Code == lateCode && d.RuleID != rule {
			t.Errorf("%s, secret #%d (%s): %s names rule %q, want %q", c.name, i+1, p, lateCode, d.RuleID, rule)
		}
	}

	if l := idx.leaks(buf.Bytes()); len(l) > 0 {
		total.leaks += len(l)
		t.Errorf("%s, secret #%d (%s): the written output still holds %d planted secrets", c.name, i+1, p, len(l))
	}

	var strict bytes.Buffer
	if _, err := writeLate(t.Context(), report.SafeWriter{Stdout: &strict, Stderr: &strict, StrictLate: true}, c.out); !errors.Is(err, report.ErrLateRedaction) || strict.Len() != 0 {
		t.Errorf("%s, secret #%d (%s): strict write returned %v and wrote %d bytes", c.name, i+1, p, err, strict.Len())
	}
}

// TestRedactionCorpusLateWriterOnly is criterion 3: with the renderers'
// redaction off (rendererRedactionOff), every planted secret reaches the
// writer in every output format; the last line of defence alone must leave
// no 8-character fragment of it, report secret_redacted_late for every case,
// and in strict mode (StrictLate) refuse to write anything.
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

	base = smallCarrier(t, base)

	var (
		total     lateTotals
		templates int
	)

	// The text the hook puts into an output depends on the template only, not
	// on the file type or position the secret was planted in, so one secret
	// per template covers every pattern in every output format. Writing every
	// planted secret takes longer than the package's test timeout under -race.
	seen := map[string]bool{}

	for i, p := range planted {
		if seen[p.tpl.Name] {
			continue
		}

		seen[p.tpl.Name] = true
		templates++

		outs, refused := rendererRedactionOff(t, base, messageField(), leakText(p))
		if refused {
			total.refused++
		}

		for _, c := range outs {
			if !slices.Contains(idx.leaks(c.out.Data), i) {
				t.Fatalf("the hook did not put planted secret #%d (%s) into the %s output", i+1, p, c.name)
			}

			checkLateCase(t, c, idx, i, p, c.out.Findings[0].RuleID, &total)
		}
	}

	if want := len(ruletest.Templates()); templates != want {
		t.Errorf("late writer only: %d templates written, want %d", templates, want)
	}

	if total.refused == templates {
		t.Error("the html renderer refused every template: the late writer was not tried on html")
	}

	// The other fields carry one secret: the pattern makes no difference to
	// the place. A format that does not show the field is not a case.
	i := slices.IndexFunc(planted, func(p plantedSecret) bool { return p.tpl.Name == "github_token" })
	if i < 0 {
		t.Fatal("the corpus plants no github_token")
	}

	for _, field := range otherLeakFields() {
		outs, refused := rendererRedactionOff(t, base, field, leakText(planted[i]))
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
			checkLateCase(t, lateCase{field.name + " in " + c.name, c.out}, idx, i, planted[i], "", &total)
		}

		if shown < 2 {
			t.Errorf("%s: %d outputs show the secret, want json and at least one more", field.name, shown)
		}
	}

	t.Logf("late writer only: %d secrets planted, %d templates, %d other fields, %d outputs written, %d reported %s, %d refused by the html renderer, %d leaks",
		len(planted), templates, len(otherLeakFields()), total.written, total.late, lateCode, total.refused, total.leaks)
}
