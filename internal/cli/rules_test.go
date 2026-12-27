// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"github.com/google/go-cmp/cmp"
	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/scan/rules"
)

// asiNames are the OWASP Agentic Top 10 names of scan-rules-catalogue
// §1.2, the text `rules show` prints after each ASI id (ux §2.3).
var asiNames = map[string]string{ //nolint:gochecknoglobals // read-only test oracle
	"ASI01": "Agent Goal Hijack", "ASI02": "Tool Misuse", "ASI03": "Identity & Privilege Abuse",
	"ASI04": "Agentic Supply Chain Vulnerabilities", "ASI05": "Unexpected Code Execution",
	"ASI06": "Memory & Context Poisoning", "ASI07": "Insecure Inter-Agent Communication",
	"ASI08": "Cascading Failures", "ASI09": "Human-Agent Trust Exploitation", "ASI10": "Rogue Agents",
}

func builtinRules(t *testing.T) []*rules.Rule {
	t.Helper()
	var cat rules.Catalogue
	set, err := cat.Rules()
	if err != nil || len(set) == 0 {
		t.Fatalf("built-in rules: %d, %v", len(set), err)
	}
	return set
}

func TestRulesCommands(t *testing.T) {
	bin, dir := buildBinary(t), t.TempDir()
	set := builtinRules(t)
	t.Run("list", func(t *testing.T) {
		for _, format := range []string{"json", "md", "table"} {
			t.Run(format, func(t *testing.T) {
				got := runBinary(t, bin, dir, "rules", "list", "--format", format)
				if got.code != 0 || got.stderr != "" {
					t.Fatalf("exit %d: %s", got.code, got.stderr)
				}
				if again := runBinary(t, bin, dir, "rules", "list", "--format", format); again != got {
					t.Fatal("nondeterministic output")
				}
				if format == "json" {
					var rows []map[string]any
					if err := json.Unmarshal([]byte(got.stdout), &rows); err != nil {
						t.Fatal(err)
					}
					want := make([]map[string]any, 0, len(set))
					for _, r := range set {
						asi := make([]any, len(r.ASI))
						for i, a := range r.ASI {
							asi[i] = a
						}
						want = append(want, map[string]any{"id": r.ID, "title": r.Title, "target": r.Target, "priority": r.Priority, "default_severity": r.Severity.Default, "confidence": r.Confidence, "asi": asi})
					}
					if diff := cmp.Diff(want, rows); diff != "" {
						t.Fatal(diff)
					}
				} else {
					lines := strings.Split(strings.TrimSpace(got.stdout), "\n")
					offset := 1
					if format == "md" {
						offset = 2
					}
					if len(lines) != len(set)+offset {
						t.Fatalf("got %d rows", len(lines))
					}
					for i, r := range set {
						for _, field := range []string{r.ID, r.Title, r.Target, r.Priority, r.Severity.Default, r.Confidence, strings.Join(r.ASI, ", ")} {
							if !strings.Contains(lines[i+offset], field) {
								t.Errorf("%s row missing %q", r.ID, field)
							}
						}
					}
				}
			})
		}
		if got, want := runBinary(t, bin, dir, "rules", "list"), runBinary(t, bin, dir, "rules", "list", "--format", "table"); got != want {
			t.Fatal("default is not table")
		}
	})
	t.Run("show", func(t *testing.T) {
		for _, r := range set {
			got := runBinary(t, bin, dir, "rules", "show", r.ID)
			if got.code != 0 || got.stderr != "" {
				t.Fatalf("%s: exit %d: %s", r.ID, got.code, got.stderr)
			}
			checkShow(t, r, got.stdout)
		}
	})
	// The two layouts ux §2.3 spells out: conditional severity and named
	// ASI categories.
	t.Run("ux header", func(t *testing.T) {
		for id, want := range map[string][]string{
			"SCN-601": {"SCN-601  Agent runs on an untrusted trigger with secrets or a write token", "Target   gha        Default severity  critical (high when gate present)", "OWASP    ASI01 Agent Goal Hijack · ASI03 Identity & Privilege Abuse"},
			"SCN-501": {"SCN-501  Hard-coded secret in MCP server configuration", "Target   mcp        Default severity  high (critical when tracked)", "OWASP    ASI03 Identity & Privilege Abuse"},
		} {
			got := runBinary(t, bin, dir, "rules", "show", id)
			header, _, err := parseShow(got.stdout)
			if err != nil {
				t.Fatalf("%s: %v", id, err)
			}
			if diff := cmp.Diff(want, header); diff != "" {
				t.Errorf("%s header (-want +got):\n%s", id, diff)
			}
		}
	})
	t.Run("SCN-101 remediation", func(t *testing.T) {
		i := slices.IndexFunc(set, func(r *rules.Rule) bool { return r.ID == "SCN-101" })
		if i < 0 || strings.TrimSpace(set[i].Remediation) == "" {
			t.Fatal("SCN-101 must exist with non-empty remediation")
		}
		got := runBinary(t, bin, dir, "rules", "show", "SCN-101")
		if got.code != 0 || got.stderr != "" {
			t.Fatalf("SCN-101: exit %d: %s", got.code, got.stderr)
		}
		_, sections, err := parseShow(got.stdout)
		if err != nil {
			t.Fatal(err)
		}
		fix := slices.IndexFunc(sections, func(s showSection) bool { return s.heading == "Fix" })
		if fix < 0 || fix+1 >= len(sections) || sections[fix+1].heading != "References" {
			t.Fatal("SCN-101: Fix section missing or not followed by References")
		}
		if diff := cmp.Diff(strings.Fields(set[i].Remediation), strings.Fields(strings.Join(sections[fix].body, " "))); diff != "" {
			t.Fatalf("SCN-101 Fix section (-want +got):\n%s", diff)
		}
	})
	t.Run("unknown", func(t *testing.T) {
		got := runBinary(t, bin, dir, "rules", "show", "SCN-999")
		if got.code != 2 || got.stdout != "" || !strings.Contains(got.stderr, "Nearest IDs:") {
			t.Fatalf("got %+v", got)
		}
		ids := regexp.MustCompile(`SCN-[0-9]{3}`).FindAllString(got.stderr, -1)
		if len(ids) == 0 {
			t.Fatal("no suggestions")
		}
		for _, id := range ids {
			if resolved := runBinary(t, bin, dir, "rules", "show", id); resolved.code != 0 {
				t.Errorf("suggestion %s does not resolve", id)
			}
		}
		got = runBinary(t, bin, dir, "rules", "show", "SCN-50")
		if !strings.Contains(got.stderr, "SCN-501") {
			t.Error("nearest spelling missing")
		}
	})
}

// showSection is one block of `rules show`: a heading line and its body
// lines with the two-space indent removed.
type showSection struct {
	heading string
	body    []string
}

// parseShow splits `rules show` output into the three header lines and the
// sections in order. Every body line must carry the two-space indent.
func parseShow(out string) ([]string, []showSection, error) {
	if !strings.HasSuffix(out, "\n") {
		return nil, nil, errors.New("output does not end with a newline")
	}
	blocks := strings.Split(strings.TrimSuffix(out, "\n"), "\n\n")
	header := strings.Split(blocks[0], "\n")
	sections := make([]showSection, 0, len(blocks)-1)
	for _, block := range blocks[1:] {
		lines := strings.Split(block, "\n")
		s := showSection{heading: lines[0]}
		for _, line := range lines[1:] {
			text, ok := strings.CutPrefix(line, "  ")
			if !ok || text == "" || strings.HasPrefix(text, " ") {
				return nil, nil, errors.New("section " + strconv.Quote(lines[0]) + " has a line without the two-space indent")
			}
			s.body = append(s.body, text)
		}
		if len(s.body) == 0 {
			return nil, nil, errors.New("section " + strconv.Quote(lines[0]) + " is empty")
		}
		sections = append(sections, s)
	}
	return header, sections, nil
}

// checkShow asserts the layout of ux §2.3 for r: the header, the
// sections in order, and each section holding its own field.
func checkShow(t *testing.T, r *rules.Rule, out string) {
	t.Helper()
	header, sections, err := parseShow(out)
	if err != nil {
		t.Fatalf("%s: %v", r.ID, err)
	}
	asi := make([]string, 0, len(r.ASI))
	for _, id := range r.ASI {
		if asiNames[id] == "" {
			t.Fatalf("%s: unknown ASI id %s", r.ID, id)
		}
		asi = append(asi, id+" "+asiNames[id])
	}
	if len(header) != 3 || header[0] != r.ID+"  "+r.Title ||
		!strings.HasPrefix(header[1], "Target   "+r.Target+" ") ||
		!strings.Contains(header[1], " Default severity  "+r.Severity.Default) ||
		header[2] != "OWASP    "+strings.Join(asi, " · ") {
		t.Errorf("%s: header %q", r.ID, header)
	}
	headings := make([]string, 0, len(sections))
	got := map[string][]string{}
	for _, s := range sections {
		headings = append(headings, s.heading)
		got[s.heading] = s.body
	}
	wantHeadings := []string{"What is checked", "Why it matters", "False positives", "Fix", "References", "Data lists"}
	if r.Match.Detector != "" {
		wantHeadings = append(wantHeadings, "Detector")
	}
	if diff := cmp.Diff(wantHeadings, headings); diff != "" {
		t.Fatalf("%s: sections (-want +got):\n%s", r.ID, diff)
	}
	for heading, text := range map[string]string{
		"What is checked": r.Description.Checks, "Why it matters": r.Description.Rationale,
		"False positives": r.Description.FalsePositives, "Fix": r.Remediation,
	} {
		if diff := cmp.Diff(strings.Fields(text), strings.Fields(strings.Join(got[heading], " "))); diff != "" {
			t.Errorf("%s: section %q does not hold its own text (-want +got):\n%s", r.ID, heading, diff)
		}
		for _, line := range got[heading] {
			if utf8.RuneCountInString(line)+2 > 100 && strings.Contains(line, " ") {
				t.Errorf("%s: section %q has a line over 100 columns", r.ID, heading)
			}
		}
	}
	var refs []string
	for _, ref := range r.References {
		refs = append(refs, ref.Title+" ("+ref.Kind+")", ref.URL)
	}
	if len(refs) == 0 {
		refs = []string{"none"}
	}
	if diff := cmp.Diff(refs, got["References"]); diff != "" {
		t.Errorf("%s: references (-want +got):\n%s", r.ID, diff)
	}
	if diff := cmp.Diff(yamlDataLists(t, r.ID), got["Data lists"]); diff != "" {
		t.Errorf("%s: data lists (-want +got):\n%s", r.ID, diff)
	}
	if r.Match.Detector != "" {
		if diff := cmp.Diff([]string{r.Match.Detector}, got["Detector"]); diff != "" {
			t.Errorf("%s: detector (-want +got):\n%s", r.ID, diff)
		}
	}
}

// detectorReads are the data lists that a detector reads without its rule
// file naming them: the constants of the detect_gha_*.go files.
var detectorReads = map[string][]string{ //nolint:gochecknoglobals // read-only test oracle
	"SCN-604": {"gha_agent_clis", "gha_untrusted_contexts"},
	"SCN-608": {"gha_agent_credential_inputs"},
}

// yamlDataLists is the oracle of the "Data lists" section, independent of
// the decoded rule: the embedded list names that rules/<id>.yaml names
// outside comment lines and those of detectorReads, sorted, or "none".
func yamlDataLists(t *testing.T, id string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "rules", id+".yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var text strings.Builder
	for line := range strings.Lines(string(data)) {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			text.WriteString(line)
		}
	}
	var names []string
	for _, name := range rules.BuiltinListNames() {
		if regexp.MustCompile(`\b`+regexp.QuoteMeta(name)+`\b`).MatchString(text.String()) ||
			slices.Contains(detectorReads[id], name) {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return []string{"none"}
	}
	return names
}

func TestRulesInvalidInput(t *testing.T) {
	// Positive control: the same entry point accepts valid input, so the
	// rejections below are the command's, not a missing command's.
	for _, args := range [][]string{{"rules", "list", "--format", "json"}, {"rules", "show", "SCN-501"}} {
		var out, errs bytes.Buffer
		if code := cli.Run(t.Context(), args, &out, &errs, cli.Build{}); code != 0 || out.Len() == 0 || errs.Len() != 0 {
			t.Fatalf("%v: code %d, output lengths %d/%d", args, code, out.Len(), errs.Len())
		}
	}
	for _, args := range [][]string{{"rules"}, {"rules", "show"}, {"rules", "show", "SCN-501", "extra"}, {"rules", "list", "extra"}, {"rules", "list", "--format", "bad-value"}, {"rules", "show", strings.Repeat("x", 1<<20)}} {
		var out, errs bytes.Buffer
		if code := cli.Run(t.Context(), args, &out, &errs, cli.Build{}); code != 2 || out.Len() != 0 || strings.Contains(errs.String(), "bad-value") || errs.Len() > 2000 {
			t.Fatalf("invalid input: code %d, output lengths %d/%d", code, out.Len(), errs.Len())
		}
	}
}

// TestRulesWriteFailure: output that is lost or cut off, with or without a
// writer error, exits 3 and says so.
func TestRulesWriteFailure(t *testing.T) {
	for name, stdout := range map[string]io.Writer{"error": rulesBrokenWriter{}, "short write": rulesShortWriter{}} {
		for _, args := range [][]string{{"rules", "list"}, {"rules", "show", "SCN-501"}} {
			var errs bytes.Buffer
			if code := cli.Run(t.Context(), args, stdout, &errs, cli.Build{}); code != 3 || !strings.Contains(errs.String(), "catalogue output failed") {
				t.Errorf("%s: %v: exit %d, want 3; stderr %q", name, args, code, errs.String())
			}
		}
	}
}

type rulesBrokenWriter struct{}

func (rulesBrokenWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

// rulesShortWriter drops the last byte and reports no error.
type rulesShortWriter struct{}

func (rulesShortWriter) Write(p []byte) (int, error) { return max(0, len(p)-1), nil }

// TestRulesOffline (FR-1.18): list and show read only the embedded
// catalogue. The working directory and HOME hold decoy rules, data lists
// and custom rules that would change the output if read, and the process's
// HTTP transport and DNS resolver count every attempt to reach the network.
func TestRulesOffline(t *testing.T) {
	want := map[string]string{}
	run := func(args ...string) (string, int) {
		var out, errs bytes.Buffer
		code := cli.Run(t.Context(), args, &out, &errs, cli.Build{})
		return out.String() + errs.String(), code
	}
	// list covers every rule; show covers a rule the decoys override
	// (SCN-501), one with data lists (SCN-102), one with a detector
	// (SCN-601) and an unknown id.
	commands := [][]string{
		{"rules", "list", "--format", "json"},
		{"rules", "list", "--format", "md"},
		{"rules", "list"},
		{"rules", "show", "SCN-501"},
		{"rules", "show", "SCN-102"},
		{"rules", "show", "SCN-601"},
		{"rules", "show", "SCN-999"},
	}
	for _, args := range commands {
		want[strings.Join(args, " ")], _ = run(args...)
	}

	decoy := t.TempDir()
	const marker = "DECOY-RULE-TEXT"
	decoyRule := "schema: secruna.rule/v1\nid: SCN-900\ntitle: " + marker + "\n"
	decoyList := "list: claude_endpoint_env\nkind: values\nentries:\n  - value: " + marker + "\n"
	for name, content := range map[string]string{
		"rules/SCN-501.yaml":                  strings.Replace(decoyRule, "SCN-900", "SCN-501", 1),
		"rules/SCN-900.yaml":                  decoyRule,
		"rules/data/claude_endpoint_env.yaml": decoyList,
		".secruna/rules/SCN-900.yaml":         decoyRule,
		"home/.secruna/rules/SCN-900.yaml":    decoyRule,
		"home/.config/secruna/rules.yaml":     decoyRule,
	} {
		path := filepath.Join(decoy, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(decoy)
	t.Setenv("HOME", filepath.Join(decoy, "home"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(decoy, "home", ".config"))

	var attempts atomic.Int64
	transport, resolver := http.DefaultTransport, net.DefaultResolver
	t.Cleanup(func() { http.DefaultTransport, net.DefaultResolver = transport, resolver })
	http.DefaultTransport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		attempts.Add(1)
		return nil, errors.New("network denied by test")
	})
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		attempts.Add(1)
		return nil, errors.New("network denied by test")
	}}

	for _, args := range commands {
		got, code := run(args...)
		if strings.Contains(got, marker) || strings.Contains(got, "SCN-900") {
			t.Errorf("%v read a decoy from the working directory or HOME", args)
		}
		if diff := cmp.Diff(want[strings.Join(args, " ")], got); diff != "" {
			t.Errorf("%v output depends on the working directory or HOME (-before +after):\n%s", args, diff)
		}
		if wantCode := map[bool]int{true: 2, false: 0}[args[len(args)-1] == "SCN-999"]; code != wantCode {
			t.Errorf("%v: exit %d, want %d", args, code, wantCode)
		}
	}
	if n := attempts.Load(); n != 0 {
		t.Fatalf("rules commands made %d network attempts", n)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestRulesSourceOffline backs FR-1.18 structurally: the rules command's
// source imports no network, process, file-system or feed package, so it
// can reach only the embedded catalogue through internal/scan/rules.
func TestRulesSourceOffline(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "rules.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	denied := []string{"net", "net/http", "net/url", "os", "os/exec", "io/fs", "path/filepath", "syscall", "github.com/secruna/secruna/internal/scan/feed", "github.com/secruna/secruna/internal/scan/github", "github.com/secruna/secruna/internal/scan/introspect"}
	for _, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(denied, path) || strings.HasPrefix(path, "net/") {
			t.Errorf("rules.go imports %s", path)
		}
	}
}
