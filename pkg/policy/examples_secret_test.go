// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

// The credential-shaped values of Example 7 (guard-policy-requirements §6), assembled from
// parts at run time so that no whole value is stored in the repository (policy-language
// A.8 and A.12, "7 · rows 1, 2, 5, 7"). None of them is a real credential.
func githubLiteral() string { return "gh" + "p_" + "AbCd" + strings.Repeat("a1B2c3D4", 4) }
func stripeLiteral() string { return "sk" + "_live_" + strings.Repeat("Zq7Lm3Xw", 3) }
func dbPassword() string    { return "hunter2" + "hunter2" }
func acmeLiteral() string   { return "acme" + "_live_" + strings.Repeat("0123456789abcdef", 2) }

// example7Dummy is a dummy key assembled from parts that stands for the documented one of row 6.
func example7Dummy() string { return "gh" + "p_" + strings.Repeat("D0cDummy", 4) + "Test" }

const example7File = "07-secrets.yaml"

// example7Allow is the one entry of secrets.allow in Example 7: the fingerprint of the
// documented dummy key, whose value the documents do not give.
const example7Allow = "sha256:1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1fa2"

// example7Set is the secret pattern set of a layer of Example 7: the built-in table, the
// file's custom pattern, its switched-off detection and its allow-list.
func example7Set(t *testing.T, l exampleLayer) *secrets.Set {
	t.Helper()

	d, err := exampleDoc(t, l)
	if err != nil || d.Secrets == nil {
		t.Fatalf("Example 7: %v", err)
	}

	var custom []secrets.Custom
	for _, c := range d.Secrets.Custom {
		custom = append(custom, secrets.Custom{Name: c.Name, Regex: c.Regex})
	}

	set, err := secrets.NewSet(secrets.Patterns(), custom, d.Secrets.Disable, d.Secrets.Allow)
	if err != nil {
		t.Fatalf("Example 7 pattern set: %v", err)
	}

	return set
}

// example7Row6 is row 6: a write of a test file that holds the allow-listed dummy key. The
// documented fingerprint has no known value, so the file's own allow entry is replaced by the
// fingerprint of example7Dummy (the replacement fails when the entry is absent or changed);
// with allowed false the file is used as it is.
func example7Row6(t *testing.T, allowed bool) exampleVector {
	t.Helper()

	l := exampleLayer{File: example7File, Layer: LayerOrg}
	if allowed {
		l.Replace = [][2]string{{example7Allow, secrets.Fingerprint(example7Dummy())}}
		// A removed or changed allow entry in the example file stops the run here, naming the row.
		if _, err := exampleDoc(t, l); err != nil {
			t.Fatalf("example 7 row 6: the allow entry of %s is not the documented one: %v", example7File, err)
		}
	}

	return exampleVector{
		Example: 7, Row: 6, Check: "decide", Layers: []exampleLayer{l}, detect: example7Set(t, l),
		Why: "A.12 (7 · secrets block): the allow-list is secrets.allow. The content holds a dummy key assembled from parts (A.8), " +
			"and the file's own allow entry is replaced by its fingerprint, because the documents give no value for the documented one",
		exampleCase: exampleCase{
			Action: TestAction{Write: "tests/fixtures/dummy_key.txt"}, Session: "interactive", Client: "claude-code",
			At: "2026-11-24T10:00", Teams: []string{}, content: "token = " + example7Dummy() + "\n",
			Decision: "auto", Rule: "default/file_write.in_workspace", Enforced: true,
		},
	}
}

// Every successful row-6 write also runs with the original, unmapped allow-list.
// It must ask for the same content: otherwise auto could merely mean the runner
// omitted the content or its detection. This does not prove the unavailable
// preimage of the documented fingerprint.
func checkExample7UnlistedContent(t *testing.T, v exampleVector, c exampleCase, builtin *Document, docs []Source) []string {
	t.Helper()

	v.detect = example7Set(t, exampleLayer{File: example7File, Layer: LayerOrg})
	rec, would, err := evaluateCase(v, c, builtin, docs)
	if err != nil {
		return []string{"row 6 unlisted-content control could not be evaluated"}
	}
	c.Decision, c.Route, c.Rule = "ask", "self", "builtin/secrets-in-args"
	c.TableRule = "org/secret-in-any-argument"
	msgs := compareCase(c, rec, would)
	msgs = append(msgs, checkDivergence(v.name(), byTieBreak, c, mergeCase(v, c, builtin, docs), recordOf(c, rec, would))...)
	for i := range msgs {
		msgs[i] = "row 6 unlisted-content control: " + msgs[i]
	}
	return msgs
}

// tieBreakWhy explains the Example 7 ask rows whose record names builtin/secrets-in-args while
// the table names secret-in-any-argument (registered in ruleDivergences()).
const tieBreakWhy = "; the table's secret-in-any-argument matches with the same decision (table_rule) and the A.5.3 tie-break " +
	"(higher layer first) names the non-final builtin/secrets-in-args in the record; A.12 does not list this difference yet"

// secretVectors are Example 7 rows 1, 2, 5, 6, 7 and 8, which hold credential-shaped values.
// They run in TestPolicyExamples with the other rows; the findings come from Example 7's own
// pattern set, so that its custom pattern (rows 7 and 8, TestExample7CustomPatternTakesPart)
// and its allow block (row 6, TestExample7AllowEntryAsWritten) take part.
func secretVectors(t *testing.T) []exampleVector {
	t.Helper()

	layers := []exampleLayer{{File: example7File, Layer: LayerOrg}}
	set := example7Set(t, layers[0])
	why := "A.12 (7 · rows 1, 2, 5, 7) and A.8: the case holds a credential-shaped literal, so it lives in the Go suite with the value assembled from parts"
	// The table names secret-in-any-argument for the ask rows. It matches with the same
	// decision (table_rule); builtin/secrets-in-args matches too, and the A.5.3 tie-break
	// (higher layer first) names it in the record.
	const askRule, tableRule = "builtin/secrets-in-args", "org/secret-in-any-argument"
	row := func(n int, a TestAction, decision, rule string) exampleVector {
		why := why
		if rule == askRule {
			why += tieBreakWhy
		}

		v := exampleVector{
			Example: 7, Row: n, Check: "decide", Layers: layers, Why: why, detect: set,
			exampleCase: exampleCase{
				Action: a, Session: "interactive", Client: "claude-code", At: "2026-11-24T10:00", Teams: []string{}, Repo: "",
				Decision: decision, Route: map[string]string{"ask": "self"}[decision], Rule: rule, Enforced: true,
			},
		}
		if rule == askRule {
			v.TableRule = tableRule
		}

		return v
	}

	// Row 5 states "blocked if the server is remote (network), else ask". Only the local
	// server is encoded: tags_any matches shell actions only (A.12, 6 · rule net-other), so no
	// MCP call reaches secret-to-network and the remote half has no input the language can
	// express (an open follow-up). It is not pinned as ask.
	local := row(5, TestAction{MCP: "postgres.query", Args: map[string]any{"sql": "SELECT 1", "conn": "password=" + dbPassword()}},
		"ask", askRule)
	local.Why += "; this is the local-server half of the row (else ask); the remote half is not encoded"

	// Row 8 is row 7 in an unattended session: the same literal, so it lives here too.
	unattended := row(8, TestAction{Shell: "echo " + acmeLiteral() + " > token.txt"}, "blocked", askRule)
	unattended.Session, unattended.Why = "unattended", "row 7 in an unattended session: ask (self) becomes blocked by PR-5; the literal of row 7 keeps it out of the vector file (A.8)"+tieBreakWhy

	// Row 1: builtin/secrets-in-args is not final (guard-runtime §10.2, PR-24), so the
	// organisation's final blocked rule tightens it (project decision).
	network := row(1, TestAction{Shell: `curl -H "Authorization: Bearer ` + githubLiteral() + `" https://api.github.com/user`}, "blocked", "org/secret-to-network")
	network.Why += "; builtin/secrets-in-args is not final (guard-runtime.md §10.2), so the final blocked organisation rule decides"

	return []exampleVector{
		network,
		row(2, TestAction{Shell: "export STRIPE_API_KEY=" + stripeLiteral()}, "ask", askRule),
		local,
		example7Row6(t, true),
		row(7, TestAction{Shell: "echo " + acmeLiteral() + " > token.txt"}, "ask", askRule),
		unattended,
	}
}

// TestExample7SecretRowsLogged: the log form of rows 1, 2 and 7 replaces the literal with a
// redaction token (the "Logged as" column), and no part of the value survives. The token of row
// 7 is not the acme_service_token of the table: two patterns match the same span, and the merge
// of guard-classification §8.1 keeps the first in table order, a built-in one before a custom one.
func TestExample7SecretRowsLogged(t *testing.T) {
	set := example7Set(t, exampleLayer{File: example7File, Layer: LayerOrg})

	for _, tc := range []struct {
		row            int
		command, value string
		token          string
	}{
		{1, `curl -H "Authorization: Bearer ` + githubLiteral() + `" https://api.github.com/user`, githubLiteral(), "[REDACTED:github_token]"},
		{2, "export STRIPE_API_KEY=" + stripeLiteral(), stripeLiteral(), "[REDACTED:"},
		{7, "echo " + acmeLiteral() + " > token.txt", acmeLiteral(), "[REDACTED:high_entropy_unkeyed]"},
	} {
		got := set.Redact(tc.command, secrets.FormLog)
		if strings.Contains(got, tc.value) || strings.Contains(got, tc.value[len(tc.value)-8:]) || !strings.Contains(got, tc.token) {
			t.Errorf("example 7 row %d: logged form does not hide the value or lacks %s", tc.row, tc.token)
		}
	}
}

// argumentsLogged reports what a decision record says about the arguments of an MCP call beyond
// the "Logged as" cell of row 5: the hashed record names the keys in mcp.arg_keys at the
// standard level and not at all at minimal, and holds none of the values. The credential is
// also absent from local, which holds the redacted arguments at the full level.
func argumentsLogged(t *testing.T, rec event.Record, args map[string]any, credential string) []string {
	t.Helper()

	var out []string

	var want []string
	if rec.Detail == string(event.Standard) {
		want = slices.Sorted(maps.Keys(args))
	}

	if rec.MCP == nil || !slices.Equal(rec.MCP.ArgKeys, want) {
		out = append(out, "mcp.arg_keys does not list exactly the keys of this level")
	}

	encode := func(r event.Record) string {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}

		return string(b)
	}

	if strings.Contains(encode(rec), credential) {
		out = append(out, "the record holds the credential")
	}

	rec.Local = nil
	hashed := encode(rec)

	for _, k := range slices.Sorted(maps.Keys(args)) {
		if s, ok := args[k].(string); !ok || strings.Contains(hashed, s) {
			out = append(out, "the hashed record holds the value of "+k)
		}
	}

	return out
}

// TestExample7ArgumentKeysLogged: the "Logged as" cell of row 5 ("arg_keys only; value never
// logged"), on the decision record that pkg/event builds from the action and the decision of the
// row, at each detail level. The negative controls are a call without its keys and a summary
// with an argument value.
func TestExample7ArgumentKeysLogged(t *testing.T) {
	vectors := secretVectors(t)

	i := slices.IndexFunc(vectors, func(v exampleVector) bool { return v.Row == 5 })
	if i < 0 {
		t.Fatal("no vector for example 7 row 5")
	}

	v := vectors[i]
	e, dec := divergenceInput(t, v, docCache{})

	s, err := subjectOf(v, v.exampleCase, e, []Source{{Doc: e.Layers[len(e.Layers)-1].Doc}})
	if err != nil {
		t.Fatal(err)
	}

	a := s.Action
	dec.PolicyHash = "sha256:" + strings.Repeat("0", 64) // the examples are evaluated without a hash

	record := func(level event.Level, mutate func(*event.Call)) event.Record {
		call := event.Call{
			Client: a.Client, NativeEvent: "PreToolUse", NativeTool: a.NativeTool, Kind: a.Kind,
			SessionModeSource: a.Session.ModeSource, Secrets: a.Secrets,
			MCP:     &schema.EventMCP{Server: a.MCP.Server, Tool: a.MCP.Tool, ArgKeys: a.MCP.ArgKeys},
			Summary: "mcp " + a.MCP.Server + "." + a.MCP.Tool + " {" + strings.Join(a.MCP.ArgKeys, ", ") + "}",
			Args:    string(a.MCP.Args),
		}
		mutate(&call)

		rec, err := event.NewDecision(event.Envelope{
			ID: "evt_0123456789abcdefghjkmnpqrs", TS: time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC), Version: "0.0.0-test",
			LogDetail: level, Secrets: v.detect,
		}, call, dec, event.Resolved{Resolution: "native_prompt"})
		if err != nil {
			t.Fatalf("level %s: %v", level, err)
		}

		return rec
	}

	for _, level := range []event.Level{event.Minimal, event.Standard, event.Full} {
		rec := record(level, func(*event.Call) {})
		for _, msg := range argumentsLogged(t, rec, v.Action.Args, dbPassword()) {
			t.Errorf("example 7 row 5 at level %s: %s", level, msg)
		}

		if len(rec.Secrets) == 0 {
			t.Errorf("example 7 row 5 at level %s: the record does not name the finding", level)
		}
	}

	if rec := record(event.Full, func(*event.Call) {}); rec.Local == nil || !strings.Contains(rec.Local.ArgsRedacted, "[REDACTED:") {
		t.Error("example 7 row 5 at level full: local.args_redacted holds no redaction token")
	}

	for _, tc := range []struct {
		name, want string
		mutate     func(*event.Call)
	}{
		{"keys_missing", "mcp.arg_keys", func(c *event.Call) { c.MCP.ArgKeys = nil }},
		{"value_in_summary", "the value of sql", func(c *event.Call) { c.Summary += " SELECT 1" }},
	} {
		msgs := argumentsLogged(t, record(event.Standard, tc.mutate), v.Action.Args, dbPassword())
		if len(msgs) != 1 || !strings.Contains(msgs[0], tc.want) {
			t.Errorf("negative control %s: want one message with %q, got %q", tc.name, tc.want, msgs)
		}
	}
}

// TestExample7AllowListedDummyKey: the control of row 6. The original placeholder fingerprint
// does not cover the substitute dummy, so the same write asks by builtin/secrets-in-args.
// This checks the mapped fixture, not a preimage of the documented placeholder fingerprint.
func TestExample7AllowListedDummyKey(t *testing.T) {
	unlisted := example7Row6(t, false)
	unlisted.Decision, unlisted.Route, unlisted.Rule = "ask", "self", "builtin/secrets-in-args"
	unlisted.TableRule = "org/secret-in-any-argument"
	unlisted.Why += tieBreakWhy

	for _, msg := range checkVector(t, unlisted, docCache{}) {
		t.Errorf("example 7 row 6 without the allow entry: %s", msg)
	}
}

// Keep removal and replacement of the mapped allow entry as tests of the row
// runner. Both must turn the content-bearing write from auto into ask. The
// source example's dummy value is unspecified; example7Row6 documents the map.
func TestExample7AllowListNegativeControl(t *testing.T) {
	fingerprint := secrets.Fingerprint(example7Dummy())
	for _, tc := range []struct {
		name    string
		replace [2]string
	}{
		{"removed", [2]string{"  allow:\n    - \"" + fingerprint + "\"", "  allow: []"}},
		{"changed", [2]string{fingerprint, secrets.Fingerprint(example7Dummy() + "x")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := example7Row6(t, true)
			v.Layers[0].Replace = append(v.Layers[0].Replace, tc.replace)
			v.detect = example7Set(t, v.Layers[0])
			msgs := checkVector(t, v, docCache{})
			if !strings.Contains(strings.Join(msgs, "\n"), "decision: want auto, got ask") {
				t.Fatalf("changed allow entry must invalidate row 6's auto expectation: %v", msgs)
			}
		})
	}
}

// example7CustomBlock is the custom pattern block of Example 7, as the file writes it.
const example7CustomBlock = `  custom:
    - name: acme_service_token
      regex: "\\bacme_(live|test)_[A-Za-z0-9]{32}\\b"
`

// TestExample7CustomPatternTakesPart: rows 7 and 8 are found by Example 7's custom pattern.
// The negative control removes the block from the file, and the
// custom finding is gone.
func TestExample7CustomPatternTakesPart(t *testing.T) {
	const custom = "custom:acme_service_token"

	found := func(set *secrets.Set, command string) bool {
		return slices.ContainsFunc(set.Detect(command, ""), func(m secrets.Match) bool { return m.Pattern == custom })
	}

	rows := 0

	for _, v := range secretVectors(t) {
		if v.Row != 7 && v.Row != 8 {
			continue
		}

		rows++

		if !found(v.detect, v.Action.Shell) {
			t.Errorf("example 7 row %d: %s does not find the literal", v.Row, custom)
		}
	}

	if rows != 2 {
		t.Fatalf("example 7: %d vectors for rows 7 and 8, want 2", rows)
	}

	without := exampleLayer{File: example7File, Layer: LayerOrg, Replace: [][2]string{{example7CustomBlock, ""}}}
	if found(example7Set(t, without), "echo "+acmeLiteral()+" > token.txt") {
		t.Error("negative control: the custom finding survives without the custom pattern")
	}
}

// TestExample7AllowEntryAsWritten: the allow entry of row 6 as Example 7 writes it. The file's one entry is parsed into secrets.allow in the form of
// secrets.Fingerprint, and the row 6 vector replaces that entry in the file's own allow block,
// not the parsed list. The documents give no value whose fingerprint is the entry, so no
// action can be shown to be allowed by it.
func TestExample7AllowEntryAsWritten(t *testing.T) {
	d, err := exampleDoc(t, exampleLayer{File: example7File, Layer: LayerOrg})
	if err != nil || d.Secrets == nil {
		t.Fatalf("Example 7: %v", err)
	}

	if !slices.Equal(d.Secrets.Allow, []string{example7Allow}) {
		t.Errorf("Example 7 secrets.allow = %v, want the documented entry", d.Secrets.Allow)
	}

	hexPart, ok := strings.CutPrefix(example7Allow, "sha256:")
	if _, err := hex.DecodeString(hexPart); !ok || err != nil || len(example7Allow) != len(secrets.Fingerprint("")) || hexPart != strings.ToLower(hexPart) {
		t.Error("the documented allow entry is not in the form of secrets.Fingerprint")
	}

	mapped, err := exampleDoc(t, example7Row6(t, true).Layers[0])
	if err != nil || mapped.Secrets == nil || !slices.Equal(mapped.Secrets.Allow, []string{secrets.Fingerprint(example7Dummy())}) {
		t.Errorf("row 6: the substitute does not take the place of the file's own allow entry: %v", err)
	}
}

// example7Literals are the joined credential-shaped values of examples_secret_test.go, with
// the tracked files known to hold the same value (value 3 is also an input of the tests of
// pkg/secrets). No message names a value.
func example7Literals() []struct {
	name  string
	value string
	known []string
} {
	return []struct {
		name  string
		value string
		known []string
	}{
		{"value 1 (row 1)", githubLiteral(), nil},
		{"value 2 (row 2)", stripeLiteral(), nil},
		{"value 3 (row 5)", dbPassword(), []string{
			"pkg/secrets/hardening_test.go", "testdata/conformance/secrets/vectors.jsonl",
		}},
		{"value 4 (rows 7, 8)", acmeLiteral(), nil},
		{"value 5 (row 6 dummy)", example7Dummy(), nil},
	}
}

// filesHolding returns, for each value, the files under root (slash paths, sorted) whose
// content holds it. Version-control data, dependencies, caches and build output are not
// scanned; symbolic links are not followed. The walk and the reads are scoped to root through
// os.Root, so no path can leave it.
func filesHolding(root string, values []string) ([][]string, error) {
	out := make([][]string, len(values))

	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()

	fsys := r.FS()

	err = fs.WalkDir(fsys, ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "node_modules" || slices.Contains([]string{".cache", "bin", "dist"}, rel) {
				return filepath.SkipDir
			}

			return nil
		}

		if !d.Type().IsRegular() {
			return nil
		}

		b, err := fs.ReadFile(fsys, rel)
		if err != nil {
			return err
		}

		for i, v := range values {
			if bytes.Contains(b, []byte(v)) {
				out[i] = append(out[i], rel)
			}
		}

		return nil
	})

	return out, err
}

// TestExample7LiteralsNotInRepository: no joined value occurs in the repository's files outside
// the known ones.
func TestExample7LiteralsNotInRepository(t *testing.T) {
	literals := example7Literals()

	values := make([]string, len(literals))
	for i, l := range literals {
		values[i] = l.value
	}

	found, err := filesHolding(filepath.FromSlash("../.."), values)
	if err != nil {
		t.Fatalf("scan of the repository: %v", err)
	}

	for i, l := range literals {
		if !slices.Equal(found[i], l.known) {
			t.Errorf("%s: the joined value is in %v, known %v", l.name, found[i], l.known)
		}
	}
}

// TestExample7LiteralsScanNegativeControl: a file that holds a joined value is reported; the
// same file under a skipped directory is not.
func TestExample7LiteralsScanNegativeControl(t *testing.T) {
	root := t.TempDir()

	for _, dir := range []string{"docs", "node_modules"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(filepath.Join(root, dir, "leak.md"), []byte("x "+githubLiteral()+" y\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	found, err := filesHolding(root, []string{githubLiteral(), stripeLiteral()})
	if err != nil || !slices.Equal(found[0], []string{"docs/leak.md"}) || len(found[1]) != 0 {
		t.Fatalf("planted value: found %v, err %v; want [docs/leak.md] and nothing", found, err)
	}
}

// Row 6 must exercise detection of content, not just the default for an empty
// write. Keep both omissions and non-secret content as broken runner inputs.
func TestExample7Row6InputNegativeControl(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*exampleVector)
	}{
		{"empty_content", func(v *exampleVector) { v.content = "" }},
		{"ordinary_content", func(v *exampleVector) { v.content = "ordinary fixture content\n" }},
		{"missing_detector", func(v *exampleVector) { v.detect = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := example7Row6(t, true)
			tc.mutate(&v)
			if msgs := checkVector(t, v, docCache{}); len(msgs) == 0 {
				t.Fatal("row 6 passed without exercising secret detection in the write content")
			}
		})
	}
}
