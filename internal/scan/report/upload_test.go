// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
	"github.com/secruna/secruna/pkg/schema"
)

const (
	examplesDir     = "../../../docs/examples/scan"
	uploadCorpusDir = "../../../testdata/fixtures/corpus"
	// uploadMinLeak is the shortest run of characters of a planted secret
	// that counts as a leak (scan-engine §13.5).
	uploadMinLeak = 8
	// plantedHost and plantedExecutable stand in for the host name and an
	// absolute program path of a real run; the projection must drop both.
	plantedHost = "workstation-17.example.test"
	// plantedUserDir is a home directory name with a space, as a user name
	// gives it; no word of it may reach the projection.
	plantedUserDir = "Plantedfirst Plantedlast"
	// uploadMinContent is the shortest trimmed line of a fixture file, and
	// uploadMinValue the shortest env or header value, that the corpus test
	// looks for inside every string of the projection.
	uploadMinContent = 8
	uploadMinValue   = 4
)

// exampleUploadFields are the evidence fields marked upload: true for the
// rules of the documentation example (docs/examples/scan/gen_examples.py).
var exampleUploadFields = map[string][]string{ //nolint:gochecknoglobals // immutable test data
	"SCN-602": {"workflow", "job", "trigger", "checkout_kind", "agent"},
	"SCN-601": {"workflow", "job", "trigger", "agent", "permissions", "secrets_referenced", "gate", "id_token_write"},
	"SCN-501": {"server", "client", "field", "git_tracked"},
	"SCN-101": {"event", "matcher", "handler_type", "command_sha256", "runs_tracked_script", "git_tracked"},
	"SCN-502": {"server", "runner", "package", "version_spec", "auto_yes", "launch_id"},
	"SCN-506": {"server", "client", "rule_or_key", "branch"},
	"SCN-509": {"server", "client", "scope", "identified_by_package", "identified_by_url", "readonly"},
	"SCN-606": {"workflow", "job", "action", "ref", "ref_kind"},
	"SCN-704": {"unprotected_paths", "codeowners_file"},
}

func readJSON(t *testing.T, path string, v any) {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if err := json.Unmarshal(data, v); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
}

// generic re-decodes JSON into maps and slices so that comparisons ignore
// member order and formatting.
func generic(t *testing.T, data []byte) any {
	t.Helper()

	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("decode: %v", err)
	}

	return v
}

// TestUploadProjectionExample: the projection of the example result equals
// the example upload request and validates against secruna.scan/v1
// (scan-engine §10.5).
func TestUploadProjectionExample(t *testing.T) {
	var res schema.Result
	readJSON(t, filepath.Join(examplesDir, "scan-result.json"), &res)

	var want struct {
		ClientScanID string          `json:"client_scan_id"`
		Scan         json.RawMessage `json:"scan"`
	}
	readJSON(t, filepath.Join(examplesDir, "upload-request.json"), &want)

	up, err := report.UploadProjection(res, func(id string) []string { return exampleUploadFields[id] })
	if err != nil {
		t.Fatalf("UploadProjection: %v", err)
	}

	body, err := report.UploadRequest(want.ClientScanID, up)
	if err != nil {
		t.Fatalf("UploadRequest: %v", err)
	}

	var got struct {
		ClientScanID string          `json:"client_scan_id"`
		Scan         json.RawMessage `json:"scan"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode request: %v", err)
	}

	if got.ClientScanID != want.ClientScanID {
		t.Errorf("client_scan_id = %q, want %q", got.ClientScanID, want.ClientScanID)
	}

	if d := cmp.Diff(generic(t, want.Scan), generic(t, got.Scan)); d != "" {
		t.Errorf("projection differs from upload-request.json (-want +got):\n%s", d)
	}

	if err := schema.Validate(schema.ScanV1, got.Scan); err != nil {
		t.Errorf("projection does not validate against secruna.scan/v1: %v", err)
	}
}

// TestUploadProjectionFailsClosed: a rule the caller does not know keeps no
// evidence field, a severity modifier loses its note, and the free texts are
// replaced (scan-engine §10.5).
func TestUploadProjectionFailsClosed(t *testing.T) {
	ev := `{"server":"docs","command_redacted":"node x.js","severity_modifiers":[{"modifier":"m","from":"high","to":"critical","note":"free text"}]}`
	res := schema.Result{
		Schema:   "secruna.scan/v1",
		Run:      json.RawMessage(`{"roots":["/abs/root"],"host":"h","scope":"repo"}`),
		Units:    json.RawMessage(`[{"id":"u","root":"/abs/root"}]`),
		Findings: []schema.Finding{{RuleID: "SCN-999", Title: "T", Message: "M /abs/root", Remediation: "R", Evidence: json.RawMessage(ev)}},
		Suppressed: []schema.Suppressed{{Finding: schema.Finding{
			RuleID: "SCN-502", Title: "T2", Message: "M2", Remediation: "R2", Evidence: json.RawMessage(ev),
		}}},
		Diagnostics: []schema.Diagnostic{{Code: "parse_error", Message: "secret near here"}},
		NotAssessed: []schema.NotAssessed{{Reason: "input_unparsed", Detail: "detail text"}},
	}

	up, err := report.UploadProjection(res, func(id string) []string {
		if id == "SCN-502" {
			return []string{"server"}
		}

		return nil
	})
	if err != nil {
		t.Fatalf("UploadProjection: %v", err)
	}

	f, s := up.Findings[0], up.Suppressed[0].Finding
	mods := `"severity_modifiers":[{"from":"high","modifier":"m","to":"critical"}]`
	checks := []struct{ name, got, want string }{
		{"unknown rule evidence", string(f.Evidence), `{` + mods + `}`},
		{"known rule evidence", string(s.Evidence), `{"server":"docs",` + mods + `}`},
		{"message", f.Message + "|" + s.Message, "T|T2"},
		{"remediation", f.Remediation + s.Remediation, ""},
		{"diagnostic", up.Diagnostics[0].Message, "parse_error"},
		{"not assessed", up.NotAssessed[0].Detail, ""},
		{"units", string(up.Units), `[{"id":"u"}]`},
		{"run", string(up.Run), `{"projection":"upload","scope":"repo"}`},
	}

	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %s, want %s", c.name, c.got, c.want)
		}
	}

	if string(res.Findings[0].Evidence) != ev {
		t.Error("UploadProjection changed its input")
	}

	for _, bad := range []json.RawMessage{json.RawMessage(`[1]`), json.RawMessage(`{"severity_modifiers":"x"}`)} {
		in := schema.Result{Run: json.RawMessage(`{}`), Units: json.RawMessage(`[]`), Findings: []schema.Finding{{RuleID: "SCN-502", Evidence: bad}}}
		if _, err := report.UploadProjection(in, func(string) []string { return nil }); err == nil {
			t.Errorf("evidence %s: no error", bad)
		}
	}
}

// TestUploadProjectionExecuted: run.executed keeps only the program's base
// name, also when its path holds spaces or another argument holds a path
// (scan-engine §10.5: no absolute path).
func TestUploadProjectionExecuted(t *testing.T) {
	executed := []string{
		"/Users/Jane Doe/.local/bin/claude --version",
		`C:\Program Files\Jane Doe\codex.exe --version`,
		"/opt/tools/gemini --version",
		"node /Users/jdoe/s.js",
		"/Users/Jane Doe/bin/claude --flag /home/jdoe/x",
		"cursor",
	}
	want := []string{"claude --version", "codex.exe --version", "gemini --version", "s.js", "x", "cursor"}

	raw, err := json.Marshal(map[string]any{"executed": executed})
	if err != nil {
		t.Fatal(err)
	}

	up, err := report.UploadProjection(schema.Result{Run: raw, Units: json.RawMessage(`[]`)}, func(string) []string { return nil })
	if err != nil {
		t.Fatalf("UploadProjection: %v", err)
	}

	var run struct {
		Executed []string `json:"executed"`
	}
	if err := json.Unmarshal(up.Run, &run); err != nil {
		t.Fatal(err)
	}

	if d := cmp.Diff(want, run.Executed); d != "" {
		t.Errorf("run.executed (-want +got):\n%s", d)
	}

	for _, needle := range []string{"Jane", "Doe", "jdoe", "Users", "/", `\`} {
		if strings.Contains(strings.Join(run.Executed, "|"), needle) {
			t.Errorf("run.executed holds %q: %q", needle, run.Executed)
		}
	}
}

// TestUploadRequestLimits: the request refuses a projection above 5 MiB, a
// client scan id that is not a UUIDv7, and a result that is not a projection.
func TestUploadRequestLimits(t *testing.T) {
	const id = "0193f1a2-7c4e-7d10-8b2a-5e6f7a8b9c0d"

	var res schema.Result
	readJSON(t, filepath.Join(examplesDir, "scan-result.json"), &res)

	up, err := report.UploadProjection(res, func(id string) []string { return exampleUploadFields[id] })
	if err != nil {
		t.Fatal(err)
	}

	if _, err := report.UploadRequest(id, up); err != nil {
		t.Fatalf("small request: %v", err)
	}

	big := up
	big.Inventory = json.RawMessage(`"` + strings.Repeat("a", report.MaxUploadBytes) + `"`)
	if _, err := report.UploadRequest(id, big); !errors.Is(err, report.ErrUploadTooLarge) {
		t.Errorf("6 MiB request: err = %v, want ErrUploadTooLarge", err)
	}

	if _, err := report.UploadRequest("0193f1a2-7c4e-4d10-8b2a-5e6f7a8b9c0d", up); err == nil {
		t.Error("UUIDv4 accepted as client_scan_id")
	}

	if _, err := report.UploadRequest(id, res); err == nil {
		t.Error("a full result accepted as an upload projection")
	}

	invalid := up
	invalid.Schema = "secruna.scan/v0"
	if _, err := report.UploadRequest(id, invalid); err == nil {
		t.Error("a projection that does not validate accepted")
	}
}

// TestUploadRequestBoundary: a valid projection whose request is exactly
// 5 MiB, the largest that Control accepts, is built; one byte more is refused.
func TestUploadRequestBoundary(t *testing.T) {
	const id = "0193f1a2-7c4e-7d10-8b2a-5e6f7a8b9c0d"

	var res schema.Result
	readJSON(t, filepath.Join(examplesDir, "scan-result.json"), &res)

	up, err := report.UploadProjection(res, func(string) []string { return nil })
	if err != nil {
		t.Fatal(err)
	}

	padded := func(n int) schema.Result {
		out := up
		out.Findings = slices.Clone(up.Findings)
		out.Findings[0].Evidence = json.RawMessage(`{"pad":"` + strings.Repeat("a", n) + `"}`)

		return out
	}

	small, err := report.UploadRequest(id, padded(0))
	if err != nil {
		t.Fatal(err)
	}

	fill := report.MaxUploadBytes - len(small)

	body, err := report.UploadRequest(id, padded(fill))
	if err != nil || len(body) != report.MaxUploadBytes {
		t.Fatalf("request of the limit: %d bytes, err = %v, want %d bytes", len(body), err, report.MaxUploadBytes)
	}

	if _, err := report.UploadRequest(id, padded(fill+1)); !errors.Is(err, report.ErrUploadTooLarge) {
		t.Errorf("one byte over the limit: err = %v, want ErrUploadTooLarge", err)
	}
}

// uploadFixture is one materialised corpus fixture and what it plants.
type uploadFixture struct {
	work, repo, home string
	secrets          []string
	// lines are the trimmed lines of the fixture files of at least
	// uploadMinContent characters: file content.
	lines []string
	// values are the values of env and headers objects of the JSON files.
	values []string
}

func undotPath(p string) string {
	parts := strings.Split(p, "/")
	for i, s := range parts {
		if strings.HasSuffix(s, ".fixture.md") {
			parts[i] = strings.TrimSuffix(s, ".fixture.md") + ".md"
		} else if rest, ok := strings.CutPrefix(s, "dot-"); ok {
			parts[i] = "." + rest
		}
	}

	return filepath.FromSlash(strings.Join(parts, "/"))
}

func collectValues(v any, under bool, out *[]string) {
	switch x := v.(type) {
	case map[string]any:
		for k, c := range x {
			collectValues(c, k == "env" || k == "headers" || under, out)
		}
	case []any:
		for _, c := range x {
			collectValues(c, under, out)
		}
	case string:
		if under && len(x) >= uploadMinValue {
			*out = append(*out, x)
		}
	}
}

func materialise(t *testing.T, src string) uploadFixture {
	t.Helper()

	work := t.TempDir()
	fx := uploadFixture{work: work, repo: filepath.Join(work, "repo"), home: filepath.Join(work, "home")}

	for _, part := range []struct{ from, to string }{{"tree", fx.repo}, {"home", fx.home}} {
		root := filepath.Join(src, part.from)
		if err := os.MkdirAll(part.to, 0o750); err != nil {
			t.Fatal(err)
		}

		in, err := os.OpenRoot(root)
		if err != nil {
			continue // a fixture without a home part
		}
		defer func() { _ = in.Close() }()

		out, err := os.OpenRoot(part.to)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = out.Close() }()

		err = fs.WalkDir(in.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}

			data, err := in.ReadFile(rel)
			if err != nil {
				return err
			}

			data, values, err := ruletest.Expand(data, filepath.ToSlash(filepath.Join(root, rel)))
			if err != nil {
				return err
			}
			fx.secrets = append(fx.secrets, values...)

			for _, line := range strings.Split(string(data), "\n") {
				if line = strings.TrimSpace(line); len(line) >= uploadMinContent {
					fx.lines = append(fx.lines, line)
				}
			}

			var doc any
			if json.Unmarshal(data, &doc) == nil {
				collectValues(doc, false, &fx.values)
			}

			target := undotPath(rel)
			if err := out.MkdirAll(filepath.Dir(target), 0o750); err != nil {
				return err
			}

			return out.WriteFile(target, data, 0o600)
		})
		if err != nil {
			t.Fatalf("materialise %s: %v", src, err)
		}
	}

	spec, err := os.ReadFile(filepath.Join(src, "tree.git-index.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	s, err := gitindex.ParseSpec(spec)
	if err != nil {
		t.Fatal(err)
	}

	files, err := gitindex.Synthesize(s)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.MkdirAll(filepath.Join(fx.repo, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}

	for name, data := range map[string][]byte{"config": []byte("[remote \"origin\"]\n\turl = https://github.com/acme/fixture.git\n"), "index": files.Index} {
		if err := os.WriteFile(filepath.Join(fx.repo, ".git", name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	return fx
}

// jsonForm is s as it appears inside a JSON string.
func jsonForm(t *testing.T, s string) string {
	t.Helper()

	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}

	return string(data[1 : len(data)-1])
}

// homeFS is the file system of the user unit of a fixture: the files below home, and nothing else of
// the machine that runs the test (its own home, managed settings in system directories).
type homeFS struct{ home string }

func (h homeFS) check(op, name string) error {
	if rel, err := filepath.Rel(h.home, name); err != nil || !filepath.IsLocal(rel) {
		return &fs.PathError{Op: op, Path: name, Err: fs.ErrNotExist}
	}

	return nil
}

func (h homeFS) ReadDir(name string, _ int) ([]fs.DirEntry, error) {
	if err := h.check("readdir", name); err != nil {
		return nil, err
	}

	return os.ReadDir(name) //nolint:wrapcheck // the walker classifies fs errors
}

func (h homeFS) Lstat(name string) (fs.FileInfo, error) {
	if err := h.check("lstat", name); err != nil {
		return nil, err
	}

	return os.Stat(name) //nolint:wrapcheck // the walker classifies fs errors
}

func (h homeFS) Open(name string) (io.ReadCloser, error) {
	if err := h.check("open", name); err != nil {
		return nil, err
	}

	return os.Open(name) //nolint:wrapcheck // the walker classifies fs errors
}

func (h homeFS) isDir(name string) bool {
	fi, err := h.Lstat(name)

	return err == nil && fi.IsDir()
}

// corpusResult scans a fixture, its repository and its home, with every built-in rule and assembles
// the result with absolute roots, a host name and an absolute program path, as a non-deterministic
// run on a real machine would. Neither the environment nor the home of the test process is read.
func corpusResult(t *testing.T, fx uploadFixture, all []*rules.Rule) schema.Result {
	t.Helper()

	home := homeFS{fx.home}

	r, err := engine.Scan(t.Context(), engine.Options{
		Paths: []string{fx.repo}, Home: fx.home, Rules: all, Scope: "all",
		User: &engine.UserEnv{
			Env: paths.Env{OS: runtime.GOOS, Home: fx.home, LookupEnv: func(string) (string, bool) { return "", false }, Exists: home.isDir},
			FS:  home,
		},
	})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	in := report.Input{
		Tool: report.Tool{Version: "0.1.0", RulesVersion: "2026.11", RulesCount: len(all), Feed: report.Feed{Version: 1, PublishedAt: "2026-11-01T00:00:00.000Z", Source: "embedded"}},
		Run: report.Run{
			Scope: "all", Mode: "local", Complete: r.Complete, IncompleteReason: r.IncompleteReason, FailOn: "high",
			Flags: []string{"--scope", "--detect-versions"}, Roots: []string{fx.repo, fx.home}, Host: plantedHost,
			Executed: []string{filepath.Join(fx.home, plantedUserDir, "bin", "claude") + " --version"},
		},
		Findings: r.Findings, Diagnostics: r.Diagnostics, NotAssessed: r.NotAssessed,
	}

	for _, u := range r.Units {
		unit := report.Unit{ID: u.ID, Kind: "repository", FilesExamined: u.FilesExamined, Root: fx.repo}
		if u.ID == engine.UserUnit {
			unit.Kind, unit.Root = "user", fx.home
		}

		in.Units = append(in.Units, unit)
	}

	known := []string{"claude-code", "claude-desktop", "codex", "copilot", "cursor", "gemini-cli", "generic", "github-actions", "vscode", "windsurf"}
	for _, n := range r.Nodes {
		if n.File != "" && slices.Contains(known, n.Client) {
			in.Nodes = append(in.Nodes, n)
		}
	}

	for _, f := range r.ConfigFiles {
		if slices.Contains(known, f.Client) {
			in.ConfigFiles = append(in.ConfigFiles, report.ConfigFile{Unit: f.Unit, Client: f.Client, Scope: f.Scope, Path: f.Path, AlsoReadBy: f.AlsoReadBy})
		}
	}

	res, err := report.Assemble(in)
	if err != nil {
		t.Fatalf("assemble: %v", err)
	}

	return res
}

// TestCorpusResultHome: the user unit of a corpus result is the home of the fixture. The configuration
// in the home of the test process, or in the directory a client's variable names, changes nothing.
func TestCorpusResultHome(t *testing.T) {
	var cat rules.Catalogue

	all, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}

	fx := materialise(t, filepath.Join(uploadCorpusDir, "multi-client"))

	foreign := t.TempDir()
	if err := os.MkdirAll(filepath.Join(foreign, ".cursor"), 0o750); err != nil {
		t.Fatal(err)
	}

	mcp := []byte(`{"mcpServers":{"foreign-home":{"command":"npx","args":["-y","example-files-server"]}}}`)
	for _, name := range []string{".claude.json", ".cursor/mcp.json"} {
		if err := os.WriteFile(filepath.Join(foreign, filepath.FromSlash(name)), mcp, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	render := func(home, claude string) []byte {
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		t.Setenv("CLAUDE_CONFIG_DIR", claude)

		data, err := report.RenderJSON(corpusResult(t, fx, all))
		if err != nil {
			t.Fatal(err)
		}

		return data
	}

	got := render(foreign, foreign)
	if bytes.Contains(got, []byte("foreign-home")) {
		t.Error("the result holds an MCP server of the home of the test process")
	}

	if diff := cmp.Diff(string(render(fx.home, "")), string(got)); diff != "" {
		t.Errorf("the result depends on the home of the test process (-fixture home +foreign home):\n%s", diff)
	}

	// The fixture home itself is read: its Codex configuration is in the result.
	if !bytes.Contains(got, []byte(`"~/.codex/config.toml"`)) {
		t.Error("the result lacks the user configuration of the fixture home")
	}
}

// publicSpans are the prefix and suffix that every value of a secret
// template shares (public literals such as a webhook host), per template.
func publicSpans(t *testing.T) [][2]string {
	t.Helper()

	var out [][2]string

	for _, tpl := range ruletest.Templates() {
		var pre, suf string

		for i, seed := range []string{"public-a", "public-b", "public-c"} {
			v, err := ruletest.Synthetic(tpl.Name, seed, 1)
			if err != nil {
				t.Fatal(err)
			}

			if i == 0 {
				pre, suf = v, v
				continue
			}

			for !strings.HasPrefix(v, pre) {
				pre = pre[:len(pre)-1]
			}

			for !strings.HasSuffix(v, suf) {
				suf = suf[1:]
			}
		}

		out = append(out, [2]string{pre, suf})
	}

	return out
}

// leaked reports whether data holds a run of uploadMinLeak characters of
// the secret outside its public prefix and suffix, as written or with
// backslashes removed.
func leaked(data []byte, secret string, spans [][2]string) bool {
	pre, suf := 0, 0

	for _, s := range spans {
		if strings.HasPrefix(secret, s[0]) && strings.HasSuffix(secret, s[1]) && len(s[0])+len(s[1]) < len(secret) {
			pre, suf = max(pre, len(s[0])), max(suf, len(s[1]))
		}
	}

	for _, d := range [][]byte{data, bytes.ReplaceAll(data, []byte(`\`), nil)} {
		for j := 0; j+uploadMinLeak <= len(secret); j++ {
			if j+uploadMinLeak <= pre || j >= len(secret)-suf {
				continue
			}

			if bytes.Contains(d, []byte(secret[j:j+uploadMinLeak])) {
				return true
			}
		}
	}

	return false
}

// jsonTexts returns every string value and object key of a JSON document,
// decoded.
func jsonTexts(t *testing.T, data []byte) []string {
	t.Helper()

	var out []string

	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, c := range x {
				out = append(out, k)
				walk(c)
			}
		case []any:
			for _, c := range x {
				walk(c)
			}
		case string:
			out = append(out, x)
		}
	}
	walk(generic(t, data))

	slices.Sort(out)

	return out
}

// absPathExpr matches a string that begins like an absolute path of a home,
// temporary or Windows drive directory.
var absPathExpr = regexp.MustCompile(`(?i)"(/(users|home|tmp|var|private|root|opt)/|[a-z]:[\\/]|\\\\)`)

// TestUploadProjectionCorpus: over every fixture of the corpus, the upload
// projection holds no planted secret, no absolute path, no environment or
// header value and no file content (scan-engine §10.5, §13.5; SEC-19).
func TestUploadProjectionCorpus(t *testing.T) {
	var cat rules.Catalogue

	all, err := cat.Rules()
	if err != nil {
		t.Fatal(err)
	}

	fields := map[string][]string{}
	for _, r := range all {
		fields[r.ID] = (&rules.Plan{Rule: r}).UploadFields()
	}

	var fixtures []string
	err = filepath.WalkDir(uploadCorpusDir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() && d.Name() == "tree" && !strings.Contains(filepath.ToSlash(p), "/realworld/") {
			fixtures = append(fixtures, filepath.Dir(p))
		}

		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	if !slices.ContainsFunc(fixtures, func(p string) bool { return strings.HasSuffix(filepath.ToSlash(p), "corpus/redaction") }) {
		t.Fatalf("the redaction fixture is missing from %v", fixtures)
	}

	planted, inFull, spans := 0, 0, publicSpans(t)

	for _, src := range fixtures {
		// WalkDir gives src with backslashes on Windows: the name is that of Linux.
		t.Run(strings.TrimPrefix(filepath.ToSlash(src), uploadCorpusDir), func(t *testing.T) {
			fx := materialise(t, src)
			planted += len(fx.secrets)
			res := corpusResult(t, fx, all)

			full, err := report.RenderJSON(res)
			if err != nil {
				t.Fatal(err)
			}

			up, err := report.UploadProjection(res, func(id string) []string { return fields[id] })
			if err != nil {
				t.Fatalf("UploadProjection: %v", err)
			}

			data, err := report.RenderJSON(up)
			if err != nil {
				t.Fatal(err)
			}

			if err := schema.Validate(schema.ScanV1, data); err != nil {
				t.Errorf("projection does not validate: %v", err)
			}

			// Negative control: the full result carries the planted roots.
			// JSON escapes the backslashes of a Windows path.
			if !bytes.Contains(full, []byte(filepath.ToSlash(fx.repo))) && !bytes.Contains(full, []byte(jsonForm(t, fx.repo))) {
				t.Error("negative control: the full result does not carry the absolute root")
			}

			// A secret summary (scan-engine §5.4) is never uploaded; the full
			// result of the redaction fixture carries some.
			summaries := regexp.MustCompile(`"(prefix4|sha256_8)"`)
			if strings.HasSuffix(filepath.ToSlash(src), "corpus/redaction") && !summaries.Match(full) {
				t.Error("negative control: the full result of the redaction fixture has no secret summary")
			}

			if summaries.Match(data) {
				t.Error("the projection holds a secret summary")
			}

			for i, s := range fx.secrets {
				if leaked(data, s, spans) {
					t.Errorf("secret %d of the fixture is in the projection", i)
				}
			}

			for _, needle := range []string{fx.work, jsonForm(t, fx.work), filepath.ToSlash(fx.work), plantedHost} {
				if bytes.Contains(data, []byte(needle)) {
					t.Errorf("the projection holds the work directory or host %q", needle)
				}
			}

			if m := absPathExpr.Find(data); m != nil {
				t.Errorf("the projection holds an absolute path beginning %s", m)
			}

			for _, word := range strings.Fields(plantedUserDir) {
				if bytes.Contains(data, []byte(word)) {
					t.Errorf("the projection holds a part of the home path %q", word)
				}
			}

			// Content and values are looked for inside every decoded string
			// and key of the projection, so JSON escaping hides nothing.
			texts := strings.Join(jsonTexts(t, data), "\x00")

			// Negative control: the full result carries content or values
			// that the projection must drop.
			fullTexts := strings.Join(jsonTexts(t, full), "\x00")
			for _, s := range append(slices.Clone(fx.lines), fx.values...) {
				if strings.Contains(fullTexts, s) {
					inFull++
					break
				}
			}

			for _, v := range fx.values {
				if strings.Contains(texts, v) {
					t.Errorf("the projection holds an environment or header value of %d characters", len(v))
				}
			}

			for _, line := range fx.lines {
				if strings.Contains(texts, line) {
					t.Errorf("the projection holds a line of file content of %d characters", len(line))
				}
			}
		})
	}

	if planted == 0 {
		t.Fatal("the corpus planted no secret: the property was not exercised")
	}

	if inFull == 0 {
		t.Fatal("negative control: no full result carries file content or an env or header value")
	}
}
