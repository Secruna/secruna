// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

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

// uploadFixture is one materialised corpus fixture and what it plants.
type uploadFixture struct {
	work, repo, home string
	secrets          []string
	// lines are the trimmed lines of the fixture files of at least 24
	// characters: file content.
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
		if under && len(x) >= 4 {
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
				if line = strings.TrimSpace(line); len(line) >= 24 {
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

// corpusResult scans a fixture with every built-in rule and assembles the
// result with absolute roots, a host name and an absolute program path, as
// a non-deterministic run on a real machine would.
func corpusResult(t *testing.T, fx uploadFixture, all []*rules.Rule) schema.Result {
	t.Helper()

	r, err := engine.Scan(t.Context(), engine.Options{Paths: []string{fx.repo}, Home: fx.home, Rules: all, Scope: "all"})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}

	in := report.Input{
		Tool: report.Tool{Version: "0.1.0", RulesVersion: "2026.11", RulesCount: len(all), Feed: report.Feed{Version: 1, PublishedAt: "2026-11-01T00:00:00.000Z", Source: "embedded"}},
		Run: report.Run{
			Scope: "all", Mode: "local", Complete: r.Complete, IncompleteReason: r.IncompleteReason, FailOn: "high",
			Flags: []string{"--scope", "--detect-versions"}, Roots: []string{fx.repo, fx.home}, Host: plantedHost,
			Executed: []string{filepath.Join(fx.home, "bin", "claude") + " --version"},
		},
		Findings: r.Findings, Diagnostics: r.Diagnostics, NotAssessed: r.NotAssessed,
	}

	for _, u := range r.Units {
		in.Units = append(in.Units, report.Unit{ID: u.ID, Kind: "repository", FilesExamined: u.FilesExamined, Root: fx.repo})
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

	planted, spans := 0, publicSpans(t)

	for _, src := range fixtures {
		t.Run(filepath.ToSlash(strings.TrimPrefix(src, uploadCorpusDir)), func(t *testing.T) {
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
			if !bytes.Contains(full, []byte(filepath.ToSlash(fx.repo))) && !bytes.Contains(full, []byte(fx.repo)) {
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

			for _, needle := range []string{fx.work, filepath.ToSlash(fx.work), plantedHost} {
				if bytes.Contains(data, []byte(needle)) {
					t.Errorf("the projection holds the work directory or host %q", needle)
				}
			}

			if m := absPathExpr.Find(data); m != nil {
				t.Errorf("the projection holds an absolute path beginning %s", m)
			}

			for _, v := range fx.values {
				if bytes.Contains(data, []byte(`"`+v+`"`)) {
					t.Errorf("the projection holds an environment or header value of %d characters", len(v))
				}
			}

			for _, line := range fx.lines {
				if bytes.Contains(data, []byte(line)) {
					t.Errorf("the projection holds a line of file content of %d characters", len(line))
				}
			}
		})
	}

	if planted == 0 {
		t.Fatal("the corpus planted no secret: the property was not exercised")
	}
}
