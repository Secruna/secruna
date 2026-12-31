// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse_test

import (
	stdcmp "cmp"
	"context"
	"encoding/json"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/mcpid"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/tools/gen/bombs"
)

// The parser-bomb set of scan-engine §13.4 (NFR-1.3, SEC-12). TestBombs
// runs every bomb through the stages that exist: the git index reader, the
// walk with the symbolic-link policy, the guarded parser of the file's
// format, the model-node budget of the unit and the rule evaluator. The
// expected diagnostics, not_assessed records and modelled files of each
// bomb are the golden testdata/fixtures/parse-bombs/expected.json.

const (
	bombDir = "../../../testdata/fixtures/parse-bombs"
	// maxSetTime and maxSetHeap are the bounds of the whole set
	// (§13.4: heap < 300 MB).
	maxSetTime = 10 * time.Second
	maxSetHeap = 300_000_000
	// reasonUnparsed is the not_assessed reason every bomb must leave.
	reasonUnparsed = "input_unparsed"
)

// notAssessed is one not_assessed record of the probe rule.
type notAssessed struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// outcome is what the pipeline reports for one bomb unit.
type outcome struct {
	Diagnostics []parse.Diagnostic `json:"diagnostics"`
	NotAssessed []notAssessed      `json:"not_assessed"`
	// Modelled lists the files that produced a model node.
	Modelled []string `json:"modelled,omitempty"`
}

// golden is one entry of expected.json.
type golden struct {
	Name   string `json:"name"`
	Source string `json:"source"`
	outcome
}

// bomb is one unit of the set. files maps a unit-relative path to its
// content, links a link path to its target, patterns a candidate glob to
// the parser format (json, toml, yaml, lines, frontmatter or shell).
type bomb struct {
	name     string
	patterns [][2]string
	files    map[string]func(t *testing.T) []byte
	links    map[string]string
	// git selects the probe rule that depends on the git state.
	git bool
	// stall is the time each budget check of the parser costs. The unit then
	// runs in a synctest bubble, so the time is that of a fake clock.
	stall time.Duration
}

func generated(name string) func(t *testing.T) []byte {
	return func(t *testing.T) []byte {
		t.Helper()

		b, err := bombs.Generate(name)
		if err != nil {
			t.Fatalf("generate %s: %v", name, err)
		}

		return b
	}
}

func committed(rel string) func(t *testing.T) []byte {
	return func(t *testing.T) []byte {
		t.Helper()

		b, err := os.ReadFile(filepath.Join(bombDir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read fixture: %v", err)
		}

		return b
	}
}

func literal(s string) func(t *testing.T) []byte {
	return func(*testing.T) []byte { return []byte(s) }
}

func one(path, format string, content func(t *testing.T) []byte) bomb {
	return bomb{patterns: [][2]string{{path, format}}, files: map[string]func(t *testing.T) []byte{path: content}}
}

// bombSet returns the eleven bombs of §13.4, in the order of that section, and
// after them one bomb for each limit and parser of §3.2 that those leave out:
// members per object, elements per array, front matter, shell and the parse
// wall time.
func bombSet() []bomb {
	named := func(name string, b bomb) bomb {
		b.name = name
		return b
	}
	gitIndex := one("input.json", "json", literal("{\"mcpServers\": {}}\n"))
	gitIndex.files[".git/HEAD"] = literal("ref: refs/heads/main\n")
	gitIndex.files[".git/index"] = generated(bombs.GitIndex)
	gitIndex.git = true

	// A valid file within every size limit, on a machine too slow for it: the
	// JSON parser checks its budget before each of its more than 10,000 tokens.
	wallTime := one("input.json", "json", generated(bombs.MCPServers))
	wallTime.stall = time.Millisecond

	return []bomb{
		named("billion-laughs-yaml", one("billion-laughs.yaml", "yaml", committed("yaml/billion-laughs.yaml"))),
		named("json-nesting", one("input.json", "json", generated(bombs.JSONNesting))),
		named("toml-nesting", one("input.toml", "toml", generated(bombs.TOMLNesting))),
		named("file-too-large", one("input.json", "json", generated(bombs.FileTooLarge))),
		named("single-line", one("CODEOWNERS", "lines", generated(bombs.SingleLine))),
		named("nul-at-7999", one("input.json", "json", committed("nul-at-7999/input"))),
		named("invalid-utf8", one("input.json", "json", generated(bombs.InvalidUTF8))),
		named("duplicate-keys", one("input.toml", "toml", committed("duplicate-keys/input.toml"))),
		named("git-index", gitIndex),
		named("link-loop", bomb{
			patterns: [][2]string{{"**/*.json", "json"}, {".github/workflows/**/*.yml", "yaml"}},
			links: map[string]string{
				"loop/a.json": "b.json", "loop/b.json": "a.json", "self.json": "self.json",
				// Directory loops, the case that could make a walk recurse
				// without end: a link to its own parent and one to itself.
				"dirloop/up": "..", ".github/workflows/up": "..", ".github/workflows/here": ".",
			},
		}),
		named("link-to-root", bomb{
			patterns: [][2]string{{"**/*.json", "json"}, {".github/workflows/**/*.yml", "yaml"}},
			links:    map[string]string{"slash.json": "/", ".github/workflows/all": "/"},
		}),
		named("members", one("input.json", "json", generated(bombs.Members))),
		named("elements", one("input.json", "json", generated(bombs.Elements))),
		named("front-matter-nesting", one("AGENT.md", "frontmatter", generated(bombs.FrontMatter))),
		named("shell-command", one("input.sh", "shell", generated(bombs.ShellCommand))),
		named("parse-wall-time", wallTime),
	}
}

// build writes the unit of b into a new temporary directory.
func build(t *testing.T, b bomb) string {
	t.Helper()

	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}

	for rel, content := range b.files {
		name := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}

		if err := os.WriteFile(name, content(t), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
	}

	for rel, target := range b.links {
		name := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}

		if err := os.Symlink(target, name); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
	}

	return root
}

// probeRule returns a rule over the node kind every bomb file would have
// produced. The plain rule never matches a modelled file; the git rule reads
// git_tracked, which is Unknown when the index could not be read.
func probeRule(t *testing.T, git bool) *rules.Rule {
	t.Helper()

	where := `{"path":"/client","equals":"no-such-client"}`
	if git {
		where = `{"path":"/git_tracked","equals":true}`
	}

	var m rules.Match
	if err := json.Unmarshal([]byte(`{"subject":{"kind":"`+parse.KindMCPServer+`"},"where":`+where+`}`), &m); err != nil {
		t.Fatalf("probe rule: %v", err)
	}

	return &rules.Rule{ID: "SCN-999", Match: m}
}

// stalledContext makes every budget check of a parser take time.
type stalledContext struct {
	context.Context
	stall time.Duration
}

func (c *stalledContext) Err() error {
	time.Sleep(c.stall)
	return c.Context.Err()
}

func withStall(ctx context.Context, stall time.Duration) context.Context {
	return &stalledContext{Context: ctx, stall: stall}
}

// parser adapts one parser to the pipeline; guarded selects parse.Guard,
// otherwise the parser runs bare (the negative control). A stall above zero
// slows the budget checks of the parser, not those of the guard.
func parser[T any](guarded bool, stall time.Duration, run func(context.Context, parse.Input) (*T, []parse.Diagnostic)) func(context.Context, parse.Input) (bool, []parse.Diagnostic) {
	p := run
	if stall > 0 {
		p = func(ctx context.Context, in parse.Input) (*T, []parse.Diagnostic) {
			return run(withStall(ctx, stall), in)
		}
	}

	return func(ctx context.Context, in parse.Input) (bool, []parse.Diagnostic) {
		if !guarded {
			doc, diags := p(ctx, in)
			return doc != nil, diags
		}

		doc, diags := parse.Guard(ctx, in, p)

		return doc != nil, diags
	}
}

// parseFile runs the parser of the format. An unknown format is unparsed.
func parseFile(ctx context.Context, in parse.Input, format string, guarded bool, stall time.Duration) (bool, []parse.Diagnostic) {
	switch format {
	case "json":
		in.Syntax = parse.SyntaxJSON
		return parser(guarded, stall, parse.JSONC)(ctx, in)
	case "toml":
		in.Syntax = parse.SyntaxTOML
		return parser(guarded, stall, parse.TOML)(ctx, in)
	case "yaml":
		in.Syntax = parse.SyntaxYAML
		return parser(guarded, stall, parse.YAML)(ctx, in)
	case "lines":
		return parser(guarded, stall, parse.Lines)(ctx, in)
	case "frontmatter":
		return parser(guarded, stall, parse.FrontMatter)(ctx, in)
	case "shell":
		return parser(guarded, stall, parse.Shell)(ctx, in)
	default:
		return false, []parse.Diagnostic{parse.NewDiagnostic(parse.CodeParseError, parse.Location{Path: in.Path}, "no parser for this format")}
	}
}

func gitTracked(ix gitindex.Index, path string) model.Value {
	switch ix.Tracked(path) {
	case gitindex.TrackedTrue:
		return model.NewBool(true, model.Loc{})
	case gitindex.TrackedFalse:
		return model.NewBool(false, model.Loc{})
	case gitindex.TrackedUnknown:
	}

	// The reason is explicit: the evaluator no longer reads an Unknown
	// without a reason as input_unparsed.
	return model.NewUnknown(reasonUnparsed, model.Loc{})
}

// scan runs one unit through the pipeline stages and reports the outcome in
// a fixed order.
func scan(t *testing.T, root string, b bomb, guarded bool) outcome {
	t.Helper()

	ctx := context.Background()
	out := outcome{Diagnostics: []parse.Diagnostic{}, NotAssessed: []notAssessed{}}

	ix := gitindex.Load(ctx, root)
	if ix.State == gitindex.StateUnreadable {
		out.Diagnostics = append(out.Diagnostics, parse.NewDiagnostic(parse.Code(ix.Code), parse.Location{Path: ".git/index"}, ix.Reason))
	}

	var table []discover.Pattern
	for _, p := range b.patterns {
		table = append(table, discover.Pattern{Path: p[0], Client: "test", Scope: discover.FindingProject, Format: p[1]})
	}

	w, err := discover.NewWalker(discover.WalkConfig{Patterns: table})
	if err != nil {
		t.Fatalf("NewWalker: %v", err)
	}

	walk, err := w.WalkWithLinks(ctx, discover.Unit{ID: "bombs", Root: root})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}

	var (
		budget parse.UnitBudget
		unit   rules.Unit
	)

	for _, d := range walk.Diagnostics {
		out.Diagnostics = append(out.Diagnostics, parse.NewDiagnostic(parse.Code(d.Code), parse.Location{Path: d.Path}, d.Detail))

		// A link at a discovery location that is not followed (a directory
		// link, or one out of the root) is no candidate, so it has no File:
		// the files it would have led to are not assessed at its path.
		if !slices.ContainsFunc(walk.Files, func(f discover.File) bool { return f.Path == d.Path }) {
			unit.Unparsed = append(unit.Unparsed, rules.UnparsedFile{Path: d.Path, Kinds: []string{parse.KindMCPServer}})
		}
	}

	for _, f := range walk.Files {
		var p parse.Produced

		if f.Refused == "" {
			ok, diags := parseFile(ctx, parse.Input{Path: f.Path, Data: f.Content}, f.Pattern.Format, guarded, b.stall)
			p.Diagnostics = diags

			if ok {
				p.Nodes = []model.Node{{
					Kind: parse.KindMCPServer, File: f.Path, Scope: model.ScopeProject, Client: "test", GitTracked: gitTracked(ix, f.Path),
				}}
			}
		}

		if len(p.Nodes) == 0 {
			p.Unparsed = []parse.Unparsed{{Path: f.Path, Kinds: []string{parse.KindMCPServer}}}
		}

		p = budget.Admit(parse.Location{Path: f.Path}, p)
		out.Diagnostics = append(out.Diagnostics, p.Diagnostics...)
		unit.Nodes = append(unit.Nodes, p.Nodes...)

		for _, n := range p.Nodes {
			out.Modelled = append(out.Modelled, n.File)
		}

		for _, u := range p.Unparsed {
			unit.Unparsed = append(unit.Unparsed, rules.UnparsedFile{Path: u.Path, Kinds: u.Kinds})
		}
	}

	for _, na := range rules.Evaluate(probeRule(t, b.git), unit).NotAssessed {
		out.NotAssessed = append(out.NotAssessed, notAssessed{Path: na.Path, Reason: na.Reason})
	}

	slices.SortStableFunc(out.Diagnostics, func(x, y parse.Diagnostic) int {
		return stdcmp.Or(strings.Compare(x.Path, y.Path), x.Line-y.Line, strings.Compare(string(x.Code), string(y.Code)))
	})
	slices.SortFunc(out.NotAssessed, func(x, y notAssessed) int { return strings.Compare(x.Path, y.Path) })
	slices.Sort(out.Modelled)

	return out
}

// violations checks one outcome against its golden and against the
// invariants that hold for every bomb whatever the golden says: a
// diagnostic exists (FR-1.4), the rules are not assessed with reason
// input_unparsed and nothing else (SEC-12), and no file with a
// diagnostic produced a model node (no partial model).
func violations(want, got outcome) []string {
	var v []string

	if d := cmp.Diff(want, got, cmpopts.EquateEmpty()); d != "" {
		v = append(v, "outcome differs from expected.json (-want +got):\n"+d)
	}

	if len(got.Diagnostics) == 0 {
		v = append(v, "no diagnostic")
	}

	if len(got.NotAssessed) == 0 {
		v = append(v, "the probe rule was assessed: no not_assessed record")
	}

	for _, na := range got.NotAssessed {
		if na.Reason != reasonUnparsed {
			v = append(v, "not_assessed reason "+na.Reason+" for "+na.Path)
		}
	}

	// Per path, not per bomb: every file or link with a diagnostic leaves its
	// rules not assessed, so one record of a multi-file unit cannot hide the
	// missing record of another. The git index diagnostics are of the unit:
	// their effect is on the files that read git_tracked.
	for _, d := range got.Diagnostics {
		if d.Code == parse.Code(gitindex.CodeUnreadable) || d.Code == parse.Code(gitindex.CodeUnsupported) {
			continue
		}

		if !slices.ContainsFunc(got.NotAssessed, func(na notAssessed) bool { return na.Path == d.Path }) {
			v = append(v, "no not_assessed record for "+d.Path+", which has diagnostic "+string(d.Code))
		}
	}

	for _, d := range got.Diagnostics {
		if slices.Contains(got.Modelled, d.Path) {
			v = append(v, "partial model: "+d.Path+" has diagnostic "+string(d.Code)+" and a model node")
		}
	}

	return v
}

func readGolden(t *testing.T) []golden {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join(bombDir, "expected.json"))
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}

	var doc struct {
		Comment string   `json:"comment"`
		Bombs   []golden `json:"bombs"`
	}

	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()

	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("golden: %v", err)
	}

	// Limit is not serialised: a parse_limit_exceeded entry names it in its
	// message, and any other entry expects none.
	for _, g := range doc.Bombs {
		for i, d := range g.Diagnostics {
			if d.Code != parse.CodeParseLimitExceeded {
				continue
			}

			name, ok := strings.CutPrefix(d.Message, "limit: ")
			if !ok || name == "" {
				t.Fatalf("golden: %s: message %q names no limit", g.Name, d.Message)
			}

			g.Diagnostics[i].Limit = parse.Limit(name)
		}
	}

	return doc.Bombs
}

func goldenOf(t *testing.T, all []golden, name string) outcome {
	t.Helper()

	i := slices.IndexFunc(all, func(g golden) bool { return g.Name == name })
	if i < 0 {
		t.Fatalf("expected.json has no bomb %q", name)
	}

	return all[i].outcome
}

// outcomeOf builds the unit of b and scans it under the guard, on a fake clock
// when b stalls its parser.
func outcomeOf(t *testing.T, b bomb) outcome {
	t.Helper()

	if b.stall == 0 {
		return scan(t, build(t, b), b, true)
	}

	return fakeClockOutcomeOf(t, b)
}

// fakeClockOutcomeOf is outcomeOf on a fake clock, which stands still while a
// parser computes: only a stall spends the parse budget, not a loaded machine.
func fakeClockOutcomeOf(t *testing.T, b bomb) outcome {
	t.Helper()

	var got outcome

	synctest.Test(t, func(t *testing.T) {
		got = scan(t, build(t, b), b, true)

		// The guard left at its deadline: let the parser reach its next budget
		// check and end, since the clock of the bubble stops with this function.
		time.Sleep(time.Second)
		synctest.Wait()
	})

	return got
}

func codesOf(o outcome) string {
	var s []string
	for _, d := range o.Diagnostics {
		s = append(s, string(d.Code)+" ("+string(d.Class)+") at "+d.Path)
	}

	return strings.Join(s, "; ")
}

// TestBombs runs the whole set. It is not parallel:
// it sets the process memory limit and reads the process heap.
func TestBombs(t *testing.T) {
	prev := debug.SetMemoryLimit(-1)
	parse.SetMemoryLimit()

	t.Cleanup(func() { debug.SetMemoryLimit(prev) })

	if got := debug.SetMemoryLimit(-1); got != parse.MemoryLimitBytes {
		t.Errorf("memory limit after SetMemoryLimit = %d, want %d", got, int64(parse.MemoryLimitBytes))
	}

	want := readGolden(t)
	set := bombSet()

	var names, wantNames []string
	for _, b := range set {
		names = append(names, b.name)
	}

	for _, g := range want {
		wantNames = append(wantNames, g.Name)
	}

	if d := cmp.Diff(wantNames, names); d != "" {
		t.Fatalf("the bombs of expected.json and of the test differ (-golden +test):\n%s", d)
	}

	var (
		ms   runtime.MemStats
		peak uint64
	)

	start := time.Now()
	for _, b := range set {
		t.Run(b.name, func(t *testing.T) {
			got := outcomeOf(t, b)

			runtime.ReadMemStats(&ms)
			peak = max(peak, ms.HeapSys)

			t.Logf("expected: %s", codesOf(goldenOf(t, want, b.name)))

			for _, v := range violations(goldenOf(t, want, b.name), got) {
				t.Error(v)
			}
		})
	}

	elapsed := time.Since(start)
	// HeapSys estimates the largest heap reservation. Sample every unit,
	// since stack allocation can reduce HeapSys between observations. This
	// is a Go heap measurement, not a resident-memory measurement.
	t.Logf("whole set including fixture generation: %v, largest HeapSys sample %d bytes (ceiling %d bytes)",
		elapsed.Round(time.Millisecond), peak, maxSetHeap)

	if elapsed >= maxSetTime {
		t.Errorf("the set took %v, want less than %v", elapsed, maxSetTime)
	}

	if peak >= maxSetHeap {
		t.Errorf("largest HeapSys sample %d bytes, want less than %d", peak, maxSetHeap)
	}
}

// TestBombsNegativeControl is the test of the test: the checks of TestBombs
// must report a harmless input that is passed off as a bomb, and a pipeline
// that runs the parser without the guard.
func TestBombsNegativeControl(t *testing.T) {
	t.Parallel()

	want := readGolden(t)

	t.Run("a harmless input is not accepted as a bomb", func(t *testing.T) {
		t.Parallel()

		b := one("input.json", "json", literal("{\"mcpServers\": {}}\n"))
		v := strings.Join(violations(goldenOf(t, want, "json-nesting"), scan(t, build(t, b), b, true)), "\n")

		for _, part := range []string{"outcome differs", "no diagnostic", "the probe rule was assessed"} {
			if !strings.Contains(v, part) {
				t.Errorf("violations do not report %q:\n%s", part, v)
			}
		}
	})

	t.Run("the wall-time bomb without the stall is not accepted", func(t *testing.T) {
		t.Parallel()

		// The file itself is valid: only the spent budget refuses it.
		set := bombSet()
		b := set[slices.IndexFunc(set, func(b bomb) bool { return b.name == "parse-wall-time" })]
		b.stall = 0

		got := fakeClockOutcomeOf(t, b)
		if d := cmp.Diff([]string{"input.json"}, got.Modelled); d != "" {
			t.Errorf("modelled files (-want +got):\n%s", d)
		}

		v := strings.Join(violations(goldenOf(t, want, b.name), got), "\n")
		for _, part := range []string{"outcome differs", "no diagnostic", "the probe rule was assessed"} {
			if !strings.Contains(v, part) {
				t.Errorf("violations do not report %q:\n%s", part, v)
			}
		}
	})

	t.Run("a diagnostic with a wrong limit is not accepted", func(t *testing.T) {
		t.Parallel()

		set := bombSet()

		// The message stays right in each case: only Limit is wrong.
		for _, tc := range []struct {
			bomb  string
			limit parse.Limit
		}{
			{"json-nesting", parse.LimitMembers},
			{"json-nesting", ""},
			{"single-line", parse.LimitDepth}, // line_too_long names no limit
		} {
			got := outcomeOf(t, set[slices.IndexFunc(set, func(b bomb) bool { return b.name == tc.bomb })])
			if v := violations(goldenOf(t, want, tc.bomb), got); len(v) != 0 {
				t.Fatalf("%s before the change: %v", tc.bomb, v)
			}

			got.Diagnostics[0].Limit = tc.limit

			if v := strings.Join(violations(goldenOf(t, want, tc.bomb), got), "\n"); !strings.Contains(v, "outcome differs") {
				t.Errorf("%s with limit %q: violations do not report the limit:\n%s", tc.bomb, tc.limit, v)
			}
		}
	})

	t.Run("a parser without the guard is caught", func(t *testing.T) {
		t.Parallel()

		b := one("CODEOWNERS", "lines", generated(bombs.SingleLine))
		v := strings.Join(violations(goldenOf(t, want, "single-line"), scan(t, build(t, b), b, false)), "\n")

		for _, part := range []string{"outcome differs", "the probe rule was assessed", "partial model: CODEOWNERS"} {
			if !strings.Contains(v, part) {
				t.Errorf("violations do not report %q:\n%s", part, v)
			}
		}
	})

	t.Run("a refused link without a not_assessed record is caught", func(t *testing.T) {
		t.Parallel()

		set := bombSet()
		b := set[slices.IndexFunc(set, func(b bomb) bool { return b.name == "link-to-root" })]
		got := scan(t, build(t, b), b, true)

		// A pipeline that drops the record of the directory link, checked
		// against a golden that pins the same gap: only the per-path
		// invariant can see it, while slash.json still has its record.
		const dropped = ".github/workflows/all"

		got.NotAssessed = slices.DeleteFunc(got.NotAssessed, func(na notAssessed) bool { return na.Path == dropped })
		if len(got.NotAssessed) == 0 {
			t.Fatalf("no other not_assessed record is left; the control needs one")
		}

		v := strings.Join(violations(got, got), "\n")
		if !strings.Contains(v, "no not_assessed record for "+dropped) {
			t.Errorf("violations do not report the missing record of %s:\n%s", dropped, v)
		}
	})
}

type stubDoc struct{}

// TestBombsGuard checks the per-file guard on parsers that misbehave
// (§3.2: 1 s parse wall time, parse_timeout; never a crash, never a partial
// tree). Deadline tests use the fake clock provided by testing/synctest.
func TestBombsGuard(t *testing.T) {
	t.Parallel()

	in := parse.Input{Unit: "bombs", Path: "input.json"}

	t.Run("budget", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var deadline time.Time
			start := time.Now()
			doc, diags := parse.Guard(context.Background(), in, func(ctx context.Context, _ parse.Input) (*stubDoc, []parse.Diagnostic) {
				deadline, _ = ctx.Deadline()
				return &stubDoc{}, nil
			})
			if doc == nil || len(diags) != 0 {
				t.Errorf("Guard of a well-behaved parser = %v, %v; want its result", doc, diags)
			}
			if d := cmp.Diff(start.Add(time.Second), deadline); d != "" {
				t.Errorf("parser deadline (-want +got):\n%s", d)
			}
		})
	})

	t.Run("a parser that overruns the budget", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx := context.Background()
			doc, diags := parse.Guard(ctx, in, func(pctx context.Context, _ parse.Input) (*stubDoc, []parse.Diagnostic) {
				// synctest advances a fake clock; the production timer expires.
				time.Sleep(time.Second + time.Nanosecond)
				if pctx.Err() != context.DeadlineExceeded {
					t.Errorf("parser context = %v, want deadline exceeded", pctx.Err())
				}
				return &stubDoc{}, nil
			})
			// Guard returned at the deadline; let the parser finish.
			time.Sleep(time.Nanosecond)
			synctest.Wait()
			want := []parse.Diagnostic{parse.NewDiagnostic(parse.CodeParseTimeout, parse.Location{Unit: in.Unit, Path: in.Path}, "parse wall-time budget exceeded")}
			if d := cmp.Diff(want, diags); doc != nil || d != "" || ctx.Err() != nil {
				t.Errorf("Guard = %v, diagnostics (-want +got):\n%s", doc, d)
			}
		})
	})

	t.Run("a parser that ignores its context is not waited for", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			release := make(chan struct{})
			start := time.Now()
			doc, diags := parse.Guard(context.Background(), in, func(context.Context, parse.Input) (*stubDoc, []parse.Diagnostic) {
				<-release // never reads its context
				return &stubDoc{}, nil
			})
			close(release)

			if elapsed := time.Since(start); elapsed != time.Second {
				t.Errorf("Guard returned after %v, want the budget of 1s", elapsed)
			}
			want := []parse.Diagnostic{parse.NewDiagnostic(parse.CodeParseTimeout, parse.Location{Unit: in.Unit, Path: in.Path}, "parse wall-time budget exceeded")}
			if d := cmp.Diff(want, diags); doc != nil || d != "" {
				t.Errorf("Guard = %v, diagnostics (-want +got):\n%s", doc, d)
			}
		})
	})

	for _, when := range []string{"before parse", "during parse", "caller deadline"} {
		t.Run(when, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if when == "before parse" {
				cancel()
			}
			if when == "caller deadline" {
				var stop context.CancelFunc
				ctx, stop = context.WithDeadline(ctx, time.Time{})
				defer stop()
			}
			doc, diags := parse.Guard(ctx, in, func(context.Context, parse.Input) (*stubDoc, []parse.Diagnostic) {
				if when == "during parse" {
					cancel()
				}
				// A parser may itself misclassify caller cancellation as timeout.
				return &stubDoc{}, []parse.Diagnostic{parse.NewDiagnostic(parse.CodeParseTimeout, parse.Location{}, "")}
			})
			want := []parse.Diagnostic{parse.NewDiagnostic(parse.CodeParseError, parse.Location{Unit: in.Unit, Path: in.Path}, "parse canceled")}
			if d := cmp.Diff(want, diags); doc != nil || d != "" {
				t.Errorf("Guard = %v, diagnostics (-want +got):\n%s", doc, d)
			}
		})
	}

	for _, code := range []parse.Code{"", parse.CodeDuplicateKey, parse.CodeNonstandardJSON, parse.CodeFileTooLarge, parse.CodeParseError} {
		t.Run("nil tree/"+string(code), func(t *testing.T) {
			t.Parallel()
			var existing []parse.Diagnostic
			if code != "" {
				existing = []parse.Diagnostic{parse.NewDiagnostic(code, parse.Location{Unit: in.Unit, Path: in.Path}, "existing diagnostic")}
			}
			doc, diags := parse.Guard(context.Background(), in, func(context.Context, parse.Input) (*stubDoc, []parse.Diagnostic) {
				return nil, existing
			})
			want := slices.Clone(existing)
			if code != parse.CodeFileTooLarge && code != parse.CodeParseError {
				want = append(want, parse.NewDiagnostic(parse.CodeParseError, parse.Location{Unit: in.Unit, Path: in.Path}, "parser returned no document"))
			}
			if d := cmp.Diff(want, diags); doc != nil || d != "" {
				t.Errorf("Guard = %v, diagnostics (-want +got):\n%s", doc, d)
			}
		})
	}

	t.Run("a parser that returns after its own budget has ended", func(t *testing.T) {
		t.Parallel()

		// The budget is injected and already over when the parser starts:
		// no clock is waited on. The parent context stays live, so only the
		// guard's own deadline can drop the tree.
		ctx := context.Background()
		doc, diags := parse.GuardWithin(ctx, 0, in, func(context.Context, parse.Input) (*stubDoc, []parse.Diagnostic) {
			return &stubDoc{}, nil
		})

		want := []parse.Diagnostic{parse.NewDiagnostic(parse.CodeParseTimeout, parse.Location{Unit: "bombs", Path: "input.json"}, "parse wall-time budget exceeded")}
		if d := cmp.Diff(want, diags); doc != nil || d != "" || ctx.Err() != nil {
			t.Errorf("Guard = %v, diagnostics (-want +got):\n%s", doc, d)
		}
	})

	t.Run("a parser that panics", func(t *testing.T) {
		t.Parallel()

		doc, diags := parse.Guard(context.Background(), in, func(context.Context, parse.Input) (*stubDoc, []parse.Diagnostic) {
			panic("a parser bug")
		})

		if doc != nil || len(diags) != 1 || diags[0].Code != parse.CodeParseError || diags[0].Path != "input.json" {
			t.Errorf("Guard = %v, %v; want no tree and one parse_error", doc, diags)
		}
	})

	t.Run("a tree beside a limit diagnostic is dropped", func(t *testing.T) {
		t.Parallel()

		for _, code := range []parse.Code{parse.CodeLineTooLong, parse.CodeFileTooLarge, parse.CodeParseLimitExceeded, parse.CodeParseError} {
			doc, diags := parse.Guard(context.Background(), in, func(context.Context, parse.Input) (*stubDoc, []parse.Diagnostic) {
				return &stubDoc{}, []parse.Diagnostic{parse.NewDiagnostic(code, parse.Location{Path: in.Path}, "")}
			})

			if doc != nil || len(diags) != 1 || diags[0].Code != code {
				t.Errorf("%s: Guard = %v, %v; want no tree and the diagnostic", code, doc, diags)
			}
		}

		// duplicate_key is no limit (§3.1 rule 1), and a truncated string is
		// kept and marked (§3.2): the tree stays.
		for _, code := range []parse.Code{parse.CodeDuplicateKey, parse.CodeValueTruncated} {
			doc, diags := parse.Guard(context.Background(), in, func(context.Context, parse.Input) (*stubDoc, []parse.Diagnostic) {
				return &stubDoc{}, []parse.Diagnostic{parse.NewDiagnostic(code, parse.Location{Path: in.Path}, "")}
			})

			if doc == nil || len(diags) != 1 {
				t.Errorf("%s: Guard = %v, %v; want the tree and the diagnostic", code, doc, diags)
			}
		}
	})
}

// TestBombsModelLimit checks the model-node limit of a unit (§3.2: 200,000
// nodes, model_limit_exceeded, remaining files of the unit not modelled).
func TestBombsModelLimit(t *testing.T) {
	t.Parallel()

	const perFile = 1000

	file := func(i int) (parse.Location, parse.Produced) {
		at := parse.Location{Unit: "bombs", Path: "servers-" + strings.Repeat("i", i) + ".json"}
		p := parse.Produced{Nodes: make([]model.Node, perFile)}

		for j := range p.Nodes {
			p.Nodes[j] = model.Node{Kind: parse.KindMCPServer, Unit: at.Unit, File: at.Path}
		}

		return at, p
	}

	var (
		budget parse.UnitBudget
		unit   rules.Unit
	)

	for i := range parse.MaxModelNodes / perFile {
		at, p := file(i)
		if got := budget.Admit(at, p); len(got.Nodes) != perFile || len(got.Diagnostics) != 0 || len(got.Unparsed) != 0 {
			t.Fatalf("file %d within the limit: %d nodes, %v, %v", i, len(got.Nodes), got.Diagnostics, got.Unparsed)
		}
	}

	// The file that crosses the limit, and a file after it.
	for i, wantDiags := range []int{1, 0} {
		at, p := file(parse.MaxModelNodes/perFile + i)
		got := budget.Admit(at, p)

		wantUnparsed := []parse.Unparsed{{Unit: "bombs", Path: at.Path, Kinds: []string{parse.KindMCPServer}}}
		if d := cmp.Diff(wantUnparsed, got.Unparsed); len(got.Nodes) != 0 || len(got.Diagnostics) != wantDiags || d != "" {
			t.Fatalf("file %d beyond the limit: %d nodes, %v, unparsed (-want +got):\n%s", i, len(got.Nodes), got.Diagnostics, d)
		}

		for _, dg := range got.Diagnostics {
			if dg.Code != parse.CodeModelLimitExceeded || dg.Class != parse.ClassError || dg.Path != at.Path {
				t.Errorf("diagnostic = %+v, want model_limit_exceeded (error) at %s", dg, at.Path)
			}
		}

		unit.Unparsed = append(unit.Unparsed, rules.UnparsedFile{Path: at.Path, Kinds: got.Unparsed[0].Kinds})
	}

	res := rules.Evaluate(probeRule(t, false), unit)
	if res.Outcome != rules.OutcomeNotAssessed || len(res.NotAssessed) != 2 || res.NotAssessed[0].Reason != reasonUnparsed {
		t.Errorf("rule over the files beyond the limit = %v, %v; want not assessed, input_unparsed", res.Outcome, res.NotAssessed)
	}
}

// TestBombsModelLimitHeadroom rejects a later small file even though the
// crossing file did not consume the final slot in the unit's node budget.
func TestBombsModelLimitHeadroom(t *testing.T) {
	t.Parallel()
	var budget parse.UnitBudget
	at := parse.Location{Unit: "bombs", Path: "input.json"}
	p := parse.Produced{Nodes: make([]model.Node, 1000)}
	for i := range p.Nodes {
		p.Nodes[i] = model.Node{Kind: parse.KindMCPServer}
	}
	for range 199 {
		if got := budget.Admit(at, p); len(got.Nodes) != 1000 {
			t.Fatal("initial nodes refused")
		}
	}
	p.Nodes = p.Nodes[:999]
	if got := budget.Admit(at, p); len(got.Nodes) != 999 {
		t.Fatal("nodes below the limit refused")
	}
	// 199,999 nodes accepted: a two-node file crosses the limit, then
	// even a one-node file must be refused although it would still fit.
	for i, size := range []int{2, 1} {
		p.Nodes = p.Nodes[:size]
		got := budget.Admit(at, p)
		want := parse.Produced{Unparsed: []parse.Unparsed{{Unit: at.Unit, Path: at.Path, Kinds: []string{parse.KindMCPServer}}}}
		if i == 0 {
			want.Diagnostics = []parse.Diagnostic{parse.NewDiagnostic(parse.CodeModelLimitExceeded, at, "limit: model_nodes")}
		}
		if d := cmp.Diff(want, got); d != "" {
			t.Fatalf("file with %d nodes (-want +got):\n%s", size, d)
		}
		res := rules.Evaluate(probeRule(t, false), rules.Unit{Unparsed: []rules.UnparsedFile{{Path: at.Path, Kinds: got.Unparsed[0].Kinds}}})
		if res.Outcome != rules.OutcomeNotAssessed || len(res.NotAssessed) != 1 || res.NotAssessed[0].Reason != reasonUnparsed {
			t.Errorf("refused file assessment = %+v, want input_unparsed", res)
		}
	}
}

// TestBombsModelLimitProperty admits random sequences of files, from a fixed
// seed, and checks what holds for each of them: a file keeps all its nodes or
// none, the first refusal refuses the rest of the unit, model_limit_exceeded
// is reported once, a file that lost nodes is unparsed for exactly their
// kinds, and no diagnostic or record of the producer is lost.
func TestBombsModelLimitProperty(t *testing.T) {
	t.Parallel()

	const (
		units    = 50
		maxFile  = 40_000
		maxFiles = 30
	)

	kinds := []string{parse.KindCommand, parse.KindMCPServer, parse.KindSettings}
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: seeded test data, not a security value.

	// Files are windows into one slice, so that a unit allocates no nodes.
	pool := make([]model.Node, 2*maxFile)
	for i := range pool {
		pool[i].Kind = kinds[rng.IntN(len(kinds))]
	}

	crossed := 0

	for u := range units {
		var (
			budget   parse.UnitBudget
			admitted int
			refused  bool
		)

		for i := range maxFiles {
			at := parse.Location{Unit: "bombs", Path: "f" + strconv.Itoa(i) + ".json"}
			// Small files are as likely as large ones: they are what could
			// slip in after the limit was crossed.
			size := rng.IntN([]int{3, maxFile + 1}[rng.IntN(2)])
			from := rng.IntN(maxFile)
			in := parse.Produced{
				Nodes:       pool[from : from+size],
				Diagnostics: []parse.Diagnostic{parse.NewDiagnostic(parse.CodeDuplicateKey, at, "kept")},
				Unparsed:    []parse.Unparsed{{Unit: at.Unit, Path: at.Path, Kinds: []string{parse.KindAgentDoc}}},
			}
			want := parse.Produced{Diagnostics: slices.Clone(in.Diagnostics), Unparsed: slices.Clone(in.Unparsed)}

			first := !refused && admitted+size > parse.MaxModelNodes
			if first {
				refused = true
				crossed++
				want.Diagnostics = append(want.Diagnostics, parse.NewDiagnostic(parse.CodeModelLimitExceeded, at, "limit: model_nodes"))
			}

			got := budget.Admit(at, in)

			if !refused {
				admitted += size
				if len(got.Nodes) != size || (size > 0 && &got.Nodes[0] != &in.Nodes[0]) {
					t.Fatalf("unit %d, %s: %d of %d nodes admitted within the limit", u, at.Path, len(got.Nodes), size)
				}
			} else {
				if len(got.Nodes) != 0 {
					t.Fatalf("unit %d, %s: %d nodes admitted beyond the limit", u, at.Path, len(got.Nodes))
				}

				lost := map[string]bool{}
				for _, n := range in.Nodes {
					lost[n.Kind] = true
				}

				if len(lost) > 0 {
					want.Unparsed = append(want.Unparsed, parse.Unparsed{Unit: at.Unit, Path: at.Path, Kinds: slices.Sorted(maps.Keys(lost))})
				}
			}

			got.Nodes = nil
			if d := cmp.Diff(want, got); d != "" {
				t.Fatalf("unit %d, %s, %d nodes after %d (-want +got):\n%s", u, at.Path, size, admitted, d)
			}
		}
	}

	if crossed == 0 || crossed == units {
		t.Errorf("%d of %d units crossed the limit; the property needs units on both sides", crossed, units)
	}
}

// TestBombsModelLimitRealInput crosses the model-node limit with the nodes of
// a parsed file instead of synthetic ones: an MCP configuration of 10,000
// servers, which is within every limit of a file, at 21 paths of one unit. The
// file is modelled once, since each run of the producer takes about a second.
func TestBombsModelLimitRealInput(t *testing.T) {
	t.Parallel()

	const files = 21

	p := parse.ModelMCPServers(context.Background(), parse.UnitInput{ID: "bombs", Kind: "repository"}, parse.FileInput{
		Path: ".mcp.json", Client: parse.ClientClaudeCode, Scope: model.ScopeProject, Format: "json", Parsed: true,
		Data: generated(bombs.MCPServers)(t),
	}, mcpid.Context{})
	if len(p.Nodes) != bombs.ServersPerFile || len(p.Diagnostics) != 0 || len(p.Unparsed) != 0 {
		t.Fatalf("%d nodes, %v, %v; want %d nodes, one per server", len(p.Nodes), p.Diagnostics, p.Unparsed, bombs.ServersPerFile)
	}

	var budget parse.UnitBudget

	for i := range files {
		at := parse.Location{Unit: "bombs", Path: "p" + strconv.Itoa(i) + "/.mcp.json"}
		got := budget.Admit(at, p)

		if i < files-1 {
			if len(got.Nodes) != len(p.Nodes) || len(got.Diagnostics) != 0 || len(got.Unparsed) != 0 {
				t.Fatalf("%s within the limit: %d nodes, %v, %v", at.Path, len(got.Nodes), got.Diagnostics, got.Unparsed)
			}

			continue
		}

		want := parse.Produced{
			Diagnostics: []parse.Diagnostic{parse.NewDiagnostic(parse.CodeModelLimitExceeded, at, "limit: model_nodes")},
			Unparsed:    []parse.Unparsed{{Unit: at.Unit, Path: at.Path, Kinds: []string{parse.KindMCPServer}}},
		}
		if d := cmp.Diff(want, got); d != "" {
			t.Errorf("the file that crosses the limit (-want +got):\n%s", d)
		}
	}
}

func TestBombsResourceBounds(t *testing.T) {
	t.Parallel()
	if maxSetHeap != 300_000_000 {
		t.Errorf("heap ceiling = %d bytes, want 300 MB (300000000 bytes)", maxSetHeap)
	}

	// The values of §3.2 as literals: the other tests read the constants, so
	// a changed constant would pass them.
	for _, c := range []struct {
		name      string
		got, want int64
	}{
		{"ParseWallTime", int64(parse.ParseWallTime), int64(time.Second)},
		{"MaxModelNodes", parse.MaxModelNodes, 200_000},
		{"MemoryLimitBytes", parse.MemoryLimitBytes, 256 * 1024 * 1024},
	} {
		if c.got != c.want {
			t.Errorf("%s = %d, want %d", c.name, c.got, c.want)
		}
	}
}

// TestBombsEngine runs the bombs that fit the one file the engine models
// today, a project .mcp.json, through engine.Scan with the built-in rules:
// the scan ends without an error and without a finding, with a diagnostic
// for the file, and every applicable rule is not assessed with input_unparsed.
// A detector is applicable when its declared kinds include mcp_server.
// Another exemption is a command rule on the reviewed list fileFilterExempt
// whose filters, on its subject or on every command branch, leave out
// .mcp.json (SCN-107 over the helper commands of settings files, SCN-702 over
// shell profile and script lines): no node of that rule can come from the
// file. Any other command rule (SCN-701, or a future selector or branch rule
// that declares a filter without being listed) is still counted.
// Selectors over settings or permissions alone cannot consume .mcp.json.
func TestBombsEngine(t *testing.T) {
	t.Parallel()

	var cat rules.Catalogue

	builtin, err := cat.Rules()
	if err != nil || len(builtin) == 0 {
		t.Fatalf("built-in rules: %d, %v", len(builtin), err)
	}

	// The engine marks a .mcp.json that the walk refused
	// (too large, binary, invalid UTF-8) unparsed for every kind of its
	// discovery row, mcp_server and command, and rules.Evaluate reports an
	// unparsed file to each rule over one of its kinds without applying the
	// subject's file filter: SCN-107 is then not assessed too (fail
	// closed). wantRefused counts those records as well.
	want, wantRefused := 0, 0
	for _, r := range builtin {
		if r.ID == "SCN-507" {
			want++
		} // Missing user scope is a second record, beside the unparsed file.
		if requiresFlag(builtin, r.ID) {
			want++ // The bomb scan sets no flag: one requires_flag record (SCN-707).
			continue
		}
		if r.Match.Detector != "" && r.Requires != nil && slices.Contains(r.Requires.Inputs, "feed") {
			want++ // No feed is given: the rule is not run and is one whole-rule rule_skipped record (SCN-503).
			continue
		}
		// A rule not run in the unit (user scope only, or git_index absent) is one whole-rule record.
		if userScopeOnly(builtin, r.ID) || requiresGitIndex(builtin, r.ID) || !excludesMCPJSON(t, r) {
			want++
		} else if selectsCommands(r) {
			wantRefused++
		}
	}

	wantRefused += want

	if want == 0 {
		t.Fatal("every built-in rule is exempt, so the bombs test nothing")
	}

	// The engine must report what expected.json holds for the same bomb: a
	// refusal of the walk (binary_file) must not turn into another diagnostic,
	// such as a parse_error, on the way through the engine.
	goldens := readGolden(t)

	for name, content := range map[string]func(t *testing.T) []byte{
		"json-nesting":   generated(bombs.JSONNesting),
		"file-too-large": generated(bombs.FileTooLarge),
		"nul-at-7999":    committed("nul-at-7999/input"),
		"invalid-utf8":   generated(bombs.InvalidUTF8),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			b := one(".mcp.json", "json", content)
			b.files[".git/HEAD"] = literal("ref: refs/heads/main\n")

			res, err := engine.Scan(context.Background(), engine.Options{Paths: []string{build(t, b)}, Rules: builtin})
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}

			if len(res.Findings) != 0 {
				t.Errorf("Scan = %d findings, want none", len(res.Findings))
			}

			// The bomb is .mcp.json here and input.json in the golden. The
			// message is left out: the engine gives a refusal of the walk none.
			var wantDiags, gotDiags []schema.Diagnostic
			for _, d := range goldenOf(t, goldens, name).Diagnostics {
				wantDiags = append(wantDiags, schema.Diagnostic{Code: string(d.Code), Class: string(d.Class), Path: ".mcp.json", Line: d.Line, Column: d.Column, Key: d.Key})
			}

			for _, d := range res.Diagnostics {
				t.Logf("diagnostic: %s (%s) at %s", d.Code, d.Class, d.Path)

				gotDiags = append(gotDiags, schema.Diagnostic{Code: d.Code, Class: d.Class, Path: d.Path, Line: d.Line, Column: d.Column, Key: d.Key})
			}

			if d := cmp.Diff(wantDiags, gotDiags); d != "" || len(gotDiags) == 0 {
				t.Errorf("%d diagnostics (-expected.json +engine):\n%s", len(gotDiags), d)
			}

			w := wantRefused
			if name == "json-nesting" {
				w = want // read by the walk, refused by the parser
			}

			if len(res.NotAssessed) != w {
				t.Errorf("%d not_assessed records for %d rules (%d built-in)", len(res.NotAssessed), w, len(builtin))
			}

			shadowRecords := map[string]int{}
			for _, na := range res.NotAssessed {
				// A rule that requires the user scope (SCN-304) is not run in this repository-only scan:
				// one record for the whole rule, scope_not_scanned, instead of the unparsed file.
				if userScopeOnly(builtin, na.RuleID) {
					if na.Path != "" || na.Reason != "scope_not_scanned" {
						t.Errorf("not_assessed = %+v, want the whole rule with scope_not_scanned", na)
					}
					continue
				}
				if na.RuleID == "SCN-503" && (na.Path != "" || na.Reason != "rule_skipped") {
					t.Errorf("not_assessed = %+v, want the whole rule with rule_skipped: no feed is given", na)
				}
				if na.RuleID == "SCN-507" {
					shadowRecords[na.Path+":"+na.Reason]++
					if na.Path == "" && na.Reason == "scope_not_scanned" {
						continue
					}
				}
				// Rules with lets, branches or severity cases are assessed on their plans, so a whole-rule
				// rule_skipped is accepted only for a rule that requires an input the bomb scan does not
				// have: the feed (SCN-503) or a CODEOWNERS file (SCN-704).
				// The bomb repository has no git index, so a rule that requires git_index (SCN-106) is not
				// run in the unit: git_state_unknown, the fail-closed record of scan-engine §4.2.
				// The bomb scan sets no flag, so a rule that requires one (SCN-707) is one requires_flag record.
				if na.Path == "" && na.Reason == "requires_flag" && requiresFlag(builtin, na.RuleID) {
					continue
				}
				if (na.Path != ".mcp.json" || na.Reason != reasonUnparsed) && (na.Path != "" || na.Reason != "rule_skipped" || !requiresAbsentInput(builtin, na.RuleID)) &&
					(na.Path != "" || na.Reason != "git_state_unknown" || !requiresGitIndex(builtin, na.RuleID)) {
					t.Errorf("not_assessed = %+v, want .mcp.json with %s", na, reasonUnparsed)
				}
			}
			if len(shadowRecords) != 2 || shadowRecords[":scope_not_scanned"] != 1 || shadowRecords[".mcp.json:input_unparsed"] != 1 {
				t.Errorf("SCN-507 must report both missing user scope and the unparsed file: %v", shadowRecords)
			}
		})
	}
}

// TestBombsEngineGitIndex runs the git index bomb through engine.Scan with the
// built-in rule on the git state (SCN-106). The probe rule of TestBombs is given
// its reason by the test; here the reason is the engine's own. The control is
// the same unit with a readable index: the rule reports the tracked file, so
// the bomb hides a real finding and must not read as "no finding".
// Diagnostics are not checked: the engine does not report git_index_unreadable
// yet, which only the pipeline of TestBombs does.
func TestBombsEngineGitIndex(t *testing.T) {
	t.Parallel()

	const id, path = "SCN-106", ".claude/settings.local.json"

	var cat rules.Catalogue

	builtin, err := cat.Rules()
	if err != nil {
		t.Fatalf("built-in rules: %v", err)
	}

	only := slices.DeleteFunc(slices.Clone(builtin), func(r *rules.Rule) bool { return r.ID != id })
	if len(only) != 1 {
		t.Fatalf("%d built-in rules %s, want 1", len(only), id)
	}

	readable, err := gitindex.Synthesize(gitindex.Spec{Tracked: []string{path}})
	if err != nil {
		t.Fatalf("Synthesize: %v", err)
	}

	for _, tc := range []struct {
		name         string
		index        func(t *testing.T) []byte
		wantFindings int
		want         []notAssessed
	}{
		{"bomb", generated(bombs.GitIndex), 0, []notAssessed{{Reason: "git_state_unknown"}}},
		{"control: readable index", literal(string(readable.Index)), 1, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b := one(path, "json", literal("{}\n"))
			b.files[".git/HEAD"] = literal("ref: refs/heads/main\n")
			b.files[".git/index"] = tc.index

			res, err := engine.Scan(context.Background(), engine.Options{Paths: []string{build(t, b)}, Rules: only})
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}

			var got []notAssessed
			for _, na := range res.NotAssessed {
				got = append(got, notAssessed{Path: na.Path, Reason: na.Reason})
			}

			if d := cmp.Diff(tc.want, got); d != "" {
				t.Errorf("not_assessed (-want +got):\n%s", d)
			}

			if len(res.Findings) != tc.wantFindings {
				t.Errorf("%d findings, want %d", len(res.Findings), tc.wantFindings)
			}
		})
	}
}

// userScopeOnly reports whether the built-in rule id requires the user scope
// and not the repository scope, so that a repository-only scan does not run it.
func userScopeOnly(builtin []*rules.Rule, id string) bool {
	i := slices.IndexFunc(builtin, func(r *rules.Rule) bool { return r.ID == id })
	if i < 0 || builtin[i].Requires == nil {
		return false
	}
	s := builtin[i].Requires.Scopes
	return slices.Contains(s, "user") && !slices.Contains(s, "repo")
}

func TestExcludesMCPJSONBranches(t *testing.T) {
	for _, tc := range []struct {
		name        string
		kinds       []string
		unsupported bool
		want        bool
	}{
		{"workflow", []string{parse.KindJob, parse.KindStep}, false, true},
		{"agent document", []string{parse.KindAgentDoc}, false, true},
		{"mixed MCP", []string{parse.KindStep, parse.KindMCPServer}, false, false},
		{"mixed commands", []string{parse.KindStep, parse.KindCommand}, false, false},
		{"absent kinds", nil, false, false},
		{"requires block", []string{parse.KindStep}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &rules.Rule{Match: rules.Match{Branches: []rules.Branch{
				{Name: "first", Selector: rules.Selector{Subject: rules.Subject{Kind: rules.OneOrMany{Values: []string{parse.KindStep}}}}},
				{Name: "second", Selector: rules.Selector{Subject: rules.Subject{Kind: rules.OneOrMany{Values: tc.kinds}}}},
			}}}
			// Production evaluates branch lets, severity modifiers
			// and combined_with on the rule's plan; a branch rule with a
			// requires block still takes rules.EvaluateContext and keeps its
			// whole-unit record.
			if tc.unsupported {
				r.Requires = &rules.Requires{Flags: []string{"detect_versions"}}
			}
			if diff := cmp.Diff(tc.want, excludesMCPJSON(t, r)); diff != "" {
				t.Errorf("branch MCP applicability (-want +got): %s", diff)
			}
			r.Severity.Modifiers = []string{"git_tracked"}
			r.Match.Branches[0].Let = map[string]rules.Condition{"pending": {}}
			if diff := cmp.Diff(tc.want, excludesMCPJSON(t, r)); diff != "" {
				t.Errorf("branch lets and modifiers changed MCP applicability (-want +got): %s", diff)
			}
		})
	}
}

func TestExcludesMCPJSONKinds(t *testing.T) {
	for _, tc := range []struct {
		name  string
		kinds []string
		want  bool
	}{
		{"global approval settings", []string{parse.KindSettings}, true},
		{"terminal approval settings", []string{parse.KindPermissionRule, parse.KindSettings}, true},
		{"MCP servers", []string{parse.KindMCPServer}, false},
		{"commands", []string{parse.KindCommand}, false},
		{"mixed with MCP", []string{parse.KindSettings, parse.KindMCPServer}, false},
		{"mixed with commands", []string{parse.KindSettings, parse.KindCommand}, false},
		{"absent kinds", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &rules.Rule{Match: rules.Match{Selector: &rules.Selector{
				Subject: rules.Subject{Kind: rules.OneOrMany{Values: tc.kinds}},
			}}}
			if diff := cmp.Diff(tc.want, excludesMCPJSON(t, r)); diff != "" {
				t.Errorf("MCP applicability (-want +got): %s", diff)
			}
		})
	}
}

// TestExcludesMCPJSONFileFilter: a command rule leaves the SEC-12 count
// through its file filter only when its id is on the reviewed list
// fileFilterExempt. A rule that merely declares a filter is still counted.
func TestExcludesMCPJSONFileFilter(t *testing.T) {
	for _, tc := range []struct {
		name, id string
		filter   string
		want     bool
	}{
		{"listed rule, settings files only", "SCN-107", `[".claude/settings.json"]`, true},
		{"unlisted rule, settings files only", "SCN-999", `[".claude/settings.json"]`, false},
		{"listed rule, filter names .mcp.json", "SCN-107", `[".mcp.json"]`, false},
		{"listed rule, no filter", "SCN-107", ``, false},
		{"listed rule, unreadable filter", "SCN-107", `{`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &rules.Rule{ID: tc.id, Match: rules.Match{Selector: &rules.Selector{
				Subject: rules.Subject{Kind: rules.OneOrMany{Values: []string{parse.KindCommand}}},
			}}}
			if tc.filter != "" {
				r.Match.Subject.Filter = map[string]json.RawMessage{"file": json.RawMessage(tc.filter)}
			}
			if diff := cmp.Diff(tc.want, excludesMCPJSON(t, r)); diff != "" {
				t.Errorf("file filter exemption (-want +got): %s", diff)
			}
		})
	}
}

// TestExcludesMCPJSONLetFilter: a selector rule with lets runs on its plan,
// but a command subject still leaves the SEC-12 count through a file or
// source_kind filter only when its id is on the reviewed list fileFilterExempt.
func TestExcludesMCPJSONLetFilter(t *testing.T) {
	for _, tc := range []struct {
		name, id, key, filter string
		kind                  string
		requires              bool
		want                  bool
	}{
		{"unlisted command rule, settings files only", "SCN-999", "file", `[".claude/settings.json"]`, parse.KindCommand, false, false},
		{"unlisted command rule, hook sources only", "SCN-999", "source_kind", `["hook"]`, parse.KindCommand, false, false},
		{"listed command rule, settings files only", "SCN-107", "file", `[".claude/settings.json"]`, parse.KindCommand, false, true},
		{"listed command rule, hook sources only", "SCN-107", "source_kind", `["hook"]`, parse.KindCommand, false, true},
		{"listed command rule, filter names .mcp.json", "SCN-107", "file", `[".mcp.json"]`, parse.KindCommand, false, false},
		{"listed command rule, no filter", "SCN-107", "", ``, parse.KindCommand, false, false},
		{"unlisted settings rule", "SCN-999", "", ``, parse.KindSettings, false, true},
		{"unlisted MCP rule", "SCN-999", "", ``, parse.KindMCPServer, false, false},
		{"listed command rule with requires block", "SCN-107", "file", `[".claude/settings.json"]`, parse.KindCommand, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &rules.Rule{ID: tc.id, Match: rules.Match{Selector: &rules.Selector{
				Subject: rules.Subject{Kind: rules.OneOrMany{Values: []string{tc.kind}}},
				Let:     map[string]rules.Condition{"pending": {}},
			}}}
			if tc.key != "" {
				r.Match.Subject.Filter = map[string]json.RawMessage{tc.key: json.RawMessage(tc.filter)}
			}
			if tc.requires {
				r.Requires = &rules.Requires{Flags: []string{"detect_versions"}}
			}
			if diff := cmp.Diff(tc.want, excludesMCPJSON(t, r)); diff != "" {
				t.Errorf("let rule MCP applicability (-want +got): %s", diff)
			}
		})
	}
}

// TestExcludesMCPJSONBranchFilter: a branch over commands leaves the SEC-12
// count through a file or source_kind filter only when its rule is on the
// reviewed list fileFilterExempt, as a selector does. One branch that can read
// .mcp.json keeps the whole rule in the count.
func TestExcludesMCPJSONBranchFilter(t *testing.T) {
	for _, tc := range []struct {
		name, id, key, filter string
		want                  bool
	}{
		{"unlisted rule, script lines only", "SCN-999", "source_kind", `"script_line"`, false},
		{"unlisted rule, settings files only", "SCN-999", "file", `[".claude/settings.json"]`, false},
		{"listed rule, script lines only", "SCN-702", "source_kind", `"script_line"`, true},
		{"listed rule, several sources", "SCN-702", "source_kind", `["profile_line","alias"]`, true},
		{"listed rule, settings files only", "SCN-702", "file", `[".claude/settings.json"]`, true},
		{"listed rule, MCP server source", "SCN-702", "source_kind", `["script_line","mcp_server"]`, false},
		{"listed rule, helper source", "SCN-702", "source_kind", `"helper"`, false},
		{"listed rule, filter names .mcp.json", "SCN-702", "file", `[".mcp.json"]`, false},
		{"listed rule, empty source filter", "SCN-702", "source_kind", `[]`, false},
		{"listed rule, unreadable source filter", "SCN-702", "source_kind", `{`, false},
		{"listed rule, unreadable file filter", "SCN-702", "file", `{`, false},
		{"listed rule, no filter", "SCN-702", "", ``, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			commands := rules.Subject{Kind: rules.OneOrMany{Values: []string{parse.KindCommand}}}
			if tc.key != "" {
				commands.Filter = map[string]json.RawMessage{tc.key: json.RawMessage(tc.filter)}
			}
			r := &rules.Rule{ID: tc.id, Match: rules.Match{Branches: []rules.Branch{
				{Name: "steps", Selector: rules.Selector{Subject: rules.Subject{Kind: rules.OneOrMany{Values: []string{parse.KindStep}}}}},
				{Name: "commands", Selector: rules.Selector{Subject: commands}},
			}}}
			if diff := cmp.Diff(tc.want, excludesMCPJSON(t, r)); diff != "" {
				t.Errorf("branch filter exemption (-want +got): %s", diff)
			}
		})
	}
}

// TestFileFilterExemptListed: every rule on fileFilterExempt is built in and
// its filter leaves out .mcp.json, so the list cannot go stale silently.
func TestFileFilterExemptListed(t *testing.T) {
	var cat rules.Catalogue
	builtin, err := cat.Rules()
	if err != nil {
		t.Fatalf("built-in rules: %v", err)
	}
	for _, id := range slices.Sorted(maps.Keys(fileFilterExempt())) {
		i := slices.IndexFunc(builtin, func(r *rules.Rule) bool { return r.ID == id })
		if i < 0 {
			t.Errorf("%s is on fileFilterExempt but not built in", id)
			continue
		}
		if !excludesMCPJSON(t, builtin[i]) {
			t.Errorf("%s is on fileFilterExempt but its rule can read .mcp.json", id)
		}
	}
}

// fileFilterExempt lists, by id and reason, the command rules whose file or
// source_kind filters, on the subject or on every command branch, leave out
// .mcp.json and that therefore leave the SEC-12 count of TestBombsEngine.
// A rule joins only by review of this list.
func fileFilterExempt() map[string]string {
	return map[string]string{
		"SCN-107": "helper commands of .claude/settings.json and .claude/settings.local.json only",
		"SCN-203": "setup scripts of .cursor/worktrees.json and .cursor/environment.json only",
		"SCN-605": "run commands of GitHub Actions workflows only (source_kind gha_run)",
		"SCN-702": "shell profile lines, aliases and script lines only (source_kind)",
	}
}

// selectsCommands reports a rule whose selector, or one of whose branches,
// selects command nodes: a walk-refused .mcp.json is unparsed for it (SCN-605).
func selectsCommands(r *rules.Rule) bool {
	if r.Match.Selector != nil {
		return slices.Contains(r.Match.Subject.Kind.Values, parse.KindCommand)
	}
	return slices.ContainsFunc(r.Match.Branches, func(b rules.Branch) bool {
		return slices.Contains(b.Subject.Kind.Values, parse.KindCommand)
	})
}

// requiresFlag reports a rule that runs only with a command-line flag.
func requiresFlag(builtin []*rules.Rule, id string) bool {
	for _, r := range builtin {
		if r.ID == id && r.Requires != nil && len(r.Requires.Flags) > 0 {
			return true
		}
	}
	return false
}

// requiresGitIndex reports whether the built-in rule id declares
// requires.inputs git_index.
func requiresGitIndex(builtin []*rules.Rule, id string) bool {
	return requiresInput(builtin, id, "git_index")
}

// requiresAbsentInput reports whether the built-in rule id requires the feed
// or a CODEOWNERS file, inputs the bomb scan does not have.
func requiresAbsentInput(builtin []*rules.Rule, id string) bool {
	return requiresInput(builtin, id, "feed") || requiresInput(builtin, id, "codeowners")
}

// requiresInput reports whether the built-in rule id declares input in
// requires.inputs.
func requiresInput(builtin []*rules.Rule, id, input string) bool {
	return slices.ContainsFunc(builtin, func(r *rules.Rule) bool {
		return r.ID == id && r.Requires != nil && slices.Contains(r.Requires.Inputs, input)
	})
}

// excludesMCPJSON checks declared kinds and selector file filters.
// Unknown detectors and absent kinds or unreadable filters are never exempt.
func excludesMCPJSON(t *testing.T, r *rules.Rule) bool {
	t.Helper()

	if r.Match.Detector != "" {
		d, ok := rules.BuiltinDetectors().Lookup(r.Match.Detector)
		return ok && len(d.Kinds()) > 0 && !slices.Contains(d.Kinds(), parse.KindMCPServer)
	}
	if len(r.Match.Branches) > 0 {
		// Every branch rule is evaluated on its plan in production;
		// a rule with a requires block or a selector beside its branches is not.
		if r.Match.Selector != nil || r.Requires != nil {
			return false
		}
		// A filtered command branch leaves the count only by review of
		// fileFilterExempt, as a selector does.
		if _, listed := fileFilterExempt()[r.ID]; !listed && selectsCommands(r) {
			return false
		}
		for i := range r.Match.Branches {
			if !selectorExcludesMCPJSON(&r.Match.Branches[i].Selector) {
				return false
			}
		}
		return true
	}

	sel := r.Match.Selector
	if sel == nil {
		return false
	}
	// A selector rule with lets and no requires block runs on its plan in
	// production (engine.planOnly), as a branch does. A command subject
	// still leaves the count through a filter only by review of
	// fileFilterExempt.
	if len(sel.Let) > 0 {
		if r.Requires != nil {
			return false
		}
		if _, listed := fileFilterExempt()[r.ID]; !listed && slices.Contains(sel.Subject.Kind.Values, parse.KindCommand) {
			return false
		}
		return selectorExcludesMCPJSON(sel)
	}
	if slices.Contains(sel.Subject.Kind.Values, parse.KindMCPServer) {
		return false
	}
	if len(sel.Subject.Kind.Values) > 0 && !slices.Contains(sel.Subject.Kind.Values, parse.KindCommand) {
		return true
	}

	if _, listed := fileFilterExempt()[r.ID]; !listed {
		return false
	}

	raw, ok := sel.Subject.Filter["file"]
	if !ok {
		return false
	}

	var files rules.OneOrMany
	if err := json.Unmarshal(raw, &files); err != nil || len(files.Values) == 0 {
		return false
	}

	return !slices.Contains(files.Values, ".mcp.json")
}

// selectorExcludesMCPJSON checks one branch selector: its kinds leave out
// mcp_server, and a command subject is filtered to sources other than MCP
// servers and helpers, or to files other than .mcp.json.
func selectorExcludesMCPJSON(sel *rules.Selector) bool {
	kinds := sel.Subject.Kind.Values
	if len(kinds) == 0 || slices.Contains(kinds, parse.KindMCPServer) {
		return false
	}
	if !slices.Contains(kinds, parse.KindCommand) {
		return true
	}
	if raw, ok := sel.Subject.Filter["source_kind"]; ok {
		var sources rules.OneOrMany
		if err := json.Unmarshal(raw, &sources); err == nil && len(sources.Values) > 0 && !slices.Contains(sources.Values, "mcp_server") && !slices.Contains(sources.Values, "helper") {
			return true
		}
	}

	raw, ok := sel.Subject.Filter["file"]
	if !ok {
		return false
	}

	var files rules.OneOrMany
	if err := json.Unmarshal(raw, &files); err != nil || len(files.Values) == 0 {
		return false
	}

	return !slices.Contains(files.Values, ".mcp.json")
}
