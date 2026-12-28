// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ruletest

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/secruna/secruna/internal/scan/baseline"
	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/parse/ciazure"
	"github.com/secruna/secruna/internal/scan/parse/cibitbucket"
	"github.com/secruna/secruna/internal/scan/parse/cicircleci"
	"github.com/secruna/secruna/internal/scan/parse/cigitlab"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/mcpid"
)

// fixtureHome is the logical home directory of a case (pkg/mcpid replaces
// it by a token).
const fixtureHome = "/home/alice"

// userUnit is the unit id of scope user (scan-engine §2.1).
const userUnit = "user"

// caseUnit is one unit of a case, the facts its rules read and the facts
// their requires blocks are checked against (git_index when the index was
// read).
type caseUnit struct {
	unit  rules.Unit
	env   rules.Env
	facts rules.Facts
}

// candidate is one walked file, its path in the unit (unit-relative, ~/…,
// or absolute for a managed file) and the discovery row it matched.
type candidate struct {
	discover.File

	path string
	row  discover.Row
}

// scanUnits runs stages 1 to 3 over the trees of the case under work, as the
// scope reads them: the repository unit of tree/, and the unit user of home/
// (the logical ~) and managed/ (the file-system root of the case's os).
func scanUnits(ctx context.Context, work string, cfg caseConfig) ([]caseUnit, error) {
	env := rules.Env{Scan: runFacts(cfg, cmp.Or(cfg.Scope, "repo")), Config: scanConfig(cfg)}
	ui := parse.UnitInput{OS: cmp.Or(cfg.OS, "linux"), Mode: "local", Environment: environment(cfg)}
	var scopes []string // the scopes of requires.scopes that the case scans
	if cfg.reads(treeRepo) {
		scopes = append(scopes, "repo")
	}
	if cfg.reads(treeHome) {
		scopes = append(scopes, "user")
	}
	var out []caseUnit
	if cfg.reads(treeRepo) {
		u, err := discover.Resolve(ctx, filepath.Join(work, unitDir))
		if err != nil {
			return nil, fmt.Errorf("resolve unit: %w", err)
		}
		idx := gitindex.Load(ctx, u.Root)
		var rows []discover.Row
		// The engine does not read Azure Pipelines, Bitbucket Pipelines,
		// GitLab CI or CircleCI files yet; the harness does, so that the
		// draft rules over them can be tested.
		for _, r := range slices.Concat(discover.Table(), discover.CIAzureRows(), discover.BitbucketCIRows(), discover.GitLabCIRows(), discover.CircleCIRows()) {
			if r.Base == discover.BaseRepo {
				rows = append(rows, r)
			}
		}
		files, err := walkConfigured(ctx, u.Root, idx.Tracked, rows, "", cfg.walk)
		if err != nil {
			return nil, err
		}
		rui := ui
		rui.ID, rui.Kind, rui.Tracked = u.ID, "repository", idx.Tracked
		rui.CodeownersFile, rui.Codeowners = codeowners(u.Root)
		// A case is a local scan (Mode local), so the local file system is an input of every unit.
		facts := rules.Facts{Scopes: scopes, Inputs: []string{"local_filesystem"}}
		if idx.State == gitindex.StateRead {
			facts.Inputs = append(facts.Inputs, "git_index")
		}
		// As the pipeline: codeowners only for a CODEOWNERS file read and parsed.
		if rui.Codeowners != nil {
			facts.Inputs = append(facts.Inputs, "codeowners")
		}
		ru := modelUnit(ctx, rui, files, u.Root, parse.TrustEnv{Home: fixtureHome})
		ru.ConfigChanged = cfg.ConfigChanged
		if ru.Lock, err = caseLock(u.Root, cfg); err != nil {
			return nil, err
		} else if ru.Lock != nil {
			facts.Inputs = append(facts.Inputs, "lock")
		}
		out = append(out, caseUnit{unit: ru, env: env, facts: facts})
	}
	if cfg.reads(treeHome) {
		home, err := walk(ctx, filepath.Join(work, treeHome), userRows(ui.OS, false), "~/")
		if err != nil {
			return nil, err
		}
		managed, err := walk(ctx, filepath.Join(work, treeManaged), userRows(ui.OS, true), systemRoot(ui.OS))
		if err != nil {
			return nil, err
		}
		uui := ui
		uui.ID, uui.Kind = userUnit, "user"
		trust := parse.TrustEnv{Home: fixtureHome, Probe: homeProbe(filepath.Join(work, treeHome))}
		out = append(out, caseUnit{unit: modelUnit(ctx, uui, append(home, managed...), "", trust), env: env, facts: rules.Facts{Scopes: scopes, Inputs: []string{"local_filesystem"}}})
	}
	for i := range out {
		out[i].facts.Flags = cfg.Flags
		applyClientVersions(out[i].unit.Nodes, cfg.ClientVersions)
	}
	if cfg.Feed != nil {
		for i := range out {
			out[i].unit.Feed = cfg.Feed
			out[i].facts.Inputs = append(out[i].facts.Inputs, "feed")
		}
	}
	if err := addRecordedTools(work, out); err != nil {
		return nil, err
	}
	return out, nil
}

// caseLock reads the pin file secruna.lock of the unit root as the engine
// does (baseline.ReadLock); nil when the case has none. The descriptions are
// compared only when the case sets mcp_introspect.
func caseLock(root string, cfg caseConfig) (*rules.Lock, error) {
	data, err := readFile(filepath.Join(root, baseline.LockFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil //nolint:nilnil // no lock file is no lock, not an error
	}
	if err != nil {
		return nil, fmt.Errorf("secruna.lock: %w", err)
	}
	l, err := baseline.ReadLock(data)
	if err != nil {
		return nil, err
	}
	l.SurfaceChecked = slices.Contains(cfg.Flags, "mcp_introspect")
	return &l, nil
}

// addRecordedTools appends the mcp_tool nodes of the recorded tools/list
// responses work/introspect/<server>.json (rules.RecordedToolsList) to the
// unit of every mcp_server node named <server>. A file that is not
// <server>.json, a server the case does not define and a response that is
// refused fail the case: a recorded listing is never dropped silently.
func addRecordedTools(work string, units []caseUnit) error {
	dir := filepath.Join(work, treeIntrospect)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("introspect/: %w", err)
	}
	for _, e := range entries {
		server, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !e.Type().IsRegular() {
			return fmt.Errorf("introspect/%s: not a <server>.json file", e.Name())
		}
		data, err := readFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return fmt.Errorf("introspect/%s: %w", e.Name(), err)
		}
		if err := attachTools(units, server, data); err != nil {
			return fmt.Errorf("introspect/%s: %w", e.Name(), err)
		}
	}
	return nil
}

// attachTools adds the tools of response once per mcp_server node named
// server, each to the unit of that node: introspection lists every definition
// of the inventory, also when several share a name.
func attachTools(units []caseUnit, server string, response []byte) error {
	defined := false
	for i := range units {
		for _, n := range units[i].unit.Nodes {
			name, _ := n.Root().Get("name")
			if s, _ := name.Str(); n.Kind != parse.KindMCPServer || s != server {
				continue
			}
			tools, err := rules.RecordedToolsList(n, response)
			if err != nil {
				return err
			}
			units[i].unit.Nodes = append(units[i].unit.Nodes, tools...)
			defined = true
		}
	}
	if !defined {
		return fmt.Errorf("the case defines no MCP server %q", server)
	}
	return nil
}

// applyClientVersions sets the version of each client node named in
// versions, as the engine's applyVersions does with detected versions.
func applyClientVersions(nodes []model.Node, versions map[string]string) {
	for i := range nodes {
		v, ok := versions[nodes[i].Client]
		if nodes[i].Kind != parse.KindClient || !ok {
			continue
		}
		for j := range nodes[i].Fields {
			if nodes[i].Fields[j].Key == "version" {
				nodes[i].Fields[j].Value = model.NewString(v, "version", model.Loc{})
			}
		}
	}
}

// homeProbe returns the trust probe of a case: a path under the logical home
// fixtureHome is probed in the materialised home/ tree at dir (scan-engine
// §4.9, discover.ProbeTrustPath); any other path is never listed on the host,
// so its count is Unknown (tree_truncated), never 0.
func homeProbe(dir string) func(context.Context, string) parse.TrustProbe {
	return func(ctx context.Context, p string) parse.TrustProbe {
		// fixtureHome is a POSIX path on every host, so the relation is
		// decided on slash-separated paths.
		rel, ok := strings.CutPrefix(path.Clean(p), fixtureHome+"/")
		if path.Clean(p) == fixtureHome {
			rel, ok = ".", true
		}
		if !ok || !strings.HasPrefix(p, "/") || !filepath.IsLocal(filepath.FromSlash(rel)) {
			return parse.TrustProbe{Unknown: discover.ReasonTreeTruncated}
		}
		return parse.TrustProbe(discover.ProbeTrustPath(ctx, discover.ScopeUser, filepath.Join(dir, filepath.FromSlash(rel))))
	}
}

// systemRoot is the root of the absolute system paths of the discovery table
// on goos, which managed/ stands for.
func systemRoot(goos string) string {
	if goos == "windows" {
		return "C:/"
	}
	return "/"
}

// userRows returns the read rows of the user locations a case can hold
// (managed false) or of the managed ones (managed true), rebased so that the
// walker matches them relative to the tree: $CLAUDE is ~/.claude, $CODEX is
// ~/.codex, claude.json and ~ are ~, and an absolute system path is relative
// to the file-system root. Client and app-config roots use fixture-relative
// defaults for the case OS, never the host configuration or environment.
func userRows(goos string, managed bool) []discover.Row {
	prefixes := map[discover.Base]string{
		discover.BaseClaude: ".claude/", discover.BaseCodex: ".codex/", discover.BaseClaudeJSON: "", discover.BaseHome: "",
		discover.BaseCursorCLI: ".cursor/", discover.BaseCopilot: ".copilot/",
		// $ZDOTDIR unset: the zsh profiles are in ~ (SCN-702).
		discover.BaseZsh: "",
		// $XDG_CONFIG_HOME unset: the fish profile is below ~/.config.
		discover.BaseFish: ".config/fish/",
	}
	if app := (discover.PerOS{Darwin: "Library/Application Support/", Linux: ".config/", Windows: "AppData/Roaming/"}).For(goos); app != "" {
		prefixes[discover.BaseAppConfig] = app
	}
	var out []discover.Row
	for _, r := range discover.Table() {
		p := r.Path.For(goos)
		prefix, ok := prefixes[r.Base]
		if managed {
			prefix = ""
			p, ok = strings.CutPrefix(p, systemRoot(goos))
			ok = ok && r.Base == discover.BaseSystem
		}
		if !ok || r.NotRead != "" || p == "" {
			continue
		}
		r.Base, r.Path = discover.BaseRepo, discover.PerOS{Darwin: prefix + p, Linux: prefix + p, Windows: prefix + p}
		out = append(out, r)
	}
	return out
}

// walk walks the tree at root with the patterns of rows and returns its
// candidates, their paths prefixed. A tree that does not exist is empty. Two
// rows with the same pattern are walked once; they must agree on the node
// kinds and keys, or the second row's would be lost, so a conflict is refused.
// So are a row naming a node kind that modelUnit does not produce and a walk
// that a limit stopped: a rule would not see everything the case holds.
func walk(ctx context.Context, root string, rows []discover.Row, prefix string) ([]candidate, error) {
	return walkConfigured(ctx, root, nil, rows, prefix, scanWalk{})
}

func walkConfigured(ctx context.Context, root string, tracked func(string) gitindex.Tracked, rows []discover.Row, prefix string, cfg scanWalk) ([]candidate, error) {
	if _, err := os.Lstat(root); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var patterns []discover.Pattern
	rowOf := map[string]discover.Row{}
	for _, r := range rows {
		if i := slices.IndexFunc(r.Nodes, func(k string) bool { return !slices.Contains(producedKinds(), k) }); i >= 0 {
			return nil, fmt.Errorf("a discovery row of %s names the node kind %q, which the harness does not produce", r.Client, r.Nodes[i])
		}
		for _, p := range discover.RepoPatterns([]discover.Row{r}) {
			key := p.Client + "\x00" + p.Path
			first, dup := rowOf[key]
			if !dup {
				patterns, rowOf[key] = append(patterns, p), r
				continue
			}
			if !slices.Equal(first.Nodes, r.Nodes) || !slices.Equal(first.Keys, r.Keys) {
				return nil, fmt.Errorf("discovery rows share the pattern %s of %s with other node kinds or keys", p.Path, p.Client)
			}
		}
	}
	w, err := discover.NewWalker(discover.WalkConfig{Patterns: patterns, Tracked: tracked, ExcludePaths: cfg.ExcludePaths, MaxFileBytes: cfg.MaxFileBytes})
	if err != nil {
		return nil, fmt.Errorf("walker: %w", err)
	}
	walked, err := w.Walk(ctx, discover.Unit{Root: root})
	if err != nil {
		return nil, fmt.Errorf("walk: %w", err)
	}
	if !walked.Complete {
		return nil, fmt.Errorf("walk stopped early: %s", walked.IncompleteReason)
	}
	out := make([]candidate, 0, len(walked.Files))
	for _, f := range walked.Files {
		out = append(out, candidate{File: f, path: prefix + f.Path, row: rowOf[f.Pattern.Client+"\x00"+f.Pattern.Path]})
	}
	return out, nil
}

// producedKinds are the node kinds of discovery rows that modelUnit produces.
func producedKinds() []string {
	return []string{
		parse.KindFile, parse.KindSettings, parse.KindPermissionRule, parse.KindAgentDoc, parse.KindInstructionFile,
		parse.KindMCPServer, parse.KindHook, parse.KindCommand, parse.KindTrustEntry, parse.KindEnvEntry,
		parse.KindWorkflow, parse.KindJob, parse.KindStep,
		model.KindCIPipeline, model.KindCIJob, model.KindCIStep,
	}
}

// codeowners reads the CODEOWNERS file of the unit root in GitHub's order of
// precedence: its path and its rules (nil when it cannot be read), or ""
// when there is none.
func codeowners(root string) (string, *parse.Codeowners) {
	for _, p := range []string{".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"} {
		data, err := readFile(filepath.Join(root, filepath.FromSlash(p)))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return p, nil
		}
		c, ok := parse.ReadCodeowners(data)
		if !ok {
			return p, nil // refused (over the size limit): ownership is Unknown
		}
		return p, c
	}
	return "", nil
}

// modelUnit runs the unit, client, file and settings producers, the
// permission rule, document (agent_doc and instruction_file, parse.ModelDocs)
// and MCP producers, the env_entry producer of tracked .env files
// (parse.ModelEnv), the workflow step producer, and the hook and command
// producers (dangerous patterns annotated) and the trust producer (probing
// with trust) over the candidates; the command producer
// follows tracked scripts under workspace (none when it is ""). A candidate
// that was not read is unparsed for the kinds of its row other than file, and
// its file node says parsed false. A candidate that was read is unparsed for
// the kinds of its row that no producer reads from it (unproduced), so that a
// rule over them is not assessed rather than without a finding. The CI files
// of Azure Pipelines, Bitbucket Pipelines, CircleCI and GitLab CI run the
// producer of their client. A new producer adds its kinds to producedKinds
// and to unproduced.
func modelUnit(ctx context.Context, ui parse.UnitInput, files []candidate, workspace string, trust parse.TrustEnv) rules.Unit {
	ru := rules.Unit{ID: ui.ID, Workspace: workspace}
	type input struct {
		file  parse.FileInput
		kinds []string
	}
	inputs := make([]input, 0, len(files))
	for _, c := range files {
		fi := parse.FileInput{
			Path: c.path, Client: c.Pattern.Client, Scope: model.Scope(c.Pattern.Scope), Format: c.Pattern.Format,
			Size: c.Size, AlsoReadBy: c.Pattern.AlsoReadBy, Keys: c.row.Keys,
		}
		if c.Refused != "" || c.Unread || c.Content == nil {
			kinds := slices.DeleteFunc(slices.Clone(c.row.Nodes), func(k string) bool { return k == parse.KindFile })
			ru.Unparsed = append(ru.Unparsed, rules.UnparsedFile{Path: c.path, Kinds: kinds})
		} else {
			fi.Parsed, fi.Settings, fi.Data = true, slices.Contains(c.row.Nodes, parse.KindSettings), c.Content
			if kinds := unproduced(c.Pattern.Client, c.row.Nodes); len(kinds) > 0 {
				ru.Unparsed = append(ru.Unparsed, rules.UnparsedFile{Path: c.path, Kinds: kinds})
			}
		}
		ui.Files = append(ui.Files, fi)
		inputs = append(inputs, input{file: fi, kinds: c.row.Nodes})
	}
	add := func(p parse.Produced) {
		ru.Nodes = append(ru.Nodes, p.Nodes...)
		for _, up := range p.Unparsed {
			ru.Unparsed = append(ru.Unparsed, rules.UnparsedFile{Path: up.Path, Kinds: up.Kinds})
		}
	}
	add(parse.ModelUnit(ctx, ui))
	for _, in := range inputs {
		fi := in.file
		if fi.Parsed && slices.Contains(in.kinds, parse.KindPermissionRule) {
			doc := model.NewUnknown("input_unparsed", model.Loc{})
			for _, n := range ru.Nodes {
				if n.Kind == parse.KindSettings && n.File == fi.Path && n.Client == fi.Client {
					doc, _ = n.Root().Get("doc")
					break
				}
			}
			if doc.IsUnknown() {
				ru.Unparsed = append(ru.Unparsed, rules.UnparsedFile{Path: fi.Path, Kinds: []string{parse.KindPermissionRule}})
			} else {
				ru.Nodes = append(ru.Nodes, parse.ModelPermissions(ui, fi, doc)...)
			}
		}
		if fi.Parsed && (slices.Contains(in.kinds, parse.KindAgentDoc) || slices.Contains(in.kinds, parse.KindInstructionFile)) {
			docUnit := ui
			docUnit.Files = []parse.FileInput{fi}
			add(parse.ModelDocs(ctx, docUnit))
		}
		if fi.Parsed && slices.Contains(in.kinds, parse.KindMCPServer) {
			add(parse.ModelMCPServers(ctx, ui, fi, mcpid.Context{Home: fixtureHome, Workspace: workspace}))
		}
	}
	add(parse.ModelHooks(ctx, ui))
	add(parse.ModelEnv(ctx, ui))
	var read func(string, int64) ([]byte, error)
	if workspace != "" {
		read = readUnder(workspace)
	}
	for _, in := range inputs {
		fi := in.file
		if fi.Parsed && slices.Contains(in.kinds, parse.KindWorkflow) {
			add(parse.ModelWorkflowSteps(ctx, ui, fi, parse.StepInput{ReadFile: read}))
		}
		if fi.Parsed && fi.Client == discover.ClientAzurePipelines {
			// Local templates are read from the fixture tree within the parse
			// budget; without a workspace they are not assessed.
			add(ciazure.Model(ctx, ui, fi, azureFixtureFiles(read)))
		}
		if fi.Parsed && fi.Client == cibitbucket.Client {
			add(cibitbucket.Parse(ctx, cibitbucket.Input{Unit: ui.ID, Path: fi.Path, Data: fi.Data}))
		}
		if fi.Parsed && fi.Client == cicircleci.Client {
			add(cicircleci.Parse(ctx, cicircleci.Input{Unit: ui.ID, Path: fi.Path, Data: fi.Data}))
		}
		if fi.Parsed && fi.Client == cigitlab.Client {
			add(cigitlab.Parse(ctx, cigitlab.Input{Unit: ui.ID, Path: fi.Path, Data: fi.Data, ReadFile: gitlabIncludes(read)}))
		}
	}
	cmds := parse.ModelCommands(ctx, ui, parse.CommandInput{Nodes: slices.Clone(ru.Nodes), ReadFile: read})
	cmds.Nodes = (&rules.Patterns{}).Annotate(cmds.Nodes)
	add(cmds)
	add(parse.ModelTrust(ctx, ui, trust))
	return ru
}

// unproduced returns the kinds of a discovery row of client that no producer
// of modelUnit reads from its files: jobs and steps come only with their
// workflow, pipeline kinds only from the clients with a pipeline parser.
func unproduced(client string, kinds []string) []string {
	return slices.DeleteFunc(slices.Clone(kinds), func(k string) bool {
		switch k {
		case parse.KindFile, parse.KindSettings, parse.KindPermissionRule, parse.KindHook, parse.KindCommand, parse.KindMCPServer,
			parse.KindAgentDoc, parse.KindInstructionFile, parse.KindTrustEntry, parse.KindEnvEntry, parse.KindWorkflow:
			return true
		case parse.KindJob, parse.KindStep:
			return slices.Contains(kinds, parse.KindWorkflow)
		case model.KindCIPipeline, model.KindCIJob, model.KindCIStep:
			return slices.Contains([]string{discover.ClientAzurePipelines, cibitbucket.Client, cicircleci.Client, cigitlab.Client}, client)
		}
		return false
	})
}

// readUnder returns a reader of unit-relative files through an os.Root at
// root that reads at most limit+1 bytes; the command producer follows
// tracked scripts with it.
func readUnder(root string) func(string, int64) ([]byte, error) {
	return func(name string, limit int64) ([]byte, error) {
		r, err := os.OpenRoot(root)
		if err != nil {
			return nil, err
		}
		defer func() { _ = r.Close() }()
		f, err := r.Open(filepath.FromSlash(name))
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		return io.ReadAll(io.LimitReader(f, limit+1))
	}
}

// gitlabIncludes adapts a readUnder reader to cigitlab.Input.ReadFile, which
// returns at most limit bytes; nil stays nil.
func gitlabIncludes(read func(string, int64) ([]byte, error)) func(context.Context, string, int64) ([]byte, error) {
	if read == nil {
		return nil
	}
	return func(_ context.Context, name string, limit int64) ([]byte, error) { return read(name, limit-1) }
}

// scanConfig is the scan configuration of a case: the allow-lists of
// case.yaml and scan_yaml (an empty list when absent).
func scanConfig(cfg caseConfig) model.Value {
	var none model.Loc
	hosts := make([]model.Value, len(cfg.TrustedHosts))
	for i, h := range cfg.TrustedHosts {
		hosts[i] = model.NewString(h, "", none)
	}
	readonly := make([]model.Value, len(cfg.ReadonlyServers))
	for i, name := range cfg.ReadonlyServers {
		readonly[i] = model.NewString(name, "", none)
	}
	marketplaces := make([]model.Value, len(cfg.TrustedMarketplaces))
	for i, source := range cfg.TrustedMarketplaces {
		marketplaces[i] = model.NewString(source, "", none)
	}
	owners := make([]model.Value, len(cfg.AcceptTagPinningFor))
	for i, owner := range cfg.AcceptTagPinningFor {
		owners[i] = model.NewString(owner, "", none)
	}
	helpers := make([]model.Value, len(cfg.trustedHelpers))
	for i, helper := range cfg.trustedHelpers {
		helpers[i] = model.NewString(helper, "", none)
	}
	return model.NewMap([]model.Member{
		{Key: "trusted_hosts", Value: model.NewList(hosts, none)},
		{Key: "readonly_servers", Value: model.NewList(readonly, none)},
		{Key: "trusted_marketplaces", Value: model.NewList(marketplaces, none)},
		{Key: "accept_tag_pinning_for", Value: model.NewList(owners, none)},
		{Key: "trusted_helpers", Value: model.NewList(helpers, none)},
	}, none)
}

// environment is parse.Environment over the env of case.yaml. No file of
// the host is probed: container: true in case.yaml stands for /.dockerenv.
func environment(cfg caseConfig) string {
	return parse.Environment(func(k string) string { return cfg.Env[k] }, func(p string) bool { return cfg.Container && p == "/.dockerenv" })
}

// runFacts is the map of the source scan: environment, os, mode, scope.
func runFacts(cfg caseConfig, scope string) model.Value {
	str := func(s string) model.Value { return model.NewString(s, "", model.Loc{}) }
	return model.NewMap([]model.Member{
		{Key: "environment", Value: str(environment(cfg))},
		{Key: "os", Value: str(cmp.Or(cfg.OS, "linux"))},
		{Key: "mode", Value: str("local")},
		{Key: "scope", Value: str(scope)},
	}, model.Loc{})
}

// builtinRunnerLoads counts the loads of the built-in runner.
var builtinRunnerLoads atomic.Int64 //nolint:gochecknoglobals // process-wide load instrumentation

// builtinRunner loads the runner of the built-in rules once per process, as
// builtinPlans does: loading it for each case compiled every rule again and
// grew with each rule past the test timeout under -race. A runner only reads
// its plans and already shares them between units run in parallel, and Run
// keeps its context, unit state and results local, so concurrent cases can
// share it. A load error is kept and returned to every case.
var builtinRunner = sync.OnceValues(func() (*rules.Runner, error) { //nolint:gochecknoglobals // embedded rules, loaded once, read-only
	builtinRunnerLoads.Add(1)
	return rules.NewRunner(nil, rules.BuiltinRegistry())
})

// evaluate runs stage 4 through the runner, which checks the requires block
// of each rule against the unit's facts, and stage 5 of the plans over every
// unit. Every unit but user sees the MCP servers and unparsed files of the
// unit user. It returns the findings and every not_assessed record of the
// plans' rules as "<rule>: <reason>" (rule not run in a unit) or "<rule>
// <path>: <reason>". The evidence of a finding is engine.GroupEvidence of its
// group; engine.Build makes the rest from the group's first hit, with only
// the evidence fields that buildable keeps, because it does not compute every
// source yet.
func evaluate(ctx context.Context, plans []*rules.Plan, units []caseUnit) ([]engine.Final, []string, error) {
	run, err := builtinRunner()
	if err != nil {
		return nil, nil, fmt.Errorf("built-in runner: %w", err)
	}
	var (
		scored []engine.Scored
		na     []string
	)
	var users *model.Index
	var userUnparsed []rules.UnparsedFile
	for _, cu := range units {
		if cu.unit.ID == userUnit {
			users = model.NewIndex(model.NewIndex(cu.unit.Nodes...).ByKind("mcp_server")...)
			userUnparsed = cu.unit.Unparsed
		}
	}
	for _, cu := range units {
		if cu.unit.ID != userUnit {
			cu.unit.UserNodes, cu.unit.UserUnparsed = users, userUnparsed
		}
		// One run per unit: units are evaluated independently, as before the
		// runner, so two case units may share an id.
		out, err := run.Run(ctx, []rules.RunUnit{{ID: cu.unit.ID, Unit: cu.unit, Facts: cu.facts, Env: cu.env}})
		if err != nil {
			return nil, nil, fmt.Errorf("run: %w", err)
		}
		for _, x := range out.NotAssessed {
			if slices.ContainsFunc(plans, func(p *rules.Plan) bool { return p.Rule.ID == x.Rule }) {
				na = append(na, strings.TrimSpace(x.Rule+" "+x.Path)+": "+x.Reason)
			}
		}
		for _, p := range plans {
			var hits []rules.PlanHit
			for _, h := range out.Hits {
				if h.Rule == p.Rule.ID {
					hits = append(hits, h.PlanHit)
				}
			}
			groups := p.Aggregate(hits, cu.env)
			raws := make([]engine.Raw, 0, len(groups))
			for _, g := range groups {
				h := g.Hits[0]
				raws = append(raws, engine.Raw{Hit: h.Hit, Origin: originOf(h.Node), Lets: h.Lets, Branch: h.Branch, Commands: cu.unit.Nodes, Others: engine.OtherHits(p.Rule, g)})
			}
			if len(raws) == 0 {
				continue
			}
			built, err := engine.Build(buildable(p.Rule), raws)
			if err == nil {
				err = alignBuilt(built, groups)
			}
			if err != nil {
				na = append(na, fmt.Sprintf("%s: finding construction failed: %v", p.Rule.ID, err))
				continue
			}
			for i, f := range built {
				h := groups[i].Hits[0]
				if engine.MissingJobGroup(h.Node) {
					na = append(na, fmt.Sprintf("%s %s: input_unparsed", p.Rule.ID, h.Node.File))
				}
				var evidence map[string]model.Value
				confidence := ""
				if h.Detector != nil {
					evidence, confidence = h.Detector.Evidence, h.Detector.Confidence
				}
				f.Evidence = engine.GroupEvidence(p, groups[i], evidence)
				s, err := engine.Score(engine.Input{
					Finding: f, Rule: p.Rule, DetectorConfidence: confidence, Group: engine.GroupOf(h.Node),
					When: func(c *rules.Condition) rules.Tri { return h.When(c, cu.unit, cu.env) },
				})
				if err != nil {
					return nil, nil, fmt.Errorf("score %s: %w", p.Rule.ID, err)
				}
				scored = append(scored, s)
			}
		}
	}
	finals, err := engine.Combine(scored)
	if err != nil {
		return nil, nil, fmt.Errorf("combine: %w", err)
	}
	// As the production pipeline's result: the schema's client id.
	for i := range finals {
		finals[i].Client = engine.SchemaClient(finals[i].Client)
	}
	return finals, na, nil
}

// alignBuilt fails unless engine.Build returned one finding per group, in
// order, each at the file of its group's first hit (a detector hit's own
// location path when it names one, as for a client node, which has no file):
// scoring pairs finding i with group i, so a dropped, merged or reordered
// finding must not be scored against another group's hit.
func alignBuilt(built []engine.Finding, groups []rules.Group) error {
	if len(built) != len(groups) {
		return fmt.Errorf("finding construction returned %d findings for %d groups", len(built), len(groups))
	}
	for i, f := range built {
		h := groups[i].Hits[0]
		want := h.Node.File
		if h.Detector != nil && h.Detector.Location.Path != "" {
			want = h.Detector.Location.Path
		}
		if f.Location.Path != want {
			return fmt.Errorf("finding %d is at %s, its group at %s", i+1, f.Location.Path, want)
		}
	}
	return nil
}

// buildable is r as engine.Build takes it: no aggregate except unit (the
// groups are made by rules.Plan.Aggregate; a unit aggregate changes the
// finding's location and fingerprint, as in the pipeline) and only the
// evidence fields that the message and the discriminator name or that come
// from the detector, so that one the detector did not supply fails the build.
func buildable(r *rules.Rule) *rules.Rule {
	c := *r
	if c.Report.Aggregate != "unit" {
		c.Report.Aggregate = ""
	}
	tmpl := c.Report.Message
	if fp := c.Report.Fingerprint; fp != nil && fp.Discriminator != nil {
		tmpl += *fp.Discriminator
	}
	c.Report.Evidence = map[string]rules.Evidence{}
	for name, e := range r.Report.Evidence {
		if e.From == "detector" || strings.Contains(tmpl, "{{"+name+"}}") || strings.Contains(tmpl, "{{"+name+".") {
			c.Report.Evidence[name] = e
		}
	}
	return &c
}

// originOf is engine.OriginOf, the origin the production pipeline uses. The
// harness, like the production pipeline, runs engine.Combine (combined_with,
// source_of) after all rules of a unit.
func originOf(n model.Node) engine.Origin { return engine.OriginOf(n) }

// ScanMaterialised scans a case already materialised by Verify, returning its
// findings and model nodes for renderer assertions. No host roots are used.
func ScanMaterialised(ctx context.Context, c Case, work string) ([]engine.Final, []model.Node, error) {
	if c.Rule == nil {
		return nil, nil, errNoRule
	}
	cfg, err := readCaseConfig(c.Dir)
	if err != nil {
		return nil, nil, err
	}
	units, err := scanUnits(ctx, work, cfg)
	if err != nil {
		return nil, nil, err
	}
	plans, err := selectPlans([]*rules.Rule{c.Rule}, cfg.Rules)
	if err != nil {
		return nil, nil, err
	}
	if err := checkSubjects(c.Rule, units); err != nil {
		return nil, nil, err
	}
	finals, na, err := evaluate(ctx, plans, units)
	if err != nil {
		return nil, nil, err
	}
	// As Verify: exactly the records the case expects.
	if err := checkNotAssessed(na, cfg.ExpectedNotAssessed); err != nil {
		return nil, nil, err
	}
	var nodes []model.Node
	for _, u := range units {
		nodes = append(nodes, u.unit.Nodes...)
	}
	return finals, nodes, nil
}

// azureFixtureFiles retains the fixture harness's bounded, unit-relative reads.
type azureFixtureFiles func(string, int64) ([]byte, error)

func (f azureFixtureFiles) Open(name string) (io.ReadCloser, error) {
	if f == nil {
		return nil, fs.ErrNotExist
	}
	data, err := f(name, parse.MaxFileBytes+1)
	if err != nil {
		return nil, err
	}
	return io.NopCloser(strings.NewReader(string(data))), nil
}
