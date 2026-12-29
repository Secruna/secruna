// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy"
)

// ErrRolledBack means a write step failed, every changed file was restored and no manifest was written (NFR-3.6).
var ErrRolledBack = errors.New("apply failed; every changed file was restored")

// ErrNotConfirmed is returned when the user did not confirm the apply.
var ErrNotConfirmed = errors.New("apply not confirmed")

const (
	maxFileSize = 4 << 20 // bound of a client file or the manifest
	retries     = 3       // re-plans when the original changed during the write (§11.1 step 7.5)
	// The write steps of §11.1 step 7 that the fault seam names.
	stepBackup, stepRecheck, stepTemp, stepRename, stepValidate = "backup", "recheck", "temp", "rename", "validate"
	// stepManifest follows the manifest's rename; stepRestore reports where rollback took a file's bytes from.
	stepManifest, stepRestore = "manifest", "restore"
	stepDirSync               = "dirsync" // before the directory fsync that follows the rename; its path is the directory
)

// FilePlan is one file of a client plan (§11.1 step 3); a symbolic link at Path must resolve inside Root (SEC-33).
type FilePlan struct {
	Path, Root, Format, Strategy string
	Elements                     []Element
	Data                         []byte
	TOML                         []compile.TOMLTable
}

// InstallPlan is the compiled plan of one client at one scope; Notes are its compile report lines.
type InstallPlan struct {
	Client, Surface, Scope, ProjectRoot, ClientVersion, PolicyHash, Mode string
	FailClosed                                                           bool
	TimeoutS                                                             int
	Events, Notes                                                        []string
	Native                                                               []Native
	Files                                                                []FilePlan
}

// Options are the inputs of Apply. Home is $SECRUNA_HOME; Now and NewID are required, Redact (R7) too with
// DryRun; Confirm nil means --yes; Log nil logs nothing; Verify is step 10 for one plan, called when the manifest is
// in place (nil: not_verifiable is recorded); fault is the test seam called before each write step; owner is the test
// seam for the owner of a file (nil: the real one).
type Options struct {
	Home                  string
	DryRun, AllowFailOpen bool
	Binary                Binary
	StateHome, Version    string
	Now                   func() time.Time
	NewID                 func() string
	Redact                func(string) string
	Confirm               func(summary string) bool
	Log                   func(context.Context, event.Applied) error
	Verify                func(context.Context, InstallPlan) Verification
	fault                 func(step, path string) error
	owner                 func(fs.FileInfo) (int, bool)
	restrict              func(dir string) error // test seam for restrictToUser (nil: the real one)
}

// Result is the dry-run output or apply summary, the number of files written and applied.json (nil in a dry run).
type Result struct {
	Output   string
	Changed  int
	Manifest []byte
}

// op is one file of the run: what was read, what will be written, what the write did.
type op struct {
	inst            int
	plan            FilePlan
	scope           string
	owner           func(fs.FileInfo) (int, bool)
	target          string // Path, or the resolved target of a link inside the root
	resolved        string // Path with every link resolved, as checkTarget returned it
	exists, renamed bool
	orig, next      []byte
	mode            fs.FileMode
	mtime           time.Time
	merged          Merged
	install         *Install // the prior install of the plan; nil when none
	prior           *File
	backup          string
	dirs            []string // directories created, deepest last
}

// Apply runs guard-runtime §11.1 steps 1 and 4 to 11. A refusal wraps ErrRefused and writes nothing; a
// failed write step restores every changed file and wraps ErrRolledBack.
func Apply(ctx context.Context, opt Options, plans []InstallPlan) (Result, error) {
	if !filepath.IsAbs(opt.Home) || opt.Now == nil || opt.NewID == nil || len(plans) == 0 || opt.DryRun && opt.Redact == nil {
		return Result{}, fmt.Errorf("%w: incomplete apply input", ErrRefused)
	}
	systemScope := plans[0].Scope == "system"
	if slices.ContainsFunc(plans, func(p InstallPlan) bool { return (p.Scope == "system") != systemScope }) {
		return Result{}, fmt.Errorf("%w: mixed system and user scopes need separate transactions", ErrRefused)
	}
	for _, p := range plans {
		if err := checkFloor(p, opt.AllowFailOpen, opt.DryRun); err != nil {
			return Result{}, err
		}
		for _, fp := range p.Files { // before the lock, so that a refused path leaves no file at all (SEC-33)
			if _, err := checkTarget(fp.Path, fp.Root, p.Scope, nil, opt.owner); err != nil {
				return Result{}, err
			}
		}
	}
	if opt.fault == nil {
		opt.fault = func(string, string) error { return nil }
	}
	state := filepath.Join(opt.Home, "state")
	if !opt.DryRun {
		_, homeErr := os.Lstat(opt.Home)
		if err := os.MkdirAll(opt.Home, 0o700); err != nil {
			return Result{}, fmt.Errorf("%w: home directory: %w", ErrRefused, err)
		}
		// SECRUNA_HOME of a user: on Windows an ACL for the user alone (§16). The system state
		// directory of System keeps its own, world-readable rights (B.11). Restrict the home
		// before creating state, so new children inherit only the restricted rights.
		if !systemScope {
			restrict := opt.restrict
			if restrict == nil {
				restrict = restrictToUser
			}
			if err := restrict(opt.Home); err != nil {
				if errors.Is(homeErr, fs.ErrNotExist) {
					// Remove only the new, empty home; never delete existing user state.
					err = errors.Join(err, os.Remove(opt.Home))
				}
				return Result{}, fmt.Errorf("%w: home directory rights: %w", ErrRefused, err)
			}
		}
		if err := os.MkdirAll(state, 0o700); err != nil {
			return Result{}, fmt.Errorf("%w: state directory: %w", ErrRefused, err)
		}
		lock, err := fslock.Acquire(ctx, filepath.Join(state, "apply.lock"), fslock.Options{Budget: 10 * time.Second})
		if err != nil {
			return Result{}, fmt.Errorf("%w: another apply holds state/apply.lock: %w", ErrRefused, err)
		}
		defer func() { _ = lock.Release() }()
	}
	prior, err := loadManifest(filepath.Join(state, "applied.json"))
	if err != nil {
		return Result{}, err
	}
	var ops []*op
	for i, p := range plans {
		pi := prior.find(p)
		for _, fp := range p.Files {
			o := &op{inst: i, plan: fp, scope: p.Scope, owner: opt.owner, install: pi}
			if err := o.prepare(ctx); err != nil {
				return Result{}, err
			}
			ops = append(ops, o)
		}
	}
	if opt.DryRun {
		return Result{Output: unknownNote(plans) + dryRun(plans, ops, opt.Redact)}, nil
	}
	if opt.Confirm != nil && !opt.Confirm(summary(plans, ops)) {
		return Result{}, ErrNotConfirmed
	}
	return commit(ctx, opt, state, plans, ops, prior)
}

// commit writes the changed files in plan order, then the manifest; a failure restores them (§11.1 steps 7-11).
func commit(ctx context.Context, opt Options, state string, plans []InstallPlan, ops []*op, prior *Manifest) (Result, error) {
	changed, ids := 0, make([]string, len(plans))
	for i, p := range plans {
		if pi := prior.find(p); pi != nil {
			ids[i] = pi.InstallID
		} else {
			ids[i] = opt.NewID()
		}
	}
	undo := func(cause error) error {
		err := rollback(ops, cause, opt.fault)
		if errors.Is(err, ErrRolledBack) {
			var recovery []string
			for _, o := range ops {
				recovery = append(recovery, o.backup)
			}
			if cleanup := pruneBackups(ctx, state, ids, prior, recovery...); cleanup != nil {
				err = fmt.Errorf("%w; backup cleanup: %w", err, cleanup)
			}
		}
		return err
	}
	for _, o := range ops {
		if !o.needsWrite() {
			continue
		}
		if err := o.write(ctx, opt, filepath.Join(state, "backups", ids[o.inst])); err != nil {
			return Result{}, undo(fmt.Errorf("%s: %w", o.plan.Path, err))
		}
		changed++
	}
	m := buildManifest(opt, plans, ops, ids, prior)
	data, err := m.encode()
	if err == nil {
		err = writeManifest(filepath.Join(state, "applied.json"), data, opt.fault)
	}
	if err != nil {
		return Result{}, undo(fmt.Errorf("manifest: %w", err))
	}
	data, verified := m.verify(ctx, opt, filepath.Join(state, "applied.json"), plans, data)
	out := summary(plans, ops) + compileReport(plans) + fmt.Sprintf("Applied: %d file(s) written; manifest revision %d.\n", changed, m.Revision) + verified
	if err := pruneBackups(ctx, state, ids, m); err != nil {
		out += "warning: unreferenced backups could not be pruned\n"
	}
	if opt.Log != nil {
		var clients []string
		for _, p := range plans {
			clients = append(clients, p.Client)
		}
		slices.Sort(clients)
		if err := opt.Log(ctx, event.Applied{
			Clients: slices.Compact(clients), Scope: plans[0].Scope, ManifestSHA256: "sha256:" + sha256Hex(data), FilesChanged: changed, PolicyHash: plans[0].PolicyHash,
		}); err != nil {
			out += "warning: guard.applied could not be logged\n"
		}
	}
	return Result{Output: out, Changed: changed, Manifest: data}, nil
}

// CheckFloor is checkFloor for the command line, which runs it before it confirms or writes anything.
func CheckFloor(p InstallPlan, allow, dryRun bool) error { return checkFloor(p, allow, dryRun) }

// checkFloor is the refusal of policy-language B.9 (§11.1 step 4, SEC-23) through compile.CheckApply: below the
// minimum to install in every mode, below the fail-closed floor in enforce unless allow; an unknown client, surface,
// mode or version refuses. Only a dry run, which writes nothing, previews a client of unknown version (not
// installed, or its --version unreadable); it still refuses enforce without allow below a fail-closed floor.
func checkFloor(p InstallPlan, allow, dryRun bool) error {
	target := targetOf(p)
	if m, ok := unknownVersion(p, target); ok && dryRun {
		if p.Mode == string(policy.ModeEnforce) && m.Enforce != "" && !allow {
			return fmt.Errorf("%w: %s of unknown version cannot fail closed (enforce needs %s or later); upgrade it, or re-run with --allow-fail-open to accept that a failed hook lets the call run",
				ErrRefused, compile.TargetName(target), m.Enforce)
		}
		return nil
	}
	if err := compile.CheckApply(target, p.ClientVersion, policy.Mode(p.Mode), allow); err != nil {
		return fmt.Errorf("%w: %w", ErrRefused, err)
	}
	return nil
}

// targetOf is the B.9 target of a plan; for Cursor the surface picks it. A user-scope Cursor install writes the hooks
// file that the IDE and the CLI both read, so surface "any" is held to the stricter floor, the IDE's, and its
// ClientVersion is the IDE's; "cli" is a machine where only the CLI was found.
func targetOf(p InstallPlan) string {
	if p.Client == "cursor" {
		return map[string]string{"ide": compile.TargetCursorIDE, "cli": compile.TargetCursorCLI, "any": compile.TargetCursorIDE}[p.Surface]
	}
	return p.Client
}

// unknownVersion returns the B.9 row of target when the plan's client version is unknown and its target and mode
// are known; ok is false otherwise.
func unknownVersion(p InstallPlan, target string) (compile.Minimum, bool) {
	if isVersion([]byte(strconv.Quote(p.ClientVersion))) || p.Mode != string(policy.ModeEnforce) && p.Mode != string(policy.ModeObserve) {
		return compile.Minimum{}, false
	}
	i := slices.IndexFunc(compile.Minimums(), func(m compile.Minimum) bool { return m.Target == target })
	if i < 0 {
		return compile.Minimum{}, false
	}
	return compile.Minimums()[i], true
}

// unknownNote is the dry-run line for each plan whose client version is unknown: the apply itself refuses it.
func unknownNote(plans []InstallPlan) string {
	var out strings.Builder
	for _, p := range plans {
		target := targetOf(p)
		if m, ok := unknownVersion(p, target); ok && m.Install != "" {
			name := compile.TargetName(target)
			fmt.Fprintf(&out, "note: %s version unknown; secruna guard apply refuses it until %s %s or later is installed\n", name, name, m.Install)
		}
	}
	return out.String()
}

// prepare reads the original, merges and validates the new bytes (§11.1 steps 7.1, 7.3, 7.4) or refuses.
func (o *op) prepare(ctx context.Context) error {
	o.target = o.plan.Path
	resolved, err := checkTarget(o.plan.Path, o.plan.Root, o.scope, nil, o.owner)
	if err != nil {
		return err
	}
	o.resolved = resolved
	info, err := os.Lstat(o.plan.Path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		o.exists, o.orig, o.mode = false, nil, 0o644
	case err != nil:
		return fmt.Errorf("%w: %s: %w", ErrRefused, o.plan.Path, err)
	case info.Mode()&fs.ModeSymlink != 0:
		o.target = resolved
		fallthrough
	default:
		if o.orig, info, err = readNoFollow(o.target); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrRefused, o.plan.Path, err)
		}
		o.exists, o.mode, o.mtime = true, info.Mode().Perm(), info.ModTime()
	}
	// The manifest records the link target (§11.1 step 7.1), so the prior record is found by either path.
	o.prior = nil
	if o.install != nil {
		if o.prior = o.install.file(o.plan.Path); o.prior == nil {
			o.prior = o.install.file(o.target)
		}
	}
	if o.plan.Strategy != "merge_json" {
		return o.prepareNative(ctx)
	}
	var priorOwned []Owned
	if o.prior != nil {
		for _, ow := range o.prior.Owned {
			ow.ValueSHA256 = strings.TrimPrefix(ow.ValueSHA256, "sha256:")
			priorOwned = append(priorOwned, ow)
		}
	}
	src := o.orig
	if !o.exists {
		src = []byte("{}\n")
	}
	if o.merged, err = MergeJSON(ctx, o.plan.Path, src, o.plan.Elements, priorOwned); err != nil {
		return fmt.Errorf("%w: %w", ErrRefused, err)
	}
	o.next = o.merged.Data
	if err := checkOwned(ctx, o.next, o.merged.Owned); err != nil {
		return fmt.Errorf("%w: %s: the merged file does not validate: %w", ErrRefused, o.plan.Path, err)
	}
	return nil
}

// prepareNative keeps TOML block ownership and refuses to replace an unowned or edited rules file.
func (o *op) prepareNative(ctx context.Context) error {
	o.merged = Merged{}
	switch {
	case o.plan.Strategy == "merge_toml" && o.plan.Format == "toml":
		if err := validateFormat(ctx, "toml", o.orig); err != nil {
			return fmt.Errorf("%w: invalid original TOML", ErrRefused)
		}
		merged, err := MergeTOML(ctx, o.plan.Path, o.orig, o.plan.TOML)
		if err != nil {
			return err
		}
		if len(merged.Conflicts) != 0 {
			return fmt.Errorf("%w: conflicting TOML setting %s", ErrRefused, merged.Conflicts[0].Key)
		}
		o.next = merged.Data
		var block strings.Builder
		for line := range strings.Lines(string(o.next)) {
			if strings.TrimRight(line, "\r\n") == tomlBegin || block.Len() > 0 {
				block.WriteString(line)
			}
			if strings.TrimRight(line, "\r\n") == tomlEnd {
				o.merged.Owned = append(o.merged.Owned, Owned{Kind: "block", Prior: "absent", ValueSHA256: sha256Hex([]byte(block.String()))})
				block.Reset()
			}
		}
	case o.plan.Strategy == "owned_file" && o.plan.Format == "starlark":
		if o.exists && (o.prior == nil || o.prior.Strategy != "owned_file" || o.prior.WrittenSHA256 != "sha256:"+sha256Hex(o.orig)) {
			return fmt.Errorf("%w: rules file is unowned or has been edited", ErrRefused)
		}
		if len(o.plan.Data) == 0 || len(o.plan.Data) > maxFileSize {
			return fmt.Errorf("%w: invalid rules size", ErrRefused)
		}
		o.next = bytes.Clone(o.plan.Data)
		o.merged.Owned = []Owned{{Kind: "file", Prior: "absent", ValueSHA256: sha256Hex(o.next)}}
	default:
		return fmt.Errorf("%w: unsupported file strategy or format", ErrRefused)
	}
	return nil
}

func (o *op) validateData(ctx context.Context, data []byte) error {
	switch o.plan.Strategy {
	case "merge_json":
		return checkOwned(ctx, data, o.merged.Owned)
	case "merge_toml":
		return validateFormat(ctx, "toml", data)
	case "owned_file":
		if !bytes.Equal(data, o.plan.Data) {
			return errors.New("rules differ from the compiled plan")
		}
		err := compile.ValidateRules(ctx, data)
		if errors.Is(err, compile.ErrCodexAbsent) {
			return nil
		}
		return err
	default:
		return ErrRefused
	}
}

// validate parses bytes with the parser of the client's format (§11.1 step 7.4).
func validate(ctx context.Context, data []byte) error {
	_, err := parseDocument(ctx, bytes.TrimPrefix(data, []byte(bom)))
	return err
}

// checkOwned validates data with the client's parser (§11.1 step 7.4) and checks every Guard-owned member and
// array element against the value Guard wrote; it stands in for the Guard-owned subset of the client's schema.
func checkOwned(ctx context.Context, data []byte, owned []Owned) error {
	root, err := parseDocument(ctx, bytes.TrimPrefix(data, []byte(bom)))
	if err != nil {
		return err
	}
	m := &merger{root: root}
	for _, ow := range owned {
		n, nodes := m.lookup(ow.Pointer), []*parse.Node(nil)
		switch {
		case n == nil:
			return fmt.Errorf("the Guard-owned %s is absent", ow.Pointer)
		case ow.Kind == "array_element" && n.Kind != parse.KindArray:
			return fmt.Errorf("the Guard-owned %s is not an array", ow.Pointer)
		case ow.Kind == "array_element":
			nodes = n.Elements
		default:
			nodes = []*parse.Node{n}
		}
		if !slices.ContainsFunc(nodes, func(e *parse.Node) bool {
			_, jcs, err := m.canonical(e)
			return err == nil && sha256Hex(jcs) == ow.ValueSHA256
		}) {
			return fmt.Errorf("the Guard-owned %s does not hold the value Guard wrote", ow.Pointer)
		}
	}
	return nil
}

// writeMode preserves the original permissions for rollback, while system writes
// use 0644 (SEC-33). Windows represents write access through ACLs instead.
func (o *op) writeMode() fs.FileMode {
	if o.scope == "system" && runtime.GOOS != "windows" {
		return 0o644
	}
	return o.mode
}

func (o *op) needsWrite() bool {
	return !o.exists || !bytes.Equal(o.orig, o.next) || o.mode != o.writeMode()
}

// summary lists every file of the run and whether it changes (§11.1 step 6).
func summary(plans []InstallPlan, ops []*op) string {
	var b strings.Builder
	for _, o := range ops {
		p, state := plans[o.inst], "update"
		switch {
		case !o.exists:
			state = "create"
		case !o.needsWrite():
			state = "unchanged"
		}
		fmt.Fprintf(&b, "%s %s  %s  %s\n", p.Client, cmp.Or(p.ClientVersion, "(version unknown)"), o.plan.Path, state)
	}
	return b.String()
}

// compileReport is the compile report summary of the plans.
func compileReport(plans []InstallPlan) string {
	var b strings.Builder
	b.WriteString("\ncompilation\n")
	for _, p := range plans {
		fmt.Fprintf(&b, "  %s: mode %s, policy %s, %d hook event(s), %d native setting(s), fail closed: %t\n",
			p.Client, p.Mode, p.PolicyHash, len(p.Events), len(p.Native), p.FailClosed)
		for _, n := range p.Notes {
			fmt.Fprintf(&b, "  note: %s\n", n)
		}
	}
	return b.String() + "\n"
}

// FromClaude turns a Claude Code compile plan into an install plan; root is the configuration root, version "" unknown.
func FromClaude(p compile.ClaudePlan, c *policy.Compiled, scope, projectRoot, version, root string) InstallPlan {
	ip := InstallPlan{
		Client: "claude-code", Surface: "any", Scope: scope, ProjectRoot: projectRoot, ClientVersion: version,
		PolicyHash: c.PolicyHash, Mode: string(c.PolicyMode), FailClosed: c.PolicyMode == policy.ModeEnforce, TimeoutS: 120,
		Files:  []FilePlan{{Path: p.Path, Root: root, Format: "json", Strategy: p.Strategy}},
		Native: reportNative(p, c, version),
	}
	for _, e := range p.Elements {
		ip.Files[0].Elements = append(ip.Files[0].Elements, Element{Path: e.Path, Value: e.Value, Append: e.Append})
		if len(e.Path) == 2 && e.Path[0] == "hooks" {
			ip.Events = append(ip.Events, e.Path[1])
			continue
		}
		// A native element that no record of the compile report names is recorded by its path.
		ptr := ""
		for _, name := range e.Path {
			ptr += "/" + strings.NewReplacer("~", "~0", "/", "~1").Replace(name)
		}
		if !slices.ContainsFunc(ip.Native, func(n Native) bool { return n.Pointer == ptr }) {
			ip.Native = append(ip.Native, Native{Mapping: strings.Join(e.Path, "."), File: p.Path, Pointer: ptr})
		}
	}
	for _, n := range p.Notes {
		ip.Notes = append(ip.Notes, n.RuleID+": "+n.Note)
	}
	return ip
}

// FromCursor adapts the shared hooks and optional CLI settings to one transaction.
func FromCursor(p compile.CursorPlan, c *policy.Compiled, scope, projectRoot, version, root string) InstallPlan {
	ip := clientInstall("cursor", c, scope, projectRoot, version, p.Notes)
	ip.FailClosed = c.PolicyMode == policy.ModeEnforce
	ip.addJSON(p.Hooks.Path, root, p.Hooks.Strategy, p.Hooks.Elements)
	if p.CLI != nil {
		ip.addJSON(p.CLI.Path, filepath.Dir(p.CLI.Path), p.CLI.Strategy, p.CLI.Elements)
	}
	ip.Native = nativeReport(compile.ReportInput{Policy: c, GeneratedAt: "-", Scope: scope, Cursor: &p, Versions: compile.ClientVersions{CursorIDE: version, CursorCLI: version}})
	return ip
}

// FromCodex adapts hooks, owned rules and managed TOML to one transaction.
func FromCodex(p compile.CodexPlan, c *policy.Compiled, scope, projectRoot, version, root string) InstallPlan {
	ip := clientInstall("codex", c, scope, projectRoot, version, p.Notes)
	ip.Notes = append(ip.Notes, "Codex has no hook fail-closed switch; a failed hook lets the call run")
	for _, f := range p.Files {
		if f.Strategy == "merge_json" {
			ip.addJSON(f.Path, root, f.Strategy, f.JSON)
			continue
		}
		format := "toml"
		if f.Strategy == "owned_file" {
			format = "starlark"
			ip.Notes = append(ip.Notes, "rules parser validation runs during apply only when Codex is installed")
		}
		ip.Files = append(ip.Files, FilePlan{Path: f.Path, Root: root, Format: format, Strategy: f.Strategy, Data: f.Data, TOML: f.TOML})
	}
	ip.Native = nativeReport(compile.ReportInput{Policy: c, GeneratedAt: "-", Scope: scope, Codex: &p, Versions: compile.ClientVersions{Codex: version}})
	return ip
}

func clientInstall(client string, c *policy.Compiled, scope, projectRoot, version string, notes []policy.CompileNote) InstallPlan {
	ip := InstallPlan{Client: client, Surface: "any", Scope: scope, ProjectRoot: projectRoot, ClientVersion: version, PolicyHash: c.PolicyHash, Mode: string(c.PolicyMode), TimeoutS: 120}
	for _, n := range notes {
		ip.Notes = append(ip.Notes, n.RuleID+": "+n.Note)
	}
	return ip
}

func (ip *InstallPlan) addJSON(path, root, strategy string, elements []compile.ClaudeElement) {
	f := FilePlan{Path: path, Root: root, Format: "json", Strategy: strategy}
	for _, e := range elements {
		f.Elements = append(f.Elements, Element{Path: e.Path, Value: e.Value, Append: e.Append})
		if len(e.Path) == 2 && e.Path[0] == "hooks" {
			ip.Events = append(ip.Events, e.Path[1])
		}
	}
	ip.Files = append(ip.Files, f)
}

// reportNative lists the native settings of the compile report: one record per mapping (§11.2), named by the first
// rule in report order that uses it; nil when the report cannot be built.
func reportNative(p compile.ClaudePlan, c *policy.Compiled, version string) []Native {
	return nativeReport(compile.ReportInput{
		Policy: c, GeneratedAt: "-", Claude: &p, Versions: compile.ClientVersions{ClaudeCode: version},
	})
}

func nativeReport(input compile.ReportInput) []Native {
	r, err := compile.BuildReport(input)
	if err != nil {
		return nil
	}
	var out []Native
	for _, row := range r.Rules {
		for _, e := range []*compile.Enforcement{row.PerClient.ClaudeCode, row.PerClient.CursorCLI, row.PerClient.Codex} {
			if e == nil {
				continue
			}
			for _, ns := range e.Native {
				if !slices.ContainsFunc(out, func(n Native) bool { return n.Mapping == ns.Mapping }) {
					out = append(out, Native{Mapping: ns.Mapping, RuleID: row.RuleID, File: ns.File, Pointer: ns.Pointer})
				}
			}
		}
	}
	return out
}
