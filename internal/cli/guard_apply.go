// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/guard/apply"
	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/internal/guard/compile/runtimecache"
	"github.com/secruna/secruna/internal/guard/doctor"
	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/internal/platform/tty"
	"github.com/secruna/secruna/internal/scan/versions"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

// newGuard is the guard command group; cmd/secruna dispatches guard hook before the tree is built.
func newGuard(ctx context.Context, stdout, stderr io.Writer, b Build, code *int) *cobra.Command {
	g := &cobra.Command{
		Use: "guard", Short: "Install and manage Guard's hooks and settings", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return errUsage },
	}
	var f guardApplyFlags
	c := &cobra.Command{
		Use:   "apply",
		Short: "Install Guard's hook registrations and native settings into the clients' configuration",
		Long: "Merges Guard's hook registrations and native settings into each client's configuration, with a byte-exact backup\n" +
			"and a manifest in ~/.secruna/state/applied.json. A failed write restores every file and exits 2. --dry-run writes nothing.\n" +
			"--scope system (root or an elevated administrator) installs the managed drop-in for every user and the manifest in\n" +
			"/etc/secruna/applied.json; --emit-fragment prints the drop-in for the active managed source instead and installs nothing.",
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if f.scope != "user" && f.scope != "project" && f.scope != "system" {
				return errUsage
			}
			out, err := guardApply(ctx, f, b, callerOf(ctx, stdout))
			if err != nil {
				_, _ = fmt.Fprintf(stderr, "secruna guard apply: %v\n", err)
				*code = ExitUsage
				return nil
			}
			_, _ = io.WriteString(stdout, out)
			return nil
		},
	}
	c.Flags().StringSliceVar(&f.clients, "client", nil, "Clients to install into (claude-code, cursor, codex; default: detected clients)")
	c.Flags().StringVar(&f.scope, "scope", "user", "Scope: user or system (project is not in this build; system only for claude-code)")
	c.Flags().BoolVar(&f.emitFragment, "emit-fragment", false, "With --scope system: print the managed drop-in and keep a copy in ~/.secruna/state/managed-fragment; install nothing")
	c.Flags().BoolVar(&f.dryRun, "dry-run", false, "Print the diff and the compile report; write nothing")
	c.Flags().BoolVar(&f.yes, "yes", false, "Skip the typed code; only as root with standard input not a terminal")
	c.Flags().BoolVar(&f.failOpen, "allow-fail-open", false, "Allow enforce on a client version that cannot fail closed")
	// Help lists every command added here; PRIVACY.md has a row for each of them.
	g.AddCommand(c, newGuardStatus(ctx, stdout, stderr, b, code),
		newGuardInit(ctx, stdout, stderr, code),
		newGuardValidate(ctx, stdout, stderr, b, code, false), newGuardValidate(ctx, stdout, stderr, b, code, true),
		newGuardLog(ctx, stdout, stderr, code), newGuardReport(ctx, stdout, stderr, b, code),
		newGuardExplain(ctx, stdout, stderr, b, code), newGuardDoctor(ctx, stdout, stderr, b, code),
		// A person runs these at a terminal: the caller check of guard-runtime §12.5 reads the process's
		// own standard input and output, and the typed confirmation comes from the controlling terminal.
		newGuardTrust(ctx, os.Stdin, stdout, stderr, b, code), newGuardPause(ctx, os.Stdin, stdout, stderr, b, code),
		newGuardExcept(ctx, os.Stdin, stdout, stderr, b, code))
	approve := newGuardApprove(ctx, os.Stdin, stdout, stderr, b, code)
	approve.Hidden = true // runnable, not yet in help: PRIVACY.md lists every command help shows
	replay := newGuardReplay(ctx, stdout, stderr, b, code)
	replay.Hidden = true // as approve
	g.AddCommand(approve, replay)
	return g
}

type guardApplyFlags struct {
	clients                             []string
	scope                               string
	dryRun, yes, failOpen, emitFragment bool
}

// systemKey is the context key of the identity and root prefix that the package's tests inject.
type systemKey struct{}

// executableKey is the context key of the binary that the package's tests let guard apply register in place of the
// running test binary.
type executableKey struct{}

type systemSeam struct {
	id    apply.Identity
	root  string // prefix of every system path; "" on a real machine
	chown func(string, int, int) error
	now   func() time.Time
	newID func() string
	// plist and registry replace the readers of apply.DefaultManagedEnv; nil on a real machine.
	plist    func(context.Context, string) ([]byte, error)
	registry func(context.Context) ([]byte, error)
}

// guardApply runs guard-runtime §11.1 steps 1-4 and calls apply.Apply, or apply.System for --scope system. Every
// refusal is an error; the caller exits 2. System scope first requires administrator rights (step 1) and resolves
// $SECRUNA_HOME of the invoking user (SUDO_USER). Except for a dry run and the unattended case of personAt, the
// caller check of §12.5 comes next and the typed code of §10.2 confirms the summary on the controlling terminal.
func guardApply(ctx context.Context, f guardApplyFlags, b Build, who caller) (string, error) {
	if f.scope == "project" ||
		slices.ContainsFunc(f.clients, func(c string) bool { return c != "claude-code" && c != "cursor" && c != "codex" }) ||
		f.scope == "system" && slices.ContainsFunc(f.clients, func(c string) bool { return c != "claude-code" }) {
		return "", errors.New("guard apply supports --client claude-code,cursor,codex with --scope user, and --client claude-code with --scope system, in this build")
	}
	if f.emitFragment && f.scope != "system" {
		return "", errors.New("--emit-fragment needs --scope system")
	}
	home, goos, stateHome := secrunaHome(), runtime.GOOS, ""
	now, installID := time.Now, newInstallID
	var sys *apply.SystemOptions
	if f.scope == "system" {
		s, ok := ctx.Value(systemKey{}).(systemSeam)
		if !ok {
			s.id = apply.ProcessIdentity(who.in.Getenv)
		}
		if err := apply.RequireAdmin(s.id); err != nil {
			return "", err
		}
		h, err := apply.ResolveHome(s.id)
		if err != nil {
			return "", err
		}
		home, goos, stateHome = h.Dir, s.id.GOOS, apply.SystemStateRoot(s.id.GOOS)
		managed := apply.DefaultManagedEnv(goos, "", "", "", "")
		managed.Root = s.root
		if s.plist != nil {
			managed.Plist = s.plist
		}
		if s.registry != nil {
			managed.Registry = s.registry
		}
		sys = &apply.SystemOptions{Identity: s.id, Root: s.root, EmitFragment: f.emitFragment, Managed: managed, Chown: s.chown}
		if s.now != nil {
			now = s.now
		}
		if s.newID != nil {
			installID = s.newID
		}
	}
	stateHome = cmp.Or(stateHome, home)
	var term io.ReadWriteCloser
	if !f.dryRun {
		t, unattended, err := personAt(ctx, f.yes, who)
		if err != nil {
			return "", err
		}
		if !unattended {
			defer func() { _ = t.Close() }()
			term = t
		}
	}
	resolver, err := paths.FromProcess()
	if err != nil || home == "" {
		return "", errors.New("no home directory")
	}
	compiled, err := compilePolicy(filepath.Join(home, "policy.yaml"))
	if err != nil {
		return "", err
	}
	exe, err := os.Executable()
	if path, ok := ctx.Value(executableKey{}).(string); ok && path != "" {
		exe = path
	}
	resolved, rerr := filepath.EvalSymlinks(exe)
	data, derr := os.ReadFile(resolved)
	if err != nil || rerr != nil || derr != nil {
		return "", errors.New("the running binary cannot be hashed")
	}
	bin := apply.Binary{Path: exe, ResolvedPath: resolved, SHA256: fmt.Sprintf("sha256:%x", sha256.Sum256(data)), InstallChannel: "unknown"}
	version := cmp.Or(b.Version, "0.0.0-dev")
	opt := apply.Options{
		Home: home, DryRun: f.dryRun, AllowFailOpen: f.failOpen, Binary: bin, StateHome: stateHome, Version: version,
		Now: now, NewID: installID, Redact: secrets.Redact,
	}
	if sys == nil { // A system apply does not log yet: root would create the invoking user's event files.
		opt.Verify = verifyWithDoctor(home, now)
		opt.Log = func(ctx context.Context, a event.Applied) error { // §11.1 step 11; guard.applied carries the chain id
			return appendGuardEvent(ctx, home, version, time.Now, func(env event.Envelope) (event.Record, error) {
				env.ChainID, env.OS = eventlog.HomeChainID(home), runtime.GOOS
				return event.NewApplied(env, a)
			})
		}
	}
	if term != nil {
		opt.Confirm = func(summary string) bool {
			_, _ = io.WriteString(term, summary)
			return confirmCode(ctx, term, nil)
		}
	}
	detected := versions.Detect(ctx, versions.Options{})
	clientVersions := detectedApplyClients(detected)
	if len(f.clients) == 0 {
		for client := range clientVersions {
			f.clients = append(f.clients, client)
		}
		slices.Sort(f.clients)
		if len(f.clients) == 0 {
			return "", errors.New("no supported client detected; use --client to select a client")
		}
	}
	if f.scope == "system" && slices.ContainsFunc(f.clients, func(c string) bool { return c != "claude-code" }) {
		return "", errors.New("system scope supports only claude-code in this build; select --client claude-code")
	}
	cursorSurface, cursorVersion := cursorInstalled(detected)
	clientVersions["cursor"] = cursorVersion
	t := applyTarget{goos: goos, stateHome: stateHome, exe: exe, resolved: resolved, system: sys != nil}
	if sys != nil {
		t.root = sys.Root
	}
	plans, err := compileApplyPlans(f, compiled, resolver, t, clientVersions)
	if err != nil {
		return "", err
	}
	for i := range plans {
		if plans[i].Client == "cursor" && cursorSurface == "cli" {
			plans[i].Surface = cursorSurface
			plans[i].Notes = append(plans[i].Notes, "only the Cursor CLI was found in PATH; a Cursor IDE on this machine reads the same hooks file and must be 3.0.0 or later")
		}
	}
	// policy-language B.9 in every mode and scope, before anything is confirmed or written.
	for _, p := range plans {
		if err := apply.CheckFloor(p, f.failOpen, f.dryRun); err != nil {
			return "", err
		}
	}
	var res apply.Result
	if sys != nil {
		res, err = apply.System(ctx, *sys, opt, plans)
	} else {
		res, err = apply.Apply(ctx, opt, plans)
		if err == nil && !f.dryRun && precompile(ctx, home, version) != nil {
			res.Output += "warning: the policy could not be compiled into the cache; the hook compiles it at the next call\n"
		}
	}
	return res.Output, err
}

// detectedApplyClients keeps discovered clients with unreadable or refused versions too: an actual apply
// must refuse them rather than silently omit them. Cursor IDE takes precedence over its CLI for the shared plan.
func detectedApplyClients(d versions.Result) map[string]string {
	programs := map[string]string{}
	for _, f := range d.Failed {
		programs[f.Program] = ""
	}
	for _, r := range d.Refused {
		programs[r.Program] = ""
	}
	for _, v := range d.Versions {
		programs[v.Program] = v.Version
	}
	clients := map[string]string{}
	for _, p := range versions.Programs() {
		if p.Client != "claude-code" && p.Client != "cursor" && p.Client != "codex" {
			continue
		}
		if _, present := programs["cursor"]; p.Name == "cursor-agent" && present {
			continue
		}
		if v, present := programs[p.Name]; present {
			clients[p.Client] = v
		}
	}
	return clients
}

// cursorInstalled is the surface and version that a Cursor install is held to (policy-language B.9). The IDE and the CLI
// read the same hooks file but number their versions differently, so an IDE in PATH counts with its own version only,
// "" when it was not run or gave none; the CLI counts when there is no IDE and its version is known.
func cursorInstalled(d versions.Result) (surface, version string) {
	found := map[string]string{}
	for _, v := range d.Versions {
		found[v.Program] = v.Version
	}
	ide := found["cursor"] != "" ||
		slices.ContainsFunc(d.Refused, func(r versions.Refusal) bool { return r.Program == "cursor" }) ||
		slices.ContainsFunc(d.Failed, func(f versions.Failure) bool { return f.Program == "cursor" })
	if !ide && found["cursor-agent"] != "" {
		return "cli", found["cursor-agent"]
	}
	return "any", found["cursor"]
}

// verifyWithDoctor is §11.1 step 10 for one plan: the checks of guard doctor on the install and its live round trip
// (§13.2). It leaves out what step 10 does not ask for: the policy and version checks that apply made itself, the
// Control probe, the managed configuration and the guard.error records.
func verifyWithDoctor(home string, now func() time.Time) func(context.Context, apply.InstallPlan) apply.Verification {
	return func(ctx context.Context, p apply.InstallPlan) apply.Verification {
		managed := doctorOptions(home, nil, "").Managed
		return verificationOf(p.Client, doctor.Run(ctx, doctor.Options{Home: home, Clients: []string{p.Client}, Now: now, Managed: managed}))
	}
}

// verificationOf turns the doctor lines of client into the status of the manifest, the most definite failure first,
// with one note per line that is not ok. Only when every check ran and passed is the status ok.
func verificationOf(client string, lines []doctor.Line) apply.Verification {
	missing := []string{doctor.CheckHome, doctor.CheckBinary, doctor.CheckRegistration, doctor.CheckManaged, doctor.CheckRoundTrip, doctor.CheckFailurePath}
	needed := slices.Clone(missing)
	found := map[string]bool{}
	var notes []string
	for _, l := range lines {
		if l.Client != client || !slices.Contains(needed, l.Check) {
			continue
		}
		missing = slices.DeleteFunc(missing, func(c string) bool { return c == l.Check })
		if l.Status == doctor.StatusOK {
			continue
		}
		note := []rune(l.Check + ": " + l.Detail + "; " + l.Remedy)
		notes = append(notes, string(note[:min(len(note), 512)])) // the schema's limit
		switch gap := l.Detail[strings.LastIndex(l.Detail, " ")+1:]; {
		case l.Check != doctor.CheckManaged:
			found["round_trip_failed"] = found["round_trip_failed"] || l.Status != doctor.StatusWarn
		case gap == apply.GapDiscarded:
			found["managed_precedence_discards"] = true
		case gap == apply.GapManagedHooksOnly || gap == apply.GapHooksDisabled:
			found["managed_hooks_only_blocks"] = true
		case gap == apply.GapTrustPending:
			found["trust_pending"] = true
		default:
			found["not_verifiable"] = true
		}
	}
	if len(missing) > 0 {
		found["not_verifiable"] = true
		notes = append(notes, "not assessed: "+strings.Join(missing, ", ")+"; run secruna guard doctor")
	}
	for _, status := range []string{"managed_precedence_discards", "managed_hooks_only_blocks", "round_trip_failed", "not_verifiable", "trust_pending"} {
		if found[status] {
			return apply.Verification{Status: status, Notes: notes}
		}
	}
	return apply.Verification{Status: "ok", Notes: notes}
}

// precompile compiles the effective policy of the working directory's repository into the hook's cache (§11.1 step
// 9, §2.3 step 4), with the inputs of the hook: the manifest just written is part of the protected set that the
// policy embeds. The repository layer takes part only while the trust store holds its hash.
func precompile(ctx context.Context, home, version string) error {
	account, err := user.Current()
	if err != nil {
		return err
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	host, err := selfprotect.DeviceHost(runtime.GOOS, account.HomeDir, home, tty.System(nil, nil).Getenv)
	if err != nil {
		return err
	}
	builtin, err := selfprotect.Embedded(host)
	if err != nil {
		return err
	}
	cache := runtimecache.Cache{
		Home: home, Version: version, Builtin: builtin, Now: time.Now, Downgrades: policy.BuiltinDowngrades,
		Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1},
		Trusted: func(ctx context.Context, r runtimecache.Repository, sum string) (bool, error) {
			e, ok, err := (state.TrustStore{Home: home}).Lookup(ctx, r.Root)
			return err == nil && ok && e.PolicySHA256 == sum, nil
		},
		Emit: func(ctx context.Context, e runtimecache.ErrorEvent) error {
			return appendGuardEvent(ctx, home, version, time.Now, func(env event.Envelope) (event.Record, error) {
				return event.NewError(env, schema.EventError{Code: e.Code})
			})
		},
	}
	id := action.RepoIdentity(cwd)
	res, err := cache.Lookup(ctx, runtimecache.Repository{Root: cmp.Or(id.Root, cwd), Remote: id.Remote})
	if err == nil && res.LastGood {
		err = errors.New("the effective policy does not compile")
	}
	return err
}

// applyTarget is where the plans install: the target OS, the state directory, the binary the hooks run, the file it
// resolves to and, for --scope system, the path prefix of the test seam.
type applyTarget struct {
	goos, stateHome, exe, resolved, root string
	system                               bool
}

// compileApplyPlans compiles each selected client once, using the discovered configuration roots.
func compileApplyPlans(f guardApplyFlags, c *policy.Compiled, resolver *paths.Resolver, t applyTarget, versions map[string]string) ([]apply.InstallPlan, error) {
	home, exe := t.stateHome, t.exe
	roots := map[paths.RootName]paths.Root{}
	var cursorDir, xdgHome string
	for _, r := range resolver.Roots() {
		if r.Active {
			roots[r.Name] = r
		}
		if r.Name == paths.RootCursorCLI && r.Var == "CURSOR_CONFIG_DIR" {
			cursorDir = r.Dir
		}
		if r.Name == paths.RootFish && r.Var == "XDG_CONFIG_HOME" {
			xdgHome = filepath.Dir(r.Dir)
		}
	}
	for _, d := range resolver.Diagnostics() {
		if slices.Contains(f.clients, "codex") && d.Key == "CODEX_HOME" || slices.Contains(f.clients, "cursor") && (d.Key == "CURSOR_CONFIG_DIR" || d.Key == "XDG_CONFIG_HOME") {
			return nil, fmt.Errorf("%s could not be resolved", d.Key)
		}
	}
	// The guard scope names the default places; a linked binary or a moved configuration directory lies outside them.
	protect := []string{t.resolved}
	add := func(client, dir string, files ...string) {
		if dir != "" && !t.system && slices.Contains(f.clients, client) {
			for _, name := range files {
				protect = append(protect, filepath.Join(dir, name))
			}
		}
	}
	add("claude-code", roots[paths.RootClaude].Dir, "settings.json", "settings.local.json")
	add("codex", roots[paths.RootCodex].Dir, "config.toml", "hooks.json", "rules/secruna.rules")
	add("cursor", xdgHome, "cursor/cli-config.json")
	clients := slices.Clone(f.clients)
	slices.Sort(clients)
	var plans []apply.InstallPlan
	for _, client := range slices.Compact(clients) {
		var plan apply.InstallPlan
		var err error
		switch client {
		case "claude-code":
			o := compile.ClaudeOptions{OS: t.goos, Scope: f.scope, UserHome: resolver.Home(), BinaryPath: exe, StateHome: home, BuiltinScopes: builtinScopesFor(t.goos, home, exe, protect...)}
			if !t.system {
				o.ConfigDir = roots[paths.RootClaude].Dir // CLAUDE_CONFIG_DIR or ~/.claude
			}
			var p compile.ClaudePlan
			p, err = compile.ClaudeCode(c, o)
			if err == nil && t.root != "" {
				p.Path = filepath.Join(t.root, p.Path)
			}
			plan = apply.FromClaude(p, c, f.scope, "", versions[client], filepath.Dir(p.Path))
		case "cursor":
			o := compile.CursorOptions{OS: runtime.GOOS, Scope: f.scope, UserHome: resolver.Home(), BinaryPath: exe, StateHome: home, BuiltinScopes: builtinScopesFor(runtime.GOOS, home, exe, protect...), ConfigDir: cursorDir, XDGConfigHome: xdgHome}
			var p compile.CursorPlan
			p, err = compile.Cursor(c, o)
			plan = apply.FromCursor(p, c, f.scope, "", versions[client], filepath.Dir(p.Hooks.Path))
		case "codex":
			root := roots[paths.RootCodex].Dir
			var p compile.CodexPlan
			p, err = compile.Codex(c, compile.CodexOptions{OS: runtime.GOOS, Scope: f.scope, UserHome: resolver.Home(), BinaryPath: exe, StateHome: home, CodexHome: root})
			plan = apply.FromCodex(p, c, f.scope, "", versions[client], root)
		}
		if err != nil {
			return nil, fmt.Errorf("compile for %s: %w", client, err)
		}
		plans = append(plans, plan)
	}
	return plans, nil
}

// compilePolicy validates the user policy with its embedded tests and compiles it (§11.1 step 3), or refuses.
func compilePolicy(path string) (*policy.Compiled, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the designed policy path.
	if err != nil {
		return nil, errors.New("no readable policy at $SECRUNA_HOME/policy.yaml; run secruna guard init")
	}
	res := policy.Validate([]policy.Input{{Data: data, File: "policy.yaml", Layer: policy.LayerUser}}, policy.CheckOptions{Builtin: mustBuiltin()})
	if !res.Valid {
		return nil, fmt.Errorf("the policy does not validate (%d errors, %d failed embedded tests); run secruna guard validate", res.Errors, res.TestsFailed)
	}
	doc, err := policy.Parse(data, policy.Options{File: "policy.yaml", Layer: policy.LayerUser})
	if err != nil {
		return nil, errors.New("the policy does not parse")
	}
	c, err := policy.Compile(policy.Merge([]policy.Source{{Doc: doc}}, policy.MergeOptions{}), policy.CompileOptions{
		Downgrades: policy.BuiltinDowngrades,
		Engine:     policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Digests: map[string]string{"policy.yaml": policy.Digest(data)},
	})
	if err != nil {
		return nil, fmt.Errorf("the policy cannot be compiled: %w", err)
	}
	return c, nil
}

// builtinScopesFor are the built-in scope globs of the native deny list for the operating system goos. secrets
// mirrors pkg/action's unexported list (§4.4, row secrets; Windows keeps the ~ form). guard is the protected set of
// guard-runtime §10.1 for the Guard home, the binary exe and the files protect. What the manifest adds to that set for
// the hook is left out, so that a second apply compiles the same list. A path that is not absolute leaves guard
// empty, which the compilers refuse.
func builtinScopesFor(goos, home, exe string, protect ...string) map[string][]string {
	h := filepath.ToSlash(home)
	secrets := strings.Fields(`~/.ssh/** ~/.aws/** ~/.azure/** ~/.config/gcloud/** ~/.kube/config ~/.kube/*.yaml
		~/.gnupg/** ~/.netrc ~/.npmrc ~/.yarnrc.yml ~/.pypirc ~/.docker/config.json ~/.git-credentials
		~/.config/gh/hosts.yml ~/.config/git/credentials ~/.terraform.d/credentials.tfrc.json ~/.vault-token
		~/.claude.json ~/.claude/.credentials.json ~/.codex/auth.json ~/.cursor/cli-config.json
		~/.copilot/mcp-oauth-config/** ~/.copilot/mcp-secrets/**`)
	switch goos {
	case "darwin":
		secrets = append(secrets, "~/Library/Keychains/**", "/Library/Keychains/**")
	case "linux":
		secrets = append(secrets, "~/.local/share/keyrings/**")
	case "windows": // the default %APPDATA% and %LOCALAPPDATA% locations; the native form has no variable
		secrets = append(secrets, "~/AppData/Roaming/Microsoft/Credentials/**", "~/AppData/Local/Microsoft/Credentials/**",
			"~/AppData/Roaming/gcloud/**")
	}
	secrets = append(secrets, strings.Fields(`**/.env **/.env.* **/.envrc **/*.pem **/*.key **/*.p12 **/*.pfx **/id_rsa
		**/id_rsa.* **/id_ed25519 **/id_ed25519.* **/id_ecdsa **/id_ecdsa.* **/.secrets/**`)...)
	account := "/~" // stands for the home directory, which the native forms write as ~
	if goos == "windows" {
		account = "C:/~"
	}
	guard, err := selfprotect.Protected(selfprotect.Host{OS: goos, Home: account, GuardHome: h, Binary: []string{exe}, Files: protect})
	if err == nil {
		guard = append(guard, "**/.codex/rules/secruna.rules")
	}
	for _, g := range guard {
		if goos == "darwin" && strings.HasPrefix(g, "/etc/") {
			guard = append(guard, "/private"+g) // where the link /etc leads on macOS
		}
	}
	for i, g := range guard {
		if goos != "windows" { // the compilers read a backslash as a separator, not as an escape
			g = strings.NewReplacer(`\\`, `\`, `\*`, `*`, `\?`, `?`, `\[`, `[`, `\]`, `]`, `\{`, `{`, `\}`, `}`).Replace(g)
		}
		if rest, ok := strings.CutPrefix(g, account+"/"); ok {
			g = "~/" + rest
		}
		guard[i] = g
	}
	return map[string][]string{
		"secrets":     secrets,
		"guard":       guard,
		"guard-state": {h + "/control/**", h + "/state/grants/**"},
	}
}

// newInstallID is "ins_" and 26 Crockford base-32 characters of 48 bits of milliseconds and 80 random bits.
func newInstallID() string {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], uint64(time.Now().UnixMilli())<<16)
	_, _ = rand.Read(b[6:])
	return "ins_" + base32.NewEncoding("0123456789abcdefghjkmnpqrstvwxyz").WithPadding(base32.NoPadding).EncodeToString(b[:])
}
