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
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/guard/apply"
	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/internal/scan/versions"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy"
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
	c.Flags().StringSliceVar(&f.clients, "client", []string{"claude-code"}, "Clients to install into (claude-code)")
	c.Flags().StringVar(&f.scope, "scope", "user", "Scope: user or system (project is not in this build)")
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
	return g
}

type guardApplyFlags struct {
	clients                             []string
	scope                               string
	dryRun, yes, failOpen, emitFragment bool
}

// systemKey is the context key of the identity and root prefix that the package's tests inject (withSystem).
type systemKey struct{}

type systemSeam struct {
	id   apply.Identity
	root string // prefix of every system path; "" on a real machine
}

// withSystem returns ctx carrying id and root in place of this process's identity and the real system paths. Only
// the package's tests call it, through an export_test file; the key is unexported.
func withSystem(ctx context.Context, id apply.Identity, root string) context.Context {
	return context.WithValue(ctx, systemKey{}, systemSeam{id, root})
}

// systemOf returns the injected identity of ctx, or this process's with the caller's environment.
func systemOf(ctx context.Context, who caller) systemSeam {
	if s, ok := ctx.Value(systemKey{}).(systemSeam); ok {
		return s
	}
	return systemSeam{id: apply.ProcessIdentity(who.in.Getenv)}
}

// guardApply runs guard-runtime §11.1 steps 1-4 and calls apply.Apply, or apply.System for --scope system. Every
// refusal is an error; the caller exits 2. System scope first requires administrator rights (step 1) and resolves
// $SECRUNA_HOME of the invoking user (SUDO_USER). Except for a dry run and the unattended case of personAt, the
// caller check of §12.5 comes next and the typed code of §10.2 confirms the summary on the controlling terminal.
func guardApply(ctx context.Context, f guardApplyFlags, b Build, who caller) (string, error) {
	if f.scope == "project" || slices.ContainsFunc(f.clients, func(c string) bool { return c != "claude-code" }) {
		return "", errors.New("guard apply supports only --client claude-code and --scope user or system in this build")
	}
	if f.emitFragment && f.scope != "system" {
		return "", errors.New("--emit-fragment needs --scope system")
	}
	home, goos, stateHome := secrunaHome(), runtime.GOOS, ""
	var sys *apply.SystemOptions
	if f.scope == "system" {
		s := systemOf(ctx, who)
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
		sys = &apply.SystemOptions{Identity: s.id, Root: s.root, EmitFragment: f.emitFragment, Managed: managed}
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
	resolved, rerr := filepath.EvalSymlinks(exe)
	data, derr := os.ReadFile(resolved)
	if err != nil || rerr != nil || derr != nil {
		return "", errors.New("the running binary cannot be hashed")
	}
	bin := apply.Binary{Path: exe, ResolvedPath: resolved, SHA256: fmt.Sprintf("sha256:%x", sha256.Sum256(data)), InstallChannel: "unknown"}
	o := compile.ClaudeOptions{OS: goos, Scope: f.scope, UserHome: resolver.Home(), BinaryPath: exe, StateHome: stateHome}
	for _, r := range resolver.Roots() {
		if r.Name == paths.RootClaude && r.Active && sys == nil {
			o.ConfigDir = r.Dir // CLAUDE_CONFIG_DIR or ~/.claude
		}
	}
	o.BuiltinScopes = builtinScopes(stateHome, exe)
	if o.ConfigDir != "" { // CLAUDE_CONFIG_DIR may lie outside every **/.claude/ glob of the guard scope
		c := filepath.ToSlash(o.ConfigDir)
		o.BuiltinScopes["guard"] = append(o.BuiltinScopes["guard"], c+"/settings.json", c+"/settings.local.json")
	}
	plan, err := compile.ClaudeCode(compiled, o)
	if err != nil {
		return "", fmt.Errorf("compile for claude-code: %w", err)
	}
	if sys != nil && sys.Root != "" {
		plan.Path = filepath.Join(sys.Root, plan.Path)
	}
	version := cmp.Or(b.Version, "0.0.0-dev")
	opt := apply.Options{
		Home: home, DryRun: f.dryRun, AllowFailOpen: f.failOpen, Binary: bin, StateHome: stateHome, Version: version,
		Now: time.Now, NewID: newInstallID, Redact: secrets.Redact,
	}
	if sys == nil { // A system apply does not log yet: root would create the invoking user's event files.
		opt.Log = func(ctx context.Context, a event.Applied) error { // §11.1 step 11; guard.applied carries the chain id
			return appendGuardEvent(ctx, home, version, time.Now, func(env event.Envelope) (event.Record, error) {
				chain := sha256.Sum256([]byte(home))
				env.ChainID, env.OS = hex.EncodeToString(chain[:])[:32], runtime.GOOS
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
	client := "" // claude --version under the scan's trusted-location rules; "" when unknown
	for _, v := range versions.Detect(ctx, versions.Options{}).Versions {
		if v.Client == "claude-code" {
			client = v.Version
		}
	}
	plans := []apply.InstallPlan{apply.FromClaude(plan, compiled, f.scope, "", client, filepath.Dir(plan.Path))}
	// policy-language B.9 in every mode and scope, before anything is confirmed or written.
	if err := apply.CheckFloor(plans[0], f.failOpen, f.dryRun); err != nil {
		return "", err
	}
	var res apply.Result
	if sys != nil {
		res, err = apply.System(ctx, *sys, opt, plans)
	} else {
		res, err = apply.Apply(ctx, opt, plans)
	}
	return res.Output, err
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
		Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Digests: map[string]string{"policy.yaml": policy.Digest(data)},
	})
	if err != nil {
		return nil, fmt.Errorf("the policy cannot be compiled: %w", err)
	}
	return c, nil
}

// builtinScopes are the built-in scope globs of the native deny list. secrets mirrors pkg/action's unexported list
// for this operating system (§4.4, row secrets; Windows keeps the ~ form).
func builtinScopes(home, exe string) map[string][]string {
	h := filepath.ToSlash(home)
	secrets := strings.Fields(`~/.ssh/** ~/.aws/** ~/.azure/** ~/.config/gcloud/** ~/.kube/config ~/.kube/*.yaml
		~/.gnupg/** ~/.netrc ~/.npmrc ~/.yarnrc.yml ~/.pypirc ~/.docker/config.json ~/.git-credentials
		~/.config/gh/hosts.yml ~/.config/git/credentials ~/.terraform.d/credentials.tfrc.json ~/.vault-token
		~/.claude.json ~/.claude/.credentials.json ~/.codex/auth.json ~/.cursor/cli-config.json
		~/.copilot/mcp-oauth-config/** ~/.copilot/mcp-secrets/**`)
	switch runtime.GOOS {
	case "darwin":
		secrets = append(secrets, "~/Library/Keychains/**", "/Library/Keychains/**")
	case "linux":
		secrets = append(secrets, "~/.local/share/keyrings/**")
	}
	secrets = append(secrets, strings.Fields(`**/.env **/.env.* **/.envrc **/*.pem **/*.key **/*.p12 **/*.pfx **/id_rsa
		**/id_rsa.* **/id_ed25519 **/id_ed25519.* **/id_ecdsa **/id_ecdsa.* **/.secrets/**`)...)
	return map[string][]string{
		"secrets":     secrets,
		"guard":       {h + "/**", filepath.ToSlash(exe), "**/.claude/settings.json", "**/.claude/settings.local.json"},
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
