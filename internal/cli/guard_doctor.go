// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/guard/apply"
	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/internal/guard/compile/runtimecache"
	"github.com/secruna/secruna/internal/guard/doctor"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/internal/platform/keychain"
	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

// newGuardDoctor is secruna guard doctor [--client ...] (guard-runtime §13.2 checks 1 to 9): one
// line per check with ok, warn or fail and a remedy; exit 1 when any check fails.
func newGuardDoctor(ctx context.Context, stdout, stderr io.Writer, b Build, code *int) *cobra.Command {
	return newGuardDoctorUsing(ctx, stdout, stderr, b, code, doctorOptions, deviceTimer)
}

func newGuardDoctorUsing(ctx context.Context, stdout, stderr io.Writer, b Build, code *int, options func(string, []string, string) doctor.Options, timer func(context.Context, string) string) *cobra.Command {
	var clients []string
	c := &cobra.Command{
		Use:   "doctor",
		Short: "Check Guard's installs and run a live round trip of each registered hook",
		Long: "Checks the registered binary, the hook registrations in each client file, the client version, managed settings,\n" +
			"the policy and the event log, and runs each registered hook command with a self-test payload (an answer for a\n" +
			"fixed synthetic action, nothing logged) and with an injected internal error. On an enrolled device it also\n" +
			"contacts Control: GET /healthz answers within 3 seconds, a signed membership request is accepted and this\n" +
			"machine's clock is within 30 seconds of Control's. On a device enrolled with the scheduled sync, it also\n" +
			"runs launchctl, systemctl or schtasks to ask the operating system whether the sync job is loaded.\n" +
			"Exits 1 when any check fails.",
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			home := secrunaHome()
			if home == "" {
				_, _ = io.WriteString(stderr, "secruna guard doctor: no home directory\n")
				*code = ExitUsage
				return nil
			}
			lines := doctor.Run(ctx, options(home, clients, cmp.Or(b.Version, "0.0.0-dev")))
			_, _ = io.WriteString(stdout, doctor.Render(lines))
			if timer(ctx, home) == "missing" {
				_, _ = io.WriteString(stdout, "fail sync_timer_missing: scheduled sync missing; run secruna sync --install-timer to reinstall\n")
				*code = ExitFindings
			}
			if doctor.Failed(lines) {
				*code = ExitFindings
			}
			return nil
		},
	}
	c.Flags().StringSliceVar(&clients, "client", nil, "Clients to check (claude-code, cursor, codex); default every install")
	return c
}

// doctorOptions supplies checks 3 (client version, B.9), 4 (managed precedence, B.10) and 5
// (policy compiles with its embedded tests, a compiled cache entry is present) and the guard.error emitter.
func doctorOptions(home string, clients []string, version string) doctor.Options {
	return doctor.Options{
		Home: home, Clients: clients, Now: time.Now,
		Version: func(_ context.Context, in doctor.Install) doctor.Result {
			target := doctorTarget(in)
			mode := policy.Mode(in.Mode)
			if err := compile.CheckApply(target, in.ClientVersion, mode, false); err != nil {
				if compile.CheckApply(target, in.ClientVersion, mode, true) == nil {
					return doctor.Result{Status: doctor.StatusFail, Detail: "the client cannot fail closed at this version", Remedy: "upgrade the client, then re-run secruna guard apply"}
				}
				return doctor.Result{Status: doctor.StatusFail, Detail: "the client version is below the minimum or unknown", Remedy: "upgrade the client, then re-run secruna guard apply"}
			}
			// The Cursor CLI has no fixed minimum, so CheckApply accepts any version of it, even an unknown one.
			if _, err := compile.ParseClientVersion(target, []byte(in.ClientVersion)); target == compile.TargetCursorCLI && err != nil {
				return doctor.Result{Status: doctor.StatusFail, Detail: "the client version is unknown", Remedy: "re-run secruna guard apply"}
			}
			if target == compile.TargetCodex && mode == policy.ModeEnforce {
				return doctor.Result{Status: doctor.StatusWarn, Detail: "the client has no fail-closed option", Remedy: "use a client with a fail-closed option if hook failures must block"}
			}
			return doctor.Result{Status: doctor.StatusOK, Detail: in.ClientVersion}
		},
		Managed: func(ctx context.Context, in doctor.Install) doctor.Result {
			env, err := managedEnv()
			if err != nil {
				return doctor.Result{Status: doctor.StatusFail, Detail: "managed settings not assessed", Remedy: "run secruna guard doctor as the user who installed Guard"}
			}
			res := doctor.Result{Status: doctor.StatusOK, Detail: "managed settings let the hooks run"}
			checks := apply.StaticChecks(ctx, env, apply.ManagedInput{Clients: []string{in.Client}, Scope: in.Scope})
			if len(checks) == 0 {
				return doctor.Result{Status: doctor.StatusFail, Detail: "managed settings not assessed for this client", Remedy: "re-run secruna guard apply"}
			}
			for _, c := range checks {
				switch {
				case c.Gap == apply.GapTrustPending:
					res = doctor.Result{Status: doctor.StatusWarn, Detail: c.ID + ": " + c.Gap, Remedy: "open Codex and trust the Secruna hooks in /hooks"}
				case c.Gap != "":
					return doctor.Result{Status: doctor.StatusFail, Detail: c.ID + ": " + c.Gap, Remedy: "install with --scope system or change the managed settings (secruna guard apply --dry-run shows why)"}
				}
			}
			return res
		},
		Policy: func(ctx context.Context) doctor.Result {
			cwd, _ := os.Getwd()
			return checkDoctorPolicy(ctx, home, version, systemPolicyPath(), cwd)
		},
		Control: func(ctx context.Context) doctor.Result {
			return withStatusBlock(ctx, home, controlCheck(ctx, home, version, syncDeps{}))
		},
		ManagedConfig: func(ctx context.Context) (doctor.Result, bool) { return managedDoctor(loadManaged(ctx)) },
		Emit: func(ctx context.Context, code string) error {
			return appendGuardEvent(ctx, home, version, time.Now, func(env event.Envelope) (event.Record, error) {
				return event.NewError(env, schema.EventError{Code: code})
			})
		},
	}
}

// doctorTarget is the B.9 target of an install, chosen as guard apply chooses it; an unknown client or Cursor
// surface has none, which check 3 refuses.
func doctorTarget(in doctor.Install) string {
	if in.Client == "cursor" {
		return map[string]string{"": compile.TargetCursorIDE, "any": compile.TargetCursorIDE, "ide": compile.TargetCursorIDE, "cli": compile.TargetCursorCLI}[in.Surface]
	}
	return map[string]string{"claude-code": compile.TargetClaudeCode, "codex": compile.TargetCodex}[in.Client]
}

// controlCheck is check 9 of guard-runtime §13.2 through the device client. d replaces the clock, the key and the
// transport in tests; its zero value uses the real ones.
func controlCheck(ctx context.Context, home, version string, d syncDeps) doctor.Result {
	device, err := controlclient.ReadDevice(ctx, home)
	if err != nil {
		return doctor.Result{Status: doctor.StatusFail, Detail: "the enrolment in control/device.json cannot be read", Remedy: "run secruna login again"}
	}
	if d.now == nil {
		d.now = time.Now
	}
	if d.key == nil {
		d.key = func(ctx context.Context) (ed25519.PrivateKey, error) {
			key, _, err := keychain.Load(ctx, keychain.PurposeDoctor, keychain.Options{Home: home, Account: device.DeviceID})
			return key, err
		}
	}
	client, err := controlclient.New(ctx, controlclient.Config{
		Origin: device.ControlURL, Home: home, DeviceID: device.DeviceID, Version: strings.TrimPrefix(version, "v"),
		OS: runtime.GOOS, Arch: runtime.GOARCH, Now: d.now, Key: d.key, Transport: d.transport,
	})
	if err != nil {
		return doctor.Result{Status: doctor.StatusFail, Detail: "the device client cannot start from the enrolment and sync state", Remedy: "run secruna login again"}
	}
	switch err := client.Probe(ctx); {
	case err == nil:
		return doctor.Result{Status: doctor.StatusOK, Detail: "Control answers /healthz; the signed membership request is accepted; clock within 30 s"}
	case errors.Is(err, controlclient.ErrHealth):
		return doctor.Result{Status: doctor.StatusFail, Detail: "Control did not answer GET /healthz with 200 within 3 s", Remedy: "check the network, the proxy settings and the Control URL, or ask your administrator whether Control is up; local decisions are not affected"}
	case errors.Is(err, controlclient.ErrClockOffset):
		return doctor.Result{Status: doctor.StatusFail, Detail: "the clock differs from Control's by more than 30 s", Remedy: "turn on automatic date and time on this machine"}
	case errors.Is(err, controlclient.ErrRevoked):
		return doctor.Result{Status: doctor.StatusFail, Detail: "the device was revoked", Remedy: "ask your administrator, then run secruna login again"}
	default:
		return doctor.Result{Status: doctor.StatusFail, Detail: "the signed membership request did not return 200 or 304", Remedy: "run secruna sync; if it keeps failing, run secruna login again"}
	}
}

// managedEnv is this machine's managed sources (B.10), resolved as guard apply resolves them.
func managedEnv() (apply.ManagedEnv, error) {
	resolver, err := paths.FromProcess()
	account, uerr := user.Current()
	if err != nil || uerr != nil {
		return apply.ManagedEnv{}, errors.New("no home directory")
	}
	dirs := map[paths.RootName]string{}
	for _, r := range resolver.Roots() {
		if r.Active {
			dirs[r.Name] = r.Dir
		}
	}
	codexHome := cmp.Or(dirs[paths.RootCodex], filepath.Join(resolver.Home(), ".codex"))
	return apply.DefaultManagedEnv(runtime.GOOS, account.Username, dirs[paths.RootClaude], filepath.Join(resolver.Home(), ".cursor"), codexHome), nil
}

// checkDoctorPolicy implements doctor check 5 (guard-runtime §13.2): the effective local
// policy layers compile and their embedded tests pass, and the hook's last good cache entry of
// the working directory's context holds exactly those local layers. That entry also embeds the
// device's protected set and any held organisation layers, which only the hook compares.
func checkDoctorPolicy(ctx context.Context, home, version, systemPath, cwd string) doctor.Result {
	const (
		invalidRemedy = "run secruna guard validate and fix the policy"
		cacheRemedy   = "re-run secruna guard apply"
	)
	userPolicyPath := filepath.Join(home, "policy.yaml")
	repoRoot, repoPath, remote := "", "", ""
	if cwd != "" {
		id := action.RepoIdentity(cwd)
		repoRoot, remote = filepath.FromSlash(cmp.Or(id.Root, filepath.ToSlash(cwd))), id.Remote
		if candidate := state.PolicyPath(repoRoot); filepath.Clean(candidate) != filepath.Clean(userPolicyPath) {
			repoPath = candidate
		}
	}
	var inputs []policy.Input
	for _, layer := range []struct {
		path, name string
		layer      policy.Layer
	}{
		{systemPath, "system", policy.LayerSystem},
		{repoPath, "repo", policy.LayerRepo},
		{userPolicyPath, "user-0-policy", policy.LayerUser},
		{filepath.Join(home, "exceptions.yaml"), "user-1-exceptions", policy.LayerUser},
	} {
		if layer.path == "" {
			continue
		}
		data, ok, err := readPolicyFile(layer.path)
		if err != nil {
			return doctor.Result{Status: doctor.StatusFail, Detail: "the policy does not compile or its embedded tests fail", Remedy: invalidRemedy}
		}
		if !ok {
			continue
		}
		if layer.layer == policy.LayerRepo {
			e, found, err := (state.TrustStore{Home: home}).Lookup(ctx, repoRoot)
			if err != nil || !found || e.PolicySHA256 != policy.Digest(data) {
				continue // untrusted repository layer takes no part
			}
		}
		inputs = append(inputs, policy.Input{Data: data, File: layer.name, Layer: layer.layer})
	}
	if len(inputs) == 0 {
		return doctor.Result{Status: doctor.StatusFail, Detail: "the policy does not compile or its embedded tests fail", Remedy: invalidRemedy}
	}
	res := policy.Validate(inputs, policy.CheckOptions{Builtin: mustBuiltin(), Merge: policy.MergeOptions{RepoTrusted: true}})
	if !res.Valid {
		return doctor.Result{Status: doctor.StatusFail, Detail: "the policy does not compile or its embedded tests fail", Remedy: invalidRemedy}
	}
	sources := []policy.Source{{Doc: mustBuiltin()}}
	digests := make(map[string]string, len(inputs))
	for _, in := range inputs {
		doc, err := policy.Parse(in.Data, policy.Options{File: in.File, Layer: in.Layer})
		if err != nil {
			return doctor.Result{Status: doctor.StatusFail, Detail: "the policy does not compile or its embedded tests fail", Remedy: invalidRemedy}
		}
		sources = append(sources, policy.Source{Doc: doc})
		digests[in.File] = policy.Digest(in.Data)
	}
	compiled, err := policy.Compile(policy.Merge(sources, policy.MergeOptions{RepoTrusted: true}), policy.CompileOptions{
		Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Digests: digests,
		Downgrades: policy.BuiltinDowngrades,
	})
	if err != nil {
		return doctor.Result{Status: doctor.StatusFail, Detail: "the policy does not compile or its embedded tests fail", Remedy: invalidRemedy}
	}
	cached, err := (&runtimecache.Cache{Home: home, Version: version}).LastGood(ctx, runtimecache.Repository{Root: repoRoot, Remote: remote})
	if err != nil || repoRoot == "" || !slices.Equal(localLayers(compiled.Layers), localLayers(cached.Layers)) {
		return doctor.Result{Status: doctor.StatusFail, Detail: "no compiled policy cache entry for the effective policy", Remedy: cacheRemedy}
	}
	return doctor.Result{Status: doctor.StatusOK, Detail: "compiles; embedded tests pass; cache entry present"}
}

// localLayers lists the system, repository and user layers of a compiled policy as sorted
// "<layer> <sha256>" pairs.
func localLayers(layers []policy.CompiledLayer) []string {
	var out []string
	for _, l := range layers {
		switch l.Layer {
		case policy.LayerSystem, policy.LayerRepo, policy.LayerUser:
			out = append(out, string(l.Layer)+" "+l.SHA256)
		case policy.LayerBuiltin, policy.LayerOrg, policy.LayerTeam: // from the binary or the held bundle
		}
	}
	slices.Sort(out)
	return out
}
