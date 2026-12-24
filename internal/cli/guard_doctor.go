// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/guard/apply"
	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/internal/guard/doctor"
	"github.com/secruna/secruna/internal/platform/keychain"
	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

// newGuardDoctor is secruna guard doctor [--client ...] (guard-runtime §13.2 checks 1 to 8): one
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
			"fixed synthetic action, nothing logged) and with an injected internal error. Exits 1 when any check fails.",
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
			target := map[string]string{"claude-code": compile.TargetClaudeCode, "cursor": compile.TargetCursorIDE, "codex": compile.TargetCodex}[in.Client]
			mode := policy.Mode(in.Mode)
			if err := compile.CheckApply(target, in.ClientVersion, mode, false); err != nil {
				if compile.CheckApply(target, in.ClientVersion, mode, true) == nil {
					return doctor.Result{Status: doctor.StatusFail, Detail: "the client cannot fail closed at this version", Remedy: "upgrade the client, then re-run secruna guard apply"}
				}
				return doctor.Result{Status: doctor.StatusFail, Detail: "the client version is below the minimum or unknown", Remedy: "upgrade the client, then re-run secruna guard apply"}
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
			for _, c := range apply.StaticChecks(ctx, env, apply.ManagedInput{Clients: []string{in.Client}, Scope: in.Scope}) {
				switch {
				case c.Gap == apply.GapTrustPending:
					res = doctor.Result{Status: doctor.StatusWarn, Detail: c.ID + ": " + c.Gap, Remedy: "open Codex and trust the Secruna hooks in /hooks"}
				case c.Gap != "":
					return doctor.Result{Status: doctor.StatusFail, Detail: c.ID + ": " + c.Gap, Remedy: "install with --scope system or change the managed settings (secruna guard apply --dry-run shows why)"}
				}
			}
			return res
		},
		Policy: func(context.Context) doctor.Result {
			if _, err := compilePolicy(filepath.Join(home, "policy.yaml")); err != nil {
				return doctor.Result{Status: doctor.StatusFail, Detail: "the policy does not compile or its embedded tests fail", Remedy: "run secruna guard validate and fix the policy"}
			}
			entries, err := filepath.Glob(filepath.Join(home, "state", "compiled", "*.json"))
			if err != nil || len(entries) == 0 {
				return doctor.Result{Status: doctor.StatusFail, Detail: "no compiled policy cache entry", Remedy: "re-run secruna guard apply"}
			}
			return doctor.Result{Status: doctor.StatusOK, Detail: "compiles; embedded tests pass; cache entry present"}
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
