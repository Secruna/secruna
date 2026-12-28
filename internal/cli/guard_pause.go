// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/internal/platform/tty"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy"
)

// pauseRefusal is the refusal of the caller check (guard-runtime §12.5).
const pauseRefusal = "secruna guard pause must be run by a person in an interactive terminal, not by an agent."

// guardPauseOptions are the flags of secruna guard pause --for <duration> --reason <text> | --end.
type guardPauseOptions struct {
	For, Reason string
	End         bool
	SystemPath  string    // the system policy; absent is no layer
	Dir         string    // the working directory, whose trusted repository policy counts; empty is none
	Version     string    // this build, which a held bundle's min_guard_version is compared with
	Rand        io.Reader // the source of the typed code; nil is crypto/rand
}

// newGuardPause returns the pause subcommand of the guard command (guard-runtime §12.4).
func newGuardPause(ctx context.Context, stdin *os.File, stdout, stderr io.Writer, b Build, code *int) *cobra.Command {
	var opts guardPauseOptions
	c := &cobra.Command{
		Use:   "pause --for <1m-60m> --reason <text> | --end",
		Short: "Pause enforcement in interactive sessions for up to 60 minutes; built-in rules stay enforced",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			out, _ := stdout.(*os.File)
			caller := tty.System(stdin, out)
			home, err := guardHome(caller.Getenv)
			if err != nil {
				*code = ExitInternal
				return nil
			}
			if opts.Dir, err = os.Getwd(); err != nil && !opts.End {
				*code = ExitInternal
				return nil
			}
			opts.SystemPath, opts.Version = systemPolicyPath(), b.Version
			store := state.PauseStore{Home: home, Now: time.Now, Log: pauseEvents(home, b.Version, time.Now)}
			*code = guardPause(ctx, opts, caller, store, stdout, stderr)
			return nil
		},
	}
	c.Flags().StringVar(&opts.For, "for", "", "How long to pause: 1m to 60m")
	c.Flags().StringVar(&opts.Reason, "reason", "", "Why (1 to 200 characters; logged)")
	c.Flags().BoolVar(&opts.End, "end", false, "End the pause now")
	return c
}

// guardPause is secruna guard pause (guard-runtime §12.4 items 1 to 5).
func guardPause(ctx context.Context, opts guardPauseOptions, caller tty.Inputs, store state.PauseStore, stdout, stderr io.Writer) int {
	say := func(w io.Writer, code int, format string, args ...any) int {
		_, _ = fmt.Fprintf(w, format+"\n", args...)
		return code
	}
	// On an enrolled device whose organisation requires Guard a pause is refused (FR-4.21); ending one is not.
	if !opts.End {
		if text := readEnforcement(ctx, store.Home).guardRefusal(); text != "" {
			return say(stderr, ExitUsage, "secruna guard pause: %s", text)
		}
	}
	term, err := tty.Check(ctx, caller)
	if err != nil {
		return say(stderr, ExitUsage, pauseRefusal)
	}
	defer func() { _ = term.Close() }()
	if opts.End {
		ended, err := store.End(ctx)
		switch {
		case err != nil && ended:
			return say(stderr, ExitInternal, "secruna guard pause: the pause ended, but its end could not be fully recorded.")
		case err != nil:
			return say(stderr, ExitInternal, "secruna guard pause: the pause state could not be updated.")
		case !ended:
			return say(stderr, ExitFindings, "No active pause.")
		}
		return say(stdout, ExitOK, "Pause ended. Guard enforces the policy again.")
	}
	d, err := state.ParsePauseDuration(opts.For)
	if err != nil {
		return say(stderr, ExitUsage, "secruna guard pause: --for must be a duration from 1m to 60m.")
	}
	reasonText := "secruna guard pause: --reason is required: 1 to 200 printable characters."
	if strings.TrimSpace(opts.Reason) == "" || utf8.RuneCountInString(opts.Reason) > state.MaxPauseReason {
		return say(stderr, ExitUsage, reasonText)
	}
	layers, err := deviceLayers(ctx, store.Home, opts.Version, opts.SystemPath, opts.Dir)
	var set state.PauseSettings
	if err == nil {
		set, err = state.PauseSettingsOf(layers)
	}
	switch {
	case err != nil:
		return say(stderr, ExitUsage, "secruna guard pause: a policy layer cannot be read; pausing is refused.")
	case !set.AllowPause:
		return say(stderr, ExitUsage, "Pausing is not allowed by policy (allow_pause: false).")
	}
	if !confirmCode(ctx, term, opts.Rand) {
		return say(stderr, ExitUsage, "Not paused: the code was not typed correctly within 60 seconds.")
	}
	p, err := store.Start(ctx, d, opts.Reason, set)
	switch {
	case errors.Is(err, state.ErrPauseArgs):
		return say(stderr, ExitUsage, reasonText)
	case errors.Is(err, state.ErrPauseCooldown):
		return say(stderr, ExitUsage, "Not paused: a pause ended less than 10 minutes ago and the policy sets pause_cooldown: true.")
	case errors.Is(err, state.ErrPauseActive):
		return say(stderr, ExitUsage, "Not paused: a pause is already active. End it with --end first.")
	case err != nil:
		return say(stderr, ExitInternal, "secruna guard pause: the pause could not be written or logged; nothing was paused.")
	}
	return say(stdout, ExitOK, "Guard is paused for interactive sessions until %s. Built-in rules stay enforced; unattended sessions ignore the pause.",
		p.Until.UTC().Format(time.RFC3339))
}

// guardHome is $SECRUNA_HOME, else ~/.secruna.
func guardHome(getenv func(string) string) (string, error) {
	if home := getenv("SECRUNA_HOME"); home != "" {
		return home, nil
	}
	user, err := os.UserHomeDir()
	return filepath.Join(user, ".secruna"), err
}

// systemPolicyPath is the system policy file of this operating system.
func systemPolicyPath() string {
	if runtime.GOOS == "windows" {
		return `C:\ProgramData\Secruna\policy.yaml`
	}
	return "/etc/secruna/policy.yaml"
}

// policyLayers reads the local layers other than the exceptions file: the system policy and
// the user policy of home. An absent file is no layer; an unreadable one is an error.
func policyLayers(systemPath, home string) ([]policy.Input, error) {
	var layers []policy.Input
	for _, l := range []struct {
		path, file string
		layer      policy.Layer
	}{{systemPath, "system", policy.LayerSystem}, {filepath.Join(home, "policy.yaml"), "user-0-policy", policy.LayerUser}} {
		data, ok, err := readPolicyFile(l.path)
		if err != nil {
			return nil, err
		}
		if ok {
			layers = append(layers, policy.Input{Data: data, File: l.file, Layer: l.layer})
		}
	}
	return layers, nil
}

// deviceLayers reads every layer in force in dir except the built-in one and the exceptions file:
// the organisation and team documents of the held Control bundle, the layers of policyLayers and
// the policy of the repository of dir when it is trusted at its present content. A held bundle
// that does not verify, or a layer or trust store that cannot be read, is an error.
func deviceLayers(ctx context.Context, home, version, systemPath, dir string) ([]policy.Input, error) {
	held, err := explainHeld(ctx, explainDevice{Home: home, Version: version})
	if err != nil {
		return nil, err
	}
	var layers []policy.Input
	if held != nil {
		for _, in := range held.Docs {
			in.File = "org" // the name the person knows, not the document id
			if in.Layer == policy.LayerTeam {
				in.File = "team:" + in.Team
			}
			layers = append(layers, in)
		}
	}
	local, err := policyLayers(systemPath, home)
	if err != nil {
		return nil, err
	}
	layers = append(layers, local...)
	if dir == "" {
		return layers, nil
	}
	root := filepath.FromSlash(cmp.Or(action.RepoIdentity(dir).Root, filepath.ToSlash(dir)))
	path := state.PolicyPath(root)
	if filepath.Clean(path) == filepath.Join(home, "policy.yaml") {
		return layers, nil // the user policy, read above
	}
	data, ok, err := readPolicyFile(path)
	if err != nil || !ok {
		return layers, err
	}
	e, found, err := state.TrustStore{Home: home}.Lookup(ctx, root)
	if err != nil {
		return nil, err
	}
	if found && e.PolicySHA256 == policy.Digest(data) {
		layers = append(layers, policy.Input{Data: data, File: "repo", Layer: policy.LayerRepo})
	}
	return layers, nil
}

// appendGuardEvent appends the record build returns to the local event log of home, whose chain
// is the hook's (the first 32 hex characters of sha256(home)).
func appendGuardEvent(ctx context.Context, home, version string, now func() time.Time, build func(event.Envelope) (event.Record, error)) error {
	newID := eventlog.NewEventID
	log, err := eventlog.Open(eventlog.Config{Home: home, ChainID: eventlog.HomeChainID(home), OS: runtime.GOOS, Version: version, Now: now, NewID: newID})
	if err != nil {
		return err
	}
	r, err := build(event.Envelope{ID: newID(), TS: now(), Version: version})
	if err != nil {
		return err
	}
	return log.Append(ctx, r)
}

// pauseEvents records guard.paused and guard.resumed in the local event log of home.
func pauseEvents(home, version string, now func() time.Time) state.PauseEventFunc {
	return func(ctx context.Context, typ string, p state.Pause, endedBy string) error {
		return appendGuardEvent(ctx, home, version, now, func(env event.Envelope) (event.Record, error) {
			if typ == state.EventPaused {
				return event.NewPaused(env, p.Until, p.Reason)
			}
			return event.NewResumed(env, endedBy)
		})
	}
}
