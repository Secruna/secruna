// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/guard/apply"
	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/platform/paths"
	"github.com/secruna/secruna/pkg/event"
)

// newGuardRemove is secruna guard remove [--client ...] [--scope ...] (guard-runtime §11.3). Every refusal,
// every failed, restored remove and a guard.removed that could not be logged exit 2.
func newGuardRemove(ctx context.Context, stdout, stderr io.Writer, b Build, code *int) *cobra.Command {
	var clients []string
	var scope string
	var yes bool
	c := &cobra.Command{
		Use:   "remove",
		Short: "Remove Guard's hook registrations and native settings from the clients' configuration",
		Long: "Undoes guard apply for the selected installs: a file Guard created is deleted, an unchanged file is restored\n" +
			"byte for byte from its backup, and a file edited after apply loses only Guard's elements. A failed remove\n" +
			"restores every file and exits 2. Without --client and --scope every install in the manifest is removed.",
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			out, err := guardRemove(ctx, clients, scope, cmp.Or(b.Version, "0.0.0-dev"), yes, callerOf(ctx, stdout))
			_, _ = io.WriteString(stdout, out)
			if err != nil {
				_, _ = fmt.Fprintf(stderr, "secruna guard remove: %v\n", err)
				*code = ExitUsage
			}
			return nil
		},
	}
	c.Flags().StringSliceVar(&clients, "client", nil, "Clients to remove (claude-code, cursor, codex; default: every one)")
	c.Flags().StringVar(&scope, "scope", "", "Scope: user, project or system (default: user and project)")
	c.Flags().BoolVar(&yes, "yes", false, "Skip the typed code; only as root with standard input not a terminal")
	return c
}

// guardRemove selects the manifest of the scope and calls apply.Remove with the expected configuration roots of
// §11.1 step 7.1 and the guard.removed log of the user's $SECRUNA_HOME. Every refusal is an error, and so is a
// guard.removed that could not be logged (the files are removed then; the output says so). Except in the unattended
// case of personAt, the caller check of §12.5 and the typed code of §10.2 come before anything is read.
func guardRemove(ctx context.Context, clients []string, scope, version string, yes bool, who caller) (string, error) {
	if !slices.Contains([]string{"", "user", "project", "system"}, scope) ||
		slices.ContainsFunc(clients, func(c string) bool { return !slices.Contains([]string{"claude-code", "cursor", "codex"}, c) }) {
		return "", errors.New("unknown --client or --scope")
	}
	// On an enrolled device whose organisation requires Guard, the user's installs stay (FR-4.21): refused before
	// anything is asked, read or written. A system-scope install is the machine administrator's.
	if scope != "system" {
		if text := readEnforcement(ctx, secrunaHome()).guardRefusal(); text != "" {
			return "", errors.New(text)
		}
	}
	term, unattended, err := personAt(ctx, yes, who)
	if err != nil {
		return "", err
	}
	if !unattended {
		ok := confirmCode(ctx, term, nil)
		_ = term.Close()
		if !ok {
			return "", errors.New("not removed: the typed code does not match")
		}
	}
	resolver, err := paths.FromProcess()
	home := secrunaHome()
	if err != nil || home == "" {
		return "", errors.New("no home directory")
	}
	var logErr error
	logRemoved := removedEvents(home, version, time.Now)
	opt := apply.RemoveOptions{
		Clients: clients, Scope: scope, Now: time.Now, Home: home,
		Roots: func(in apply.Install) []string { return configRoots(resolver, in) },
		Log: func(ctx context.Context, r event.Removed) error {
			logErr = errors.Join(logErr, logRemoved(ctx, r))
			return logErr
		},
	}
	if scope == "system" {
		if err := apply.RequireAdmin(apply.ProcessIdentity(nil)); err != nil {
			return "", err
		}
		opt.Home = apply.SystemHome(runtime.GOOS)
		opt.Mirror = filepath.Join(opt.Home, "applied.json")
	}
	res, err := apply.Remove(ctx, opt)
	if err == nil && logErr != nil {
		err = fmt.Errorf("the files were removed, but guard.removed could not be logged: %w", logErr)
	}
	return res.Output, err
}

// configRoots are the expected configuration roots of an install (§11.1 step 7.1): the client's configuration
// directory (user), the repository (project), the client's managed directory of B.2 at system scope, where the
// directory ownership checks of Remove apply too. An unknown client has none, so its files are refused.
func configRoots(r *paths.Resolver, in apply.Install) []string {
	switch in.Scope {
	case "project":
		return []string{in.ProjectRoot}
	case "system":
		return apply.SystemRoots(in.Client, runtime.GOOS)
	}
	name := map[string]paths.RootName{"claude-code": paths.RootClaude, "codex": paths.RootCodex, "cursor": paths.RootCursorCLI}[in.Client]
	var roots []string
	for _, root := range r.Roots() {
		if root.Name == name && name != "" {
			roots = append(roots, root.Dir)
		}
	}
	return roots
}

// removedEvents appends guard.removed to the local event log of home, whose chain is the hook's (the first 32 hex
// characters of sha256(home)).
func removedEvents(home, version string, now func() time.Time) func(context.Context, event.Removed) error {
	newID := eventlog.NewEventID
	return func(ctx context.Context, p event.Removed) error {
		log, err := eventlog.Open(eventlog.Config{Home: home, ChainID: eventlog.HomeChainID(home), OS: runtime.GOOS, Version: version, Now: now, NewID: newID})
		if err != nil {
			return err
		}
		r, err := event.NewRemoved(event.Envelope{ID: newID(), TS: now(), Version: version}, p)
		if err != nil {
			return err
		}
		return log.Append(ctx, r)
	}
}
