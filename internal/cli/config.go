// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/config"
	"github.com/secruna/secruna/internal/platform/tty"
)

// newConfig is secruna config get|set|unset|list over $SECRUNA_HOME/config.yaml. An unknown
// key or value, and a key fixed by a source above the user's file, exit 2; a file that cannot
// be read, parsed or written exits 3. Neither changes the file.
func newConfig(ctx context.Context, stdout, stderr io.Writer, code *int) *cobra.Command {
	return newConfigWithStore(ctx, stdout, stderr, code, func() (config.Store, error) {
		home, err := guardHome(tty.System(nil, nil).Getenv)
		if err != nil {
			return config.Store{}, err
		}
		// The organisation's lock comes from the verified membership (FR-4.21); settings that cannot be verified
		// refuse the command.
		e := readEnforcement(ctx, home)
		if e.Unverified {
			return config.Store{}, errSettingsUnverified
		}
		// Below it, lock_settings of a trusted managed configuration.
		return config.Store{Path: filepath.Join(home, "config.yaml"), Locks: append(e.locks(), managedLocks(loadManaged(ctx))...)}, nil
	})
}

// errSettingsUnverified: the organisation's settings of this device cannot be read from a verified membership.
var errSettingsUnverified = errors.New(settingsUnverified)

func newConfigWithStore(ctx context.Context, stdout, stderr io.Writer, code *int, store func() (config.Store, error)) *cobra.Command {
	var keys []string
	for _, k := range config.Keys() {
		keys = append(keys, "  "+k.Name+" ("+keyValues(k)+", default "+k.Default+"): "+k.Help)
	}
	c := &cobra.Command{
		Use:   "config",
		Short: "Show or change this device's Secruna settings",
		Long: "Reads and changes ~/.secruna/config.yaml ($SECRUNA_HOME/config.yaml). Every value is shown with its source:\n" +
			"default, user, or a source that fixes it (managed, organisation), which cannot be changed here.\n\nKeys:\n" +
			strings.Join(keys, "\n"),
		Args: cobra.NoArgs,
		// Runnable, not yet in root help: PRIVACY.md lists every command help shows.
		Hidden: true,
		RunE:   func(*cobra.Command, []string) error { return errUsage },
	}
	say := func(w io.Writer, code int, format string, args ...any) int {
		_, _ = fmt.Fprintf(w, format+"\n", args...)
		return code
	}
	// run runs op on the store of this device and sets the exit code from its error.
	run := func(op func(config.Store) (string, error)) {
		s, err := store()
		if errors.Is(err, errSettingsUnverified) {
			*code = say(stderr, ExitInternal, "secruna config: %v.", err)
			return
		}
		if err != nil {
			*code = say(stderr, ExitInternal, "secruna config: the Secruna home directory cannot be found.")
			return
		}
		out, err := op(s)
		var locked *config.LockedError
		switch {
		case errors.As(err, &locked) && locked.Key == "control.scan_upload" && locked.Source == config.SourceOrganisation && locked.By != "":
			*code = say(stderr, ExitUsage, "secruna config: uploads are enforced by your organisation %s; control.scan_upload cannot be changed here. %s", printable(locked.By), enforcementLimit)
		case errors.Is(err, config.ErrUnknownKey), errors.Is(err, config.ErrInvalidValue), errors.As(err, &locked):
			*code = say(stderr, ExitUsage, "secruna %v", err)
		case err != nil:
			*code = say(stderr, ExitInternal, "secruna config: config.yaml cannot be read, parsed or written; nothing was changed.")
		default:
			_, _ = io.WriteString(stdout, out)
		}
	}
	line := func(v config.Value) string { return v.Key + ": " + v.String() + "\n" }
	// changed runs a change of the key, then prints its effective value.
	changed := func(key string, change func(config.Store) error) func(config.Store) (string, error) {
		return func(s config.Store) (string, error) {
			if err := change(s); err != nil {
				return "", err
			}
			v, err := s.Get(ctx, key)
			return line(v), err
		}
	}
	c.AddCommand(&cobra.Command{
		Use: "get <key>", Short: "Print the effective value of a key and its source", Args: cobra.ExactArgs(1),
		Run: func(_ *cobra.Command, args []string) {
			run(func(s config.Store) (string, error) {
				v, err := s.Get(ctx, args[0])
				return v.String() + "\n", err
			})
		},
	}, &cobra.Command{
		Use: "set <key> <value>", Short: "Write a value into config.yaml", Args: cobra.ExactArgs(2),
		Run: func(_ *cobra.Command, args []string) {
			run(changed(args[0], func(s config.Store) error { return s.Set(ctx, args[0], args[1]) }))
		},
	}, &cobra.Command{
		Use: "unset <key>", Short: "Remove a value from config.yaml; the default applies again", Args: cobra.ExactArgs(1),
		Run: func(_ *cobra.Command, args []string) {
			run(changed(args[0], func(s config.Store) error { return s.Unset(ctx, args[0]) }))
		},
	}, &cobra.Command{
		Use: "list", Short: "Print every key with its effective value and source", Args: cobra.NoArgs,
		Run: func(*cobra.Command, []string) {
			run(func(s config.Store) (string, error) {
				list, err := s.List(ctx)
				var b strings.Builder
				for _, v := range list {
					b.WriteString(line(v))
				}
				return b.String(), err
			})
		},
	})
	return c
}

// keyValues is the value set of k for the help text.
func keyValues(k config.Key) string {
	if len(k.Values) > 0 {
		return strings.Join(k.Values, "|")
	}
	return fmt.Sprintf("%d-%d", k.Min, k.Max)
}
