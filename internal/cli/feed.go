// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/platform/tty"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/feed"
	"github.com/secruna/secruna/internal/scan/feed/embedded"
	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/sign"
)

// feedInputs supplies the build's trust anchors and the update's I/O dependencies (update holds the download
// options, such as the transport, that the command does not set itself). Tests inject these inputs without
// replacing command or verification logic.
type feedInputs struct {
	keys     func() (*sign.FeedKeys, error)
	embedded []byte
	update   feed.UpdateOptions
	clock    engine.Clock
}

type feedInputsKey struct{}

func inputsForFeed(ctx context.Context) feedInputs {
	if in, ok := ctx.Value(feedInputsKey{}).(feedInputs); ok {
		return in
	}
	return feedInputs{keys: sign.EmbeddedFeedKeys, embedded: embedded.Feed(), clock: engine.SystemClock}
}

// feedHome is the directory whose feed/ holds the updated feed and its key set: $SECRUNA_HOME, else ~/.secruna
// (conventions §7). The variable only names the directory; the signature alone decides whether a feed found there
// is used. "" (no home directory) reads no local feed, which leaves the embedded feed in use.
func feedHome() string {
	home, err := guardHome(tty.System(nil, nil).Getenv)
	if err != nil {
		return ""
	}

	return home
}

// secrunaHome is the same directory as an absolute path, for the enrolment, the scan queue and Guard: hooks and the
// scheduled sync register it. "" means no home directory.
func secrunaHome() string {
	return absoluteHome(feedHome())
}

// defaultHome is ~/.secruna, whatever $SECRUNA_HOME says; "" means no home directory. The enrolment there keeps
// guard remove refusing (readEnforcement), so an agent that sets the variable does not move that check.
func defaultHome() string {
	home, err := guardHome(func(string) string { return "" })
	if err != nil {
		return ""
	}

	return absoluteHome(home)
}

func absoluteHome(home string) string {
	if home == "" {
		return ""
	}

	abs, err := filepath.Abs(home)
	if err != nil {
		return ""
	}

	return abs
}

// feedLoader selects the feed of a run from $SECRUNA_HOME and the scan date; persisted root-signed keys are loaded for each command.
type feedLoader func(ctx context.Context, home, today string) (feed.Snapshot, []schema.Diagnostic, error)

type feedLoaderKey struct{}

// withFeedLoader returns ctx carrying a loader in place of feed.LoadInUseWith. Only the package's tests call it
// (export_test.go), to run the commands with the certified test keys in every build; the key type is unexported,
// so nothing outside this package can set it.
func withFeedLoader(ctx context.Context, load feedLoader) context.Context {
	return context.WithValue(ctx, feedLoaderKey{}, load)
}

// loadFeed selects the feed of the run for the scan date today (scan-engine §8.8). It opens no connection.
func loadFeed(ctx context.Context, today string) (feed.Snapshot, []schema.Diagnostic, error) {
	load, ok := ctx.Value(feedLoaderKey{}).(feedLoader)
	if !ok {
		load = func(ctx context.Context, home, today string) (feed.Snapshot, []schema.Diagnostic, error) {
			in := inputsForFeed(ctx)
			return feed.LoadInUseWith(ctx, in.keys, in.embedded, home, today)
		}
	}

	s, diags, err := load(ctx, feedHome(), today)
	if err != nil {
		return feed.Snapshot{}, nil, fmt.Errorf("cli: select the feed: %w", err)
	}

	return s, diags, nil
}

// feedFailure is the message for an error of loadFeed. A kept key set that does not verify is named by its
// documented location, because the user can act on it; the message never carries the path or the content.
func feedFailure(err error) string {
	const what = "the known-bad feed cannot be selected"
	if errors.Is(err, feed.ErrState) {
		return what + ": the feed key set kept in $SECRUNA_HOME/" + feed.StateFile + " does not verify"
	}

	return what
}

// reportFeed is tool.feed of the result for the snapshot. The development fallback has no stale member.
func reportFeed(s feed.Snapshot) report.Feed {
	f := report.Feed{Version: s.Version(), PublishedAt: s.PublishedAt(), Source: s.Source(), Entries: s.EntryCount()}
	if s.StaleEvaluated() {
		stale := s.Stale()
		f.Stale = &stale
	}

	return f
}

// newFeed builds secruna feed with its subcommands status and update (scan-engine §8.8 "secruna feed update
// protocol"). update is the only command of Scan v0.1 that opens a network connection.
func newFeed(ctx context.Context, stdout, stderr io.Writer, code *int) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "feed",
		Short: "Show or update the known-bad feed",
		RunE:  func(*cobra.Command, []string) error { return errUsage },
	}

	var today string

	status := &cobra.Command{
		Use:   "status",
		Short: "Print source, version, date, entries and staleness of the known-bad feed",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			start, err := engine.StartRun(inputsForFeed(ctx).clock, today)
			if err != nil {
				return usage("--today takes a date YYYY-MM-DD")
			}

			*code = feedStatus(ctx, start.Today, stdout, stderr)

			return nil
		},
	}
	status.Flags().StringVar(&today, "today", "", "fix the date YYYY-MM-DD that staleness is judged at")

	update := &cobra.Command{
		Use:   "update",
		Short: "Download, verify and install a newer signed known-bad feed (contacts github.com and its asset hosts)",
		Long: `Download, verify and install a newer signed known-bad feed (contacts github.com and its asset hosts).

The command first downloads the key set that lists the keys which may sign the feed. It accepts a
key set only when a root key built into this binary signed it and its version is higher than the
one in use, and keeps it in $SECRUNA_HOME/` + feed.StateFile + ` (default ~/.secruna). A new key set can
add or revoke a signing key without a new binary. When the key set is refused or cannot be
downloaded, the command exits 1 before the feed is requested. An accepted key set stays in use
also when the feed that follows is refused.`,
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			*code = feedUpdate(ctx, func(ctx context.Context) (feed.UpdateResult, error) {
				in := inputsForFeed(ctx)
				keys, err := in.keys()
				if err != nil {
					return feed.UpdateResult{}, fmt.Errorf("%w: %w", feed.ErrKeys, err)
				}
				o := in.update
				o.Keys, o.Embedded, o.Home, o.Now = keys, in.embedded, feedHome(), in.clock()

				return feed.UpdateInUseWith(ctx, o)
			}, stdout, stderr)

			return nil
		},
	}

	cmd.AddCommand(status, update)

	return cmd
}

// feedUpdate runs the update step and prints the new version, date and entry count (scan-engine §8.8 step 4).
// An equal version is "already up to date" with exit 0; a refused or failed update exits 1 and leaves the
// installed feed as it was.
func feedUpdate(ctx context.Context, update func(context.Context) (feed.UpdateResult, error), stdout, stderr io.Writer) int {
	res, err := update(ctx)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "secruna feed: update refused: %v\n", err)
		return ExitFindings
	}

	out := fmt.Sprintf("updated\nversion  %d\ndate     %s\nentries  %d\n", res.Version, res.Date, res.Entries)
	if res.UpToDate {
		out = fmt.Sprintf("already up to date (version %d of %s)\n", res.Version, res.Date)
	}

	if _, err := io.WriteString(stdout, out); err != nil {
		_, _ = fmt.Fprintln(stderr, "secruna feed: internal error: the update result cannot be written")
		return ExitInternal
	}

	return ExitOK
}

func feedStatus(ctx context.Context, today string, stdout, stderr io.Writer) int {
	s, diags, err := loadFeed(ctx, today)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "secruna feed: internal error: "+feedFailure(err))
		return ExitInternal
	}

	for _, d := range diags {
		_, _ = fmt.Fprintf(stderr, "secruna feed: warning: %s: %s\n", d.Code, d.Message)
	}

	// The development fallback's staleness is never evaluated: "not assessed", never "no" (S4).
	stale := "not assessed"
	if s.StaleEvaluated() {
		stale = "no"
		if s.Stale() {
			stale = "yes"
		}
	}

	out := fmt.Sprintf("source   %s\nversion  %d\ndate     %s\nentries  %d\nstale    %s\n",
		s.Source(), s.Version(), s.Date(), s.EntryCount(), stale)
	if _, err := io.WriteString(stdout, out); err != nil {
		_, _ = fmt.Fprintln(stderr, "secruna feed: internal error: the feed status cannot be written")
		return ExitInternal
	}

	return ExitOK
}
