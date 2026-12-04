// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/feed"
	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/pkg/schema"
)

// secrunaHome is $SECRUNA_HOME at its default, ~/.secruna (conventions §7). The SECRUNA_HOME variable itself
// is not read: internal/cli reads no environment (only cmd/secruna may), and cmd/secruna does not hand it in
// yet. "" (no home directory) reads no local feed, which leaves the embedded feed in use.
func secrunaHome() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}

	return filepath.Join(home, ".secruna")
}

// feedLoader selects the feed of a run from $SECRUNA_HOME and the scan date; feed.Load is the one of the build.
type feedLoader func(ctx context.Context, home, today string) (feed.Snapshot, []schema.Diagnostic, error)

type feedLoaderKey struct{}

// withFeedLoader returns ctx carrying a loader in place of feed.Load. Only the package's tests call it
// (export_test.go), to run the commands with the certified test keys in every build; the key type is unexported,
// so nothing outside this package can set it.
func withFeedLoader(ctx context.Context, load feedLoader) context.Context {
	return context.WithValue(ctx, feedLoaderKey{}, load)
}

// loadFeed selects the feed of the run for the scan date today (scan-engine §8.8). It opens no connection.
func loadFeed(ctx context.Context, today string) (feed.Snapshot, []schema.Diagnostic, error) {
	load, ok := ctx.Value(feedLoaderKey{}).(feedLoader)
	if !ok {
		load = feed.Load
	}

	s, diags, err := load(ctx, secrunaHome(), today)
	if err != nil {
		return feed.Snapshot{}, nil, fmt.Errorf("cli: select the feed: %w", err)
	}

	return s, diags, nil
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
			start, err := engine.StartRun(engine.SystemClock, today)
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
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			*code = feedUpdate(ctx, func(ctx context.Context) (feed.UpdateResult, error) {
				return feed.UpdateFromBuild(ctx, secrunaHome(), engine.SystemClock())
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
		_, _ = fmt.Fprintln(stderr, "secruna feed: internal error: the feed cannot be selected")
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
