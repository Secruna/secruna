// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"io"

	"github.com/secruna/secruna/internal/scan/feed"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/sign"
)

// RunWithFeed runs Run with the feed keys and the embedded feed injected in place of the build's own: the
// selection is feed.Select over them and the local candidate of the run.
func RunWithFeed(ctx context.Context, args []string, stdout, stderr io.Writer, b Build, keys *sign.FeedKeys, embedded []byte) int {
	ctx = withFeedLoader(ctx, func(ctx context.Context, home, today string) (feed.Snapshot, []schema.Diagnostic, error) {
		return feed.Select(ctx, feed.Options{Keys: keys, Embedded: embedded, Home: home, Today: today})
	})

	return Run(ctx, args, stdout, stderr, b)
}

// FeedUpdate exposes feedUpdate to the external tests with an injected update step.
func FeedUpdate(ctx context.Context, update func(context.Context) (feed.UpdateResult, error), stdout, stderr io.Writer) int {
	return feedUpdate(ctx, update, stdout, stderr)
}

// ReadMergeInputs exposes readMergeInputs with the limit of the total size as a parameter.
func ReadMergeInputs(paths []string, total int) ([][]byte, error) {
	return readMergeInputs(paths, total)
}

// RulesFeed exposes rulesFeed, the selected feed as the detectors read it.
func RulesFeed(snap feed.Snapshot) *rules.Feed { return rulesFeed(snap) }
