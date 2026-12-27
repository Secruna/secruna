// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package feed selects the known-bad feed of a run (scan-engine §8.8, "Selection and staleness"; FR-1.14,
// SEC-18): it verifies the embedded feed and $SECRUNA_HOME/feed/feed.dsse.json (DSSE signature under the
// embedded feed keys, then the schema feed-v1), uses the verified candidate with the highest feed_version,
// reports feed_invalid and feed_stale, and returns a read-only Snapshot. The detectors do not import this
// package: internal/cli copies the entries and the client advisories of the Snapshot into the rules.Feed that
// they read. Selection opens no connection.
//
// Update is secruna feed update (§8.8, "secruna feed update protocol"), the only network path of Scan
// v0.1: one HTTPS GET of the latest release feed from github.com, redirects only to github.com,
// objects.githubusercontent.com and release-assets.githubusercontent.com, verified as in selection before
// anything is written, no downgrade, atomic write to $SECRUNA_HOME/feed/feed.dsse.json. Update compares with the
// feeds that are present. UpdateInUseWith, which the feed update command calls, first fetches the key set beside the
// feed from the same hosts and also refuses a feed_version below the highest accepted one (§8.8 step 4), which it
// keeps in $SECRUNA_HOME/feed/state.json. Neither writes through a symbolic link in place of the feed directory.
// secruna scan calls neither.
//
// Design notes (private): scan-engine §8.8.
package feed
