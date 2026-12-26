// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package feed

import "slices"

// The values of tool.feed.source (scan-engine §8.8 step 3).
const (
	SourceEmbedded = "embedded" // the feed built into the binary
	SourceUpdated  = "updated"  // $SECRUNA_HOME/feed/feed.dsse.json, written by secruna feed update
)

// LocalFile is the path of the updated feed below $SECRUNA_HOME, with forward slashes.
const LocalFile = "feed/feed.dsse.json"

// StateFile is the path below $SECRUNA_HOME, with forward slashes, that keeps the feed key set in use when it is
// newer than the embedded one, and the highest accepted feed_version (scan-engine §8.8 verification steps 1 and 4;
// ADR 0022): {"keyset": <the root-signed envelope>, "keyset_version": <its version>, "feed_version": <version>}.
// The first two are absent until a key set is accepted. Only UpdateKeySet and UpdateInUseWith write it.
const StateFile = "feed/state.json"

// StaleAfterDays is the age in days from which a feed is stale: published_at more than this many days before
// the scan date (FR-1.14).
const StaleAfterDays = 30

// Snapshot is the feed in use for one run: its metadata for tool.feed and its entries for the detectors. It is
// read-only: the accessors return copies, and nothing outside this package builds one with entries.
type Snapshot struct {
	version     int
	publishedAt string // timestamp of conventions §2
	source      string
	stale       bool
	evaluated   bool // staleness was evaluated (not for the development fallback)
	entries     []Entry
	advisories  []ClientAdvisory
}

// ClientAdvisory is one entry of client_advisories (schemas/feed-v1.schema.json), the table of SCN-707.
type ClientAdvisory struct {
	Client, AdvisoryID           string
	Aliases                      []string
	FixedIn, IntroducedIn        string
	Severity, Summary, SourceURL string
}

// Entry is one entry of the feed (schemas/feed-v1.schema.json).
type Entry struct {
	ID, Kind, Status, Severity, Summary string
	Aliases, SourceURLs                 []string
	Added, Modified                     string
	Match                               []Match
}

// Match is one match condition of an entry: the fields of its type are set, the others are empty.
type Match struct {
	Type             string // package, launch_id, artifact_digest, url_host
	Ecosystem, Name  string // package
	Affected         []Range
	Versions         []string
	LaunchID         string // launch_id
	Digest           string // artifact_digest
	Host, PathPrefix string // url_host
}

// Range is one OSV-style range of affected package versions.
type Range struct {
	Introduced, Fixed, LastAffected string
}

// DevelopmentFallback is the snapshot of a run in which no candidate verifies: a development build that embeds no
// feed keys, or a build whose embedded and local feeds are both invalid under the keys in use, for example after a
// revocation. It has fixed tool.feed values (scan-v1 requires a feed) and no entries, and its staleness is never
// evaluated. TestEmbeddedFeedVerifies checks that the embedded release feed verifies under the embedded keys, so a
// release build reaches the fallback only when a kept key set no longer accepts that feed.
func DevelopmentFallback() Snapshot {
	return Snapshot{version: 1, publishedAt: "2026-11-01T00:00:00.000Z", source: SourceEmbedded}
}

// Version is feed_version.
func (s Snapshot) Version() int { return s.version }

// PublishedAt is published_at, a timestamp of conventions §2.
func (s Snapshot) PublishedAt() string { return s.publishedAt }

// Date is the UTC date of published_at, YYYY-MM-DD.
func (s Snapshot) Date() string {
	if len(s.publishedAt) < len("2006-01-02") {
		return ""
	}

	return s.publishedAt[:len("2006-01-02")]
}

// Source is embedded or updated.
func (s Snapshot) Source() string { return s.source }

// Stale reports whether published_at is more than StaleAfterDays before the scan date.
func (s Snapshot) Stale() bool { return s.stale }

// StaleEvaluated reports whether the staleness was evaluated; it is false for the development fallback, whose
// tool.feed then carries no stale member.
func (s Snapshot) StaleEvaluated() bool { return s.evaluated }

// EntryCount is the number of entries.
func (s Snapshot) EntryCount() int { return len(s.entries) }

// ClientAdvisories returns a deep copy of client_advisories, in the order of the feed.
func (s Snapshot) ClientAdvisories() []ClientAdvisory {
	if s.advisories == nil {
		return nil
	}

	out := slices.Clone(s.advisories)
	for i := range out {
		out[i].Aliases = slices.Clone(out[i].Aliases)
	}

	return out
}

// Entries returns a deep copy of the entries, in the order of the feed.
func (s Snapshot) Entries() []Entry {
	if s.entries == nil {
		return nil
	}

	out := make([]Entry, len(s.entries))
	for i, e := range s.entries {
		e.Aliases, e.SourceURLs = slices.Clone(e.Aliases), slices.Clone(e.SourceURLs)

		e.Match = slices.Clone(e.Match)
		for j := range e.Match {
			e.Match[j].Affected = slices.Clone(e.Match[j].Affected)
			e.Match[j].Versions = slices.Clone(e.Match[j].Versions)
		}

		out[i] = e
	}

	return out
}
