// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package feed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/secruna/secruna/internal/scan/feed/embedded"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/sign"
)

// maxLocalBytes is the largest local feed file that is read: the download limit of secruna feed update
// (scan-engine §8.8). A larger file is invalid.
const maxLocalBytes = 5 << 20

const (
	dateLayout = "2006-01-02"
	timeLayout = "2006-01-02T15:04:05.000Z" // conventions §2
)

// ErrDate is returned when the scan date is not a date YYYY-MM-DD.
var ErrDate = errors.New("feed: the scan date is not a date YYYY-MM-DD")

// Options are the inputs of Select. The caller supplies every value; Select reads no clock, no environment and
// no network, and reads only the file LocalFile below Home.
type Options struct {
	Keys     *sign.FeedKeys // the certified feed keys of the build; nil verifies no candidate
	Embedded []byte         // the envelope built into the binary; nil when the build embeds none
	Home     string         // $SECRUNA_HOME; "" reads no local candidate
	Today    string         // the scan date YYYY-MM-DD (--today, or the UTC date of the run start)
}

// ErrKeys is returned when the build embeds a feed key set that does not certify. Then no feed is selected.
var ErrKeys = errors.New("feed: the embedded feed key set is not usable")

// Load selects the feed of this build: the embedded keys and the embedded feed, and the local candidate below
// home. A build that embeds no key set at all (sign.ErrNoEmbeddedKeys) is a development build: it verifies no
// candidate and gets DevelopmentFallback. A key set that the build embeds but that does not certify is ErrKeys
// and no snapshot (fail closed), so that a broken release key set is never mistaken for a development build.
func Load(ctx context.Context, home, today string) (Snapshot, []schema.Diagnostic, error) {
	return load(ctx, sign.EmbeddedFeedKeys, embedded.Feed(), home, today)
}

func load(ctx context.Context, embeddedKeys func() (*sign.FeedKeys, error), feed []byte, home, today string) (Snapshot, []schema.Diagnostic, error) {
	keys, err := embeddedKeys()

	switch {
	case errors.Is(err, sign.ErrNoEmbeddedKeys):
		keys = nil // a development build: every candidate is invalid
	case err != nil:
		return Snapshot{}, nil, fmt.Errorf("%w: %w", ErrKeys, err)
	}

	return Select(ctx, Options{Keys: keys, Embedded: feed, Home: home, Today: today})
}

// Select implements scan-engine §8.8 "Selection and staleness". The candidates are the embedded feed and
// $SECRUNA_HOME/feed/feed.dsse.json if present. Each is verified, signature first and then the schema
// feed-v1; an invalid one is ignored with the diagnostic feed_invalid. The verified candidate with the highest
// feed_version is used (the embedded one on a tie). A local file is never trusted because it exists: only its
// signature under Keys decides. When published_at is more than StaleAfterDays before Today (counted between UTC
// dates), the snapshot is stale and the diagnostic feed_stale is added; the feed is still used. When no
// candidate verifies, Select returns DevelopmentFallback. An invalid Today is an error and no snapshot.
func Select(ctx context.Context, o Options) (Snapshot, []schema.Diagnostic, error) {
	if err := ctx.Err(); err != nil {
		return Snapshot{}, nil, fmt.Errorf("feed: %w", err)
	}

	day, err := time.Parse(dateLayout, o.Today)
	if err != nil || day.Format(dateLayout) != o.Today {
		return Snapshot{}, nil, ErrDate
	}

	var (
		diags []schema.Diagnostic
		best  *Snapshot
	)

	if o.Embedded != nil {
		s, reason := verify(o.Keys, o.Embedded, SourceEmbedded)
		if reason != "" {
			diags = append(diags, invalid("the embedded known-bad feed", reason))
		} else {
			best = &s
		}
	}

	if o.Home != "" {
		data, found, reason := readLocal(filepath.Join(o.Home, filepath.FromSlash(LocalFile)))

		var s Snapshot
		if found && reason == "" {
			s, reason = verify(o.Keys, data, SourceUpdated)
		}

		switch {
		case !found:
		case reason != "":
			diags = append(diags, invalid("the updated known-bad feed ($SECRUNA_HOME/"+LocalFile+")", reason))
		case best == nil || s.version > best.version:
			best = &s
		}
	}

	if best == nil {
		return DevelopmentFallback(), diags, nil
	}

	published, _ := time.Parse(timeLayout, best.publishedAt) // verify checked it
	published = time.Date(published.Year(), published.Month(), published.Day(), 0, 0, 0, 0, time.UTC)

	best.evaluated = true
	if day.Sub(published) > StaleAfterDays*24*time.Hour {
		best.stale = true
		diags = append(diags, schema.Diagnostic{
			Code: string(parse.CodeFeedStale), Class: string(parse.ClassWarning),
			// The warning line of the reports (internal/scan/report) uses the same words.
			Message: "the known-bad feed was published on " + best.Date() + ", more than 30 days before the scan date " +
				o.Today + "; it is still applied, but servers listed since then are not matched.",
		})
	}

	return *best, diags, nil
}

func invalid(what, reason string) schema.Diagnostic {
	return schema.Diagnostic{
		Code: string(parse.CodeFeedInvalid), Class: string(parse.ClassWarning),
		Message: what + " is ignored: " + reason + ".",
	}
}

// readLocal reads the local candidate. found is false only when the file does not exist; any other problem is a
// reason, so that the candidate is reported as invalid. The reason never carries the content or the path. The
// path itself must be a regular file: a symbolic link is not followed. It is opened without blocking (a named
// pipe swapped in after the check cannot stall the scan), and the opened file must be the one that was checked.
func readLocal(path string) (data []byte, found bool, reason string) {
	const unreadable = "it is not a readable regular file"

	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, ""
	}

	if err != nil || !fi.Mode().IsRegular() {
		return nil, true, unreadable
	}

	//nolint:gosec // G304: the fixed file name below the SECRUNA_HOME of the user
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, true, unreadable
	}

	defer func() { _ = f.Close() }()

	if opened, err := f.Stat(); err != nil || !opened.Mode().IsRegular() || !os.SameFile(fi, opened) {
		return nil, true, unreadable
	}

	data, err = io.ReadAll(io.LimitReader(f, maxLocalBytes+1))

	switch {
	case err != nil:
		return nil, true, unreadable
	case len(data) > maxLocalBytes:
		return nil, true, "it is larger than 5 MiB"
	}

	return data, true, ""
}

// wireFeed is the part of the payload (schemas/feed-v1.schema.json) that the snapshot keeps. Unknown members are
// ignored (record-class reader).
type wireFeed struct {
	FeedVersion int         `json:"feed_version"`
	PublishedAt string      `json:"published_at"`
	Entries     []wireEntry `json:"entries"`
	Advisories  []struct {
		Client       string   `json:"client"`
		AdvisoryID   string   `json:"advisory_id"`
		Aliases      []string `json:"aliases"`
		FixedIn      string   `json:"fixed_in"`
		IntroducedIn string   `json:"introduced_in"`
		Severity     string   `json:"severity"`
		Summary      string   `json:"summary"`
		SourceURL    string   `json:"source_url"`
	} `json:"client_advisories"`
}

type wireEntry struct {
	ID         string      `json:"id"`
	Kind       string      `json:"kind"`
	Status     string      `json:"status"`
	Severity   string      `json:"severity"`
	Summary    string      `json:"summary"`
	Aliases    []string    `json:"aliases"`
	SourceURLs []string    `json:"source_urls"`
	Added      string      `json:"added"`
	Modified   string      `json:"modified"`
	Match      []wireMatch `json:"match"`
}

type wireMatch struct {
	Type      string `json:"type"`
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Affected  []struct {
		Introduced   string `json:"introduced"`
		Fixed        string `json:"fixed"`
		LastAffected string `json:"last_affected"`
	} `json:"affected"`
	Versions   []string `json:"versions"`
	LaunchID   string   `json:"launch_id"`
	Digest     string   `json:"digest"`
	Host       string   `json:"host"`
	PathPrefix string   `json:"path_prefix"`
}

// verify returns the snapshot of a candidate, or the reason it is invalid. The signature is checked before the
// payload is read (SEC-18, S9); then the payload must match the schema feed-v1.
func verify(keys *sign.FeedKeys, data []byte, source string) (Snapshot, string) {
	env, err := sign.ParseEnvelope(data)
	if err != nil {
		return Snapshot{}, "it is not a DSSE envelope"
	}

	// FeedKeys.Verify binds verification to the payload's published_at, checking the certified key's
	// feed purpose and validity window before releasing the payload (SEC-18).
	payload, _, err := keys.Verify(env)
	if err != nil {
		return Snapshot{}, "its signature does not verify under the embedded feed keys"
	}

	var w wireFeed
	if schema.Validate(schema.FeedV1, payload) != nil || json.Unmarshal(payload, &w) != nil {
		return Snapshot{}, "its payload does not match the schema feed-v1"
	}

	if t, err := time.Parse(timeLayout, w.PublishedAt); err != nil || t.Format(timeLayout) != w.PublishedAt {
		return Snapshot{}, "its published_at is not a valid timestamp"
	}

	s := Snapshot{version: w.FeedVersion, publishedAt: w.PublishedAt, source: source, entries: []Entry{}}
	for _, e := range w.Entries {
		entry := Entry{
			ID: e.ID, Kind: e.Kind, Status: e.Status, Severity: e.Severity, Summary: e.Summary,
			Aliases: e.Aliases, SourceURLs: e.SourceURLs, Added: e.Added, Modified: e.Modified,
		}

		for _, m := range e.Match {
			match := Match{
				Type: m.Type, Ecosystem: m.Ecosystem, Name: m.Name, Versions: m.Versions,
				LaunchID: m.LaunchID, Digest: m.Digest, Host: m.Host, PathPrefix: m.PathPrefix,
			}
			for _, r := range m.Affected {
				match.Affected = append(match.Affected, Range{Introduced: r.Introduced, Fixed: r.Fixed, LastAffected: r.LastAffected})
			}

			entry.Match = append(entry.Match, match)
		}

		s.entries = append(s.entries, entry)
	}

	for _, a := range w.Advisories {
		s.advisories = append(s.advisories, ClientAdvisory(a))
	}

	return s, ""
}
