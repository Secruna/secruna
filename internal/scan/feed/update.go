// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package feed

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/secruna/secruna/internal/scan/feed/embedded"
	"github.com/secruna/secruna/pkg/sign"
)

// UpdateURL is the one address that secruna feed update requests (scan-engine §8.8 step 1; conventions §8).
const UpdateURL = "https://github.com/secruna/feed/releases/latest/download/feed.dsse.json"

// UpdateTimeout is the total timeout of the download, redirects and body included (scan-engine §8.8).
const UpdateTimeout = 30 * time.Second

// maxRedirects is the number of redirects that are followed; GitHub uses two.
const maxRedirects = 5

// maxFuture is how far published_at may lie after the time of the update.
const maxFuture = 24 * time.Hour

// leftoverAge is the age from which a temporary file in the feed directory is taken to be left by a killed update.
// It is far above UpdateTimeout, so that the file of an update that is still running is not touched.
const leftoverAge = time.Hour

// Errors of Update. Every error means that nothing was written.
var (
	ErrDownload  = errors.New("feed: the download failed")
	ErrRedirect  = errors.New("feed: redirect refused")
	ErrTooLarge  = errors.New("feed: the downloaded feed is larger than 5 MiB")
	ErrInvalid   = errors.New("feed: the downloaded feed does not verify")
	ErrFuture    = errors.New("feed: the downloaded feed is published more than one day in the future")
	ErrDowngrade = errors.New("feed: feed_downgrade_refused")
	ErrWrite     = errors.New("feed: the feed cannot be written")
)

// errNotDir is the reason of restrictDir; the callers report ErrWrite.
var errNotDir = errors.New("feed: the feed directory is not a directory")

// UpdateOptions are the inputs of Update. The caller supplies the clock reading and the keys.
type UpdateOptions struct {
	Keys      *sign.FeedKeys    // the certified feed keys of the build; nil verifies nothing
	Embedded  []byte            // the envelope built into the binary; nil when the build embeds none
	Home      string            // $SECRUNA_HOME; the feed is written to LocalFile below it
	Now       time.Time         // the time of the update, for the published_at check
	URL       string            // "" is UpdateURL; tests point it elsewhere
	Transport http.RoundTripper // nil is a clone of the default transport, which honours HTTPS_PROXY
	Timeout   time.Duration     // 0 is UpdateTimeout
}

// UpdateResult describes the feed that was installed, or the current one when UpToDate.
type UpdateResult struct {
	Version     int
	PublishedAt string
	Date        string // YYYY-MM-DD of PublishedAt
	Entries     int
	UpToDate    bool // the downloaded feed_version equals the current one; nothing was written
}

// UpdateFromBuild runs Update with the feed keys and the embedded feed of this build.
func UpdateFromBuild(ctx context.Context, home string, now time.Time) (UpdateResult, error) {
	keys, err := sign.EmbeddedFeedKeys()
	if err != nil {
		keys = nil // no certified keys: the download does not verify (fail closed)
	}

	return Update(ctx, UpdateOptions{Keys: keys, Embedded: embedded.Feed(), Home: home, Now: now})
}

// Update implements the secruna feed update protocol of scan-engine §8.8: download (redirects only to the
// allowed hosts, at most 5 MiB, total timeout), verify the envelope and the payload as Select does, refuse a
// published_at more than one day after Now and a feed_version lower than the current one (the highest verified
// of the embedded and the updated feed), report an equal one as up to date, and only then write the file
// atomically with mode 0600 in a directory 0700. Nothing is written before the feed is verified. Without a home
// directory nothing is requested, because the feed could not be written.
func Update(ctx context.Context, o UpdateOptions) (UpdateResult, error) {
	data, err := download(ctx, o)
	if err != nil {
		return UpdateResult{}, err
	}

	s, reason := verify(o.Keys, data, SourceUpdated)
	if reason != "" {
		return UpdateResult{}, fmt.Errorf("%w: %s", ErrInvalid, reason)
	}

	if err := checkPublished(s.publishedAt, o.Now); err != nil {
		return UpdateResult{}, err
	}

	res := UpdateResult{Version: s.version, PublishedAt: s.publishedAt, Date: s.Date(), Entries: s.EntryCount()}

	switch current := currentVersion(o); {
	case s.version < current:
		return UpdateResult{}, fmt.Errorf("%w: the downloaded feed_version %d is lower than the current %d", ErrDowngrade, s.version, current)
	case s.version == current:
		res.UpToDate = true
		return res, nil
	}

	if err := writeAtomic(o.Home, data, o.Now); err != nil {
		return UpdateResult{}, err
	}

	return res, nil
}

// checkPublished refuses a published_at more than one day after now. verify has parsed the date already; one that
// does not parse is refused here too, because its zero time would pass as a date in the past.
func checkPublished(publishedAt string, now time.Time) error {
	published, err := time.Parse(timeLayout, publishedAt)
	if err != nil {
		return fmt.Errorf("%w: published_at is not a timestamp", ErrInvalid)
	}

	if published.Sub(now) > maxFuture {
		return fmt.Errorf("%w: published_at %s", ErrFuture, publishedAt)
	}

	return nil
}

// download requests the feed or the key set for an installation below o.Home; "" is refused before the request.
func download(ctx context.Context, o UpdateOptions) ([]byte, error) {
	if o.Home == "" {
		return nil, errNoHome()
	}

	transport := o.Transport
	if transport == nil {
		def, ok := http.DefaultTransport.(*http.Transport)
		if !ok {
			return nil, fmt.Errorf("%w: no HTTP transport", ErrDownload)
		}

		transport = def.Clone() // Proxy: http.ProxyFromEnvironment
	}

	client := &http.Client{Transport: transport, Timeout: cmp.Or(o.Timeout, UpdateTimeout), CheckRedirect: checkRedirect}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cmp.Or(o.URL, UpdateURL), nil)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid URL", ErrDownload)
	}

	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) && errors.Is(ue.Err, ErrRedirect) {
			return nil, ue.Err
		}

		// The underlying error is not echoed: it carries the URL of a redirect, which may hold a token.
		if errors.As(err, &ue) && ue.Timeout() {
			return nil, fmt.Errorf("%w: no answer within %v", ErrDownload, client.Timeout)
		}

		return nil, fmt.Errorf("%w: no connection to the feed host", ErrDownload)
	}

	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: HTTP status %d", ErrDownload, resp.StatusCode)
	}

	if resp.ContentLength > maxLocalBytes {
		return nil, ErrTooLarge
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxLocalBytes+1))

	switch {
	case err != nil:
		return nil, fmt.Errorf("%w: the body cannot be read in time", ErrDownload)
	case len(data) > maxLocalBytes:
		return nil, ErrTooLarge
	}

	return data, nil
}

// checkRedirect follows a redirect only to an https URL on github.com, objects.githubusercontent.com or
// release-assets.githubusercontent.com, without user information or a port other than 443. The error names the
// refused host (quoted, so that control characters from the response are escaped).
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > maxRedirects { // via holds the first request too
		return fmt.Errorf("%w: more than %d redirects", ErrRedirect, maxRedirects)
	}

	u := req.URL

	switch {
	case u.Scheme != "https" || u.User != nil || u.Port() != "" && u.Port() != "443":
		return fmt.Errorf("%w: to a URL on the host %q that is not plain https", ErrRedirect, u.Hostname())
	case u.Hostname() == "github.com", u.Hostname() == "objects.githubusercontent.com",
		u.Hostname() == "release-assets.githubusercontent.com":
		return nil
	default:
		return fmt.Errorf("%w: to the host %q, which is not an allowed feed host", ErrRedirect, u.Hostname())
	}
}

// currentVersion is the feed_version that Select would use: the highest verified of the embedded and the updated
// feed, 0 when neither verifies.
func currentVersion(o UpdateOptions) int {
	current := 0
	if o.Embedded != nil {
		if s, reason := verify(o.Keys, o.Embedded, SourceEmbedded); reason == "" {
			current = s.version
		}
	}

	if o.Home != "" {
		data, found, reason := readLocal(filepath.Join(o.Home, filepath.FromSlash(LocalFile)))
		if found && reason == "" {
			if s, reason := verify(o.Keys, data, SourceUpdated); reason == "" {
				current = max(current, s.version)
			}
		}
	}

	return current
}

// restrictDir sets an existing directory to owner-only access (0700), so that a directory left over with a wider
// mode is tightened before the feed is written into it. dir itself must be a directory: a symbolic link is refused,
// not followed, and the opened directory must be the one that was checked (the portable form of O_NOFOLLOW).
func restrictDir(dir string) error {
	before, err := os.Lstat(dir)
	if err != nil {
		return err
	}

	if !before.IsDir() {
		return errNotDir
	}

	d, err := os.Open(filepath.Clean(dir))
	if err != nil {
		return err
	}

	defer func() { _ = d.Close() }()

	if opened, err := d.Stat(); err != nil || !os.SameFile(before, opened) {
		return errNotDir
	}

	return d.Chmod(0o700)
}

func errNoHome() error { return fmt.Errorf("%w: no home directory", ErrWrite) }

// removeLeftovers removes the temporary files of the feed and of the key set (writeAtomic, writeFileAtomic) that a
// killed update left in dir. They are never read, so one that cannot be removed does not stop the update.
func removeLeftovers(dir string, now time.Time) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		isFeed, _ := filepath.Match(".feed-*.tmp", e.Name())
		isState, _ := filepath.Match(".state-*.tmp", e.Name())

		if fi, err := e.Info(); err == nil && (isFeed || isState) && fi.Mode().IsRegular() && now.Sub(fi.ModTime()) > leftoverAge {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// writeAtomic writes data to a temporary file in the feed directory and renames it onto LocalFile, so that the
// target is either the old or the new feed, never a partial one. It first removes the leftovers of killed updates.
// The errors carry no path.
func writeAtomic(home string, data []byte, now time.Time) error {
	if home == "" {
		return errNoHome()
	}

	dir := filepath.Join(home, filepath.Dir(filepath.FromSlash(LocalFile)))
	if os.MkdirAll(dir, 0o700) != nil || restrictDir(dir) != nil {
		return fmt.Errorf("%w: the feed directory cannot be created", ErrWrite)
	}

	removeLeftovers(dir, now)

	tmp, err := os.CreateTemp(dir, ".feed-*.tmp") // mode 0600
	if err != nil {
		return fmt.Errorf("%w: no temporary file", ErrWrite)
	}

	name := tmp.Name()

	_, werr := tmp.Write(data)
	serr := tmp.Sync()
	cerr := tmp.Close()

	if werr != nil || serr != nil || cerr != nil || os.Rename(name, filepath.Join(home, filepath.FromSlash(LocalFile))) != nil {
		_ = os.Remove(name)
		return fmt.Errorf("%w: the file could not be replaced", ErrWrite)
	}

	return nil
}
