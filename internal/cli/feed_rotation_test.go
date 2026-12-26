// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/scan/feed"
	"github.com/secruna/secruna/pkg/sign"
)

type rotationTransport func(*http.Request) (*http.Response, error)

func (f rotationTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestFeedRotationCommands exercises the same command paths before and after rotation,
// with fixed embedded keys and only the download responses changing between invocations. The key set and the feed
// are written below ~/.secruna, or below SECRUNA_HOME when it is set, and nowhere else.
func TestFeedRotationCommands(t *testing.T) {
	t.Run("default home", func(t *testing.T) { feedRotationCommands(t, "") })
	t.Run("SECRUNA_HOME", func(t *testing.T) { feedRotationCommands(t, t.TempDir()) })
}

func feedRotationCommands(t *testing.T, secrunaHome string) {
	t.Helper()
	vectors := rotationVectors(t)
	v2, revoked := vectors["rotate-new-key"], vectors["revoked-in-key-set-in-use"]
	root, err := sign.ParseKeySet([]byte(v2.Root))
	if err != nil {
		t.Fatal(err)
	}
	env, err := sign.ParseEnvelope([]byte(v2.InUse))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := sign.CertifyFeedKeys(root, env)
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("SECRUNA_HOME", secrunaHome)
	feedDir := filepath.Join(home, ".secruna")
	if secrunaHome != "" {
		feedDir = secrunaHome
		defer func() {
			if _, err := os.Stat(filepath.Join(home, ".secruna")); !os.IsNotExist(err) {
				t.Errorf("~/.secruna was written although SECRUNA_HOME is set: %v", err)
			}
		}()
	}
	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	embedded := []byte(vectors["scan-v01"].Feed)
	next, candidate := v2.Next, v2.Feed
	var requests []string
	inputs := feedInputs{
		keys: func() (*sign.FeedKeys, error) { return keys, nil }, embedded: embedded,
		clock: func() time.Time { return time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC) },
		update: feed.UpdateOptions{Transport: rotationTransport(func(r *http.Request) (*http.Response, error) {
			requests = append(requests, r.URL.String())
			body := next
			if r.URL.String() == feed.UpdateURL {
				body = candidate
			} else if r.URL.String() != feed.KeySetUpdateURL {
				t.Fatalf("unexpected request: %s", r.URL)
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
		})},
	}
	run := func(want int, args ...string) string {
		t.Helper()
		var out, errs bytes.Buffer
		ctx := context.WithValue(t.Context(), feedInputsKey{}, inputs)
		if code := Run(ctx, args, &out, &errs, Build{Version: "0.1.0"}); code != want {
			t.Fatalf("%v: exit %d, want %d; stdout %s; stderr %s", args, code, want, &out, &errs)
		}
		return out.String()
	}
	scan := func(wantVersion int, wantSource string) {
		t.Helper()
		before := len(requests)
		out := run(ExitOK, "scan", repo, "--scope", "repo", "--format", "json", "--fail-on", "none", "--deterministic", "--today", "2026-11-27")
		var report struct {
			Tool struct {
				Feed struct {
					Version int    `json:"feed_version"`
					Source  string `json:"source"`
				} `json:"feed"`
			} `json:"tool"`
		}
		if err := json.Unmarshal([]byte(out), &report); err != nil {
			t.Fatal(err)
		}
		if report.Tool.Feed.Version != wantVersion || report.Tool.Feed.Source != wantSource || len(requests) != before {
			t.Fatalf("scan feed %+v, requests %d -> %d", report.Tool.Feed, before, len(requests))
		}
	}
	statePath := filepath.Join(feedDir, feed.StateFile)
	localPath := filepath.Join(feedDir, feed.LocalFile)
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	scan(3, feed.SourceEmbedded)
	// An uncertified key set must stop the command before the feed download.
	next = vectors["next-signed-by-feed-key"].Next
	run(ExitFindings, "feed", "update")
	if !reflect.DeepEqual(requests, []string{feed.KeySetUpdateURL}) {
		t.Fatalf("uncertified key set requests: %v", requests)
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("state created: %v", err)
	}

	requests, next = nil, v2.Next
	run(ExitOK, "feed", "update")
	if !reflect.DeepEqual(requests, []string{feed.KeySetUpdateURL, feed.UpdateURL}) {
		t.Fatalf("rotation requests: %v", requests)
	}
	state, local := read(statePath), read(localPath)
	scan(4, feed.SourceUpdated)
	out := run(ExitOK, "feed", "status", "--today", "2026-11-27")
	if !strings.Contains(out, "source   updated") {
		t.Fatalf("status: %s", out)
	}
	run(ExitOK, "feed", "update") // the identical key set and feed are idempotent
	if !bytes.Equal(state, read(statePath)) || !bytes.Equal(local, read(localPath)) {
		t.Fatal("an equal version rewrote the state or feed")
	}

	// A signed feed older than the accepted one is refused by the update and ignored by the scan.
	accepted5 := bytes.Replace(state, []byte(`"feed_version":4`), []byte(`"feed_version":5`), 1)
	if bytes.Equal(state, accepted5) {
		t.Fatalf("the accepted feed_version is not kept: %s", state)
	}
	if err := os.WriteFile(statePath, accepted5, 0o600); err != nil {
		t.Fatal(err)
	}
	run(ExitFindings, "feed", "update")
	scan(1, feed.SourceEmbedded) // the embedded feed is of the rotated-out key: development fallback
	if err := os.WriteFile(statePath, state, 0o600); err != nil {
		t.Fatal(err)
	}

	// A verified revocation persists even when the accompanying feed is refused.
	next = revoked.Next
	run(ExitFindings, "feed", "update")
	revokedState := read(statePath)
	if bytes.Equal(state, revokedState) || !bytes.Equal(local, read(localPath)) {
		t.Fatal("revocation must persist without installing a refused feed")
	}
	scan(1, feed.SourceEmbedded) // no verified candidate: development fallback
	requests, next = nil, v2.Next
	run(ExitFindings, "feed", "update")
	if !reflect.DeepEqual(requests, []string{feed.KeySetUpdateURL}) || !bytes.Equal(revokedState, read(statePath)) {
		t.Fatal("replay changed the key set or downloaded a feed")
	}
	if err := os.WriteFile(statePath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	run(ExitInternal, "scan", repo, "--scope", "repo", "--format", "json", "--today", "2026-11-27")
	requests = nil
	run(ExitFindings, "feed", "update")
	if len(requests) != 0 {
		t.Fatal("invalid local state opened a connection")
	}
}

// TestUnusableFeedKeyState: a kept feed key set that does not verify stops the scan before any report is written, and
// feed status, with exit 3 (falling back to the embedded keys could accept a revoked key). The message names the file
// by its documented location and never prints the path or the content.
func TestUnusableFeedKeyState(t *testing.T) {
	v := rotationVectors(t)["rotate-new-key"]

	root, err := sign.ParseKeySet([]byte(v.Root))
	if err != nil {
		t.Fatal(err)
	}

	env, err := sign.ParseEnvelope([]byte(v.InUse))
	if err != nil {
		t.Fatal(err)
	}

	keys, err := sign.CertifyFeedKeys(root, env)
	if err != nil {
		t.Fatal(err)
	}

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("SECRUNA_HOME", home)

	state := filepath.Join(home, filepath.FromSlash(feed.StateFile))
	if err := os.MkdirAll(filepath.Dir(state), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(state, []byte(`{"marker":1}`), 0o600); err != nil {
		t.Fatal(err)
	}

	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}

	ctx := context.WithValue(t.Context(), feedInputsKey{}, feedInputs{
		keys:  func() (*sign.FeedKeys, error) { return keys, nil },
		clock: func() time.Time { return time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC) },
	})

	for _, args := range [][]string{{"scan", repo, "--scope", "repo", "--format", "json"}, {"feed", "status"}} {
		var out, errs bytes.Buffer

		code := Run(ctx, args, &out, &errs, Build{Version: "0.1.0"})
		if code != ExitInternal || out.Len() != 0 {
			t.Errorf("%s: exit %d, stdout %q; want exit %d and no output", args[0], code, &out, ExitInternal)
		}

		if got := errs.String(); !strings.Contains(got, "the feed key set kept in $SECRUNA_HOME/feed/state.json does not verify") ||
			strings.Contains(got, home) || strings.Contains(got, "marker") {
			t.Errorf("%s: stderr %q; want the reason without the path or the content", args[0], got)
		}
	}
}

type rotationVector struct {
	ID    string `json:"id"`
	Root  string `json:"root"`
	InUse string `json:"in_use"`
	Next  string `json:"next"`
	Feed  string `json:"feed"`
}

func rotationVectors(t *testing.T) map[string]rotationVector {
	t.Helper()
	f, err := os.Open("../../testdata/conformance/sign/keysets.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	result := make(map[string]rotationVector)
	s := bufio.NewScanner(f)
	for s.Scan() {
		var v rotationVector
		if err := json.Unmarshal(s.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		result[v.ID] = v
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	return result
}
