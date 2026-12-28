// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/feed"
	"github.com/secruna/secruna/pkg/sign"
)

// TestFeedUpdateCommand runs "secruna feed update" through the command tree, with only the embedded keys and feed,
// the clock and the HTTP transport injected: the command's clock decides the future-date refusal, the feed is
// installed below the home directory, and a second run prints "already up to date" and exits 0.
func TestFeedUpdateCommand(t *testing.T) {
	vectors := rotationVectors(t)
	v2 := vectors["rotate-new-key"] // feed_version 4 of 2026-11-24T10:00:00.000Z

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
	t.Setenv("SECRUNA_HOME", "") // else the test installs its feed in the directory of the caller

	installed := filepath.Join(home, ".secruna", filepath.FromSlash(feed.LocalFile))
	served := map[string]string{feed.KeySetUpdateURL: v2.Next, feed.UpdateURL: v2.Feed}
	transport := rotationTransport(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(served[r.URL.String()])), Header: make(http.Header)}, nil
	})

	for _, step := range []struct {
		name           string
		now            time.Time
		code           int
		stdout, stderr string
		file           string
	}{
		{
			"published more than a day after the clock", time.Date(2026, 11, 23, 9, 59, 59, 0, time.UTC), ExitFindings,
			"", "secruna feed: update refused: " + feed.ErrFuture.Error() + ": published_at 2026-11-24T10:00:00.000Z\n", "",
		},
		{
			"new version", time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC), ExitOK,
			"updated\nversion  4\ndate     2026-11-24\nentries  1\n", "", v2.Feed,
		},
		{
			"equal version", time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC), ExitOK,
			"already up to date (version 4 of 2026-11-24)\n", "", v2.Feed,
		},
	} {
		ctx := context.WithValue(t.Context(), feedInputsKey{}, feedInputs{
			keys:     func() (*sign.FeedKeys, error) { return keys, nil },
			embedded: []byte(vectors["scan-v01"].Feed),
			clock:    func() time.Time { return step.now },
			update:   feed.UpdateOptions{Transport: transport},
		})

		var stdout, stderr bytes.Buffer

		code := Run(ctx, []string{"feed", "update"}, &stdout, &stderr, Build{Version: "0.1.0"})
		if diff := cmp.Diff([]any{step.code, step.stdout, step.stderr}, []any{code, stdout.String(), stderr.String()}); diff != "" {
			t.Errorf("%s: exit, stdout, stderr (-want +got):\n%s", step.name, diff)
		}

		data, err := os.ReadFile(installed)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}

		if string(data) != step.file {
			t.Errorf("%s: the installed feed has %d bytes, want %d", step.name, len(data), len(step.file))
		}
	}
}

// TestFeedUpdateHelp: the help of "secruna feed update" says that the command also updates the signing keys, where it
// keeps them, and that a refused key set ends the command before the feed is requested.
func TestFeedUpdateHelp(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	if code := Run(t.Context(), []string{"feed", "update", "--help"}, &stdout, &stderr, Build{Version: "0.1.0"}); code != ExitOK {
		t.Fatalf("exit %d, want %d; stderr %s", code, ExitOK, &stderr)
	}

	help := strings.Join(strings.Fields(stdout.String()), " ")
	for _, want := range []string{"github.com and its asset hosts", "key set", "$SECRUNA_HOME/" + feed.StateFile, "before the feed is requested"} {
		if !strings.Contains(help, want) {
			t.Errorf("the help does not contain %q:\n%s", want, stdout.String())
		}
	}
}

// TestFeedInputsOfTheBuild: without injected inputs the feed commands use the keys of the build and the system
// clock, and leave the URL, the transport and the timeout to the defaults of feed.Update.
func TestFeedInputsOfTheBuild(t *testing.T) {
	t.Parallel()

	in := inputsForFeed(t.Context())

	if reflect.ValueOf(in.keys).Pointer() != reflect.ValueOf(sign.EmbeddedFeedKeys).Pointer() {
		t.Error("the keys are not the embedded feed keys of the build")
	}

	if reflect.ValueOf(in.clock).Pointer() != reflect.ValueOf(engine.SystemClock).Pointer() {
		t.Error("the clock is not the system clock")
	}

	if !reflect.ValueOf(in.update).IsZero() {
		t.Error("the update options are not the defaults")
	}
}
