// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package release

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/secruna/secruna/pkg/sign"
	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// MaxFeedKeyLife is how long after the release date an embedded feed key may stay valid (ADR 0022 decision 5).
const MaxFeedKeyLife = 400 * 24 * time.Hour

// maxKeySetBytes bounds the envelope text that the gate reads.
const maxKeySetBytes = 64 << 10

const (
	dateLayout = "2006-01-02"
	timeLayout = "2006-01-02T15:04:05.000Z" // conventions.md §2
)

type feedKey struct {
	kid      string
	notAfter time.Time
}

// Main checks keySet, the text of the embedded DSSE envelope of the feed key set, against the release date of
// the flag -date YYYY-MM-DD (required). Exit codes of kit: clean when every feed key expires at most
// MaxFeedKeyLife after the release date (00:00 UTC); violation, naming each key, otherwise; cannot run without a
// date, without a key set, or with one that does not parse, lists no feed key or is not certified by a feed-root
// key of root, the text of the embedded root key set (sign.CertifyFeedKeys, as in the binary).
func Main(_ context.Context, args []string, stdout, stderr io.Writer, root, keySet string) int {
	fs := flag.NewFlagSet("feed-keys", flag.ContinueOnError)
	fs.SetOutput(stderr)
	date := fs.String("date", "", "the release date YYYY-MM-DD")

	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return kit.ExitCannotRun
	}

	day, err := time.Parse(dateLayout, *date)
	if err != nil || day.Format(dateLayout) != *date {
		_, _ = fmt.Fprintln(stderr, "feed-keys: the flag -date YYYY-MM-DD (the release date) is required")
		return kit.ExitCannotRun
	}

	if keySet == "" {
		_, _ = fmt.Fprintln(stderr, "feed-keys: this build embeds no feed key set; not assessed")
		return kit.ExitCannotRun
	}

	keys, err := feedKeys([]byte(keySet))
	if err == nil {
		err = certified([]byte(root), []byte(keySet))
	}

	if err != nil {
		_, _ = fmt.Fprintf(stderr, "feed-keys: the embedded feed key set is not usable: %v\n", err)
		return kit.ExitCannotRun
	}

	limit, violations := day.Add(MaxFeedKeyLife), 0

	for _, k := range keys {
		if k.notAfter.After(limit) {
			violations++
			_, _ = fmt.Fprintf(stdout, "feed-keys: the feed key %q expires at %s, more than 400 days after the release date %s\n",
				k.kid, k.notAfter.Format(timeLayout), *date)
		}
	}

	if violations > 0 {
		return kit.ExitViolation
	}

	_, _ = fmt.Fprintf(stdout, "feed-keys: %d feed key(s) expire within 400 days of the release date %s\n", len(keys), *date)

	return kit.ExitClean
}

// certified returns nil when the envelope text verifies under a feed-root key of the root key set.
func certified(root, text []byte) error {
	ks, err := sign.ParseKeySet(root)
	if err != nil {
		return fmt.Errorf("the feed-root key set: %w", err)
	}

	env, err := sign.ParseEnvelope(text)
	if err != nil {
		return fmt.Errorf("not a DSSE envelope: %w", err)
	}

	_, err = sign.CertifyFeedKeys(ks, env)

	return err
}

// feedKeys returns the keys of purpose feed of a key-set envelope, whose signature certified checks. The errors
// carry no bytes of the input.
func feedKeys(text []byte) ([]feedKey, error) {
	if len(text) > maxKeySetBytes {
		return nil, errors.New("larger than 64 KiB")
	}

	var env struct {
		PayloadType string `json:"payloadType"`
		Payload     []byte `json:"payload"`
	}

	if json.Unmarshal(text, &env) != nil || env.PayloadType != sign.KeySetPayloadType {
		return nil, errors.New("not a DSSE envelope of a key set")
	}

	var doc struct {
		Keys []struct {
			Kid      string `json:"kid"`
			Purpose  string `json:"purpose"`
			NotAfter string `json:"not_after"`
		} `json:"keys"`
	}

	if json.Unmarshal(env.Payload, &doc) != nil {
		return nil, errors.New("the payload is not a key set")
	}

	var keys []feedKey

	for i, k := range doc.Keys {
		if k.Purpose != string(sign.PurposeFeed) {
			continue
		}

		at, err := time.Parse(timeLayout, k.NotAfter)
		if err != nil {
			return nil, fmt.Errorf("key %d: not_after is not a timestamp", i)
		}

		keys = append(keys, feedKey{kid: k.Kid, notAfter: at})
	}

	if len(keys) == 0 {
		return nil, errors.New("it lists no key of purpose feed")
	}

	return keys, nil
}
