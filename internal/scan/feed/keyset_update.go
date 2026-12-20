// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package feed

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/secruna/secruna/internal/scan/feed/embedded"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/sign"
)

// KeySetUpdateURL is the key set published beside the feed (scan-engine §8.8 verification step 1, ADR 0022
// decision 3): a secruna.keyset/v1 envelope signed by the feed-root key. Same host and redirects as UpdateURL.
const KeySetUpdateURL = "https://github.com/secruna/feed/releases/latest/download/feed.keyset.dsse.json"

// Errors of UpdateKeySet and KeysInUse. Every error means that state.json was not written.
var (
	ErrKeySetInvalid = errors.New("feed: the downloaded feed key set is not accepted")
	ErrState         = errors.New("feed: the kept feed key set ($SECRUNA_HOME/" + StateFile + ") does not verify")
)

// keySetState is the wire form of StateFile.
type keySetState struct {
	KeySet        json.RawMessage `json:"keyset"`
	KeySetVersion int             `json:"keyset_version"`
}

// KeysInUse returns the feed keys in use (ADR 0022 decision 3): the embedded keys, or the newer key set kept in
// $SECRUNA_HOME/feed/state.json when it is certified by the embedded root and has a higher version
// (sign.FeedKeys.Rotate). A kept key set that is not newer than the embedded one gives way to it (a newer binary).
// A state.json that is present but does not verify is ErrState and no keys: falling back to the embedded keys
// would accept a signing key that the kept key set revokes. nil embedded keys (a development build) stay nil.
func KeysInUse(embeddedKeys *sign.FeedKeys, home string) (*sign.FeedKeys, error) {
	if embeddedKeys == nil || home == "" {
		return embeddedKeys, nil
	}

	data, found, reason := readLocal(filepath.Join(home, filepath.FromSlash(StateFile)))

	switch {
	case !found:
		return embeddedKeys, nil
	case reason != "":
		return nil, fmt.Errorf("%w: %s", ErrState, reason)
	}

	var st keySetState

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	if dec.Decode(&st) != nil {
		return nil, fmt.Errorf("%w: it is not a state document", ErrState)
	}

	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: data after the document", ErrState)
	}

	env, err := sign.ParseEnvelope(st.KeySet)
	if err != nil {
		return nil, fmt.Errorf("%w: it holds no key-set envelope", ErrState)
	}

	next, err := embeddedKeys.Rotate(env)

	switch {
	case errors.Is(err, sign.ErrKeySetReplay), errors.Is(err, sign.ErrKeySetCurrent):
		return embeddedKeys, nil
	case err != nil:
		return nil, fmt.Errorf("%w: %w", ErrState, err)
	case next.Version() != st.KeySetVersion:
		return nil, fmt.Errorf("%w: keyset_version is not the version of the key set", ErrState)
	}

	return next, nil
}

// UpdateKeySet downloads the key set beside the feed (url, "" is KeySetUpdateURL; host, redirect, size and time
// limits of Update) and accepts it only when o.Keys, the keys in use, rotate to it (sign.FeedKeys.Rotate: signed by
// the embedded feed-root key, higher version, no feed key valid for more than 400 days). It then writes it to
// state.json atomically (0600, directory 0700) and returns the new keys. A key set with the version in use
// returns o.Keys and writes nothing. A key set that is refused is an error that wraps ErrKeySetInvalid (and the
// reason of pkg/sign, such as sign.ErrKeySetReplay); a failed download is an error of Update (ErrDownload,
// ErrRedirect or ErrTooLarge) and a failed write is ErrWrite, neither of which wraps ErrKeySetInvalid. On every
// error nothing is accepted and no keys are returned.
func UpdateKeySet(ctx context.Context, o UpdateOptions, url string) (*sign.FeedKeys, error) {
	if o.Keys == nil {
		return nil, fmt.Errorf("%w: this build has no certified feed keys", ErrKeySetInvalid)
	}

	o.URL = cmp.Or(url, KeySetUpdateURL)

	data, err := download(ctx, o)
	if err != nil {
		return nil, err
	}

	env, err := sign.ParseEnvelope(data)
	if err != nil {
		return nil, fmt.Errorf("%w: it is not a DSSE envelope", ErrKeySetInvalid)
	}

	next, err := o.Keys.Rotate(env)

	switch {
	case errors.Is(err, sign.ErrKeySetCurrent):
		return o.Keys, nil
	case err != nil:
		return nil, fmt.Errorf("%w: %w", ErrKeySetInvalid, err)
	}

	state, err := json.Marshal(keySetState{KeySet: data, KeySetVersion: next.Version()})
	if err != nil {
		return nil, fmt.Errorf("%w: the state cannot be encoded", ErrWrite)
	}

	if err := writeFileAtomic(o.Home, StateFile, state); err != nil {
		return nil, err
	}

	return next, nil
}

// LoadInUse is Load with the keys in use (KeysInUse) instead of the embedded keys alone; it has the signature of
// Load. A state.json that does not verify is ErrKeys and no snapshot (fail closed).
func LoadInUse(ctx context.Context, home, today string) (Snapshot, []schema.Diagnostic, error) {
	return LoadInUseWith(ctx, sign.EmbeddedFeedKeys, embedded.Feed(), home, today)
}

// LoadInUseWith is LoadInUse with the embedded keys and the embedded feed injected. A build without embedded keys
// (sign.ErrNoEmbeddedKeys) stays a development build.
func LoadInUseWith(ctx context.Context, embeddedKeys func() (*sign.FeedKeys, error), feed []byte, home, today string) (Snapshot, []schema.Diagnostic, error) {
	keys := func() (*sign.FeedKeys, error) {
		keys, err := embeddedKeys()
		if err != nil {
			return nil, err
		}

		return KeysInUse(keys, home)
	}

	return load(ctx, keys, feed, home, today)
}

// UpdateInUse is secruna feed update with key rotation; it has the signature of UpdateFromBuild. It runs
// UpdateInUseWith with the embedded keys and the embedded feed of this build.
func UpdateInUse(ctx context.Context, home string, now time.Time) (UpdateResult, error) {
	keys, err := sign.EmbeddedFeedKeys()
	if err != nil {
		keys = nil // no certified keys: nothing verifies (fail closed)
	}

	return UpdateInUseWith(ctx, UpdateOptions{Keys: keys, Embedded: embedded.Feed(), Home: home, Now: now})
}

// UpdateInUseWith takes the embedded keys in o.Keys: RotateKeys, then Update under the keys that it returns. A key
// set that is refused stops the update before the feed is requested.
func UpdateInUseWith(ctx context.Context, o UpdateOptions) (UpdateResult, error) {
	keys, err := RotateKeys(ctx, o)
	if err != nil {
		return UpdateResult{}, err
	}

	o.Keys = keys

	return Update(ctx, o)
}

// RotateKeys takes the embedded keys in o.Keys and returns the keys under which the next feed is verified: the keys
// in use (KeysInUse), then UpdateKeySet over the key set beside the feed. On every error no keys are returned.
func RotateKeys(ctx context.Context, o UpdateOptions) (*sign.FeedKeys, error) {
	keys, err := KeysInUse(o.Keys, o.Home)
	if err != nil {
		return nil, err
	}

	o.Keys = keys

	return UpdateKeySet(ctx, o, "")
}

// writeFileAtomic writes data to a temporary file in the directory of name below home and renames it onto name,
// so that the target is either the old or the new content. The errors carry no path.
func writeFileAtomic(home, name string, data []byte) error {
	if home == "" {
		return fmt.Errorf("%w: no home directory", ErrWrite)
	}

	target := filepath.Join(home, filepath.FromSlash(name))

	dir := filepath.Dir(target)
	if os.MkdirAll(dir, 0o700) != nil || restrictDir(dir) != nil {
		return fmt.Errorf("%w: the feed directory cannot be created", ErrWrite)
	}

	tmp, err := os.CreateTemp(dir, ".state-*.tmp") // mode 0600
	if err != nil {
		return fmt.Errorf("%w: no temporary file", ErrWrite)
	}

	_, werr := tmp.Write(data)
	serr := tmp.Sync()
	cerr := tmp.Close()

	if werr != nil || serr != nil || cerr != nil || os.Rename(tmp.Name(), target) != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("%w: the file could not be replaced", ErrWrite)
	}

	return nil
}
