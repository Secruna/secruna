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

// keySetState is the wire form of StateFile. A member that is not kept yet is absent.
type keySetState struct {
	KeySet        json.RawMessage `json:"keyset,omitempty"`
	KeySetVersion int             `json:"keyset_version,omitempty"`
	FeedVersion   int             `json:"feed_version,omitempty"` // the highest accepted feed_version
}

// readState reads StateFile below home. No file (or no home) is the zero state; a file that is not a state document
// is ErrState. The key set in it is not verified here (stateInUse).
func readState(home string) (keySetState, error) {
	if home == "" {
		return keySetState{}, nil
	}

	data, found, reason := readLocal(filepath.Join(home, filepath.FromSlash(StateFile)))

	switch {
	case !found:
		return keySetState{}, nil
	case reason != "":
		return keySetState{}, fmt.Errorf("%w: %s", ErrState, reason)
	}

	var st keySetState

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	if dec.Decode(&st) != nil {
		return keySetState{}, fmt.Errorf("%w: it is not a state document", ErrState)
	}

	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return keySetState{}, fmt.Errorf("%w: data after the document", ErrState)
	}

	if st.FeedVersion < 0 || st.KeySet == nil && (st.KeySetVersion != 0 || st.FeedVersion == 0) {
		return keySetState{}, fmt.Errorf("%w: it is not a state document", ErrState)
	}

	return st, nil
}

// writeState writes StateFile below home.
func writeState(home string, st keySetState) error {
	data, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("%w: the state cannot be encoded", ErrWrite)
	}

	return writeFileAtomic(home, StateFile, data)
}

// KeysInUse returns the feed keys in use (ADR 0022 decision 3): the embedded keys, or the newer key set kept in
// $SECRUNA_HOME/feed/state.json when it is certified by the embedded root and has a higher version
// (sign.FeedKeys.Rotate). A kept key set that is not newer than the embedded one gives way to it (a newer binary).
// A state.json that is present but does not verify is ErrState and no keys: falling back to the embedded keys
// would accept a signing key that the kept key set revokes. nil embedded keys (a development build) stay nil.
func KeysInUse(embeddedKeys *sign.FeedKeys, home string) (*sign.FeedKeys, error) {
	keys, _, err := stateInUse(embeddedKeys, home)

	return keys, err
}

// stateInUse is KeysInUse with the highest accepted feed_version of the same state.json, 0 when none is kept.
func stateInUse(embeddedKeys *sign.FeedKeys, home string) (*sign.FeedKeys, int, error) {
	if embeddedKeys == nil {
		return nil, 0, nil
	}

	st, err := readState(home)
	if err != nil {
		return nil, 0, err
	}

	if st.KeySet == nil {
		return embeddedKeys, st.FeedVersion, nil
	}

	env, err := sign.ParseEnvelope(st.KeySet)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: it holds no key-set envelope", ErrState)
	}

	next, err := embeddedKeys.Rotate(env)

	switch {
	case errors.Is(err, sign.ErrKeySetReplay), errors.Is(err, sign.ErrKeySetCurrent):
		return embeddedKeys, st.FeedVersion, nil
	case err != nil:
		return nil, 0, fmt.Errorf("%w: %w", ErrState, err)
	case next.Version() != st.KeySetVersion:
		return nil, 0, fmt.Errorf("%w: keyset_version is not the version of the key set", ErrState)
	}

	return next, st.FeedVersion, nil
}

// UpdateKeySet downloads the key set beside the feed (url, "" is KeySetUpdateURL; host, redirect, size and time
// limits of Update) and accepts it only when o.Keys, the keys in use, rotate to it (sign.FeedKeys.Rotate: signed by
// the embedded feed-root key, higher version, no feed key valid for more than 400 days). It then writes it to
// state.json atomically (0600, directory 0700), beside the accepted feed_version that is kept there, and returns
// the new keys. A state.json that is not a state document is ErrState. A key set with the version in use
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

	st, err := readState(o.Home)
	if err != nil {
		return nil, err
	}

	st.KeySet, st.KeySetVersion = data, next.Version()
	if err := writeState(o.Home, st); err != nil {
		return nil, err
	}

	return next, nil
}

// LoadInUseWith is Load with the keys in use (KeysInUse) instead of the embedded keys alone; the caller supplies
// the embedded keys and the embedded feed. A state.json that does not verify is ErrKeys and no snapshot (fail
// closed). A build without embedded keys (sign.ErrNoEmbeddedKeys) stays a development build. An updated feed below
// the highest accepted feed_version is a replay (scan-engine §8.8 verification step 4): it is ignored with
// feed_invalid. The embedded feed is never one, because it comes with the binary.
func LoadInUseWith(ctx context.Context, embeddedKeys func() (*sign.FeedKeys, error), feed []byte, home, today string) (Snapshot, []schema.Diagnostic, error) {
	accepted := 0
	keys := func() (*sign.FeedKeys, error) {
		keys, err := embeddedKeys()
		if err != nil {
			return nil, err
		}

		keys, accepted, err = stateInUse(keys, home)

		return keys, err
	}

	s, diags, err := load(ctx, keys, feed, home, today)
	if err != nil || s.source != SourceUpdated || s.version >= accepted {
		return s, diags, err
	}

	s, diags, err = load(ctx, keys, feed, "", today)
	if err != nil {
		return Snapshot{}, nil, err
	}

	replay := invalid("the updated known-bad feed ($SECRUNA_HOME/"+LocalFile+")", "its feed_version is lower than the highest accepted one")

	return s, append([]schema.Diagnostic{replay}, diags...), nil
}

// UpdateInUseWith is secruna feed update with key rotation. It takes the embedded keys in o.Keys: RotateKeys, then
// the feed update of Update under the keys that it returns. A key set that is refused stops the update before the
// feed is requested. Unlike Update it also refuses a feed_version below the highest one that this installation has
// accepted (scan-engine §8.8 verification step 4), which outlives a feed that was removed or that a rotation made
// invalid, and records the accepted one in state.json. The feed is written first: an ErrWrite of the record leaves
// the verified feed installed, and the next update records it.
func UpdateInUseWith(ctx context.Context, o UpdateOptions) (UpdateResult, error) {
	keys, err := RotateKeys(ctx, o)
	if err != nil {
		return UpdateResult{}, err
	}

	o.Keys = keys

	st, err := readState(o.Home)
	if err != nil {
		return UpdateResult{}, err
	}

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

	installed := currentVersion(o)
	if highest := max(installed, st.FeedVersion); s.version < highest {
		return UpdateResult{}, fmt.Errorf("%w: the downloaded feed_version %d is lower than the highest accepted %d", ErrDowngrade, s.version, highest)
	}

	if s.version > installed {
		if err := writeFileAtomic(o.Home, LocalFile, data); err != nil {
			return UpdateResult{}, err
		}
	}

	if s.version > st.FeedVersion {
		st.FeedVersion = s.version
		if err := writeState(o.Home, st); err != nil {
			return UpdateResult{}, err
		}
	}

	return UpdateResult{
		Version: s.version, PublishedAt: s.publishedAt, Date: s.Date(), Entries: s.EntryCount(), UpToDate: s.version == installed,
	}, nil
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
