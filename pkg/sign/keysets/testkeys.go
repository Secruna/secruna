// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build testkeys

package keysets

import _ "embed" // the two test key files

// TestKeys reports whether this build embeds the test key set. It is true only in a build with the tag testkeys.
const TestKeys = true

// The test feed-root key set, written by the generator in pkg/sign/keyset_test.go.
//
//go:embed testkeys/feed-root.json
var feedRoot string

// The envelope of the test feed key set, signed by the test feed-root key.
//
//go:embed testkeys/feed.dsse.json
var feedKeySet string

// FeedRoot returns the text of the embedded feed-root key set (secruna.keyset/v1): the test key.
func FeedRoot() string { return feedRoot }

// FeedKeySet returns the text of the embedded DSSE envelope of the feed key set: the documented test key of the
// feed example, signed by the test feed-root key.
func FeedKeySet() string { return feedKeySet }
