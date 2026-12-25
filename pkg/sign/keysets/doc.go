// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package keysets holds the key sets that a build embeds for the known-bad feed: the feed-root key set and the
// DSSE envelope of the feed key set, which the feed-root key signs (ADR 0022). pkg/sign uses the feed key set
// only after its envelope verifies under the root key set.
//
// The build tag decides what is embedded, and nothing else does: no function of this package takes an argument
// or reads a file or the environment. A build without the tag testkeys embeds the release key sets, feed-root.json
// and feed.dsse.json. A build with the tag embeds the two files under testkeys/ instead, whose keys are derived from
// public seeds and whose key ids carry the marker "test"; the structure check of tools/repo-checks fails a release
// build that embeds such a key (SEC-7).
//
// Design notes (private): conventions §5.2; ADR 0022;
// security-requirements SEC-7 and SEC-18.
package keysets
