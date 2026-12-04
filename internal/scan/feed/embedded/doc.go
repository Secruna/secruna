// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package embedded holds the known-bad feed envelope that the binary carries (scan-engine §8.8, candidate 1).
//
// Builds with testkeys embed feed.gen.dsse.json from tools/gen/feed. Builds without the tag embed no feed;
// vendor signing and release keys are still to be provisioned. feed.dsse.json remains the selection test fixture.
//
// Design notes (private): scan-engine §8.8.
package embedded
