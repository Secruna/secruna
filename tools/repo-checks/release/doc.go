// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package release holds release gates that read what a release build embeds. Main is the gate "feed keys": it
// fails when a key of purpose feed in the embedded feed key set expires more than 400 days after the release
// date, and it cannot pass when the build embeds no key set, one that does not parse or one that the embedded
// feed-root key did not sign. The command
// cmd/feedkeys runs it over the key set of the build without the tag testkeys; the test of this package runs it over
// the same key set at the date of the newest release of CHANGELOG.md.
//
// Design: ADR 0022 decision 5; design notes, private: scan-engine §8.8 "Release split"; requirement SEC-18;
// the release procedure is design notes, private: releasing.
package release
