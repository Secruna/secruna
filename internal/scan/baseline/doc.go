// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package baseline is responsible for the following (tech-stack,
// repository layout).
//
// Suppressions, baselines, comparison.
//
// Suppressions (scan-engine §7.1) are implemented: Load and Parse read the suppress: entries
// of a scan configuration, Apply moves the findings they match into the suppressed list.
// Matching is AND within an entry and OR across entries: a finding is suppressed when one
// entry that has not expired matches it on its rule and on every optional field it gives
// (path, fingerprint, unit). The opposite mistake, fields that each suppress on their own
// while authors meant them together, was a defect of the earlier product; the property test
// TestSuppressionProperty guards against it.
//
// Baselines (scan-engine §7.2) are implemented: Encode writes the reported findings as
// secruna.baseline/v1, Read reads such a file and refuses an invalid one, Split moves the
// findings the file lists out of the reported ones. A finding that is now more severe than
// recorded stays reported, with NoteSeverityIncreased in its message. ParseUnitMap reads
// OLD=NEW pairs for renamed units; no command-line flag passes them yet, and the baseline:
// key of the scan configuration is not applied yet.
//
// Comparison with a previous result (scan-engine §7.3) is in ReadPrevious and Compare; the
// lock file secruna.lock is in ReadLock, WriteLock and the functions beside them.
//
// Design notes (private): scan-engine §7.
package baseline
