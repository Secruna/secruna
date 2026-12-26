// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package secrets detects secrets in text and redacts them (FR-1.8).
//
// # Public API
//
// One pattern table (Patterns) drives both Detect and Redact, so a span that
// Detect(text, "") reports is a span that Redact(text) replaces
// (rule S-R1 of the earlier classifier). Redact takes no key name: a span that
// Detect(value, keyName) finds only because of keyName is not replaced by
// Redact(value). A caller that holds a key name redacts the keyed form
// Redact(keyName + "=" + value), which replaces every span of
// Detect(value, keyName), or replaces the whole value (TestKeyedRedaction,
// FuzzDetectRedact). Detect returns the pattern family and the byte span of each secret, never
// the value. When the table does not compile, Detect reports the whole value
// and Redact replaces the whole text.
//
// A Set (Default, NewSet) adds the custom patterns, switches and fingerprint
// allow-list of guard-classification §8.5; Set.Detect, Set.Redact,
// Set.RedactLimit and Set.RedactJSON apply it in one of the redaction forms of
// §8.4. The package function Redact writes the display form, which carries a
// length and a hash prefix of the value; text for a log or an upload needs
// FormLog (TestPackageRedactForm). Fingerprint is the value fingerprint of
// §8.5, IsReference recognises a reference or a placeholder (§8.3), and
// Summarise describes a finding without its value.
//
// # Stated limits
//
// What the package does not do (guard-classification §11 item 5, PR-22):
//
//   - It does not validate a candidate with its provider and makes no network
//     call: a match is a shape, not a proof that the credential is live.
//   - It does not detect a secret by entropy alone. A high-entropy run counts
//     only when a credential-like key name precedes it in the text or is
//     passed to Detect as keyName (TestNoEntropyOnlyDetection).
//   - It does not find secrets of families outside the table, below the
//     minimum length, split across values, or encoded (base64 of a token, for
//     example).
//   - Redact does not see key names: it does not redact a value that is a
//     secret only because of the key that holds it. Use the keyed form above.
//   - Redaction errs towards removing random-looking strings.
//   - Redact does not truncate; callers truncate its result (or use
//     Set.RedactLimit).
//
// # Defects removed
//
// Defects of the original secret-shapes code of the earlier classifier that this
// package removes, and the tests that prove each:
//
//   - S1 (the redactor covered three of the five detection rules, so a
//     detected assignment or PEM header was returned unchanged): every
//     pattern's detected span is replaced, proved by TestDetectedNeverSurvives,
//     TestRedactProperty, TestConformance and FuzzDetectRedact.
//   - S2 (a temporary cloud key id, a prefixed project token, a Bearer header
//     and URL userinfo were not detected): proved by the vectors SN-01 to
//     SN-04 in TestConformance and by TestDetect.
//   - S3 (false positives: hexadecimal digests, a library name, prose after
//     a key word, a PascalCase path segment, a bare prefix): proved by the
//     vectors SN-05 to SN-15 in TestConformance, by TestRedactCommitIDUnchanged
//     and by TestIsPlainIdentifier.
//
// The conformance vectors live in testdata/conformance/secrets/vectors.jsonl as
// parts that the test joins, so that the repository holds no contiguous
// credential-shaped literal.
//
// Design notes (private): guard-classification §8, §11.
package secrets
