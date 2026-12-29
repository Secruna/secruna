// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package secrets detects secrets in text and redacts them (FR-1.8).
//
// # Public API
//
// One pattern table (Patterns) drives both Detect and Redact, so a span that
// Detect(text, "") reports is a span that Redact(text) replaces (rule S-R1 of
// the earlier classifier; TestDetectedNeverSurvives). Redact takes no key name:
// a span that Detect(value, keyName) finds only because of keyName is not
// replaced by Redact(value), unless it is a long random run. A caller that holds a key name redacts the keyed
// form Redact(keyName + "=" + value), which replaces every span of
// Detect(value, keyName), or replaces the whole value (TestKeyedRedaction,
// FuzzDetectRedact). Detect returns the pattern family and the byte span of
// each secret, never the value. Patterns of the redact profile are replaced
// but never reported. When the table does not compile, Detect reports the
// whole value and Redact replaces the whole text (TestInvalidTableFailsClosed,
// TestRedactInvalidTableFailsClosed).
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
//     call: a match is a shape, not a proof that the credential is live
//     (TestNoForbiddenImports).
//   - It does not detect a secret by entropy alone. A high-entropy run counts
//     only when a credential-like key name precedes it in the text or is
//     passed to Detect as keyName (TestNoEntropyOnlyDetection).
//   - It does not find secrets of families outside the table, below the
//     minimum length, split across values, or encoded (base64 of a token, for
//     example) (TestStatedLimits).
//   - Redact does not see key names: it does not redact a value that is a
//     secret only because of the key that holds it, unless the value is a long
//     random run. Use the keyed form above (TestKeyedRedaction).
//   - Redaction errs towards removing random-looking strings: Redact replaces
//     a long random run that Detect does not report (TestDetect, pattern
//     high_entropy_unkeyed).
//   - Redact does not truncate; callers truncate its result (or use
//     Set.RedactLimit, which does not mark the cut) (TestStatedLimits,
//     TestTruncateNeverInsideToken).
//   - It does not limit the size of its input or the time it takes: no text is
//     skipped for its size. The time grows with the length of the text, by
//     seconds per MiB for text dense in matches, so a caller with a deadline
//     limits the size first (TestPEMRuns covers the one pattern that reads ahead
//     to a closing line).
//   - The display form is not anonymous: it shows the length and an unsalted
//     SHA-256 prefix of the value, and the first four characters for families
//     with a public prefix, so a guess of a weak value can be confirmed. The log
//     form carries none of it (TestRedactForms).
//   - NewSet refuses a custom pattern that matches one of its non-secret texts.
//     That does not prove an accepted pattern narrow: one for any 100 characters
//     without a space is accepted (TestNewSetRejectsUnsafeCustom).
//
// # Defects removed
//
// Defects of the original secret-shapes code of the earlier classifier that this
// package removes, and the tests that prove each:
//
//   - S1 (the redactor covered three of the five detection rules, so a
//     detected assignment or PEM header was returned unchanged): every
//     pattern's detected span is replaced, proved by TestDetectedNeverSurvives,
//     TestRedactProperty and FuzzDetectRedact; the PEM header and the
//     password assignment of the earlier classifier's vectors (SR-07 and SR-08
//     of testdata/conformance/secrets.jsonl) redact to their exact output in
//     TestSecretsConformance.
//   - S2 (a temporary cloud key id, a prefixed project token, a Bearer header
//     and URL userinfo were not detected): proved by the vectors SN-01 to
//     SN-04 in TestConformance and by TestDetect.
//   - S3 (false positives: hexadecimal digests, a library name, prose after
//     a key word, a PascalCase path segment, a bare prefix): proved by the
//     vectors SN-05 to SN-15 in TestConformance, by TestRedactCommitIDUnchanged
//     and by TestIsPlainIdentifier.
//
// The SN vectors of the earlier classifier live in
// testdata/conformance/secrets/vectors.jsonl (id, name, parts, current,
// required), which TestConformance checks in both redaction forms and
// TestVectorsMatchImport compares with the pinned count and digest of the
// imported rows.
// testdata/conformance/secrets/shapes.jsonl adds the expected pattern families
// of SN-01 to SN-13 by id, without the value or the required result
// (TestShapesConformance). The other imported vectors (SK, SR, SI) live in
// testdata/conformance/secrets.jsonl. Every value is stored as parts that the
// test joins, so that the repository holds no contiguous credential-shaped
// literal (TestNoJoinedVectorValueInTree).
//
// Design notes (private): guard-classification §8, §11.
package secrets
