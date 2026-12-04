# Canonical JSON conformance vectors (`pkg/canon`)

| | |
|---|---|
| Status | Design input for `pkg/canon` (2026-11-22) |
| Source | RFC 8785, "JSON Canonicalization Scheme (JCS)", https://www.rfc-editor.org/rfc/rfc8785.txt, fetched 2026-11-22 |
| File | `vectors.jsonl`: 29 vectors, one JSON object per line |

The vectors were **extracted from the RFC text by a script**, not written from memory. This file is copied
to `testdata/conformance/canon/vectors.jsonl` in the product repository, together with the canonical objects
quoted in scan-engine §5.5 and §8.4. The tests have no network access to the RFC, which is why the vectors are
provided here.

## Format

| Member | Meaning |
|---|---|
| `id` | Stable vector id |
| `kind` | `transform`: `input` is JSON text; the canonical form must equal `expected_hex` (UTF-8 bytes, hexadecimal). `number`: `ieee754_hex` is the big-endian IEEE 754 double; its serialisation must equal `expected`, or the implementation must return an error when `expected_error` is true |
| `source` | Section of the RFC the vector comes from |
| `derived` | `false`: the expected bytes or string are printed in the RFC. `true`: see `derived_note` |
| `expected_value_order` | Only for the sorting vector: the order of the property values that the RFC states |

## Counts

| Kind | Vectors | From |
|---|---:|---|
| `transform` | 3 | §3.2.2 to §3.2.4 (bytes printed in the RFC); §3.2.3 sorting test data (order printed in the RFC, bytes derived); Appendix E (string printed in the RFC) |
| `number` | 26 | Appendix B, Table 1: 24 values with a serialisation and 2 values (NaN, Infinity) that must be rejected |

## What was checked when the file was written

| Check | Result |
|---|---|
| The §3.2.2 input, canonicalised by a reference routine written for this check, equals the 98 bytes printed in §3.2.4 | Equal |
| The §3.2.3 sorting input, sorted by UTF-16 code units, gives the value order the RFC prints | Equal |
| Each Appendix B string parses back to the IEEE 754 value in the same row | True for all 24 rows with a value |

Limit: the reference routine is not an ECMAScript number serialiser. It was used only on the three `transform`
inputs. The number vectors are the RFC's own table and are the test of the implementation's number serialiser.
A larger number corpus (the 100 million sample values the RFC mentions in Appendix B) is not included; adding a
sample of it is an optional later addition and needs a maintainer to fetch the file.
