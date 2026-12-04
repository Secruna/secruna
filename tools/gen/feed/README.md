# `tools/gen/feed`

Development feed generator for scan-engine §8.8 and §8.9 step 5.
Imports the standard library, pinned YAML parser, and `pkg/{canon,schema,sign}`.
Run from the repository root with `make gen-feed` (also part of `make gen`).
Sources live in `feed/entries` and `feed/advisories`; publication metadata is
explicit in `feed.go`. Update the version and date when publishing new content.
The generated files are `internal/scan/feed/embedded/feed.gen{,.dsse}.json`.
Signing and embedding require the `testkeys` build tag. Vendor signing and
release key provisioning are not part of this generator.

## Validation

A change to the feed generator or its sources is only complete when `make check`
passes on the final tree, run outside any sandbox with a 2400-second budget and
`TMPDIR` outside the work tree. Package tests alone do not replace the full gate.
Keep generated-file comparisons, all tests and the configured fuzz durations; a
timeout is never a reason to weaken a gate.

For a change that leaves feed content unchanged, the targeted tests run with both
build configurations:

```sh
tools/go test -race -count=1 ./tools/gen/feed ./internal/scan/feed/embedded
tools/go test -race -count=1 -tags testkeys ./tools/gen/feed ./internal/scan/feed/embedded
```

`TestSchemaAndDeterminism` checks schema validation, JCS bytes and entry ordering.
`TestRejectInvalidInput` covers missing sources and `fixed_in`, among other invalid
inputs. `TestSeedEnvelope` compares the assembled seeds with the committed payload;
with `testkeys`, it also verifies and compares the signed envelope. These checks
do not establish that the full gate passed or that the sources were reviewed.
