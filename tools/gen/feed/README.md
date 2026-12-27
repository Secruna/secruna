# `tools/gen/feed`

Development feed generator for scan-engine §8.8 and §8.9 step 5.
Imports the standard library, pinned YAML parser, and `pkg/{canon,schema,sign}`.
Run from the repository root with `make gen-feed` (also part of `make gen`).
Sources live in `feed/entries` and `feed/advisories`; publication metadata is
explicit in `feed.go`. Update the version and date when publishing new content.
The generator compares the new payload with the generated one that it replaces and
refuses changed content without a higher `feed_version`, an earlier `published_at`,
and a removed entry: set `status: withdrawn` instead. A client advisory has no such
state and may be removed. It also refuses when the generated payload is absent or
invalid; restore the committed file, also before you regenerate a second time under
the same version.
The generated files are `internal/scan/feed/embedded/feed.gen{,.dsse}.json`. Both are
written to temporary files first; when the envelope cannot be replaced, the new payload
is removed, so that a failed run does not leave a mismatched pair.
Signing and embedding require the `testkeys` build tag. Vendor signing and
release key provisioning are not part of this generator.

## Seed sources

Every seed and the public page it was taken from. A listed source is not a record
that a maintainer confirmed it.

| Seed | Source |
|---|---|
| SKB-2025-0001 | <https://www.bleepingcomputer.com/news/security/unofficial-postmark-mcp-npm-silently-stole-users-emails> |
| GHSA-4fgq-fpq9-mr3g | <https://github.com/anthropics/claude-code/security/advisories/GHSA-4fgq-fpq9-mr3g> |
| GHSA-4cxx-hrm3-49rm | <https://github.com/cursor/cursor/security/advisories/GHSA-4cxx-hrm3-49rm> |

The source of SKB-2025-0001 is a news report; no registry advisory is recorded for it.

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

`TestSchemaAndDeterminism` checks schema validation and JCS bytes.
`TestSortIgnoresDirectoryOrder` checks the order of entries and advisories.
`TestRejectInvalidInput` covers missing sources and `fixed_in`, among other invalid
inputs; `TestInputLimits` and `TestCancelledDuringTheWalk` cover the input limits and
cancellation. `TestGenerateChecksTheReplacedFeed` covers the comparison with the
replaced payload. The `TestWriteOutputs…` tests cover the replacement of the generated pair.
`TestSeedEnvelope` compares the assembled seeds with the committed payload and
verifies the committed envelope under the public test keys; with `testkeys`, it also
signs again and compares the bytes. `TestGeneratedTargetComparesTheFeed` checks that
`make generated` compares both files, and `TestSeedSourcesAreListed` checks the table above. These checks
do not establish that the full gate passed or that the sources were reviewed.
