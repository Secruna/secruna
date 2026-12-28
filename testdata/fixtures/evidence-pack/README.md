# `testdata/fixtures/evidence-pack`: an evidence pack for `secruna evidence verify`

A small evidence pack that the tests of `secruna evidence verify` (`internal/cli/evidence_verify_test.go`) read.

| File | Content |
|---|---|
| `manifest.dsse.json` | The signed manifest (`secruna.evidence-manifest/v1`). Its payload is the manifest of `docs/examples/evidence/pack-example` with `pack.xlsx` as the only file |
| `pack.xlsx` | A workbook with one sheet: five control ids, each with the status "not assessed" |
| `anchor.json` | The checkpoint envelope a customer kept: the same position and head as the pack |
| `test-keyset.json` | The key set that lists the audit TEST key |

Everything is signed with the audit TEST key of the documentation examples, whose seed is public. A release
build refuses that key, so the tests re-sign a copy of the pack with a key they generate, and check that the
committed pack is refused. A build with the tag `testkeys` verifies the committed pack as it is.

`TestEvidenceFixtureRebuild` (`internal/cli/evidence_verify_fixture_test.go`) builds `manifest.dsse.json` and
`anchor.json` from the example manifest and `pack.xlsx` and compares them with the committed files. After a change
of either source, rewrite them with:

```console
tools/go test -tags testkeys ./internal/cli -run TestEvidenceFixtureRebuild -update-evidence-fixture
```

`pack.xlsx` and `test-keyset.json` are source files; nothing generates them.

The organisation and the person named in the manifest are placeholders.
