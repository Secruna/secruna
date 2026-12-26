# Guard capability matrix generator

Run `tools/go run ./tools/gen/capabilities` from the repository root. The output is
`docs/guard/capabilities.md`; do not edit it by hand.
`TestGeneratedPageCurrent` compares it byte for byte with what the generator writes.

The data is the capability table of `internal/guard/compile`, which `secruna guard apply` and `secruna guard status`
also use. A new client version column or gap code is added there; run the generator afterwards.
The explanations in the section "Gap codes" are in `meaning` in `main.go`. The generator stops at a gap code of the
table that has no explanation there. A code that only `secruna guard status` adds is listed in `legend`.

Imports outside the tests: the standard library and `internal/guard/compile`. `make gen` does not run this
generator; the test, which `make test` runs, reports a page that is out of date.
