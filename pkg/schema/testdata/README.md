# `pkg/schema/testdata`

| File | Source |
|---|---|
| `event-seq-11.json` | Record 11 of `docs/examples/guard/events-2026-11-22.jsonl` with one character restored: the design line is not JSON, because `local.args_redacted` lacks the escaped quote after `\"file_path\":\"~`. `local` is outside the hash, so the chain is unchanged. `TestGuardRoundTrip` fails once the design line parses, and this copy is then removed |
| `policy-invalid/` | Six malformed policies, see its `README.md` |
| `scan.json` | Hand-converted JSON copy of `docs/examples/scan/scan.yaml` (comments dropped; values unchanged). JSON has no comments, so the source is named here. Replace it with a conversion by the YAML library once the module adds that library |
