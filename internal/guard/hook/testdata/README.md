# Replay fixtures

`ask-modes.json` and `updated-input.json` are synthetic, not client recordings.
Each case records client, version, permission mode and its observed-behaviour document section or run id in `_provenance`.
Payload shapes follow `testdata/fixtures/hook-payloads/` and `hook-io/`.
The updated-input sequence models a second hook changing input after the decision.
Print cases supply synthetic `process_args` to the process-tree seam: `-p`
follows the print runs and `--print` is an explicit boundary case. No environment
override stands in for process detection. Absent and empty permission modes are
separate cases. Replay tests pass these payloads through the hook pipeline,
with client versions supplied by a synthetic installation manifest.
The compatibility workflow is to replace these with sanitised recordings and run the cases against real clients weekly.

# Expected actions

`corpus-actions.jsonl` holds the expected Action of every payload of `testdata/fixtures/hook-payloads/`, one line per payload, without commands, argument values or secrets.
`"refused":true` marks a payload that gives no Action, so that the hook fails closed.
After a deliberate change of the mapping, run `tools/go test ./internal/guard/hook -run TestCorpusActions -update` and review every changed line.
