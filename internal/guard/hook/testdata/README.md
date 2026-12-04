# Replay fixtures

`ask-modes.json` and `updated-input.json` are synthetic, not client recordings.
Each case records client, version, permission mode and its observed-behaviour document section or run id in `_provenance`.
Payload shapes follow `testdata/fixtures/hook-payloads/` and `hook-io/`.
The updated-input sequence models a second hook changing input after the decision.
The compatibility workflow is to replace these with sanitised recordings and run the cases against real clients weekly.
