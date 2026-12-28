# `internal/scan/feed`

Known-bad feed download and verification.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.2 (S2) |
| May import (besides the standard library and approved libraries) | `pkg/sign`, `pkg/schema`, `internal/scan/parse` (diagnostic codes), `internal/scan/feed/embedded` |
| Imported by | `internal/cli`, which hands the entries to the engine as `rules.Feed` |
| Design | Design notes (private): scan-engine §8 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | **Selection and staleness implemented.** `Select` and `Load` verify the embedded and the local candidate and pick the highest verified `feed_version`; a build that embeds no key set gets the development fallback, while an embedded key set that does not certify stops the selection (`ErrKeys`); the local file is read only when it is itself a regular file (no symbolic link, no named pipe); `embedded/` carries the release feed, or the generated development feed in builds with the tag `testkeys`; a kept key set (`$SECRUNA_HOME/feed/state.json`) that does not verify also stops the selection. Selection opens no connection. **`Update` (`secruna feed update`) is the only network path of Scan v0.1**: it imports `net/http` (rule R5 allows it here), contacts only the hosts listed in [PRIVACY.md](../../../PRIVACY.md), and verifies before it writes. `UpdateInUseWith`, which the command calls, keeps the highest accepted `feed_version` in `$SECRUNA_HOME/feed/state.json`, so after the updated feed is deleted an older signed feed is still refused. A symbolic link in place of the feed directory is refused, not followed |
