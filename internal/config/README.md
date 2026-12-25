# `internal/config`

The device configuration `$SECRUNA_HOME/config.yaml`: a closed key registry, the source of every effective value, and
atomic writes. Used by `secruna config get|set|unset|list`.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Control beta |
| May import (besides the standard library and approved libraries) | `go.yaml.in/yaml/v3` |
| Imported by | `internal/cli`, `internal/guard/selfprotect` (key names only) |
| Design | Design notes (private): guard-runtime §8.4, §8.5, §8.7, §14.1 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../docs/dependency-rules.md)) |
| Status | Keys `control.scan_upload`, `log.detail`, `log.durability`, `log.retention_days`; sources `default` and `user`. The `organisation` source locks `control.scan_upload` to `on` when the organisation enforces scan uploads (`OrganisationLocks`; `internal/cli` reads the setting from the verified membership). The `managed` source locks it to `on` when a trusted managed configuration sets `lock_settings` (`ManagedLocks`). `secruna scan` applies `control.scan_upload`; the `log.*` keys are stored and not yet applied |
