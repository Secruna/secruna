# Dependency rules

The structure check (`make lint`, `tools/repo-checks/structure` and `tools/repo-checks/boundary`) enforces these
rules on every change. A violation fails the build; there is no exemption list outside the check's own tables.

| Rule | What it requires |
|---|---|
| R1 | No Go file (tests included), `go.mod` or `go.work` references the platform repository (`github.com/secruna/platform`) or the former module `github.com/secruna/secruna/ee`. Dependencies go one way only: the platform may use this repository, never the reverse |
| R3 | `pkg/*` imports no `internal/*`, `net/http`, `os/exec`, `database/sql` or third-party module that `pkg-thirdparty.txt` does not list |
| R4 | The Guard hook (`internal/guard/hook`) reaches a network package only through `internal/controlclient`, which only its listed importers import |
| R5 | `internal/scan/*` reaches a network package only through `github`, `introspect` or `feed`, which only their listed importers import |
| R10 | Generated files are never edited: the generated set of the Makefile target `generated` is unchanged after `make gen` |

The importer tables of R4 and R5 live in `tools/repo-checks/structure/structure.go` and are the source of those two
rules. Rule ids R2, R6 to R9 and R11 applied to code that moved to the platform repository and are retired.

Two further structure checks run with them:

- **SEC-7:** the key sets that a release build embeds under `pkg/sign` list no test key, and no non-test code under
  `pkg/sign` imports `os` or `syscall`, so no environment variable changes the key set.
- **SEC-19:** scan output has one write path: no non-test file under `internal/scan/report` or `internal/scan/sarif`
  writes to a standard stream or a file except `internal/scan/report/safewriter.go`, which scans the bytes for
  secrets first.
