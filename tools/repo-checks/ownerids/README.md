# `ownerids`

The owner-identifier check: it fails when a file, a file name or a commit contains an entry of the maintainer's
private list of identifiers, for example an absolute home-directory path or the name of a private project
(NFR-0.8).

| Command | Checks |
|---|---|
| `tools/go run ./tools/repo-checks ownerids` | The files and their names (pre-commit hook) |
| `make ownerids` | The same and the author, committer and message of every commit (`-commits`) |
| `tools/go run ./tools/repo-checks ownerids -text FILE` | One text file (commit-msg hook) |
| `make ownerids-self-test` | That the check fails with exit code 2 when the list is empty or missing |

## The list

The list is private and never enters the repository, an issue, a pull request or a log.

| Where | Source |
|---|---|
| Developer machine | `~/.config/secruna-dev/owner-identifiers.txt`, mode `0600` |
| CI | The variable `SECRUNA_OWNER_IDS` (newline-separated), filled from the secret of the same name. When the variable is set, even to an empty value, the file is not read |
| Explicit | `-list FILE` |

The format and the matching are those of the names deny-list ([`tools/repo-checks`](../README.md)): one entry per
line, `#` starts a comment line, `re:` marks an RE2 expression, and the list needs at least five entries.

On a match the check prints the file, the line and the **ordinal** of the entry in the list, never the entry, the
matched text or the line. Exit codes: `0` clean, `1` match, `2` list missing, empty or too short, `3` internal error.
