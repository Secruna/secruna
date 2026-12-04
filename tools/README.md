# `tools`

Development tools of the repository. Nothing here is linked into or distributed with a deliverable.

| Path | Content |
|---|---|
| [`repo-checks/`](repo-checks/README.md) | The repository's own gates (names deny-list, negative controls, workflow hardening, licence headers and allow-list, layout, commit messages, vulnerability policy) |
| [`benchhook/`](benchhook/README.md) | Hook latency, concurrency and replay harness (placeholder; Guard v0.1) |
| [`gen/`](gen/README.md) | Generators (placeholder; each generator arrives with the task that needs it) |
| `pinned-tools.txt` | The Go tools that `make setup` installs into `./bin`, each at one version |
| `python-requirements.txt` | The Python tool (`zizmor`), pinned by version and hash |
| `pins.sh` | Installs the pinned tools and verifies, before a gate uses one, that it is the pinned version |
| `go` | Runs `go` with the pinned toolchain and the settings of the Makefile |

`pinned-tools.txt`, `python-requirements.txt`, `pins.sh`, `go` and `repo-checks/` are governance paths
(SDL §3.3): a change to them carries no other change.

Why the tools are not dependencies in `go.mod`: see the header of `pinned-tools.txt`.
