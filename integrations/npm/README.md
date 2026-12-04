# `integrations/npm` — npm launcher

`@secruna/cli` launcher and the per-platform package templates. No `install` or `postinstall` script in any package.

| | |
|---|---|
| Licence | Apache-2.0 |
| First release | Scan v0.1 (S1) |
| Design | Design notes (private): tech-stack §8 |
| Status | **Prototype**. Templates, launcher and install test exist; nothing is published |

`cli/` is the launcher package, `cli-<platform>-<arch>/` the platform packages; `tools/gen/npm` stamps them.
Test after `make snapshot`: `integrations/npm/test/install_test.sh dist/release <version>`.
