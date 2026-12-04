# Changelog — `secruna`

All notable changes to the `secruna` binary and the root Go module are recorded in this file.

The format follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) (design notes, private: tech-stack §9). Tags of this
module are `vX.Y.Z`. `secruna-control` has its own changelog in the private platform repository.

A user-visible change gets one line under "Unreleased"; a security-relevant change goes under "Security".

## [Unreleased]

### Added

- Repository skeleton: the layout of tech-stack §3 (design notes, private) with placeholder packages, the pinned
  toolchain, the `make` gates, the repository checks under `tools/repo-checks`, and workflow definitions. No
  product function is implemented: the `secruna` binary prints its version and exits with code 2 for every other
  invocation.
- `secruna guard status --limits` prints Guard's stated limits; `docs/public/guard-limits.md` carries the same text.
- `secruna mcp serve`: the read-only tools `list_findings` (filters by severity, rule and path; paging) and
  `explain_rule` (rule text from the embedded catalogue).

### Security

- `secruna guard apply` refuses to write through a symbolic link that leads out of the client's configuration
  directory and, at system scope, into a directory that is not owned by root or that group or others may write.
- `builtin/unguarded-agent` reads its flags from a versioned data file.
