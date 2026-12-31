# `internal/scan/introspect`

MCP introspection: what a configured server says about itself and its tools.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | Scan v0.2 (S2) |
| May import (besides the standard library and approved libraries) | `pkg/mcpid`, `internal/scan/model` (the `mcp_tool` texts for the tool-description rules) |
| Imported by | `internal/scan/engine` |
| Design | Design notes (private): scan-engine §8, mcp notes |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | **Remote and stdio servers implemented; not yet called by the scan command.** `Run` introspects the `http` servers of the inventory, up to 8 at the same time, when introspection is enabled: `server/discover`, or `initialize` and `notifications/initialized` when the server does not answer it, then `tools/list` page by page. It sends no other method; the only other HTTP requests are the `DELETE` that ends a session the server opened and, after a `401` without a Bearer challenge, up to two `GET`s of the same host's `/.well-known/oauth-protected-resource`, sent without configured headers. It records the protocol version, the server name and version, the length of the instructions, the authentication posture, per tool the name, `tool_hash`, description length, boolean annotation hints and classes of invisible characters, and the `surface_hash` of a complete listing. Description, title and instruction text is returned in memory only (`ServerRecord.Texts`) and is never part of the encoded record; header values are never recorded. Limits: connect 10 s (dial, proxy and TLS handshake together, for every request), 30 s per server, 50 pages, 1,000 tools, 8 MiB of response bodies. `Run` lists stdio servers as not introspected; `sse` and `ws` servers are not supported yet. `RunStdio` introspects the stdio servers when `--allow-exec` is also set: each in a container started by `docker` or `podman` with a fixed command line (network `none`; `bridge` only for a server started by a package launcher and only with `--sandbox-network bridge`; read-only root, no capabilities, an unprivileged user; no host directory and no variable of the configuration). The command line sets one variable, `HOME=/tmp`; the image's own variables (such as `PATH`) and the variables the runtime sets in every container (such as `HOSTNAME`) remain. With docker the proxy variables are set empty so that the client cannot copy the proxies of its `config.json`, with podman `--http-proxy=false --env-host=false`; variables that the runtime's own configuration adds to every container by other means (for example `env` in podman's `containers.conf`) are not removed. The same two calls are sent. Limits: 60 s until the handshake is answered (the runtime downloads a missing image within this time, so a slow first download is reported as the start limit), 90 s in total, then the container is killed; the kill has 10 s, and a kill that fails or does not end in time gives a `failed` diagnostic (`container kill failed or timed out`). A caller that cancels is recorded as `introspection canceled by the caller`, not as a time limit. It exists as a function only: the scan command has no flag for it and does not call it, the package contains no implementation of `Host` (the interface through which a program is started), and the shipped image list carries no digests, so servers started by a package launcher (`npx`, `uvx` and the like) are reported `introspection_unavailable`; only `docker run` and `podman run` servers can be introspected |

## What a caller must know

- `Run` reports a server that answers `403` as `access refused (HTTP 403)`, apart from `authentication required`
  (`401`): the answer does not say whether a credential would help, so `auth_posture` stays `unknown` or
  `static_header`. When the context of the caller ends, by a cancel or a deadline, the reason is
  `introspection canceled by the caller`, not a time limit.
- A `--mcp-server` value that matches no server gives a diagnostic whose `select` member is the value, with
  invisible characters escaped and cut to 128 bytes.
- A record with status `introspected` is complete. `truncated` (a limit cut the listing) and `failed` carry no
  `surface_hash`; `not_introspected` carries the reason, for example `requires --allow-exec`.
- Requests go only to the host of the server's own `https` URL. A redirect to another host ends the introspection.
- Configured header values are sent only when the caller enables it. A value with a variable reference
  (`${VAR}`, `${env:VAR}`, `${VAR:-default}`) is resolved and sent only for a server defined at user or managed
  scope, or for a host the caller allows; otherwise, and for every other reference, the header is not sent and a
  `header_withheld` diagnostic of `Run` names it. The rule is `ApplyConfigHeaders`; its own diagnostic, which `Run`
  translates, has the code `introspection_header_withheld`.
- A configured header with the name of a header of the MCP transport (`Accept`, `Content-Type`, `Last-Event-Id`,
  `Mcp-Method`, `Mcp-Name`, `Mcp-Param-*`, `Mcp-Protocol-Version`, `Mcp-Session-Id`) is never sent; `Run` reports it
  with `header_withheld`.
- A server URL that contains `${` is refused at every scope: Scan resolves no variable into a URL.
- A tool whose `name`, `title` or `description` is not a string fails its server (`invalid tool object`), and no
  tool of that server is recorded: a text that cannot be read must not look like a text without a finding.
- `Options.Env` and `Options.Transport` are used by several goroutines at the same time.
- `RunStdio` returns `ErrNoRuntime` (text `Refusal`, exit code `RefusalExitCode`) when the `Host` is nil or finds
  neither `docker` nor `podman`; nothing was started. The caller merges its records with those of `Run` and
  copies `Executed` and `Flags` into the run record.
- `StdioOptions.Roots` is required (`ErrNoRoots`): the absolute path of every scanned root. When the runtime that
  `Host.LookPath` returns is inside one, by name or through a link, or its location cannot be read, `RunStdio`
  returns `ErrUntrustedRuntime` (same exit code) and starts nothing; it does not try the other runtime. Whether
  another user can write to the runtime is not checked here: that is for the `Host`.
- The `Host` discards the standard error of a container: it holds text of the server, and the 8 MiB limit counts
  the standard output only.
- `RunStdio` returns `ErrNoTimer` when `StdioOptions.Timeout` is nil: the time limits have no default timer, the
  caller passes one from its clock.
- A stdio server is recorded `not_introspected` with an `introspection_unavailable` diagnostic, and nothing is
  started for it, when it is a direct binary or script, a repository-local server, has a redacted argument or an
  argument that references a host path, has no pinned image, is a Python requirement whose version is a URL
  or a word, or is started by a package launcher while `--sandbox-network bridge` is not given. Options of a configured `docker run`
  (`--volume`, `--env`, `--env-file`, `--mount`, `--privileged`, `--network` and all others) are dropped.
- A host path in an argument is recognised by its form: absolute, `./`, `../`, `~`, a drive letter, a share or
  `file:`, also after one of `= : , ; "` and joined to a one-letter option. A relative name without a leading dot
  (`data`) looks like any other word and is passed to the container, which has no host directory. For
  `docker run` and `podman run` a path is one of the server's own image, so only the home directory and the
  repository count as host paths there.
- Every diagnostic detail is one of the package's constants or `mcpid.DuplicateToolName`. No detail carries text
  from a server, a URL, a header value or an error message. Server names from the configuration are recorded with
  invisible characters escaped and cut to 128 bytes.
- Credentials in a server URL (`https://user:password@host/…`) are never sent.
