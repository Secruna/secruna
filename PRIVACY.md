# Privacy

This file lists, for every command of every Secruna component, the hosts the command contacts, when, and which
fields it sends (requirement NFR-0.1); what Scan reads and never reads; and where output goes. A command that gains
a network destination adds its row here in the same change, and the sentence about it gets a row in the
[claims register](docs/claims.md). The CI job `ci / egress` runs every command of the `secruna` binary listed
below with its network traffic traced and fails on a host that this table does not list for that command. The
`secruna/scan-pipe` row is checked by the pipe's own test instead (see the end of this file). The
`secruna/scan-action` row is taken from the action's source (`integrations/scan-action/`); no test traces its
traffic. The organisation-mode row is checked by `TestOrganisationModeContactsOnlyTheConfiguredHost`, which runs
the organisation-mode client in process against an API simulator; no traced run of the binary covers it. The requests
of the CI identity row are checked in process by `TestWorkloadCLI` and `TestWorkloadSourcesAndMemory` on an injected
transport; the traced run covers only the refusal without an identity. Login/logout caller
refusals are traced; their Control requests are additionally recorded through an injected transport in
`TestControlRequestRecording`. That test does not exercise an interactive browser or the OS keychain. On Linux the
device key is stored in the Secret Service over the local D-Bus session bus; only when no Secret Service answers does
it fall back to the file `$SECRUNA_HOME/control/device.key`. The traced run
covers `guard trust`, `guard pause`, `guard except add` and `guard except remove` only up to their refusal of a
caller without a terminal. The commands `status`, `config` and `guard approve` run in this build but are not listed in
its help; they belong to the row "every other invocation", and `ci / egress` runs each of them from a scripted case on
a device that is not enrolled, `guard approve` up to the same refusal.

This pre-alpha CLI has no usage telemetry; `secruna feed update`, `secruna login` (including `--refresh-keys`) and `secruna logout` use the network as documented in PRIVACY.md. <!-- claim: CLM-no-telemetry -->

Further commands use the network: `secruna evidence verify --fetch-keyset` downloads one key set, an enrolled
device contacts its configured Control origin, and `--workload-identity` lets a CI job do so without enrolling the
machine. The tables below list the hosts of each command.

## Hosts per command

| Component | Command | Hosts contacted | When | Fields sent |
|---|---|---|---|---|
| `secruna` | `secruna feed update` | `github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com` | Only when a person runs this command; the last two hosts are redirect targets; through `HTTPS_PROXY` when set | One HTTPS `GET` of `https://github.com/secruna/feed/releases/latest/download/feed.dsse.json` and its redirects, with the standard headers of the Go HTTP client (`User-Agent`, `Accept-Encoding`); no body, no identifier, no file content. The host sees the client's IP address |
| `secruna` | `secruna login` | configured Control origin | Only after an interactive caller check and typed confirmation; `--refresh-keys` repeats browser confirmation at the saved origin | HTTPS `POST /v1/device-auth/start`: `client_id`, `device_public_key` (public key only), `key_alg`, `key_storage`, `device_label`, `os`, `os_version` (the version of the operating system, or `unknown`), `arch`, `secruna_version`, `clients` (the name and version of each installed agent client whose version is known); refresh adds `existing_device_id`. `POST /v1/device-auth/poll`: `grant_type`, `client_id`, `device_code`, `proof`. When this machine cannot store the key or record of a device that Control has just enrolled, one signed `POST /v1/device/state` with `logout: true` and the state fields below withdraws it. The browser opens `/device?user_code=…` on the same origin; see below |
| `secruna` | `secruna logout` | configured Control origin | Only after an interactive caller check and typed confirmation, for an enrolled device | Signed HTTPS `POST /v1/device/approvals/{request_id}/cancel` for pending approvals, body `reason: device_logout`; then `POST /v1/device/state` with `logout: true` and the state fields below. Headers include `Signature`, `Signature-Input` (device id and creation time), `Content-Digest`, `Content-Type`, and `User-Agent` (Secruna version, OS, architecture) |
| `secruna` | `secruna sync` | configured Control origin | Only for an enrolled device: once after login or key refresh, from the optional five-minute job, or when a person runs it; after a failed fetch, at most once per back-off window unless run by a person, after login, or as an immediate run that Guard requests. The bundle only when due: every `policy_fetch_interval_s` (default 300 s), on session start, on a manual or login run, when no bundle is held, or when the membership announces a higher bundle version | Signed HTTPS `GET /v1/device/membership` and, when due, `GET /v1/device/bundle`; no body. Headers: `Signature`, `Signature-Input` (device id and creation time), `Content-Digest` (of the empty body), `If-None-Match` (the held membership's entity tag while it is valid for more than one hour; the held bundle's entity tag), and `User-Agent` (Secruna version, OS, architecture). Then signed HTTPS `POST /v1/device/events` (the event records Control has not yet acknowledged, at the upload detail the membership allows) and `POST /v1/device/state` (the state fields below). Then, when scan uploads are queued in `$SECRUNA_HOME/state/scan-queue/`, one signed HTTPS `POST /v1/device/scans` per queued upload (the upload projection of `secruna scan`, as it was queued) |
| `secruna` | `secruna scan` | none | On a device that is not enrolled (without `--workload-identity`, `--upload` is then refused before the scan; with it, see the CI identity row). On an enrolled device also with `--no-upload`, with `--staged`, or after `secruna config set control.scan_upload off`, each without `--upload`. Otherwise, on an enrolled device, every scan contacts the configured Control origin: see [Control destinations of an enrolled device](#control-destinations-of-an-enrolled-device) | — |
| `secruna` (organisation mode, Scan v0.2) | `secruna scan --github-org ORG`, `secruna scan --github-repo OWNER/REPO` | `api.github.com`, or instead the one host of `--github-api-url https://HOST/api/v3` (GitHub Enterprise Server) | Only with `--github-org` or `--github-repo`. This pre-alpha binary does not offer these flags yet (its `secruna scan` row is the one above); the row describes the organisation-mode client that they will start, and the flag names of the token variable, the settings and the cache directory are not settled | HTTPS only (the client refuses an `http://` API address before it sends anything), every request with `Authorization` (the token, read from one environment variable, `GITHUB_TOKEN` unless the configuration names another, and from no other source; this version reads no credential helper): `GET /orgs/{org}/repos` (query `type`, `per_page`, `page`); `GET /repos/{owner}/{repo}/git/trees/{ref}` (query `recursive`); `GET /repos/{owner}/{repo}/contents/{path}` (query `ref`); when repository settings are read, `GET /repos/{owner}/{repo}/actions/permissions/workflow`; `POST /graphql` (`/api/graphql` on GitHub Enterprise Server) with `Content-Type` and a JSON body whose `query` names the owner, the repository, the branch and the paths of the configuration files to read. A `GET` carries `Accept` and, when a cache directory is configured, `If-None-Match` (the entity tag of an earlier answer). The names of the organisation, of its repositories and branches and of the files to read are sent; file content, findings and local paths are not. A network transport adds the standard headers of the Go HTTP client (`User-Agent`, `Accept-Encoding`). The host sees the client's IP address |
| `secruna` (introspection, Scan v0.2) | `secruna scan --mcp-introspect` | the host of each selected remote MCP server: the host of the `https` URL of every server of the inventory, or only of those named with `--mcp-server` | Only with `--mcp-introspect`. This pre-alpha binary does not offer the flag yet (its `secruna scan` row is the one above); the row describes the introspection client that the flag will start. A redirect to another host is not followed; a server whose URL is not `https` is not contacted; a stdio server is not started (see the next row) | HTTPS only, to the server's own URL: `POST` of the JSON-RPC requests `server/discover` or, when the server does not answer it, `initialize` and `notifications/initialized`, then `tools/list` once per page. Parameters: the protocol version, the client name `secruna` with its version and an empty capability list, as `_meta` of `server/discover` and of the `tools/list` requests after it, or as `protocolVersion`, `capabilities` and `clientInfo` of `initialize`; from the second page on, `cursor` (the value the server returned). Headers: `Content-Type`, `Accept`, `Mcp-Method`, `Mcp-Protocol-Version` and, when the server opened a session, `Mcp-Session-Id`; a `DELETE` ends that session. After a `401` without a Bearer challenge, up to two requests `GET /.well-known/oauth-protected-resource` and `GET /.well-known/oauth-protected-resource/mcp` (the second with the path of the server's URL) to the same host. No credential by default: a configured header value is sent only with `--introspect-with-config-headers`, and a value that refers to an environment variable only for a server defined at user or managed scope or for a host named with `--allow-header-host`. No file content, findings or local paths. A network transport adds the standard headers of the Go HTTP client (`User-Agent`, `Accept-Encoding`). The host sees the client's IP address |
| `secruna` (introspection, Scan v0.2) | `secruna scan --mcp-introspect --allow-exec` | none from `secruna` for a stdio server (remote servers as in the row above). The container runtime that it starts contacts image registries: see [Introspection with `--allow-exec`](#introspection-with---allow-exec) | Only with `--mcp-introspect` and `--allow-exec` together; this pre-alpha binary offers neither flag yet. A stdio server with its own image (`docker run`, `podman run`) is started in a container with `--network none`. A server that a package launcher starts needs the network to fetch its package: without `--sandbox-network bridge` it is not started; with it, its container gets the bridge network. A server with its own image keeps `--network none` either way | `secruna` sends nothing over the network for a stdio server: it writes the JSON-RPC requests of the row above to the standard input of the container. What a registry receives is sent by the container runtime, not by `secruna` |
| `secruna` (enrolled device, Scan v0.2) | `secruna scan --upload` | configured Control origin | On an enrolled device (`$SECRUNA_HOME/control/device.json` present) after every scan, with no flag, unless `--no-upload`, `--staged` or `control.scan_upload: off` turns it off; `--upload` and `--upload-required` send the run in any case. The attempt connects within 3 s and ends within 15 s; an upload that fails is kept in `$SECRUNA_HOME/state/scan-queue/` (gzip, at most 20 uploads and 25 MiB; items older than 7 days are removed when another upload is queued or sync drains the queue, so an idle device can retain them longer; drop notes in dropped.jsonl move to dropped.1.jsonl at 64 KiB, which replaces the notes moved before) and sent by the next `secruna sync`. `secruna mcp serve` never uploads. On a device that is not enrolled `--upload` without `--workload-identity` is refused before the scan and nothing is contacted, which is what the traced run covers. The CI egress job also runs `secruna scan` on an enrolled device and records its connections, not its requests | Signed HTTPS `POST /v1/device/scans`: the upload projection of the scan report (inventory, finding rule ids, severities, relative locations and titles, diagnostic codes). See [Control destinations of an enrolled device](#control-destinations-of-an-enrolled-device) |
| `secruna` (CI identity) | `secruna scan --upload --workload-identity …`, `secruna login --workload-identity …` | the host of `ACTIONS_ID_TOKEN_REQUEST_URL` (the GitHub Actions token service; only with the GitHub identity); configured Control origin, here the value of `--control-url` (default `https://app.secruna.com`) | Only with `--workload-identity` (`github`, `gitlab`, `auto` or `token`), for `scan` together with `--upload` or `--upload-required`, on a machine that need not be enrolled. The scan makes its requests after the local outputs are written; `login` ends after the enrolment. Without the variables of the selected identity the command is refused before any request, which is what the traced run covers. A redirect is not followed, `HTTPS_PROXY` is not used, and a failed upload is not queued | GitHub identity only: one HTTPS `GET` of `ACTIONS_ID_TOKEN_REQUEST_URL` with `Authorization` (the value of `ACTIONS_ID_TOKEN_REQUEST_TOKEN`) and the query parameter `audience` (the Control origin). Then HTTPS `POST /v1/device-auth/workload` with `id_token` (the job's token) or, with the identity `token`, `POST /v1/device-auth/token` with `enrolment_token` (the value of `SECRUNA_ENROLMENT_TOKEN`); both with `client_id`, `device_public_key` (public key only, generated in memory for this run), `key_alg`, `key_storage` (`memory`), `device_label` (`ci`), `os`, `os_version` (`unknown`), `arch`, `secruna_version`, `clients` (empty) and `proof`. For `scan`, then one signed `POST /v1/device/scans`: the upload projection, as in the row `secruna scan --upload` |
| `secruna/scan-pipe` | pipe run | `host.docker.internal:29418` (HTTP authentication proxy) and `api.bitbucket.org` (HTTP API authority through that proxy); the clone's `origin` remote (the Bitbucket repository) | The first two only with `CODE_INSIGHTS=true`, with no user credential or OIDC token (the pipeline proxy supplies authentication). `origin` only in a pull-request pipeline whose destination commit is not in the clone: one `git fetch --depth 1 origin <commit>` with the clone's own git configuration | Reporting: workspace, repository slug and commit in the URL; scan exit result and finding count; at most 1,000 annotations with redacted rule id, rule title and path, severity, line and opaque annotation identifier. No finding message, evidence or file content. Fetch: the git protocol request for that one commit |
| `secruna/scan-action` | action run | `github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com` (release download; the last two are redirect targets); `api.github.com` (GitHub code scanning); the host of `ACTIONS_ID_TOKEN_REQUEST_URL` (the GitHub Actions token service) and the configured Control origin; the checkout's `origin` remote | The download on every run, before the scan. `api.github.com` only with `upload-sarif: true`, through `github/codeql-action/upload-sarif` with the workflow's token. The token service and Control only with `upload: true`, after the scan; the Control origin is the `--control-url` given in the input `args` (default `https://app.secruna.com`). On a runner that is itself an enrolled device the scan also uploads without that input: see the `secruna scan` row. `origin` only in a pull-request run whose base commit is not in the checkout: one `git fetch --depth 1 origin <commit>` | Download: one HTTPS `GET` of `https://github.com/secruna/secruna/releases/download/v<version>/<archive>` and its redirects with the standard headers of curl; no body. Upload: the SARIF file of the scan with the commit, the ref and `sarif-category`. Control upload: the requests of the CI identity row with the GitHub identity. Fetch: the git protocol request for that one commit |
| `secruna` | `secruna rules` | none | — | — |
| `secruna` | `secruna rules list` | none | — | — |
| `secruna` | `secruna rules show` | none | — | — |
| `secruna` | `secruna rules test` | none | — | — |
| `secruna` | `secruna feed` | none | — | — |
| `secruna` | `secruna feed status` | none | — | — |
| `secruna` | `secruna mcp` | none | — | — |
| `secruna` | `secruna mcp serve` | none | — | — |
| `secruna` | `secruna audit` | none | — | — |
| `secruna` | `secruna audit verify` | none | — | — |
| `secruna` | `secruna evidence` | none | — | — |
| `secruna` | `secruna evidence verify` | none | Without `--fetch-keyset`: with `--keyset`, with `--trust-embedded-keys` and with no key-set flag the command reads the pack directory and the files named on the command line only; the traced runs verify a signed pack with each of the three behind a recording proxy and record no host. With `--fetch-keyset`: the next row | — |
| `secruna` (with `--fetch-keyset`) | `secruna evidence verify --fetch-keyset` | `app.secruna.com` | Only with `--fetch-keyset`, once per run, after the pack's manifest was read; through `HTTPS_PROXY` when set. A redirect is not followed. The host is fixed: a pack of a self-hosted installation is verified with `--keyset` instead. The traced run of this flag ends at a directory that is not a pack, before the request. `TestEvidenceVerifyBinaryProxy` runs the binary on a signed pack behind a recording proxy and requires exactly one `CONNECT`, to this row's host on port 443; `TestEvidenceVerifyEgress` records the request itself through an injected transport | One unauthenticated HTTPS `GET` of `https://app.secruna.com/.well-known/secruna-keyset.json` with the standard headers of the Go HTTP client (`User-Agent`, `Accept-Encoding`); no body, no identifier, nothing of the pack. The host sees the client's IP address |
| `secruna` | `secruna report` | none | — | — |
| `secruna` | `secruna report merge` | none | — | — |
| `secruna` | `secruna guard` | none | — | — |
| `secruna` | `secruna guard apply` | none | — | — |
| `secruna` | `secruna guard status` | none | — | — |
| `secruna` | `secruna guard init` | none | — | — |
| `secruna` | `secruna guard validate` | none | — | — |
| `secruna` | `secruna guard test` | none | — | — |
| `secruna` | `secruna guard log` | none | — | — |
| `secruna` | `secruna guard report` | none | — | — |
| `secruna` | `secruna guard explain` | none | — | — |
| `secruna` | `secruna guard doctor` | none on a device that is not enrolled; on an enrolled device the configured Control origin | The Control check, only on an enrolled device (`$SECRUNA_HOME/control/device.json` present): see [Control destinations of an enrolled device](#control-destinations-of-an-enrolled-device). The other checks run the registered hook and each client's `--version` locally | On an enrolled device: `GET /healthz` and a signed `GET /v1/device/membership` |
| `secruna` | `secruna guard trust` | none | Only when a person runs it in an interactive terminal; the traced run ends at the refusal of any other caller | — |
| `secruna` | `secruna guard pause` | none | Only when a person runs it in an interactive terminal; the traced run ends at the refusal of any other caller | — |
| `secruna` | `secruna guard except` | none | — | — |
| `secruna` | `secruna guard except add` | none | Only when a person runs it in an interactive terminal; the traced run ends at the refusal of any other caller | — |
| `secruna` | `secruna guard except list` | none | — | — |
| `secruna` | `secruna guard except remove` | none | Only when a person runs it in an interactive terminal; the traced run ends at the refusal of any other caller | — |
| `secruna` | `secruna guard hook` | none | Every hook call of Claude Code, Cursor and Codex on a device that is not enrolled: the local decision path (allow, ask, block, fail closed) contacts nothing. On an enrolled device it contacts the configured Control origin: see [Control destinations of an enrolled device](#control-destinations-of-an-enrolled-device) | — |
| `secruna` | `secruna version` | none | — | — |
| `secruna` | `secruna --version` | none | — | — |
| `secruna` | `secruna help` | none | — | — |
| `secruna` | `secruna --help` | none | — | — |
| `secruna` | every other invocation (usage errors, hidden commands, `guard hook`) | none | — | — |

<!-- claim: CLM-control-device-egress -->
The Control request recording tests cover enrolment, key refresh, approval cancellation and logout state without transmitting a private key, and reject destinations outside the configured HTTPS origin.

**Configured Control origin** means `https://app.secruna.com` by default, or the HTTPS origin supplied with
`login --control-url` (including its explicit port). Refresh and logout use `control_url` saved in
`$SECRUNA_HOME/control/device.json`; refresh refuses a conflicting explicit origin. This is not permission to
contact an arbitrary second host. The test substitutes `https://example.com:8443` and checks scheme, host and
port exactly. The Control host sees the client's IP address. Login uses the Go HTTP client's standard headers
and `Content-Type: application/json`; it honours `HTTPS_PROXY`. The signed logout transport connects directly.
Both transports refuse HTTP redirects. The device label defaults to the host name unless the person supplies
another label. No separate host-name field is sent.

The browser launcher receives the Control verification URL including `user_code`. Browser sign-in may contact
the identity provider configured by that Control instance and send browser cookies and sign-in information;
those browser requests are outside the CLI transport recording. After enrolment or refresh the CLI invokes
`secruna sync` once. New enrolment also installs the optional five-minute `sync --background --reason timer`
job unless `--no-timer` was supplied; logout removes it. `secruna sync` uses `control_url` saved in
`$SECRUNA_HOME/control/device.json` and the signed transport of logout; it fetches and verifies the documents, writes
the signed membership and bundle it receives to `$SECRUNA_HOME/control/`, then uploads events and the device state. Its requests are recorded
through an injected transport in `TestControlRequestRecording`, which refuses any destination other than the
configured origin; the traced CLI run covers a device that is not enrolled, which contacts no host.

The current logout state body contains `schema`, `reported_at`, `secruna_version`, `device_label`, `os`, `arch`,
`binary` (`sha256`, `install_channel`), `sync_timer`, `policy` (`stale`, `policy_hash`, `last_error`), `clients`
(each client's `client`, `installed`, `hook`, and available `version`, `scope`, `mode`, `fail_closed`,
`last_decision_at`, `verification`, `gaps`), `tamper` (`status`, `open_findings`), `pause` (`active`, optional
`until`), `log` (`head_seq`, `head_hash`), and `logout`. It sends local status and digests, not policy text or
approval action content. The private key remains on the device; requests carry the public key or signatures.

### Control destinations of an enrolled device

Besides `login`, `logout` and `sync`, the commands below contact the configured Control origin on an enrolled
device (`$SECRUNA_HOME/control/device.json` present). The host table above lists `none` for `guard hook` and
`scan` because its rows describe a device that is not enrolled.

| Command | When | Requests |
|---|---|---|
| `secruna guard hook` | Only for an Ask that a policy rule routes to approvers | Signed `POST /v1/device/approvals` (the approval request, fields below), then `GET /v1/device/approvals/{id}/wait` while the call is held and `POST /v1/device/approvals/{id}/consume` once approved (fields below). It also starts `secruna sync --background` when a sync is due |
| `secruna guard doctor` | The Control check, run by a person | `GET /healthz` and a signed `GET /v1/device/membership` |
| `secruna scan --upload` | After every scan, unless the run, a staged run or the scan upload setting turns it off (see the host table above); `--upload` sends the run in any case | Signed `POST /v1/device/scans`: the upload projection of the scan report (inventory, finding rule ids, severities, relative locations and titles, diagnostic codes) |

`ci / egress` reads this table, refuses a host or URL in it, and traces each of these commands on a device that
is not enrolled. For an enrolled device `TestEnrolledDeviceRequests` runs the device client of these three
commands in process, not the commands themselves, on an injected transport, and fails on a request, a header or an
approval field that this section does not list, and on a listed one that is not sent. `ci / egress-enrolled` traces
the connections of `secruna scan` and of two `secruna guard hook` calls, one decided locally and one routed to
approvers, on an enrolled device. `TestControlRequestRecording` covers `login`, key refresh,
`logout` and `sync`.

The signed requests of these commands carry the headers `Signature`, `Signature-Input` (device id and creation
time), `Content-Digest` and `User-Agent` (Secruna version, OS, architecture), with a body also `Content-Type`; the
approval request and the scan upload add `Idempotency-Key`, the scan upload `Content-Encoding`. The health check is
unsigned and has no body.

The approval request body contains `action_fingerprint`, `fingerprint_version`, `bindings` (what the approval is
bound to, each present only when it applies: the commit `git.head`, `git.remote_url`, `file.sha256` with the `path`
and `sha256` of each file, `file.unbound`, the digest `env.sha256`, `mcp.launch_id`, `mcp.tool_hash`),
`bindings_display` (`commit`, `remote`, `files` and the variable names `env_names`), `rule_id`, `route_group`,
`policy_hash`, `bundle_version`, the rule's `reason`, `timeout_s`, `hold_s`, `grant_valid_s`, `two_person`,
`allow_self_approval`, `session` (`mode`, `client`, `client_version`, `client_permission_mode`, `session_id`),
`action` (`kind`, `native_tool`), `context` (`level`) and `local_event_id`.

The consumption body contains `action_fingerprint`, `fingerprint_version`, `bindings_sha256`, `rule_id` and
`local_event_id`.

### Introspection with `--allow-exec`

This section describes the introspection of stdio MCP servers, which this pre-alpha binary does not offer yet.
`secruna` starts a stdio server only inside a container, through the container runtime found on `PATH`
(`docker`, else `podman`), and opens no network connection for it. The runtime, not `secruna`, pulls an image
that is not on the machine yet, from the registry that the image reference names and with the runtime's own
configuration (mirrors, proxies, credentials):

- for a server that the configuration starts with `docker run` or `podman run`, the registry of that server's
  own image reference (`docker.io` when the reference names none);
- for a server that a package launcher starts, the registry of the image listed for the launcher:
  `docker.io`, `ghcr.io` or `mcr.microsoft.com`. The shipped list pins no image yet, so no such server is
  started.

A container has no network (`--network none`); without `--sandbox-network bridge`, a server that a package
launcher starts is not started at all. With `--sandbox-network bridge`, the container of such a server has the
bridge network: the launcher downloads the package from its package registry,
and the server can then contact any host the container can reach. `secruna` does not observe or limit those
connections. The run of the introspection client in process (`TestAllowExecOpensNoConnectionFromScan`) uses a
stand-in for the container runtime: it checks the command line of each container and that `secruna` itself sends
no request; it starts no container and reaches no registry.

`secruna feed update` requests the feed only from github.com, objects.githubusercontent.com and release-assets.githubusercontent.com; when `HTTPS_PROXY` is set, it connects to that proxy and asks it for connections to these hosts only. <!-- claim: CLM-secruna-feed-update-hosts -->

`secruna version` contacts no host. <!-- claim: CLM-secruna-version-no-host -->

On a device that is not enrolled in Control, `secruna scan` without `--workload-identity` contacts no host. <!-- claim: CLM-scan-no-host -->

`secruna mcp serve` contacts no host. <!-- claim: CLM-mcp-serve-no-host -->

## What Scan reads

- **Repository scope** (`--scope repo`, the default): the agent, MCP and workflow configuration files of each git
  work tree under the given paths, the git index of each work tree (to tell tracked from untracked files), and the
  scan configuration `<repo>/.secruna/scan.yaml` or the file given with `--config`. With `--staged`, the staged
  bytes of those files from the git index and the loose git objects.
- **User scope** (`--scope user` or `all`): the configuration files of the agent clients in the home directory and
  the machine-wide locations, as listed per client in the [rule pages](docs/scan/rules/README.md) and in
  [What Scan cannot see](docs/scan/limits.md).
- The embedded rule catalogue and known-bad feed, and `$SECRUNA_HOME/feed/feed.dsse.json` when
  `secruna feed update` has written one (`$SECRUNA_HOME` defaults to `~/.secruna`).

<!-- claim: CLM-scan-client-version-probes -->
Client version probing requires `--detect-versions`; the report records the executed path and detected version.

Of `~/.claude.json`, Scan keeps only the top-level `mcpServers` and, for each project, `mcpServers` and `hasTrustDialogAccepted`; every other value is discarded without being stored. <!-- claim: CLM-claude-json-three-keys -->
Account data, history and the other per-project state in that file are read past, not kept.

## What Scan does not read

<!-- claim: CLM-scan-codex-user-exclusions -->
In user scope, Scan does not open Codex's `auth.json` file or `packages/` directory.

See "Configuration locations listed but not read" in [What Scan cannot see](docs/scan/limits.md)
and the command host table above.

## Where output goes

- `secruna scan` writes its report to standard output, or to the files named with `--output FMT=FILE`,
  `--write-baseline FILE` and `--sarif-split DIR`; warnings go to standard error.
- `secruna mcp serve` answers on standard input and output to the MCP client that started it.
- `secruna feed update` writes `$SECRUNA_HOME/feed/feed.dsse.json` after the signature of the downloaded feed
  verifies.
- The GitHub Action writes its reports under `${RUNNER_TEMP}/secruna/`, the Markdown report to the job summary and,
  only with `upload-sarif: true`, the SARIF file to GitHub code scanning of the same repository. With `upload: true`
  it sends the upload projection of the scan to Control.

- The Bitbucket pipe writes the Markdown report to the job log and the files that its `FORMAT` variable names
  under `secruna-reports/` in the clone.

<!-- claim: CLM-pipe-egress -->
The Bitbucket pipe test fails when the Code Insights reporter dials any address other than `host.docker.internal:29418` or requests an authority other than `api.bitbucket.org`.

<!-- claim: CLM-pipe-redaction -->
The Bitbucket pipe sends secrets in Code Insights annotation text only in redacted form.

The pipe test runs the real scanner and the shipped `secruna-pr-base` helper; it fetches a missing base from a
local `origin`. It does not trace the scanner or the helper (the scanner is covered by `ci / egress`). The
reporter refuses redirects and ignores `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY`; API authentication is
supplied by the pipeline proxy, not by a pipe variable.
