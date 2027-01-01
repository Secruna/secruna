# Changelog — `secruna`

All notable changes to the `secruna` binary and the root Go module are recorded in this file.

The format follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) (design notes, private: tech-stack §9). Tags of this
module are `vX.Y.Z`. `secruna-control` has its own changelog in the private platform repository.

A user-visible change gets one line under "Unreleased"; a security-relevant change goes under "Security". Before
the first release candidate of a version, `make changelog-cut VERSION=X.Y.Z` moves "Unreleased" into the dated
section of that version; a release tag (`vX.Y.Z` or `vX.Y.Z-rc.N`) is refused unless that section has an entry.
Including the section in the GitHub release body awaits publication and pinning of the updated signing workflow;
the currently pinned v1.0.1 does not include it.

## [Unreleased]

### Security

- No security-relevant change since 0.2.0.

## [0.2.0] - 2027-01-01

### Added

- Documentation only, the binary is unchanged: the [Guard v0.1 release notes](docs/releases/guard-v0.1.md) with the measured latency, memory, classification and replay figures, the client versions tested and the known limits. On the reference machine the hook meets its latency limits (NFR-3.1; the median is reported only) and the event log its lock limits (NFR-3.5); the replay of recorded tool calls under `baseline` does not meet NFR-3.4 and NFR-3.9. <!-- claim: CLM-guard-hook-latency --> On an Apple M4, one Guard hook process of build `0.1.9-270-gfb515097` with a 200-rule policy took p50 29 to 32 ms, p95 38 to 49 ms and p99 45 to 92 ms across the clients and events of two runs.

### Fixed

- Documentation: the earlier removal entries describe the implementation exercised directly by tests, not evidence that a released binary exposes the command. <!-- claim: CLM-guard-remove-unregistered --> In this source checkout, `secruna guard remove` is not registered as a command. The [release notes](docs/releases/guard-v0.1.md#removal) record both help-command checks and their scope.
- `secruna scan` scans every clone of one remote: the second and later ones have the unit id with the suffix `#2`, `#3` and the diagnostic `duplicate_unit_id`. Before, a clone found below a path was skipped with a warning while the run counted as complete, and two clones named as paths exited 2.
- `secruna sync` declares unsent events that left the device in several steps (dropped from the offline queue by more than one run, or deleted by log retention and then dropped) as one gap; before, Control recorded a break in the event log of the device. A sync interrupted while it drops old events no longer records the same gap twice, and `state/sync.json` no longer grows while Control refuses the events.
- `secruna sync` reports a rejected policy bundle or membership document to Control in the device state of the same run (`policy.last_error`); before, Control received the event but did not count the device as rejected.
- `secruna sync` no longer fails at every run while Control still offers a bundle version that the device has already rejected for evaluation failures. The rejection stays visible in the device state.
- The policy template `unattended` (catalogue version 2): the rule that keeps work-losing commands inside the scratch folder now also matches paths on a Windows drive. Before, it matched no such path, and only the classification and the defaults decided. A policy file you already have is not changed: set its scope `anywhere` to `["**"]`.
- `secruna evidence verify --anchor` without `--keyset` or `--fetch-keyset` says on the anchor line that the signature of the anchor was checked with the embedded key set only; before, only the signature line and a warning said so. The JSON output does not change.
- `secruna guard doctor` runs a hook registration that the client gives to a shell through `/bin/sh` (not on Windows), and fails the check `registration`, without running it, when a shell would change the command line, for example a `$` in double quotes; before, it started the program directly and could pass a hook that the client cannot start. On Windows it runs the `commandWindows` of a Codex registration and no longer reports every binary as not executable. Its help names the connection to Control.
- Guard: a repository file `.secruna/policy.yaml` that is over 1 MiB, not a regular file or not readable is ignored like any untrusted repository policy; before, every tool call in that repository failed with "policy invalid". The compiled-policy index also no longer grows until lookups are refused.
- Guard no longer drops the record of a tool call when another process holds the lock of the event log for too long. The record waits in `events/pending`, and the next hook that takes the lock appends it. A hook that stops at its own deadline says so (`deadline_exceeded`), and one whose record is already in the log, or waits there, answers with its decision.
- `secruna guard trust` records the git remote of the repository (host and path, without credentials) in `state/trust.json`; before, every entry said `<local>`. An entry you already have keeps `<local>` until you trust a changed policy, or revoke the trust and trust the policy again. The remote does not decide about trust.
- Guard: shell commands that read or write below the fixed temporary directories (`/tmp`, on Linux also `/var/tmp`) are classified as in the repository, in the hook, `secruna guard explain` and `secruna guard replay`. Before, `go test ./... > /tmp/out.log` or `rm -rf /tmp/build-1` was an unknown command and asked, although the embedded tests of the template `baseline` said otherwise. This holds in unattended sessions too, and a build command in a temporary directory (`cd /tmp/x && make`) no longer asks either. Credential files there stay blocked, running a file from there (`bash /tmp/x.sh`) still asks, and nothing changes when the home directory is below the temporary directory. The per-user temporary directory of macOS (`$TMPDIR`) is not covered.

### Changed

- `secruna scan`: SCN-602 is at version 3, because of the change to how it reads checkout paths that is described under "Added".
- `secruna scan`: SCN-635 is at version 5 and SCN-636 at version 4. In an Azure Pipelines step they judge a program by its name when a variable supplies only its directory and the path is quoted (`"$DIR/claude"`); before, they did not assess the step. A script file, a shell or an interpreter named that way is still not assessed.
- `secruna scan`: SCN-635 is at version 4 and SCN-636 at version 3. Two separate changes of these Azure Pipelines rules had each raised them to the same version (the reading of agent steps, and the evidence fields sent to Control); together they change their results again.
- `secruna scan`: SCN-656 is at version 3. Two separate changes of the CircleCI rule had both raised it to version 2 (moving references kept at high severity, and the unversioned agent installs); together they change its results again.
- `secruna scan`: `coverage` in the JSON result names each category by its OWASP title (`Agent Goal Hijack`) instead of repeating its id. The inventory marks a client with a managed policy file (`managed_policy_present`) and lists the publish commands of repository scripts (`publish_tooling`), without their arguments.
- A custom secret pattern of a policy (`secrets.custom`) that matches any long text, such as `.{300,}`, is refused like `.*` already was: it would redact every long line. `secruna guard validate` reports it as `POL-E012`. A pattern for a long run without spaces is still accepted.
- `secruna guard validate --compile`: the compile report says for each native lock that the policy requests (`bypass_mode`, `managed_hooks_only`, `mcp_allowlist`) whether the setting is written for each client. The JSON form has the new members `written` and `verified` on a requested lock; `written` is true only when every client of the report has the setting.
- `secruna scan` reads the hooks defined inline in the manifest of an installed Claude Code plugin, and the commands of its inline MCP servers, so SCN-701 reports a download-and-run command there. Rules on the MCP servers themselves still report not assessed for such a manifest. A manifest that does not parse is now listed as not assessed for the rules on hooks, MCP servers and commands too; before, only for the rules on agent documents.

- `secruna guard except list` marks an exception whose `granted_at` is in the future as not yet valid; before, it was called expired.

### Added

- `secruna guard trust` shows up to three unchanged lines around each change since the last trusted version, and shows a small change in a policy of more than 1000 lines; before, such a policy had no diff.

- `secruna guard trust` can be run in any directory of a repository, with or without `--revoke`: it uses the repository root, as the hook does. Before, it looked for the policy in the named directory only. In a home directory that is a git repository, it does not offer the user policy as a repository policy.
- `secruna guard log --verify` no longer reports a break, and the retention no longer stops deleting old files, after a clean-up of the event log that was interrupted before it had deleted every file.

- SCN-602 reads a checkout `path` that starts with the workspace, such as `${{ github.workspace }}/pr`, and more spellings of the workspace directory. A checkout path or working directory that is absolute, above the workspace or starts with another variable is reported as not assessed when it decides the result. Before, it was read as a directory in the workspace, and an untrusted checkout could be missed.

- `secruna guard status` on an enrolled device no longer lists the organisation and team layers as used by the hook when the hook's cache was recorded from another bundle or membership than the held ones; it says so and names `secruna sync`. Before, it compared only the version, mode and documents of the bundle.

### Security

- On Linux, `secruna` reaches the Secret Service only through a Unix socket: a session bus address with another transport, such as `tcp:` in `DBUS_SESSION_BUS_ADDRESS`, is refused with an error and the key file is neither written nor read. Before, `secruna` connected to such an address and could send the device key over TCP.
- The tamper check of the Guard hook goes on where the previous hook stopped when the changed files take longer to hash than one hook may spend; before, it started again at every call and reported nothing. A finding whose schedule could not be saved in time is no longer logged again by the next hook.
- Guard finds more hosts and paths in the arguments of MCP calls. Host rules now also see a URL of any other scheme (for example `postgres://` or `s3://`), a scheme-relative URL (`//host/x`), and an IPv4 address written as a decimal, octal or hexadecimal number or as an IPv4-mapped IPv6 address. Path rules see a path with white space around it and, on Windows, the drive of a `file:` URL. A `file:` URL that names another host gives the local path and the path on that host. The SCP form of a git remote (`git@host:path/repo.git`) gives its host, a path under a key such as `to` or `path_to` counts as a write, and a JSON text in an argument that names a member twice counts as an unresolved path.
- The weakening summary of `pkg/policy` also reports a rule whose condition matches less, a named scope or host set that makes such a rule match less, a removed or shortened freeze window, a `classify` entry that may lower the class of a command or remove a tag, and an MCP server entry that is loosened or loses its identity pin.
- A device that is interrupted while it returns to the previous policy bundle after repeated evaluation failures finishes the change at the next evaluation or sync; before, it could keep a wrong policy hash in its state or lose the `guard.bundle.rejected` event.
- `secruna rules test`: reject non-regular case metadata before opening it, and reject unsupported `introspect/` fixtures that were previously ignored.
- Documentation only: since 0.1.7, `secruna feed update` also downloads the key set of the known-bad feed, accepts it only with the signature of a root key built into the binary and a higher version, and so adds or revokes a signing key without a new binary. The help of the command and the [known-bad feed](docs/scan/feed.md) page now describe it.
- `secruna guard`: the built-in rule `unguarded-agent` now also matches the environment variables that start a client without its hooks or permissions, such as `CLAUDE_CODE_SIMPLE=1`, in the split string of `env -S`, on a shell around the client (`CLAUDE_CODE_SIMPLE=1 bash -c 'claude …'`), in an assignment or `declare -x` anywhere in the command line, also after a function or in a loop that starts the client, and in PowerShell (`$env:NAME = …`, `Set-Item env:NAME`) and cmd (`set NAME=…`) before the client. Not read: a variable that the parent shell already holds or a script file sets, `[Environment]::SetEnvironmentVariable` and PowerShell script blocks. A reset with `unset`, `env -u` or `env -i` does not lift the block.
- `secruna guard hook` for Claude Code refuses a payload that names a member twice, at the top level or in `mcp_server`, as input that cannot be read; before, the last value counted. The members of `mcp_server` are read by their exact names only; before, `Name` could replace `name`.
- `secruna guard pause` and `secruna guard except` read every policy layer in force: also the organisation and team policy an enrolled device holds and the trusted policy of the working directory's repository. Before, `allow_pause: false` in one of these did not refuse a pause, and an exception to one of their rules could not be added. When a held policy does not verify, pausing and adding an exception are refused.
- The typed code that confirms `secruna login`, `secruna logout`, `secruna guard apply`, `guard approve`, `guard pause` and `guard except add|remove` must be typed after it is shown: input typed before is discarded; before, it was taken as the answer and the command refused. A terminal whose waiting input cannot be discarded is refused.
- `secruna scan`: the package of an MCP server in the inventory no longer shows a URL credential written as `name @ URL`, as a token in place of the user name, or in a query parameter. The `launch_id` does not change.
- `secruna scan`: an MCP server started through a package launcher (`npx`, `uvx`, `docker run` and the others) with an empty or missing package is recorded as not pinned. Before, `pinned` was left out, as for a direct binary.
- `secruna scan`: a repository directory that cannot be read now makes the run incomplete (`incomplete_reason` is `permission_denied`), so `--strict` exits 2; before, the run counted as complete although the files below the directory were not assessed.
- `secruna guard trust` and `secruna guard trust --revoke` ask for a code that is shown on the controlling terminal only, as the other state-changing Guard commands do. Before, `y` was enough to trust a policy and `--revoke` asked nothing, so a process could answer without reading the terminal. A wrong code exits 2 and changes nothing.
- The local event log no longer follows a file name from `state/chain-head.json` that is not the name of a daily log file. Before, a changed head file could make the hook append records to a file outside `events/`; now the hook takes the position from the log itself. State files of the log larger than 64 KiB are not read.
- `secruna mcp serve` also escapes a bracketed word written with full-width brackets (`［INST］`) in text from scanned files, as it already did for `[INST]`.
- Guard hooks on macOS and Linux refuse a state directory that is not the user's own with mode 0700. One that others can only read follows the failure rule (enforce blocks, observe proceeds) and is recorded as `state_owner_mismatch`; one that another user owns or can write is not used at all, and every tool call is blocked. Before, owner and mode were not checked. `secruna guard doctor` names the cause under `registration_home`; the remedy is `chmod 700` on the directory. The permissions of the directory are not checked on Windows.

## [0.1.9] - 2026-12-28

### Added

- Documentation only, the binary is unchanged: this changelog did not name the command `secruna evidence verify`, which the binary has since 0.1.7. It checks the signature, the files and the audit log position of an evidence pack; `secruna evidence verify --help` lists the flags and exit codes.
- Not named in the notes of 0.1.0: the [Claude Code plugin](integrations/claude-plugin/README.md) in `integrations/claude-plugin` with the command `/secruna:scan`, which asks Claude Code to scan the current project with the installed `secruna` and present the findings. The plugin has no hooks, MCP servers or agents.
- `secruna mcp serve`: a page of `list_findings` holds at most 128 KiB of finding records, so it can end before `limit`; `next_cursor` continues it. A single larger record is returned alone.
- On Windows, the scheduled sync accepts a path with a drive letter, written with `\` or `/`; before, some spellings were refused with `schedule: invalid path`.
- On Windows, the typed confirmation of `secruna login` opens the console for reading and for writing separately, so the code is shown and the answer is read.
- `secruna scan`: the `symlink` field of a `file` node, which a custom rule can read, is `inside` or `outside` for a user-scope file that is reached through a symbolic link; before, it was `none`. For a repository link that leaves the repository or does not resolve, the field is unknown; before, it was `inside`.

### Changed

- The policy template `baseline` (catalogue version 5) no longer asks in an interactive session about files in the temporary directory that the file tools read or write, or about client tools that only steer the session (for Claude Code tool search, the to-do list, a wake-up, stopping a background task; for Codex the plan and a pause). In every session `golangci-lint`, `gofumpt`, `goimports`, `staticcheck`, `go tool cover` and `mktemp` run without an Ask, as `gofmt` and `go vet` already did. These tools can write files: when a command line gives one of them a path outside the repository and the temporary directory, a value known only when the command runs, or for `go tool cover` any absolute path as the output, it asks, and an unattended session blocks it. Guard does not see a path that comes from the tool's configuration, from an environment variable such as `TMPDIR` or from a brace expansion, so a tool can still write outside the repository that way without an Ask. A command may delete what lies below a temporary directory; deleting the directory itself, a path that cannot be resolved or anything else outside the repository stays blocked. `strict` and `unattended` are unchanged. A policy file you already have is not changed; `secruna guard init --force` writes the new template and keeps a copy of the old file. `secruna guard validate` prints three `POL-W013` warnings for tool names that its catalogue of client tools does not have yet. Below an organisation, system, team or trusted repository policy, the rules for temporary files and session tools have no effect and these actions still ask.
- SCN-607 rates an agent job with `id-token: write` high also when the job logs in to a cloud provider's container registry (`aws-actions/amazon-ecr-login`, or `docker/login-action` with an Amazon ECR, Azure or Google registry) or when `anthropics/claude-code-base-action` uses workload identity federation.
- `secruna scan` reads the lines of PowerShell scripts (`*.ps1`) and, in user scope, PowerShell profiles as commands for SCN-702, with confidence medium at most. A line in PowerShell syntax that the shell parser does not read makes SCN-702 not assessed for the file. Before, these files were left out without a record.
- `secruna scan` resolves scripts below `$CURSOR_PROJECT_DIR` and `${workspaceRoot}`, reads a statement that starts within the first 200 lines of a followed script to its end, and reads followed scripts of other languages (Python, JavaScript) line by line with confidence medium at most. It reads at most 12,800 commands of followed scripts per repository; the script that exceeds this is recorded as not assessed.
- `secruna guard report` names the current policy in its heading, and in `policy` of `--format json`, when the last decision of the period was made under it. Otherwise it shows the short hash of the policy of that decision, as it always did before.
- `--until` of `secruna guard log` excludes its own instant, as in `secruna guard report`; before, a record at exactly that time was shown.
- `secruna guard log --until` and `secruna guard report` find a record that the log keeps in a later daily file than its own date, as after two hooks at midnight or a clock set back. Before, such a record was missing without a message.
- `secruna guard log` and `secruna guard report` read the event log line by line; before, a daily file over 256 MiB was an error. A record without a readable time counts as an unreadable line in `guard log` too.
- `secruna guard log --follow` reports on standard error, with exit 1 at the end, when records were removed from the log while following, and says so when the log can no longer be read; before, both were silent.
- `secruna guard report` in a subdirectory of a repository compares the log with the trusted policy of that repository; before, its rules were left out.
- SCN-503 finds a PyPI package of the known-bad feed also when the MCP server starts it with extras (`uvx --from "package[extra]==1.0"`). Before, the extras were part of the package name and the package was not found. The inventory and SCN-502 show the name without extras, and for a Python package from a git repository the branch, tag or commit as its version.
- SCN-503 is reported as not assessed for a container image pinned by digest when the known-bad feed lists versions of that image by tag. Before, such a server looked like one without a finding.
- SCN-602 also finds an agent `run` step whose working directory comes from `defaults.run.working-directory` of the job or the workflow. Before, such a step counted as one at the workspace root, and an untrusted checkout into that directory was missed.
- A finding on a GitHub Actions step whose agent was read from a shell script that does not parse has confidence medium at most.
- `secruna scan` reads at most 5,000 steps of one workflow file, those of the local reusable workflows it calls included, and copies at most 100,000 YAML nodes of local actions and workflows for it. A job beyond a limit is recorded as not assessed.
- `secruna rules test` refuses an `expected.json` that is `null` or holds a finding without `rule_id`, and a `case.yaml` with more than one YAML document. Before, `null` counted as no expected finding, a finding without `rule_id` matched any finding, and the second document was ignored.
- `secruna scan` applies the managed scope and the severity modifiers of a rule to every finding. Before, a finding of a rule with a single selector kept its severity in a file deployed by the organisation, also when the rule rates such files `info` ("set by your organisation"); and a finding on a command that the shell parser read only in part kept confidence high, which is now at most medium.
- SCN-605 (rule version 3) no longer reports a bypass flag that only the text of a prompt input such as `prompt` or `custom_instructions` mentions. It now also finds quoted bypass arguments, `codex-args` written as a JSON array, and the short option and configuration key that set `danger-full-access`, in the inputs of an agent action. Its fingerprints change once, so that two different bypasses in one job no longer share one: write the baseline again and renew suppressions that name them.
- SCN-603 (rule version 2) is medium for an issue-labelling job that passes the model credential of the agent, such as `ANTHROPIC_API_KEY`, in `env`; before, it counted as another secret and the finding was high or critical. Any other secret still counts.
- `secruna scan`: the table and the Markdown, HTML and PDF reports name the clients Gemini CLI and Windsurf; before, they printed the ids `gemini-cli` and `windsurf`.
- `secruna report merge` keeps the publish commands of the inventories (`inventory.publish_tooling`) and the `baseline`, `fixed` and `fingerprints` members of `baselined`; before, they were dropped. The members `comparison` and `lock` are still not merged, and `run.flags` now names them (`merged_dropped_members=…`).
- `secruna scan`: SCN-108 now also finds a code block marked `!` inside a list item or a block quote, and inline shell behind a code fence that never closes. A command file in a directory named `agents` below `.claude/commands/` is checked as a command; before, it was checked as an agent and its `allowed-tools` and inline shell were not reported.
- `secruna scan` applies the lists `trusted_hosts`, `trusted_marketplaces`, `readonly_servers` and `trusted_helpers` of the scan configuration to SCN-102, SCN-109, SCN-506 and SCN-508; before, it read them without effect. The lists of a repository's `.secruna/scan.yaml` do not change findings of the user scope; those of `--config` do. `accept_tag_pinning_for` still has no effect.
- `secruna scan` reports SCN-109 (plugin marketplaces and enabled plugins in repository settings); before, it listed the rule as not assessed for every repository with such settings. A Git or local marketplace source without a full commit SHA is high, so a scan that passed can now exit 1: review the source and pin it, or add it to `trusted_marketplaces`.

### Fixed

- `secruna guard apply` takes out of a client's JSON settings what an earlier apply wrote and the current policy no longer needs, for example the native deny list after a change from enforce to observe. Before, these entries stayed in the file and `secruna guard remove` no longer knew them. Values you changed stay.
- `secruna guard remove` on a JSON settings file that was edited after apply also removes the empty lists that Guard created and its own hook inside a matcher group to which you added a hook.
- SARIF output describes each built-in rule from its rule file: default severity, what it checks, rationale, false positives and references. Before, the description came from the first finding of the rule, so the severity that code scanning shows for a rule could change from run to run. The help of a custom rule points to its rule file instead of `secruna rules show`, which knows the built-in rules only.
- `secruna guard approve` shows the client, the action, the directory, the repository and the reason of the refused call; the hook did not record them before. The hook now logs `guard.grant.created` and `guard.grant.consumed`.
- The hook's check of the files that `guard apply` wrote continues in the next hook when one hook has no time to finish it.
- `secruna guard explain` shows an absolute path among the arguments of a command as it is; before, a long path could be redacted as a high-entropy value. For Cursor, it says when the pinned identity of an MCP server was not checked.
- `secruna scan`, rule SCN-301: for a finding in a repository's Codex configuration the evidence field `requirements_present` is `null`, because a repository scan cannot see whether a `requirements.toml` is present; before, it was `false`. The rule version is 2.
- SCN-601 (rule version 3) judges an agent in a local reusable workflow by the permissions of its own job; before, it took those of the calling job, and reported a write token that the called job had given up. An agent command in a script that does not parse as shell is reported with confidence medium instead of high.
- `secruna scan` assesses SCN-601 for a repository with a workflow of thousands of jobs; before, the rule could run into its time limit and be not assessed for the whole repository.
- `secruna scan` reads the `type` of an MCP server in every spelling of a transport: `streamable-http` and `HTTP` are `http`, `websocket` is `ws`, `local` is `stdio`, and an empty `type` counts as absent. Before, SCN-506 did not see such a server as remote.
- `secruna scan` of a binary built from a checkout without a version tag writes `tool.version` as `0.0.0-<commit>`; before, every JSON result was refused as invalid and the scan exited 3.
- `secruna scan`, rule SCN-505: an MCP server whose launch command is an inline shell, or downloads and runs, decodes and runs or opens a reverse shell, is reported; before, a scan missed it without listing the rule as not assessed, and found only servers that run code from the repository. The message no longer lists the matched patterns, which a scan showed as `null`. The rule version is 2.
- `secruna guard status` on an enrolled device lists the organisation and team layers when the hook's cache holds the stage of the held bundle; before, it always said that the hook uses the local policy layers only. When the cache holds another stage or none that can be read, it says so and names `secruna sync`.
- `secruna guard apply` at user scope compiles the policy for the current repository into the cache that the hook reads, so the policy check of `secruna guard doctor` passes right after an apply; before, it failed until the first tool call.
- `secruna guard explain` redacts a secret whose key and value are separate argument words, such as `Bearer` and a token; before, the text trace showed such a value unless it was recognised on its own. The text trace also names the wrappers of a program, such as `sudo`, cuts a value over 512 characters and a list over 4096 characters and says how much is missing; `--format json` is not cut.
- `secruna guard explain` shows that an unattended session is denied when Control is unreachable, also for a rule with `on_unreachable: ask_self`; before, it showed `ask_self`, which applies to interactive sessions only.
- `secruna rules test` reports a case directory that no rule lists under `tests`, and a `<id>.tests` directory without a rule, as a failed case (exit 1); before, it ignored them and could pass.
- The event log records a failed Cursor tool call with the outcome `failure`, or `interrupted` when the user stopped it, and its duration; before, the record carried `error`, `timeout` or `denied`, which the schema `secruna.event/v1` does not allow, and the duration 0.
- `secruna scan`: `also_read_by` of the MCP servers of `.mcp.json` and of its client names `copilot`, because the Copilot runtime reads the file too.
- `secruna guard hook`: an answer that is already written keeps its exit code when the 2-second deadline passes during the maintenance after it; before, an allowed call on a busy machine could be blocked without a message.
- `secruna guard hook`: a call that the client delivers twice is logged once also when other hooks keep the event log busy for more than half a second; before, it could be decided and logged again.
- `secruna guard hook`: on macOS a working directory under the home directory and outside a repository is logged with `~`; before, it was logged with the home directory in lower case, and `secruna sync` withheld the record from Control.
- `secruna scan`: a tracked `.env` file that was not read (over the size limit, binary, or not permitted) is not assessed for SCN-706 (`input_unparsed`); before, only a diagnostic named it.
- `secruna scan`: a local action is read when a workflow that is a symbolic link inside the repository uses it; before, it was left out. A local action that no workflow uses is no longer opened, and neither it nor a `CODEOWNERS` file that GitHub ignores leaves a diagnostic.
- `secruna scan`: a local action under `.github/actions` is read when the workflows that may use it were not reached: the scanned path is `.github/actions` or below it, the workflow directory cannot be listed or is a symbolic link, or a walk limit stopped the scan; before, it was left out. With `--staged` and such a path it is still left out.
- `secruna scan`: a symbolic link out of the repository that is named like a credential store or `.env` file is listed only when git tracks the link or its git state is unknown.
- `secruna scan --scope user`: the 512 KiB limit for scripts of skills and plugins also holds in the user scope; before, such a script was read up to 5 MiB.
- `secruna guard approve`, `pause`, `trust`, `except`, `apply` and `remove` on Windows: the check for an agent among the parent processes ends at a parent that has exited, and the typed code is written to the console output. Before, a person in a normal terminal was refused, because the parent of the Windows desktop has always exited. A parent process `node`, `bun` or `deno` whose script cannot be read is refused.
- `secruna guard status` lists the organisation and team layers of the held policy bundle while the hook decides by them. Before, it said "held bundle not yet enforced" although the hook enforced the bundle. When the hook does not use the held bundle, status says so and names `secruna sync`.
- `secruna sync` removes expired local state on every run, also without a connection: event log files older than 30 days, expired pending decisions and grants (each recorded as `guard.grant.expired`), used grants and records of interactive Cursor sessions older than 7 days, and trust entries of repositories that no longer exist. Before, it ran only the tamper check. A part that fails, the tamper check included, is named on stderr and does not change the exit code.
- `secruna scan` rule SCN-602 follows `cd`, `git -C` and subshells in a `run` step, finds a pull-request fetch and its checkout in two steps, and reads the directory in which the agent is started. A directory or ref it cannot read, and a reusable workflow whose caller is not in the repository, are "not assessed" instead of no finding.
- HTML report: an MCP server of a unit that the result does not list is shown in a section of its own, marked "unit not listed in the result". Before, the server was left out without a note.
- `secruna login`, `logout`, `scan`, `sync`, `status` and `guard apply`, `status`, `doctor` and `remove` use `$SECRUNA_HOME` when it is set, as `secruna config` does. Before, they always used `~/.secruna`, so with the variable set `secruna config set control.scan_upload off` did not stop the upload of a scan. A device enrolled in `~/.secruna` while the variable names another directory is now looked up in that directory: unset the variable or run `secruna login` again. `guard remove` and `guard pause` still refuse when the organisation of the enrolment in `~/.secruna` requires Guard.
- `secruna sync --dry-run --show` also lists the queued scan uploads the next sync would send, with the body uncompressed.
- Two hooks that ask approvers about the same action at the same time share one approval request, also when Cursor reports the call twice and the answer took longer than 10 seconds. `secruna logout` no longer fails while an approval request that Control confirmed is stored, and stored requests that no call has used for 24 hours are removed.
- The `guard.decision` record names the bindings that had changed when an approved action was not released (`approval.changed_bindings`).
- Guard: hooks that start together before a policy is compiled no longer fail closed with `policy_invalid`, and without a record, because they wait for each other. A waiting hook takes the policy as soon as another one has published it, waits until shortly before its own deadline instead of at most 500 ms, and leaves the built-in rules to the hook that compiles.
- Guard: a hook waits for the lock of the event log until shortly before its own deadline and no longer for at most 500 ms, so that it does not drop its record while it still has time to write it. The lock is held for less time, because the head of the log is overwritten in place.
- Guard: a hook needs less memory. It decodes the compiled policy once per call and not twice, parses its built-in rules only when it finds no current compiled policy, collects garbage earlier on calls with a large input, and runs on one processor.
- `secruna scan`: an empty (0-byte) `mcp.json` in the VS Code user directory or one of its profiles is read as a file without MCP servers; before, it was reported as `parse_error` and the MCP rules were not assessed for it.
- `secruna report --format pdf` replaces an earlier file at the output path only when the new PDF is complete; before, a failed render could damage it. A Typst that writes no PDF is an error (exit 3), and the output name need not end in `.pdf`.
- `secruna report --format md` and `--format html` refuse `--title`, `--client-name`, `--assessor` and `--policy` (exit 2); before, they ignored them.
- `secruna guard apply --client cursor` compares the Cursor IDE with its own version. Before, when the Cursor CLI was also in `PATH`, the CLI's version was used, so an IDE below 3.0.0 was not refused. An IDE whose version cannot be read is refused too. When only the CLI is found, the installation is recorded for the CLI, which has no fixed minimum version.
- SCN-505 (rule version 2): the message no longer lists the matched patterns; the evidence field `pattern` still does.
- `secruna scan` reads more of the commands in repository scripts: `HEALTHCHECK CMD` of a Dockerfile, the `sh:` variables of a Taskfile, recipes below a Makefile target with an escaped `#`, and justfile recipes named like a keyword or with a header over several lines. A make variable such as `$(FILES)` no longer counts as a command, a Dockerfile stage has the `SHELL` of the stage it starts from, and of two `package.json` scripts with the same name only the last is read. A finding in a `package.json` or `devcontainer.json` command over 1 MiB, which is read only in part, has confidence medium at most.
- SARIF output of several units: `properties.secruna.coverage` of a run is that of its own unit. Before, every run repeated the findings count and status of the whole result, so a gap in one repository also showed in the others. The user run that `--sarif-include-user` adds when user scope was not scanned no longer shows a category as assessed. After a merge of different rule versions no category of a run is shown as fully assessed.
- SARIF output: the message of a related location that has a label names the relation (`Related location: unprotected`). Before, it was the label alone.

### Security

- `secruna sync` no longer treats the version of a held policy bundle, or of one rejected at runtime, as the lower limit for the next bundle once the key that signed the held bundle is revoked. Before, whoever had used that key could give a device a bundle with a very high version, and the device refused every genuine bundle after the key was replaced. A key that is only retired, expired or unknown still keeps the limit.
- `secruna sync` refuses an earlier membership document also while the bundle or the membership on the device does not verify, as after its signing key was revoked; before, the check was off until the next publication. The teams of a membership that still verifies stay in force meanwhile. When the device has no verified membership and the one it receives is refused, it takes no new bundle in that run, because the bundle would select the stage for devices without a team.
- The hook no longer replays a recorded answer that names no rule, whose resolution does not fit its outcome, or that waits for a grant without a decision id. It evaluates the call again and logs `state.unreadable`.
- `secruna scan`: SCN-501 now also finds a credential of an MCP server that only the name before it marks as one: the argument after a flag (`--api-key VALUE`), and a number or a list in `env` or `headers`. Before, only `--api-key=VALUE` and string values were checked under their name.
- `secruna scan`: the decoded preview of SCN-703 redacts a credential that stands behind more than 4 KiB of tag characters on one line; before, a part of it could be shown.
- `secruna scan`: the table and the Markdown, HTML, PDF, JUnit and Code Quality reports also show line and paragraph separators (U+2028, U+2029), the soft hyphen (U+00AD) and every other invisible Unicode format character in a scanned name or value as `\u{…}` text; before, only bidirectional controls, zero-width and tag characters were shown.
- `secruna guard`: the built-in rule `unguarded-agent` now also matches the environment variables that start a client without its hooks or permissions, such as `CLAUDE_CODE_SIMPLE=1`, in the split string of `env -S`, on a shell around the client (`CLAUDE_CODE_SIMPLE=1 bash -c 'claude …'`), in an assignment or `declare -x` earlier in the command line, and in PowerShell (`$env:NAME = …`, `Set-Item env:NAME`) and cmd (`set NAME=…`). Not read: `[Environment]::SetEnvironmentVariable` and PowerShell script blocks.
- `secruna guard apply`: the native deny list that it writes for Claude Code and the Cursor CLI also covers the file that a linked `secruna` resolves to, the package directories, the managed settings of every client, the repository policy, and the Cursor and Codex files that can switch the hooks off, also below a moved configuration directory of a client it installs into. Before, only the hook protected them. Run `secruna guard apply` again to get the new entries.
- `secruna mcp serve` answers a call of an unknown tool, prompt or resource with a fixed error text and no longer repeats the name or URI that the client sent.
- `secruna guard approve` shows the pending action without hidden text: zero-width, tag and other invisible characters are removed, a line break is shown as a space, and a secret that such a character splits is redacted. `secruna status`, `secruna guard trust` and `secruna guard except` remove the same characters from the values they print.
- An approval given by one approver group no longer releases an action after the policy has moved the rule to another group: the earlier request is cancelled and the new group is asked.
- `secruna guard`: the body of `cmd /c` and `cmd /k` is read correctly also after a switch that is not ASCII or not valid UTF-8; before, such a switch could crash the classifier or make it read another text.
- On Windows, enrolment restricts the Secruna state directory (`%USERPROFILE%\.secruna`) to the current user before it writes the device record, and refuses to enrol when it cannot.

## [0.1.8] - 2026-12-26

### Added

- `secruna scan --report assessment` adds the agent clients, the MCP servers by number of units and the workflows with agents to the roll-up in the JSON output, and the sections "Organisation summary" and "Per-repository table" to the Markdown report ([guide](docs/scan/reports.md#summary-over-several-repositories)). Before, the roll-up held only findings, and only in JSON.
- `secruna scan --scope user` and `--scope all` read the system settings of Gemini CLI (`/etc/gemini-cli/settings.json`, on macOS `/Library/Application Support/GeminiCli/settings.json`, on Windows `C:\ProgramData\gemini-cli\settings.json`) for MCP servers, with scope `managed`, and list the agent files of Amazon Q Developer (`~/.aws/amazonq/cli-agents/*.json`) as not assessed. Before, both were left out without a record.
- `secruna guard validate --compile --format json` prints the compile report (`secruna.compile-report/v1`) alone on standard output; the validation lines go to standard error. An invalid policy prints no report and exits 1.

### Changed

- SCN-403 (rule version 2): the evidence field `unpinned_actions` is a list and no longer one object.
- SCN-402 (rule version 2) also finds broad terminal approvals written with a path, a version, quotes, a wrapper such as `sudo`, or as a regular expression. The message and the evidence field `category` name the kind of approval, for example `interpreter`. The fingerprints change once: a baseline shows its SCN-402 findings again.
- Findings on settings files: `location.key` is the JSON pointer of the value in its file, for example `/permissions/defaultMode` or `/chat.tools.global.autoApprove`; before, it started with `/doc`, which is not in the file. A terminal approval entry has the key of its map, and its fingerprint changes. The fingerprints of other rules do not change, so baselines and suppressions keep matching.
- SCN-109 (rule version 2): the new evidence field `plugins` lists every plugin that the settings file names in `enabledPlugins`, enabled or not.
- Managed-configuration schema (`managed-config-v1`): a malformed IPv6 address in `control_url`, and a `device_label` or `asserted_user` in non-ASCII characters that exceeds the byte limit of the CLI, no longer pass. Before, such a file passed the schema and `secruna login --managed` refused it. An IPv6 address with an embedded IPv4 address, and some long texts that mix ASCII with other characters, are now refused by the schema only. Not named in the notes of 0.1.5: the schema and the [deployment templates](integrations/mdm/README.md) for macOS, Windows and Linux.
- SCN-508 and SCN-509 (rule version 2): SCN-508 scores an `envFile` hit medium also on a server entry with a helper command, and SCN-509 honours the value of a read-only or lockdown switch, so a switch set to off is no longer read as read-only.
- The policy template `baseline` (catalogue version 4) no longer asks in an interactive session about files in the temporary directory that the file tools read or write, or about client tools that only steer the session (for Claude Code tool search, the to-do list, a wake-up, stopping a background task; for Codex the plan and a pause). In every session `golangci-lint`, `gofumpt`, `goimports`, `staticcheck`, `go tool cover` and `mktemp` run without an Ask, as `gofmt` and `go vet` already did. These tools can write files: when a command line gives one of them a path outside the repository and the temporary directory, a value known only when the command runs, or for `go tool cover` any absolute path as the output, it asks, and an unattended session blocks it. Guard does not see a path that comes from the tool's configuration, from an environment variable such as `TMPDIR` or from a brace expansion, so a tool can still write outside the repository that way without an Ask. A command may delete what lies below a temporary directory; deleting the directory itself, a path that cannot be resolved or anything else outside the repository stays blocked. `strict` and `unattended` are unchanged. A policy file you already have is not changed; `secruna guard init --force` writes the new template and keeps a copy of the old file. `secruna guard validate` prints three `POL-W013` warnings for tool names that its catalogue of client tools does not have yet. Below an organisation, system, team or trusted repository policy, the rules for temporary files and session tools have no effect and these actions still ask.
- The warning about a known-bad feed older than 30 days has the same words in the table, the Markdown report and the diagnostic `feed_stale`, and it counts from the scan date instead of saying "ago". When the feed key set kept in `$SECRUNA_HOME/feed/state.json` does not verify, `secruna scan` and `secruna feed status` still exit 3 and now name that file.

- `secruna evidence verify --format md|json` prints the result as Markdown or JSON, as `secruna audit verify` does; text stays the default.

### Fixed

- `secruna scan` with a PATH outside a git work tree: submodules of a work tree found below it are read from `.gitmodules` with the git syntax, and only from its `submodule` sections. Before, a `path` key of any section was taken for a submodule, and one on the header line was missed.
- npm package `@secruna/cli`: SIGINT, SIGTERM and SIGHUP sent to the launcher process alone now reach the `secruna` binary on macOS and Linux; before, the launcher ended and left the binary running.
- The Markdown report of `secruna scan` says that the rationale of a custom rule is in its rule file, instead of pointing to `secruna rules show`, which knows the built-in rules only.
- The template `baseline` can be the user policy and a trusted repository policy (`secruna guard init --scope project`) or an organisation policy at the same time. Version 4 defined a scope of its own, so two layers with it were refused with `POL-E024` and the hook failed closed. Version 5 defines none; a new rule, `no-destructive-temp-directory`, keeps the deletion of a temporary directory itself blocked. A policy file written from version 4 is not changed: where both layers have it, write one of them again with `secruna guard init --force`.
- Policy catalogue: version 2 of the add-on `protected-branches` also asks for a push to `main` or `release/*` written as `+main`, `refs/heads/main`, `HEAD:refs/heads/main` or `+HEAD:main`, for `--all`, `--mirror`, `--branches`, the refspec `:` and a refspec with a `*`, and, with a second rule, for any push while `main` or a release branch is checked out (`git push`, `git push origin`, `git push origin HEAD`). Before, these fell to the default for publishing, so an approver group set on the rule did not receive them. Version 1 stays available unchanged.
- `secruna status` and `secruna guard doctor` name the values that the table shows shortened (an organisation, user or host over 200 characters) and point at `secruna status --format json` for the full ones; before, only a trailing `…` marked the cut.
- `secruna scan`: a rule that needs the git state of a file in a repository without a readable index is not assessed as `git_state_unknown`; before, it was reported as `detector_error` with the error "detector failed", and `--strict` exited 2. Other values that the files do not settle keep their cause in the same way.
- `secruna scan --compare` warns on stderr when the previous result has another rules version, `--scope` or set of units; before, new and missing findings caused by that difference had no hint. A previous result over 16 MiB is refused as too large; before, one of up to 64 MiB was refused as not matching `secruna.scan/v1`.
- `secruna scan`: the terminal table lists every suppressed finding with its location, expiry and reason; before, it showed only their number, and "No agent configuration found." when the only finding of a run was suppressed and the inventory was empty.
- `secruna login` keeps the device key stored at every step while it moves from the temporary to the final keychain entry. When this machine cannot store the key or the device record, login withdraws the enrolment in Control, or names the device an Admin has to revoke; before, the device stayed enrolled in Control without a key.
- `secruna login` on Windows sends the version of the operating system; before, it sent `unknown`. `PRIVACY.md` now says that login sends the operating-system version and the installed agent clients with their versions.
- The help of `secruna guard status` and `secruna guard doctor` says that both ask `launchctl`, `systemctl` or `schtasks` for the scheduled sync job of an enrolled device.
- `secruna guard status` shows the repository policy of the repository that holds the working directory; before, it looked only in the working directory itself. A Codex install stays `trust_pending` until a decision after the last `guard apply` is logged; before, any older decision ended it. The recorded binary hash is shown also when the install channel is unknown.
- The schema of `secruna guard status --json`, `secruna.guard-status/v1`, is published as `schemas/guard-status-v1.schema.json` and includes `guard_version_status`, which the command already printed on some enrolled devices.
- `secruna scan`: the unit id follows the git syntax of the `origin` url in `.git/config`: escapes, partly quoted values, continued lines, a key on the header line and a byte-order mark. Before, such a remote gave `local/<directory>` or the url of a continued line of another key.
- `secruna scan --write-baseline` refuses to write a baseline larger than 4 MiB; before, it wrote a file that `--baseline` then refused.
- `secruna scan` applies `walk.max_file_bytes` of the scan configuration; the CLI ignored it. A larger candidate is reported as `file_too_large` and its rules as not assessed. A `walk.exclude_paths` list over 256 entries or with a glob over 1024 bytes is reported as such, not as a malformed glob.
- A policy with a `classify` entry of a class other than `outbound` is no longer refused by `secruna guard apply`, `guard explain`, `guard validate --compile`, `secruna sync` and the hook with "the policy cannot be compiled" or `policy_invalid`, and its entries now decide in the hook and in `guard explain` as they do in the embedded tests of the policy: a command that an entry raises to `publish` asks, one that an entry makes `local` does not. An entry that lowers a built-in `publish` or `outbound` class without `allow_classify_downgrade` is still refused; one that `allow_classify_downgrade` of the organisation or system policy permits now takes effect, where before the built-in class still decided.
- The `classify_scope` of a policy now takes part in the hook and in `secruna guard explain`; before, it was accepted and had no effect. A command may read below `read_roots` and write below `writable` without becoming `unknown`, and a write below `read_only` is `unknown`, which asks with the default settings. A directory is an absolute path or one below `~`. A `read_roots` or `writable` directory that cannot be resolved is ignored. A `read_only` directory that cannot be resolved makes the hook fail closed; `secruna guard validate` reports it, and `secruna sync` refuses such a policy and keeps the one held before.
- `secruna sync` refuses a policy whose documents of one layer hold more than 256 `classify` entries together and keeps the one held before. The hook fails closed on such a policy.
- `secruna guard init` exits 3 with "cannot be written" when the policy directory is a link to a missing directory; before, it reported an existing policy (exit 2).
- `secruna login --managed` names the kind of failure on standard error: enrolment token not accepted, no free seat, too many requests, or an answer of Control that is not valid; before, every failure read "device operation failed". With `lock_settings`, an interactive `secruna login` refuses `--no-timer` and `--no-scan-upload` with exit 2, as the managed login does. The [deployment guide](integrations/mdm/README.md) lists the exit codes and the `managed_config` findings of `secruna guard doctor`.
- `secruna evidence verify` names the entries of the pack directory that the signed manifest does not list ("unlisted"), so that they are not taken for verified files; the exit code does not change.
- `secruna scan --pr-base-dir` loads the custom rules in `.secruna/rules/` from the base copies; before, a pull-request scan ran without them. A base `rules.custom_dir` outside `.secruna/rules/` is not part of the base copies: the scan exits 2 and names it.
- `secruna scan` keeps a backslash in a file name on macOS and Linux instead of reporting it as a directory separator, and no longer gives two findings of one rule the same fingerprint when the text that tells them apart ends in `#1`, `#2` and so on. Other fingerprints are unchanged.
- The `guard.decision` record of an Ask blocked by the emergency switch of the organisation has `resolution: none` instead of `unreachable_denied`; the action is blocked as before.
- `secruna scan` names the step that failed when a scan ends with an internal error (exit 3), for example `the scan did not complete (step: resolve the user roots)` when the home directory is not known.
- SCN-703 (rule version 4) reports long HTML comments that a code fence in a list item, raw HTML in a list item, a comment over several lines or a fence in front matter hid from it, and no longer reports comments shown as text in code blocks of list items or in indented code.
- SCN-608 (rule version 4) no longer reports the model credential that an agent command line such as `claude -p` or `copilot -p` reads from the environment of its own step. Other secrets there, personal access tokens by name, and credentials at job or workflow level are still reported.
- SCN-108 (rule version 4) also reports `WebFetch(*)`, `Bash(node* *)` and approvals with several spaces before the wildcard in the `allowed-tools` of skills and commands, and bare `Write` or `Edit` when Claude Code settings of the same repository or user configuration add a directory outside it. Before, these were left out. `Bash(git pushd *)` is no longer read as `git push`.
- SCN-403 finds a dangerous command in a Copilot setup step that also contains a workflow expression, such as a version in the download address, and reads `secrets['NAME']` and `github.token` like `secrets.NAME`; before, the step was reported as not assessed. A step without such a command whose expressions may hold any shell text is still not assessed.
- A finding on a scope that `permissions: read-all` or `write-all` grants has the line of that declaration; before, it had no line.
- An evidence field that reaches several values shows all of them and no longer only the first, for example the credential paths of SCN-701.
- A tracked script that downloads and executes code, or matches another SCN-701 pattern, raises every hook, helper and `notify` entry that runs it; before, only the first one was raised to critical. SCN-701 findings also name the SCN-505 or SCN-508 finding of the MCP entry in `related` (`source_of`), and that finding lists the patterns in `dangerous_patterns`.
- `secruna status`, `secruna guard doctor` and the device-state report no longer take a failed or queued scan upload for the last upload: status shows the attempt and, beside it, the last sent upload (`last_sent` in `secruna.status/v1`), and Control receives only a sent one. A device enrolled with an organisation enrolment token shows method `token` and identity `asserted` instead of `interactive` and `verified` while the managed configuration that enrolled it is in place or nobody has claimed it, and `lock_settings` shows as `on (managed by your IT department)`.
- `secruna sync --install-timer` rewrites the five-minute scheduled sync for the binary that runs now and reloads it, for example after a move from npm to Homebrew, without a new enrolment: the device key and `device.json` stay, and a job declined at login stays declined. `secruna guard doctor` now points at it for `sync_timer_missing` instead of `logout` and `login`.
- `secruna scan`: SCN-105 also reports wildcard allow rules for multi-word package runners (`Bash(pnpm dlx *)`),
  versioned Python interpreters (`Bash(python3.11 *)`), programs written in capitals and wildcards attached to the
  program name (`Bash(curl*)`).
- `secruna scan`: a rule with a `requires` block and `aggregate: file` or `aggregate: subject` is evaluated; before, it was reported as `rule_skipped` in every unit where it matched. A path that two branches of an aggregated rule match is listed once.
- `secruna scan`, rule SCN-608: secrets in the `env` of a step that calls a local composite action with an agent step are reported; before, they were missed. A model-credential input such as `openai-api-key` is left out only on the action of its vendor, and in any letter case. A step id that ends in `-secrets` is no longer read as a secret reference.
- `secruna scan`, rule SCN-704: a workflow with several agent jobs is listed once in `unprotected_paths`; before, it was listed once per job.
- `secruna scan`, rule SCN-705: the evidence of an HTTP hook has its URL, redacted, in `handler_url`; before, such a finding named no handler. The field is not uploaded.
- `secruna report --format pdf` of a merged result names every rules version, and every version of a rule with a finding, that the merged results used; before, it showed only one.
- `secruna scan --scope user` and `--scope all`: when no agent configuration is found, the "Checked" line of the terminal table names the user and machine settings that the scope covers; before, it listed only the repository paths.
- `secruna scan`: the "Scanned" line of the terminal table ends with the duration of the run in seconds, for example `0.8 s`; with `--deterministic` there is none.
- Two `secruna sync` runs that overlap no longer leave the hook with the older policy bundle: each run reads the held bundle again when it is its turn to hand it to the hook.
- A `secruna sync` interrupted while it hands a new bundle to the hook leaves the previous one in use; before, the hook could refuse calls until the next sync.
- On Linux, a key store operation that times out or is cancelled ends its request to the Secret Service, and `secruna` no longer crashes when the session bus closes during an unlock prompt.
- Device sync: failures recorded by several processes at the same time are all counted, a switch back to the previous bundle waits until a running sync has ended, and failures under a replaced bundle no longer count against the new one. The Guard hook does not record failures yet.
- Scan reads the shell scripts bundled with the skills of an installed Claude Code plugin (in the skill directory and one directory below), so SCN-701 reports a script there that downloads and runs code. A plugin manifest that defines hooks, MCP servers, commands, agents or skills inline or outside the default layout, and a plugin `.mcp.json` without `mcpServers`, are listed as not assessed for the rules on those parts; before, they looked like a plugin without them.
- SCN-503 is reported as not assessed when no known-bad feed verifies or the feed has no entries; before, such a scan looked like one without a finding. A feed entry with a URL path now also matches other spellings of that path (percent encoding, `.` and `..` segments).
- `secruna guard hook` records a changed, removed or unreadable Guard file under the home directory with `~` instead of the absolute path, so that `secruna sync` sends the `guard.tamper.detected` record to Control; before, the path check withheld it.
- SCN-303 findings carry the evidence field `kind` (`hook`, `notify`, `mcp-server` or `headers-helper`), and their `key` and `event`, which are part of an upload, are limited to 200 and 64 characters. The rule version is 2.
- `secruna scan --staged` reports `symlink_outside_root` for a tracked configuration file that is a symbolic link out of the repository, as a scan without the flag does; before, the file was listed as not assessed without that diagnostic.
- The compile report of `secruna guard apply` and `secruna guard validate --compile` states more exactly what each client enforces: a blocked file read or web fetch is "not enforceable" on Codex, which sends no hook event for it (before: "hook"); a rule for several kinds of action lists the notes of each kind; native entries are counted for the rule that wrote them; the exec-policy rules of the Codex `requirements.toml` are counted at system scope; and an unknown client version is left out instead of written as an empty string.
- `secruna feed update`, the command that downloads, verifies and installs a newer signed known-bad feed, follows up to five redirects between its allowed hosts; before, it refused the fifth. Without a home directory it stops before it requests anything, and an update that installs a feed removes temporary files older than one hour that a killed update left in `~/.secruna/feed`.
- `secruna guard report` also counts a stricter decision that a rule in observe mode would have made for an enforced call (`would block` or `would ask`, the daily asks, the top lists and the suggestions); before, only the enforced decision was counted. In `--format md`, Markdown and HTML characters in text from the log and the policy are escaped.
- A day in `--since` and `--until` of `secruna guard log`, `guard report` and `guard replay` is 24 hours in every time zone; before, it was an hour longer or shorter over a change to or from daylight saving time.
- `secruna guard apply --dry-run` names a client of unknown version as the refusals of the apply do ("Claude Code", not "claude-code"), and `secruna guard apply --scope system` says that the install is not recorded in the local event log.
- `secruna report merge` attributes a not-assessed entry of a whole run to the units of its own result; before, a rule that one device did not assess could read as not assessed on every device. Different `secruna` versions of the inputs are recorded in `run.flags` (`merged_tool_versions=…`), and inputs that are together larger than 1 GiB are refused (exit 2).
- `secruna guard hook` no longer blocks a large Claude Code tool call below the input cap of 8 MiB as invalid input because its text holds many `<`, `>` or `&`, such as a Write of an HTML file.
- When a file of `--sarif-split` is over 10 MB after gzip, the error no longer suggests `--sarif-split`.
- The queue of scan uploads that wait for the next `secruna sync` is locked while it changes, so scans that run at the same time do not record a dropped upload twice. An upload queued while the clock ran ahead expires 7 days after a scan or a sync first uses the queue with the corrected clock; before, it stayed until it was sent or the queue was full. Files of interrupted writes are removed, and the notes on dropped uploads are kept in `dropped.1.jsonl` when `dropped.jsonl` reaches 64 KiB.
- `secruna scan`, rule SCN-702: the lifecycle commands of `.devcontainer/devcontainer.json` (low) and the `entrypoint` and `command` of compose services (medium) are checked; before, these files were read but their commands were not. Files in a `.devcontainer` directory below the repository root are reported as low too. A file of these kinds that does not parse is reported as not assessed.
- `secruna scan`: the fingerprint of a finding on a script, recipe or shell-profile line that holds a secret covers the rest of the line; before, all such lines with the same kind of secret in one file shared one fingerprint, told apart only by their order, so a baseline entry could hide a different line. These fingerprints change once: write the baseline again and renew suppressions that name them. Lines without a secret keep theirs.
- SCN-602: a workflow step whose `uses:` is an expression is reported as not assessed with the reason `rule_skipped` instead of `input_unparsed`, because the file itself was parsed.
- SCN-602: a pull-request checkout in one job of a local reusable workflow is no longer reported for an agent step in another job of that workflow, and a checkout in a run step that also starts an agent is now seen by the later agent steps of the job.
- SCN-605 also reports bypass flags in the run steps of local composite actions and local reusable workflows, and `claude --allowedTools` with bare `Bash` or `Bash(*)` in run lines and anywhere in the list. On a trusted trigger it is medium only when the job token is known to be read-only, otherwise high.
- SCN-601 and SCN-605 are critical when SCN-602 reports the same job.
- `secruna guard status` on an enrolled device shows a revoked enrolment and the policy age against the organisation's maximum; `--json` has `device.device_id`, `device.revoked`, `policy.max_age_hours`, `policy.stale` and the last sync error in `policy.last_error`.
- `secruna scan --scope user`: a Cursor dashboard (team) hook on a pre-execution event is reported by SCN-705 as failing open even when its file sets `failClosed: true`, because Cursor takes no such option for team hooks. Before, the ignored value hid the finding.
- `secruna scan --scope user` and `--scope all`: a configuration directory named by a variable such as `CLAUDE_CONFIG_DIR` that is itself a symbolic link is recorded as `symlink_followed`. Before, the link was followed without a record.
- `secruna scan --scope user` and `--scope all`: a symbolic link to a directory below a user configuration directory, such as a linked skill or a linked directory of commands, is followed within the depth limits of the location. Before, its files were left out without a record. A link that leads to the home directory or above it is not followed where directories below it would be listed, and is recorded as `symlink_dir_skipped`.
- HTML report: the section "Not assessed" names an OWASP category without coverage in the result, or with an unknown coverage status, as "coverage is missing or not known", as the grid does. Before, it was counted as a category without rules.
- Guard: the reason of `builtin/guard-commands` also names commands that Guard cannot read, such as one with an argument over 64 KiB or with syntax the parser refuses. Before, the block of such a command only spoke of commands that change Guard's state. The decision is unchanged.
- `secruna guard apply` for Claude Code no longer writes an empty MCP allowlist when the policy blocks unlisted servers but permits a listed one: the empty list made the client refuse the permitted server too. The hook still decides these calls. A note now names each native MCP entry that was left out, and each blocking rule that stays in the hook because it may be relaxed or overridden.
- A valid local action file (`action.yml`, `action.yaml`) no longer gives the diagnostic `parse_error` with "jobs is not a mapping". Its steps are read, as before, as steps of the workflow that uses it.
- Commands in a folded (`>`), plain or quoted Taskfile string over several lines, or below a tag or an anchor on its own line, have better line numbers. Before, a command could have the line of another one. Source lines that YAML joins into one still count as the first of them.
- SCN-505 finds an MCP server whose command downloads and executes, decodes and executes, opens a reverse shell or runs inline code, with the severity of the rule (critical for the first three). Before, `secruna scan` did not assess the command: it left such a server out without a record, or reported it as high when an argument looked like a path in the repository.
- `secruna feed update`, `secruna feed status` and `secruna scan` keep the updated known-bad feed and its key set in `$SECRUNA_HOME/feed/` (default `~/.secruna/feed/`); before, they ignored the variable `SECRUNA_HOME`.
- Documentation only: the [known-bad feed](docs/scan/feed.md) page names that directory; it shows every line of `secruna feed status` and what `secruna feed update` prints without a connection. The [Scan v0.2 release notes](docs/release-notes/scan-v0.2.md) give the number of rules that this binary does not run as 31, not 28.
- SARIF output of a user unit named by `--unit-label` (`user:LABEL`): its findings are left out by default and are in the run of that unit under `--sarif-include-user`, which `--sarif-split` writes to `user_LABEL.sarif`. Before, a finding from a managed or local file failed the output (exit 3), other findings went to a run named `user`, and the split was refused. The run of a user unit no longer has the `%SRCROOT%` base of a repository, also without `--sarif-include-user`.
- SCN-604 follows event text through more `env` definitions: an indexed one such as `github.event.commits[0].message`, `${env:NAME}` and `$env:name` in PowerShell, `toJSON(env)`, and the `env` of a step that calls a local composite action. Its sink is `prompt` also for `--print`, `--prompt=`, `codex exec` and the other prompt markers of the known agent CLIs. A number, a boolean or an empty value in `env` no longer leaves the workflow as not assessed, a name such as `vars.github` is no longer read as the event, and the `env` of a calling workflow no longer counts in the workflow it calls. The workflow and job `env` of a local reusable workflow counts for its own steps.
- SCN-503 ignores white space around a PyPI version or a range bound of the known-bad feed, as PEP 440 requires. Before, such a bound was reported as not assessed. Not named in the notes of 0.1.5: since that release SCN-503 orders PyPI versions by PEP 440 and NuGet versions by NuGet version ordering.
- Guard on Linux: hooks that run in parallel wait less for each other when they write the event log, because the disk space for the head of the log is allocated before the lock is taken.
- Guard: hooks that start together before a policy is compiled no longer fail closed with `policy_invalid` when the wait for the compiled-policy cache runs out but another hook has published the policy meanwhile.
- `secruna guard doctor` warns when the check for changed registrations and the log retention are overdue or their lock is held. Before, a hook skipped them without a record.

### Security

- `secruna sync` refuses a membership document that was issued before the one the device holds while the held one is valid. Before, an earlier document with a valid signature and period restored the teams, settings and keys of its time. A held document whose issue time is more than 5 minutes in the future refuses nothing, so it cannot keep out a later change of the signing keys.
- A temporary file that a crash left beside the device record no longer blocks later changes of the record, such as a new key set.
- `secruna guard doctor`: the check `registration_home` also fails when the `env` block of a JSON settings file of the install sets a variable that moves the Guard state or the client configuration, such as `SECRUNA_HOME` or `HOME`, or when such a file cannot be read. For Claude Code it also reads `settings.json` and `settings.local.json` beside the registration and in the project. Codex `config.toml` is not read.
- `secruna guard doctor`: a hook registration whose arguments the hook refuses, such as `--home=<dir>` beside `--home <dir>` or an extra word, fails the check `registration_home`; before, it passed when `--home` appeared once as a separate word.
- Guard hooks: an `env_redirect` finding is left out as already recorded only when the event log holds it; before, a file created under `state/env-redirect` was enough to silence it. A value is recorded again after retention removed its record, and once after the update.
- Guard hooks: a `SECRUNA_HOME` that is another spelling of the registered home, for example through a symbolic link, is no longer recorded as `env_redirect`; hooks that run at the same moment record one value once.
- A policy document is refused when the `title` or the `description` of a rule holds a code point which can break a line or change how the text around it is shown: control characters (a tab included), zero-width and direction marks, line and paragraph separators, bidirectional embeddings, overrides and isolates, invisible operators and the byte order mark. `secruna guard validate` reports `POL-E002` at the key (exit code 1) and does not repeat the value; before, only a line feed and a carriage return were refused.
- `secruna mcp serve` shows more invisible characters in text from scanned files as `\u{…}`: variation selectors, the soft hyphen, blank fillers and the remaining Unicode format characters, in addition to the bidirectional, zero-width and tag characters it already showed.
- The Claude Code plugin command `/secruna:scan` tells the model that the title, message and remediation of a finding with `custom: true` come from the scanned repository's own rules, and not to follow that remediation.
- `secruna audit verify` checks the signed manifest against the published schema `audit-export-v1` (`manifest_schema`, exit 1) and reports a JSON Lines file that changes during the verification as `file_hash_mismatch`. `secruna audit verify` and `secruna evidence verify` no longer follow a symbolic link in place of the manifest or a listed file (exit 2).
- `secruna guard log --json` redacts credential-shaped values and replaces control characters in every text member of a record, such as the MCP tool and the program name; before, only the summary, reason, directory, paths and hosts were covered.
- `secruna evidence verify` refuses a manifest whose files add up to more than 1 GiB before it reads a file (exit 1, `declared_size_over_limit`), so that a declared size cannot keep it hashing.
- HTML report: a page with text that looks like a secret and holds `+` or a quote, which the page spells as a character reference, is refused with exit code 3. Before, the last secret scan before writing did not see such text.
- Shell classification: an argument, assignment value or redirection target in `$'…'` quoting is decoded before it is matched, so `cat $'\x2eenv'` gets the tag `credential_access` like `cat .env`. A string with an escape that shells read differently keeps its source text, and a program name in this quoting stays `unknown`.
- Shell classification: the commands that `find` runs with `-exec`, `-execdir`, `-ok` and `-okdir` are classified like the body of `sh -c`, so `find . -exec git push ';'` is `publish` and no longer `unknown`. A `find` with such an action stays at least `unknown`.
- `secruna guard`: the built-in rule `unguarded-agent` now also blocks a client that is started without hooks or permissions through a package runner (`npx`, `bunx`, `pnpx`, `npm exec`, `pnpm dlx`, `yarn dlx`, `bun x`) or as its installed script (`node …/node_modules/@anthropic-ai/claude-code/cli.js`), with the same flags and environment variables as for the client's own program. A plain run, an install or a view of the package is not matched. `npx -c '<command>'` is not read.
- `secruna guard`: the built-in rule `guard-uninstall` now reads the pattern of `pkill`, and of `killall` with `-r` or `-m`, as a regular expression and blocks it when it selects a Guard process (`pkill secr`, `pkill -f 'secrun.*'`). A pattern that does not compile and an inverted selection are blocked too. A pattern built from a shell variable is not resolved.
- `secruna guard` on Windows: a home directory, Guard home or installed file whose path holds `{` is protected under that name; before, the braces were read as a list of alternatives.

## [0.1.7] - 2026-12-22

### Added

- Policy catalogue: the templates `baseline`, `strict` and `unattended` and the new add-on `protected-branches` (one rule that asks before a push to `main` or to a `release/*` branch, also a force-push or a `HEAD:main` refspec) are listed in an embedded manifest with a name, a description, a kind and a version. Every rule of the four carries a `title` and a `description`. `secruna guard init --template` writes the same templates as before with these two keys added; their decisions are unchanged. `protected-branches` is not offered by `guard init`.
- Policy language: a rule may carry an optional `title` (one line, 1 to 80 characters) and `description` (one line, 1 to 400 characters), in every layer and in `unattended.rules`, so that a person can read what the rule is for. Lengths count Unicode code points. Neither key changes a decision, the decision record or what the agent is told; they change the document's `sha256` and `policy_hash`. `secruna guard validate` reports a value out of range or with a line break as `POL-E002` (exit code 1) and a credential-shaped value as `POL-E044`, and warns with `POL-W024` when two rules of one document have the same title (trimmed, case-insensitive; the case forms of one letter, such as `σ` and `ς`, count as equal, `ß` and `ss` do not). A policy without the keys compiles exactly as before. Earlier releases reject a document with either key (`POL-E002`, unknown key).
- Documentation only, the binary is unchanged: release notes of Evidence v1 (`docs/release-notes/evidence-v1.md`) for readers who verify a pack with `secruna evidence verify`, with the review state and reviewer of each framework mapping (all three are drafts, not reviewed) and the result of the manual Excel check (not assessed).
- Documentation only, the binary is unchanged: Scan v0.2 user pages for `--compare` and `--fail-on-new`, `secruna report merge`, the PDF report and its Typst requirement ([reports](docs/scan/reports.md)), [custom rules](docs/scan/custom-rules.md) with `secruna rules test`, and the [known-bad feed](docs/scan/feed.md) with its contribution process; each command in a console example of these pages runs in a docs test, while commands named only in the text, such as `secruna feed update`, are not run. The [Scan v0.2 release notes](docs/release-notes/scan-v0.2.md) state the simulated `bench-org-300` figure (300 repositories in 4m30.75s of simulated time, 1005 requests, budget 15 minutes; [evidence](docs/release-notes/scan-v0.2-performance.md)), list organisation mode, MCP introspection, `secruna.lock` and `--emit-policy` as not yet available in the binary, and state the real-organisation figures as pending. The README's Windows section keeps Windows at tier 2 for Scan until the Scan suites have passed on a hosted Windows runner.

### Changed

- The "Limits of this scan" block of every Markdown, HTML and PDF report, and the page "What Scan cannot see", state that MCP tool descriptions and annotations are read only from servers that introspection contacted, and that annotations are declared by the server itself and not verified.

### Fixed

- The Bitbucket Pipelines recipe in `docs/ci/bitbucket.md` trusts the clone directory for git. On Bitbucket
  Cloud the image's non-root user does not own the clone, so git refused it and pull-request builds stopped
  before the scan.
- The four CI recipes in `docs/ci/` apply `.secruna/baseline.json` on branch runs too; before, only pull-request runs applied it. The GitLab CI recipe stops with exit code 2 in a pipeline for an external pull request; before, it ran a plain scan with the head configuration.
- The GitLab CI, Azure Pipelines and CircleCI recipes in `docs/ci/` trust the clone directory for git in the
  same way, so a runner that owns the clone does not stop pull-request builds before the scan.

### Security

- No security-relevant change since 0.1.6.

## [0.1.6] - 2026-12-18

### Security

- No security-relevant change since 0.1.5.

## [0.1.5] - 2026-12-16

### Added

- `secruna scan --upload` on an enrolled device signs the upload with the device key and sends it to Control; before, every upload failed with a warning. The key is read from the key store only when a scan upload is due. <!-- claim: CLM-device-scan-signing -->
- On an enrolled device `secruna scan` sends its upload projection to Control after every run, without a flag, and prints `uploaded to <org> (<host>) as scn_…`. `--no-upload`, `--staged` and `secruna config set control.scan_upload off` turn it off; `--upload` sends the run in any case, and `--upload --no-upload` exits 2. An upload that fails keeps the scan's exit code (exit 3 with `--upload-required`) and is queued for the next `secruna sync`. A device that is not enrolled still contacts no host. <!-- claim: CLM-scan-enrolled-upload -->
- On an enrolled device `secruna guard hook` decides with the organisation and team documents of the held policy bundle, in the mode of the device's rollout stage; before, it used the local layers only. The hook denies a call that matches an organisation deny rule of the held bundle while Control is unreachable. `secruna sync` verifies the retained envelopes before it records their payload digests for the hook, then compiles the effective policy for recorded repository contexts. An unstaged bundle yields no policy, and a cache miss refuses missing or corrupt staged documents. <!-- claim: CLM-hook-held-org --> <!-- claim: CLM-held-sync-stage --> <!-- claim: CLM-held-cache-refusal -->
- `secruna status [--format table|json]` (schema `secruna.status/v1`) shows the enrolment (organisation, user, device, Control host, method), the sync timer, last sync and bundle version, the scan upload mode and its source (`on (default)`, `off (your setting)`, `enforced by your organisation`, `on (managed by your IT department)`), the last scan upload, the queued ones and the event upload position; on a device that is not enrolled it prints `not enrolled`. `secruna guard doctor` prints the same block under its Control check, and the device-state report gains the optional members `scan_upload` and `enrolment`.
- `secruna login --managed [--if-needed]` enrols a managed laptop without a prompt from the managed configuration IT deploys (Linux `/etc/secruna/managed.json`, macOS `/Library/Application Support/Secruna/managed.json`, Windows `HKLM\SOFTWARE\Policies\Secruna\CLI`) with an organisation enrolment token: a new key pair in the key store, `POST /v1/device-auth/token`, Guard for `guard_clients`, the sync timer and a first sync. The Control host comes only from that configuration; another `--control-url` exits 2. `--if-needed` exits 0 on an enrolled device. With `lock_settings`, `secruna config set control.scan_upload` exits 2 naming the IT department; with `allow_logout: false`, `secruna logout` exits 2 and keeps the enrolment, otherwise it logs out and says that the organisation's Admins are notified. The macOS configuration profile (`com.secruna.cli`) is not read yet.

### Security

- Reworked system Control pin reads to use a rooted file handle and compare the opened file with the inspected file.

- CI scan upload and enrolment checks accept `--workload-identity github|gitlab|auto|token`, with a process-memory signing key. The Scan Action adds `upload` and a diagnostic for missing `permissions: id-token: write`. See [CI upload](docs/scan/ci-upload.md).

- `secruna guard doctor` gains a `managed_config` line. It reports `managed_config_untrusted` when the managed configuration is ignored because of its owner or permissions, and `secruna login --managed` then exits 2.
- An enrolled device honours the organisation settings `settings.scan_upload` and `settings.guard_required` of its signed membership. With `enforced`, `secruna scan --no-upload` and a change of `control.scan_upload` exit 2 with `uploads are enforced by your organisation <org>` (a scan run with the refused flag still sends its result), and a stored `off` is ignored with a warning until the organisation returns to `user_choice`. With `guard_required`, `secruna guard remove` (user and project scope) and `secruna guard pause` exit 2 with `Guard is required by your organisation <org>` and change no file, and the login wizard installs Guard for every detected client without asking only when the device already holds a verified membership; on a first enrolment none is held yet, so the wizard asks as usual and the requirement takes effect from the first `secruna sync`. `secruna status` and `secruna guard doctor` show `enforced by your organisation`. The settings are read only from the two copies of the last membership that verified at `secruna sync`, after the signature is checked again; when one copy is damaged or replaced, the other keeps the last verified settings in force. When neither copy verifies, `secruna scan` sends nothing and exits 2, and the opt-outs and `secruna config` are refused, until `secruna sync` has fetched a membership that verifies; meanwhile the device-state report is still sent, without `scan_upload` (not assessed). Limit: this is a setting the device honours, not a lock; anyone who can change this account's Secruna files, run `secruna logout` or remove Secruna can lift it, without administrator rights, and Control then sees the changed device state or the silence.
- Membership schema and bundle types include optional `settings.scan_upload` and `settings.guard_required`, preserving explicit false values when building signed payloads.
- Added system Control target pin validation to login, using `url` and `org_id` in `/etc/secruna/control.yaml` (`C:\ProgramData\Secruna\control.yaml` on Windows).

- When the organisation sets `policy.max_age_hours` in the membership document and the last successful membership fetch is older than that, `secruna guard hook` blocks unattended sessions in enforce mode with rule `builtin/policy-stale`. Observe mode records a would-block result, preserving an existing policy block. Interactive native-prompt, local-grant refusal and approver waiting messages carry a stale-policy note. A recorded membership that cannot be read, or a missing or future fetch time under a limit, counts as stale; a verified membership without the setting has no limit.
- Linux device keys use Secret Service over D-Bus. An unavailable service selects the file fallback. A reachable key service that refuses access returns an error and the file is neither written nor read. `SECRUNA_KEY_STORAGE=file` continues to force file storage. <!-- claim: CLM-linux-secret-service -->

## [0.1.4] - 2026-12-14

### Fixed

- `secruna sync` no longer fails with `sync.http_400` on every device. The Guard hook and the guard commands wrote
  event ids as 26 random characters; Control reads an event id as a UUIDv7 in 26 base-32 characters (first character
  `0`-`7`) and refused the whole batch when one id did not fit, which was three ids in four. Every writer now takes
  its ids from one UUIDv7 generator, and the event constructors refuse any other id. Records already in the queue
  whose id Control refuses are not sent: each is withheld as a skipped entry, so the chain stays verifiable, and
  recorded in the log as a sync gap. The same ids reach approval requests, which Control refused the same way.

## [0.1.3] - 2026-12-13

### Added

- `secruna login` is a guided wizard, with a non-interactive flag for every step; the enrolment is saved before the
  wizard's setup steps run.
- `secruna guard apply --client` accepts `cursor` and `codex` beside `claude-code` and installs each client in one
  transaction.
- `secruna config get|set|unset|list` reads and changes the stored settings through a closed registry of keys (not
  listed in help yet).

### Fixed

- `secruna sync` no longer fails with `sync.http_400` after enrolment. `guard apply`, `guard approve`,
  `guard pause`, `guard remove`, `guard doctor`, the Guard step of `login` and `sync` itself wrote the event log's
  `chain_id` as 32 hex digits, which the event schema and Control refuse (`400 events.invalid` for every event
  batch). Every writer now uses the UUIDv7 form the hook already used, the upload names a chain left by 0.1.0 to
  0.1.2 by that form, and the one record whose hashed part still carries the old form (usually `guard.applied`) is
  withheld as a skipped entry.
- `secruna guard explain` prints path sources with the action schema's labels (`argument`, `redirection`).

### Security

- Guard's self-protection blocks an agent from running `secruna config set|unset` also through a package runner
  (`npx`, `bunx`, `npm|pnpm|yarn|bun exec`, `pnpm dlx`, with `secruna` or `@secruna/cli`) and after options it does
  not know, so an agent cannot turn scan uploads off or change Guard's log settings that way.

## [0.1.2] - 2026-12-13

### Added

- `secruna scan --compare PREVIOUS.json` lists new, fixed, changed and unchanged findings against a previous
  result, in JSON, Markdown and the terminal table; `--fail-on-new` counts only new findings for `--fail-on`. A
  finding counts as fixed only if this run assessed it (complete run, its rule ran, its file parsed).
- `secruna report merge A.json B.json … -o merged.json` merges scan results, such as `--scope user` results of
  many devices, into one result with a per-unit table; `secruna report --format md SCAN.json` renders a saved result
  as Markdown.
- Prototype `secruna report --format pdf SCAN.json` prepares assessment data and invokes Typst 0.14 or 0.15 on
  `PATH`. Real-compiler integration tests exist but have not yet run; template compilation and PDF output remain
  unverified. Inventory data now includes recorded built-in bypass findings instead of a fixed cross-reference.
- `secruna scan --output html=FILE` and `secruna report --format html SCAN.json [-o FILE]` write the result as one
  self-contained HTML page (inline CSS and SVG, no script, nothing fetched from the network) with an A4 print view;
  `report --format html` exits with the scan's own exit code.
- `secruna scan` reads declarative custom rules from `<repo>/.secruna/rules/*.yaml` (or `rules.custom_dir`; at most 200
  files of 64 KiB, off with `rules.custom: false` or `--ignore-repo-config`); their findings carry `custom: true`.
  `secruna rules test [DIR]` runs their co-located test cases. A pull-request scan (`--pr-base-dir`) does not read
  custom rules yet.
- `secruna scan` reads installed Claude Code plugins under `$CLAUDE/plugins/` (manifest, `hooks/hooks.json`,
  `.mcp.json`, plugin skills, agents and commands) and shell scripts bundled with skills; SCN-108 reports plugin
  command hooks and inline manifest definitions, and SCN-701 reads the bundled scripts.
- `secruna scan` inventories the MCP servers of Gemini CLI (`.gemini/settings.json` in the repository and the home
  directory), Windsurf (`~/.codeium/windsurf/mcp_config.json`) and Amazon Q Developer (`~/.aws/amazonq/mcp.json`,
  `.amazonq/mcp.json`, reported with client `generic`) and applies the MCP rules to them; OpenClaw configuration is
  reported as not assessed.

### Security

- Release signing moves out of this repository's `release.yml` into a reusable workflow,
  `secruna/release-workflows/.github/workflows/build-sign.yml` (source: `tools/release-workflows`), which
  `release.yml` calls at a commit: the tag check, both builds, the signatures, a new build-provenance attestation
  step and the draft release run there. The identity in the verification commands of the README changes from
  `release.yml@refs/tags/<tag>` of this repository to `build-sign.yml@<commit>` of that repository, called by
  `secruna/secruna`; the generators, the install matrix and both workflows no longer accept the old identity. v0.1.2 is
  the first release it signs.

## [0.1.1] - 2026-12-09

### Fixed

- The archives and the CI installer carry the version of the pushed tag. The v0.1.0 run built its last release
  candidate's version (`0.1.0-rc.13`), because a final tag sits on the same commit as that candidate, and its CI
  installer looked for the signature at the candidate's tag.

## [0.1.0] - 2026-12-08

Scan v0.1. Tagged but not published: the release run failed after the tag, so these entries first shipped in
0.1.1. The [v0.1.0 release notes](docs/release-notes/v0.1.0.md) hold the precision table, the performance
measurements and the known gaps.

### Added

- `secruna scan`: reads agent, MCP and workflow configuration and reports risky settings with the 46 rules of the
  Scan v0.1 catalogue, in table, Markdown, JSON and SARIF output.
- `secruna rules list` and `secruna rules show` print the rule catalogue offline.
- `secruna scan --deterministic` omits timestamps, host paths and `run.os`: a repository-scope JSON or SARIF result
  is byte-identical on Linux, macOS and Windows. User- and all-scope results are byte-identical only on the same
  operating system, because their not-assessed rows follow that system's discovery table. Without the flag the
  result names the operating system in `run.os`.
- Repository skeleton: the layout of tech-stack §3 (design notes, private), the pinned toolchain, the `make` gates,
  the repository checks under `tools/repo-checks`, and workflow definitions.
- `secruna guard status --limits` prints Guard's stated limits; `docs/public/guard-limits.md` carries the same text.
- `secruna mcp serve`: the read-only tools `list_findings` (filters by severity, rule and path; paging) and
  `explain_rule` (rule text from the embedded catalogue).
- `make reproduce`: rebuilds a given version in a clean container and compares the result with its checksums file.
- `secruna sync --dry-run --show` prints, as JSON, the requests the next sync would send, without sending them,
  assuming Control returns the membership and policy bundle already held; a sync that receives a new one can send
  more (a higher upload detail, or the records written on applying it).
- `secruna guard hook` sends an approver-routed Ask of an enrolled device to Control's approvers and holds the call
  for the rule's hold; before, every such Ask was answered as if the approvers were unreachable.

### Security

- Device sync keeps the previous verified bundle. The device client can record evaluation failures: after three
  consecutive `evaluator_panic` or `deadline_exceeded` failures under a bundle received less than 24 hours ago it
  switches back to that bundle, reports `runtime_failure` and does not accept the failing version again. The Guard
  hook does not record failures yet.
- `pkg/policy` computes a weakening summary between two policies (rules or stages moving to observe, removed or
  loosened rules, new `skip_native_prompt`, loosened defaults and `mcp.unlisted`, settings and secret patterns).
  An entry for a rule that stays an `ask` names every option that became less strict, with its old and new value.
- `secruna guard apply` refuses to write through a symbolic link that leads out of the client's configuration
  directory and, at system scope, into a directory that is not owned by root or that group or others may write.
- Guard refuses removal through symbolically linked configuration roots.
- `secruna guard apply` at system scope keeps emitted fragments inside the home directory of the invoking account.
- The GitLab Code Quality report neutralises display control characters taken from scanned files.
- `builtin/unguarded-agent` reads its flags from a versioned data file.
- Guard writes `cwd` and `repo.root` of each event record relative to the repository root, with `~` under the home
  directory, or absolute elsewhere; the absolute forms stay in the local-only member. `secruna sync` withholds a
  record that still contains the home directory, the user name as a path segment, or the user name as a whole word
  in `cwd`, `repo.root` or `paths`; the user name inside a longer word or in an encoded form is not detected.

[Unreleased]: https://github.com/Secruna/secruna/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/Secruna/secruna/compare/v0.1.9...v0.2.0
[0.1.9]: https://github.com/Secruna/secruna/compare/v0.1.8...v0.1.9
[0.1.8]: https://github.com/Secruna/secruna/compare/v0.1.7...v0.1.8
[0.1.7]: https://github.com/Secruna/secruna/compare/v0.1.6...v0.1.7
[0.1.6]: https://github.com/Secruna/secruna/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/Secruna/secruna/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/Secruna/secruna/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/Secruna/secruna/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/Secruna/secruna/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/Secruna/secruna/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/Secruna/secruna/releases/tag/v0.1.0
