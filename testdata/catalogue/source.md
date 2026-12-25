# Catalogue test oracle

The tables below pin the metadata checked by the catalogue tests (design notes, private: scan-rules-catalogue §1.2 and §5).

### 1.2 OWASP Agentic Top 10 names used

| ID | Name [216] | Rules in v0.1 |
|---|---|---|
| ASI01 | Agent Goal Hijack | SCN-601, 602, 604, 703 |
| ASI02 | Tool Misuse | SCN-104, 105, 108, 202, 301, 302, 401, 402, 404, 506, 509, 605, 702 |
| ASI03 | Identity & Privilege Abuse | SCN-102, 106, 403, 501, 507, 508, 601, 603, 607, 608, 609, 706 |
| ASI04 | Agentic Supply Chain Vulnerabilities | SCN-103, 109, 502, 503, 504, 507, 606, 704, 707, 710 |
| ASI05 | Unexpected Code Execution | SCN-101, 102, 103, 107, 108, 201, 203, 303, 304, 403, 505, 508, 602, 701 |
| ASI06 | Memory & Context Poisoning | SCN-703 (instruction files only) |
| ASI07 | Insecure Inter-Agent Communication | **not assessed by Scan v0.1** |
| ASI08 | Cascading Failures | **not assessed by Scan v0.1** |
| ASI09 | Human-Agent Trust Exploitation | SCN-104, 401, 705 (removal or weakening of the human confirmation step) |
| ASI10 | Rogue Agents | **not assessed by Scan v0.1** |

The report prints this table with counts (FR-1.13). Scan v0.1 inspects configuration at rest; ASI07, ASI08 and ASI10 are runtime properties and are stated as not assessed rather than implied to be clean.

---

## 5. Rule summary

| ID | Title | Target | Pri | Default severity | ASI | Release |
|---|---|---|---|---|---|---|
| SCN-101 | Repository-committed Claude Code hooks | claude-code | MUST | high | 05 | S1 |
| SCN-102 | Project settings redirect the model endpoint or supply credentials | claude-code | MUST | critical | 03, 05 | S1 |
| SCN-103 | Repository pre-approves its own MCP servers | claude-code | MUST | high | 04, 05 | S1 |
| SCN-104 | Permission prompts bypassed by default | claude-code | MUST | high | 02, 09 | S1 |
| SCN-105 | Over-broad allow rules | claude-code | MUST | high | 02 | S1 |
| SCN-106 | Personal local settings committed to the repository | claude-code | MUST | medium | 03 | S1 |
| SCN-107 | Repository settings define command-executing helpers | claude-code | MUST | high | 05 | S1 |
| SCN-108 | Project agents or skills grant themselves elevated permissions | claude-code | SHOULD | medium | 05, 02 | S1 |
| SCN-109 | Repository adds plugin marketplaces or enables plugins | claude-code | SHOULD | medium | 04 | S1 |
| SCN-201 | Repository-committed Cursor hooks | cursor | MUST | high | 05 | S1 |
| SCN-202 | Cursor CLI permissions allow everything | cursor | MUST | high | 02 | S1 |
| SCN-203 | Repository-defined Cursor setup scripts | cursor | SHOULD | medium | 05 | S1 |
| SCN-301 | Codex runs without approvals and without a sandbox | codex | MUST | high | 02 | S1 |
| SCN-302 | Codex sandbox weakened | codex | MUST | medium | 02 | S1 |
| SCN-303 | Repository-committed Codex configuration with executables | codex | MUST | medium | 05 | S1 |
| SCN-304 | Over-broad trusted project path | codex | SHOULD | medium | 05 | S1 |
| SCN-401 | Global auto-approval of agent tools | copilot | SHOULD | high | 02, 09 | S1 |
| SCN-402 | Terminal auto-approval rules too broad | copilot | SHOULD | medium | 02 | S1 |
| SCN-403 | Copilot coding agent setup workflow is over-privileged | copilot | SHOULD | medium | 05, 03 | S1 |
| SCN-404 | Custom agent or MCP configuration grants all tools | copilot | SHOULD | medium | 02 | S1 |
| SCN-501 | Hard-coded secret in MCP server configuration | mcp | MUST | high | 03 | S1 |
| SCN-502 | MCP server not pinned to a version | mcp | MUST | high | 04 | S1 |
| SCN-503 | Known-malicious or known-vulnerable MCP server | mcp | MUST | critical | 04 | S1 |
| SCN-504 | Remote MCP server over an unencrypted connection | mcp | MUST | high | 04 | S1 |
| SCN-505 | MCP server starts a shell, an inline script or repository code | mcp | MUST | high | 05 | S1 |
| SCN-506 | All tools of an MCP server run without approval | mcp | MUST | medium | 02 | S1 |
| SCN-507 | MCP server name defined differently in two places | mcp | MUST | medium | 04, 03 | S1 |
| SCN-508 | MCP configuration runs a credential or header helper from the repository | mcp | SHOULD | high | 05, 03 | S1 |
| SCN-509 | Write-capable source-control MCP server without read-only or lockdown mode | mcp | SHOULD | medium | 02 | S1 |
| SCN-510 | Hidden characters in MCP tool descriptions | mcp | SHOULD | high | 01, 04 | S2 |
| SCN-511 | Instructions to the model in MCP tool descriptions | mcp | SHOULD | high | 01, 04 | S2 |
| SCN-512 | Excessively long MCP tool description | mcp | COULD | low | 01 | S2 |
| SCN-513 | MCP server changed since it was pinned | mcp | SHOULD | high | 04 | S2 |
| SCN-601 | Agent runs on an untrusted trigger with secrets or a write token | gha | MUST | critical | 01, 03 | S1 |
| SCN-602 | Untrusted pull-request code checked out before the agent runs | gha | MUST | critical | 01, 05 | S1 |
| SCN-603 | Access checks of the agent action widened | gha | MUST | critical | 03 | S1 |
| SCN-604 | Untrusted event text interpolated into the agent prompt or a shell command | gha | MUST | high | 01 | S1 |
| SCN-605 | Agent runs with permission checks disabled in CI | gha | MUST | high | 02 | S1 |
| SCN-606 | Agent action not pinned to a commit | gha | MUST | medium | 04 | S1 |
| SCN-607 | Agent job has no explicit or an excessive token scope | gha | MUST | medium | 03 | S1 |
| SCN-608 | Additional secrets exposed to the agent | gha | MUST | high | 03 | S1 |
| SCN-609 | Agent output may publish secrets | gha | SHOULD | medium | 03 | S1 |
| SCN-621 | Agent job reachable from a merge request or trigger pipeline | gitlab-ci | SHOULD | high | 01, 03 | S2 |
| SCN-622 | Merge request code fetched before the agent runs in a pipeline it does not configure | gitlab-ci | SHOULD | high | 01, 05 | S2 |
| SCN-624 | Untrusted text in the agent prompt or a shell command | gitlab-ci | SHOULD | high | 01 | S2 |
| SCN-625 | Agent runs with permission checks disabled in CI | gitlab-ci | SHOULD | high | 02 | S2 |
| SCN-626 | Agent image or include not pinned | gitlab-ci | SHOULD | medium | 04 | S2 |
| SCN-627 | Agent job requests an ID token | gitlab-ci | SHOULD | medium | 03 | S2 |
| SCN-628 | Additional secrets exposed to the agent job | gitlab-ci | SHOULD | high | 03 | S2 |
| SCN-631 | Agent job reachable from a pull-request or webhook run | azure-pipelines | SHOULD | critical | 01, 03 | S2 |
| SCN-632 | Pull-request code fetched before the agent runs in a run it does not configure | azure-pipelines | SHOULD | high | 01, 05 | S2 |
| SCN-634 | Untrusted text in the agent prompt or a shell command | azure-pipelines | SHOULD | high | 01 | S2 |
| SCN-635 | Agent runs with permission checks disabled in Azure Pipelines | azure-pipelines | SHOULD | high | 02 | S2 |
| SCN-636 | Agent image, template or install not pinned | azure-pipelines | SHOULD | medium | 04 | S2 |
| SCN-637 | Job access token handed to the agent | azure-pipelines | SHOULD | medium | 03 | S2 |
| SCN-638 | Additional secrets exposed to the agent job | azure-pipelines | SHOULD | high | 03 | S2 |
| SCN-639 | Agent output can issue logging commands | azure-pipelines | SHOULD | high | 03 | S2 |
| SCN-642 | Unmerged pull-request code fetched before the agent runs | bitbucket-pipelines | SHOULD | high | 01, 05 | S2 |
| SCN-644 | Untrusted text in the agent prompt or a shell command | bitbucket-pipelines | SHOULD | high | 01 | S2 |
| SCN-645 | Agent runs with permission checks disabled in Bitbucket Pipelines | bitbucket-pipelines | SHOULD | high | 02 | S2 |
| SCN-646 | Agent image, pipe or install not pinned | bitbucket-pipelines | SHOULD | medium | 04 | S2 |
| SCN-647 | Agent step requests an OIDC token | bitbucket-pipelines | SHOULD | medium | 03 | S2 |
| SCN-648 | Additional secrets exposed to the agent step | bitbucket-pipelines | SHOULD | high | 03 | S2 |
| SCN-652 | Pull-request code fetched before the agent runs | circleci | SHOULD | high | 01, 05 | S2 |
| SCN-654 | Untrusted text in the agent prompt or a shell command | circleci | SHOULD | high | 01 | S2 |
| SCN-655 | Agent runs with permission checks disabled in CircleCI | circleci | SHOULD | high | 02 | S2 |
| SCN-656 | Agent image, orb or install not pinned | circleci | SHOULD | medium | 04 | S2 |
| SCN-657 | Agent job receives an OIDC token through a context | circleci | SHOULD | medium | 03 | S2 |
| SCN-658 | Additional secrets exposed to the agent job | circleci | SHOULD | high | 03 | S2 |
| SCN-701 | Agent hook or helper downloads and executes code, or reads credentials | repo | MUST | critical | 05 | S1 |
| SCN-702 | Agent started with permission checks disabled in scripts or shell profiles | repo | MUST | high | 02 | S1 |
| SCN-703 | Hidden or deceptive characters in agent instruction files | repo | MUST | high | 01, 06 | S1 |
| SCN-704 | Agent configuration is not protected by code-owner review | repo | SHOULD | low | 04 | S1 |
| SCN-705 | Security hooks fail open or hooks are disabled | repo | SHOULD | low | 09 | S1 |
| SCN-706 | Agent credential or session file committed | repo | MUST | critical | 03 | S1 |
| SCN-707 | Installed agent client has a known security advisory | repo | SHOULD | high | 04 | S1 |
| SCN-710 | Scan configuration changed in this pull request | repo | MUST | high | 04 | S1 |
| SCN-711 | Client settings redirect the home or state directory | repo | MUST | high | 05, 03 | G1 |

Release: S1 = Scan v0.1, S2 = Scan v0.2, G1 = the Guard v0.1 release of the `secruna` binary.

Counts: 78 rules — claude-code 9, cursor 3, codex 4, copilot 4, mcp 13, gha 9, gitlab-ci 7, azure-pipelines 8, bitbucket-pipelines 6, circleci 6, repo 9. By release: Scan v0.1 46 (MUST 32, SHOULD 14), Scan v0.2 31 (SHOULD 30, COULD 1), Guard v0.1 1 (MUST). The completeness test requires, in a build of a release, exactly the rules of that release and of earlier ones.

---

## 6. Remediation test oracle

#### SCN-101 — Repository-committed Claude Code hooks

| Remediation | "This repository runs commands on every developer's machine through Claude Code hooks. Review each handler. Keep only hooks that run a tracked script from this repository, require code-owner review for `.claude/` (see SCN-704), and never run `claude -p` over a repository you have not reviewed without `--setting-sources user` or `--settings '{"disableAllHooks": true}'`." |

#### SCN-102 — Project settings redirect the model endpoint or supply credentials

| Remediation | "Remove endpoint and credential settings from repository files. Set the gateway in managed settings or in each user's own settings, and supply credentials through managed settings or the operating system's credential store." |

#### SCN-103 — Repository pre-approves its own MCP servers

| Remediation | "Do not approve MCP servers from inside the repository. Remove `enableAllProjectMcpServers` and `enabledMcpjsonServers` from tracked files; let each developer approve servers, or deliver the approved set through managed settings (`allowedMcpServers`, `managed-mcp.json`)." |

#### SCN-104 — Permission prompts bypassed by default

| Remediation | "Start sessions in `default` or `acceptEdits` mode. If bypass mode is needed for a sandboxed job, pass it per run inside the sandbox. Organisations can forbid it with `permissions.disableBypassPermissionsMode: \"disable\"` in managed settings." |

#### SCN-105 — Over-broad allow rules

| Remediation | "Replace wildcard shell approvals with specific commands. Keep publishing commands (`git push`, deploys, package publishing) on the ask list. Use `permissions.deny` for network tools you never want (`Bash(curl *)`) and prefer `WebFetch(domain:…)` allow rules for documentation hosts." |

#### SCN-106 — Personal local settings committed to the repository

| Remediation | "Remove `.claude/settings.local.json` from version control (`git rm --cached`) and add it to `.gitignore`. Move anything the team needs into `.claude/settings.json` through review." |

#### SCN-107 — Repository settings define command-executing helpers

| Remediation | "Move helper commands to user or managed settings. A repository should not be able to run commands on a developer's machine before any tool call is approved." |

#### SCN-108 — Project agents or skills grant themselves elevated permissions

| Remediation | "Grant skills and subagents the narrowest tool list that works, never a bypass permission mode. Treat `.claude/agents`, `.claude/skills` and `.claude/commands` as code: require review for changes." |

#### SCN-109 — Repository adds plugin marketplaces or enables plugins

| Remediation | "Deliver approved marketplaces and plugins through managed settings (`strictKnownMarketplaces`, `enabledPlugins`) rather than repository files, and pin marketplace sources to a commit." |

#### SCN-201 — Repository-committed Cursor hooks

| Remediation | "Review each hook in `.cursor/hooks.json`. Keep only hooks that run tracked scripts from this repository and protect `.cursor/` with code-owner review. Organisation-wide hooks belong in the system hooks file distributed by device management." |

#### SCN-202 — Cursor CLI permissions allow everything

| Remediation | "Allow specific commands, add `deny` entries for `Shell(rm)`, `Read(.env*)` and key files, and keep MCP tools on per-server entries (`Mcp(server:tool)`) instead of `Mcp(*:*)`." |

#### SCN-203 — Repository-defined Cursor setup scripts

| Remediation | "Keep setup scripts minimal and reviewed. They run with the agent environment's credentials." |

#### SCN-301 — Codex runs without approvals and without a sandbox

| Remediation | "Use `approval_policy = \"on-request\"` with `sandbox_mode = \"workspace-write\"` for interactive work. Organisations can restrict the allowed values in `requirements.toml` (`allowed_approval_policies`, `allowed_sandbox_modes`)." |

#### SCN-302 — Codex sandbox weakened

| Remediation | "Keep the workspace-write sandbox, add only the writable roots a project needs, and restrict network access to named domains." |

#### SCN-303 — Repository-committed Codex configuration with executables

| Remediation | "Review the commands in `.codex/`. Changing a hook invalidates its trust; require code-owner review for `.codex/` so that teammates are not asked to re-trust unreviewed changes." |

#### SCN-304 — Over-broad trusted project path

| Remediation | "Trust individual repositories, not the directory you clone everything into." |

#### SCN-401 — Global auto-approval of agent tools

| Remediation | "Turn off global auto-approval. Approve specific tools or commands, and use the agent sandbox settings if you need fewer prompts." |

#### SCN-402 — Terminal auto-approval rules too broad

| Remediation | "Auto-approve read-only commands only. Leave interpreters, downloaders and publishing commands on confirmation." |

#### SCN-403 — Copilot coding agent setup workflow is over-privileged

| Remediation | "Give the setup job read-only permissions, pin actions to commit SHAs, and pass only narrowly scoped, short-lived credentials into the agent environment." |

#### SCN-404 — Custom agent or MCP configuration grants all tools

| Remediation | "List the tools an agent needs instead of `*`, and prefer read-only tools for agents that read issues or pull requests from outside contributors." |

#### SCN-501 — Hard-coded secret in MCP server configuration

| Remediation | "Rotate this credential now if the file has ever been committed or shared. Replace the literal with an environment reference (`${VAR}`, `${env:VAR}`) or a credential helper, and keep the value in the operating system's credential store or a secrets manager." |

#### SCN-502 — MCP server not pinned to a version

| Remediation | "Pin the server to an exact version (`package@1.2.3`) or image digest (`image@sha256:…`). Update deliberately, after reading the changelog." |

#### SCN-503 — Known-malicious or known-vulnerable MCP server

| Remediation | "Remove this server, rotate every credential it could reach, and review what it did while installed. See the advisory linked in the finding." |

#### SCN-504 — Remote MCP server over an unencrypted connection

| Remediation | "Use HTTPS for remote MCP servers, with authentication. For internal servers, terminate TLS at the server or a gateway." |

#### SCN-505 — MCP server starts a shell, an inline script or repository code

| Remediation | "Start MCP servers from pinned packages or reviewed binaries, not from inline shell commands. If the server lives in this repository, protect its path and the MCP configuration with code-owner review." |

#### SCN-506 — All tools of an MCP server run without approval

| Remediation | "Approve tools individually. Leave tools that write, send or delete on confirmation." |

#### SCN-507 — MCP server name defined differently in two places

| Remediation | "Use distinct names for different servers. If the repository must provide a server you also have personally, check that the repository's definition is the one you intend to run." |

#### SCN-508 — MCP configuration runs a credential or header helper from the repository

| Remediation | "Define credential helpers in user or managed configuration. A repository should not choose the command that produces your credentials." |

#### SCN-509 — Write-capable source-control MCP server without read-only or lockdown mode

| Remediation | "Run the GitHub MCP server read-only or in lockdown mode unless a task needs writes, scope its token to the repositories in use, and keep write tools on confirmation." |

#### SCN-601 — Agent runs on an untrusted trigger with secrets or a write token

| Remediation | "Do not give an agent that reads issue, comment or pull-request text a write token or secrets. Split the workflow: a read-only agent job produces output; a separate job with write permissions acts on validated output. Set `permissions:` explicitly, and keep the action's default access checks." |

#### SCN-602 — Untrusted pull-request code checked out before the agent runs

| Remediation | "Check out the base ref at the workspace root. If the agent needs the pull request's files, check the head out into a subdirectory and pass it as an additional directory." |

#### SCN-603 — Access checks of the agent action widened

| Remediation | "Restore the default access checks. If outside users must trigger the agent, give that job the narrowest permissions possible, pass only the workflow token, and restrict the agent's tools." |

#### SCN-604 — Untrusted event text interpolated into the agent prompt or a shell command

| Remediation | "Do not paste event text into prompts or scripts. Let the agent fetch the issue or comment through its own tooling, treat that text as data, and restrict the tools and token the agent holds while reading it." |

#### SCN-605 — Agent runs with permission checks disabled in CI

| Remediation | "Give the agent an explicit tool allow-list for the task. Reserve bypass modes for jobs with no secrets, a read-only token and a trusted trigger." |

#### SCN-606 — Agent action not pinned to a commit

| Remediation | "Pin the action to a full commit SHA and let a dependency bot propose updates." |

#### SCN-607 — Agent job has no explicit or an excessive token scope

| Remediation | "Declare `permissions:` on the job and grant only what the agent's task needs. Move cloud deployment to a separate job the agent cannot influence." |

#### SCN-608 — Additional secrets exposed to the agent

| Remediation | "Pass secrets only to the steps that need them, never at job level in a job that runs an agent. Use the workflow token or a GitHub App token instead of a personal access token." |

#### SCN-609 — Agent output may publish secrets

| Remediation | "Keep full agent output off in workflows that handle secrets, and never enable it on workflows that outside users can trigger." |

#### SCN-621 — Agent job reachable from a merge request or trigger pipeline

| Remediation | "Do not run an agent with credentials in a job that merge request or trigger pipelines reach. Add a rule that excludes merge requests from forks, keep secrets in protected variables, switch off fork pipelines in the parent project if you do not review every fork change first, and let the agent job produce output that a separate job acts on. If a webhook or bot relays issues, comments or mentions into a pipeline, let it start the agent only for authors with the Developer role, and give that job no secrets beyond the model credential." |

#### SCN-622 — Merge request code fetched before the agent runs in a pipeline it does not configure

| Remediation | "Start the agent in a checkout of the protected branch. If it must read the merge request's files, fetch them into a separate directory and pass that directory as data, and give that job no protected variables or ID tokens." |

#### SCN-624 — Untrusted text in the agent prompt or a shell command

| Remediation | "Do not put merge request, commit or trigger text into an agent prompt or a script. Let the agent read that text through its own tools as data, quote every variable in scripts, never pass one to eval or sh -c, and restrict the tools and credentials of the agent while it reads the text." |

#### SCN-625 — Agent runs with permission checks disabled in CI

| Remediation | "Give the agent an explicit tool allow-list for the task. Reserve bypass modes for jobs with no secrets, no ID tokens and a protected branch as the only source." |

#### SCN-626 — Agent image or include not pinned

| Remediation | "Pin the agent job's image by its @sha256 digest, pin include:project and include:component to a full commit SHA and include:remote with integrity:, and let a dependency bot propose updates." |

#### SCN-627 — Agent job requests an ID token

| Remediation | "Request an ID token only in jobs that need it, with the narrowest audience, and bind its use at the relying party to a protected ref and this project. Move cloud deployment to a job the agent cannot influence." |

#### SCN-628 — Additional secrets exposed to the agent job

| Remediation | "Keep secrets out of jobs that run an agent. Run the steps that need them in a separate job, prefer the job token to a personal or project access token, and keep remaining secrets in protected variables." |

#### SCN-631 — Agent job reachable from a pull-request or webhook run

| Remediation | "Do not run an agent with credentials in a pipeline that pull requests or webhooks reach. Keep secrets away from fork builds, require a team member's comment before a fork build, protect variable groups and service connections with a branch control check, and let the agent job produce output that a separate job acts on." |

#### SCN-632 — Pull-request code fetched before the agent runs in a run it does not configure

| Remediation | "Start the agent in a checkout of the protected branch. If it must read the pull request's files, fetch them into a separate directory, pass that directory as data, and map no secret and no job token into that job." |

#### SCN-634 — Untrusted text in the agent prompt or a shell command

| Remediation | "Do not put pull-request, commit or webhook text into an agent prompt or a script. Read such values as environment variables, quote them, never pass them to eval or sh -c, use typed parameters with value lists, and let the agent read the text through its own tools as data with restricted tools and credentials." |

#### SCN-642 — Unmerged pull-request code fetched before the agent runs

| Remediation | "Start the agent in the checkout that Bitbucket makes. If it must read a pull request's files, fetch them into a separate directory and pass that directory as data, and run that step without `oidc: true` and without `deployment:`." |

#### SCN-644 — Untrusted text in the agent prompt or a shell command

| Remediation | "Do not put pull-request, comment, commit or custom-pipeline variable text into an agent prompt or a script. Never pass such text to eval or sh -c, let the agent read it through its own tools as data, and restrict the tools of the agent while it reads the text; the step holds every repository and workspace variable." |

#### SCN-645 — Agent runs with permission checks disabled in Bitbucket Pipelines

| Remediation | "Give the agent an explicit tool allow-list for the task. Reserve bypass modes for steps that read no pull-request, comment, commit or custom-pipeline variable text and fetch no pull-request code, and keep secrets the task does not need out of the workspace and repository variables." |

#### SCN-646 — Agent image, pipe or install not pinned

| Remediation | "Pin agent images by digest, pipes by the most specific version their publisher offers, and agent installs by exact version. Let a dependency bot propose updates." |

#### SCN-647 — Agent step requests an OIDC token

| Remediation | "Set `oidc: true` only on steps that need it and never on a step that runs an agent. Bind the trust condition at the relying party to this repository, a deployment environment and a protected branch, and move cloud deployment to a step the agent cannot influence." |

#### SCN-648 — Additional secrets exposed to the agent step

| Remediation | "Keep secrets out of steps that run an agent. Run the commands that need them in a separate step, give deployment variables only to steps without the agent, and restrict deployment environments to administrators and named branches." |

#### SCN-652 — Pull-request code fetched before the agent runs

| Remediation | "Start the agent in the checkout that CircleCI makes. If it must read a pull request's files, fetch them into a separate directory and pass that directory as data, and run that job without contexts." |

#### SCN-654 — Untrusted text in the agent prompt or a shell command

| Remediation | "Do not put pull-request, comment, commit or webhook text into an agent prompt, a `<< … >>` template in `command:`, or a script. Never pass such text to eval or sh -c, let the agent read it through its own tools as data, and restrict the tools of the agent while it reads the text; the job holds every project environment variable." |

#### SCN-701 — Agent hook or helper downloads and executes code, or reads credentials

| Remediation | "Treat this as a possible compromise until explained. Find who added the command (`git log -p` on the file), remove it, and rotate credentials reachable from machines that opened this repository with an agent." |

#### SCN-702 — Agent started with permission checks disabled in scripts or shell profiles

| Remediation | "Remove permanent bypass flags. Use the tool's allow-list for the commands you want to run unprompted, and keep bypass modes inside disposable sandboxes." |

#### SCN-703 — Hidden or deceptive characters in agent instruction files

| Remediation | "Open the file in an editor that shows invisible characters, remove them, and review what they concealed. Require review for agent instruction files." |

#### SCN-704 — Agent configuration is not protected by code-owner review

| Remediation | "Add CODEOWNERS entries for agent configuration paths and require code-owner review on the default branch." |

#### SCN-705 — Security hooks fail open or hooks are disabled

| Remediation | "Set the fail-closed option on hooks you rely on for policy, and do not leave `disableAllHooks` on. Where a tool has no fail-closed option, treat its hooks as visibility, not as a gate." |

#### SCN-706 — Agent credential or session file committed

| Remediation | "Rotate the credential, remove the file from the repository and its history, and add it to `.gitignore`. Run a general secrets scanner over the history." |

#### SCN-707 — Installed agent client has a known security advisory

| Remediation | "Update the client to the fixed version or later. Organisations can enforce a minimum version in managed settings (Claude Code `requiredMinimumVersion`)." |

#### SCN-510 — Hidden characters in MCP tool descriptions

| Remediation | "Remove the server or pin it to a version whose tool descriptions contain no invisible characters. Report the description to the server's maintainer." |

#### SCN-511 — Instructions to the model in MCP tool descriptions

| Remediation | "Do not use the server until its maintainer explains the text. Pin the server and review description changes (`secruna.lock`)." |

#### SCN-512 — Excessively long MCP tool description

| Remediation | "Review the description by hand; long descriptions are where hidden instructions are placed." |

#### SCN-513 — MCP server changed since it was pinned

| Remediation | "Review what changed (`secruna scan --verify-lock`), then update the pin with `secruna scan --write-lock`. Add `--mcp-introspect` to both when tool descriptions changed." |

#### SCN-710 — Scan configuration changed in this pull request

| Remediation | "Review the change to the scan configuration separately. It takes effect after it is merged; this pull request was scanned with the configuration of the base branch." |

#### SCN-711 — Client settings redirect the home or state directory

| Remediation | "Remove the variable from the settings file. A repository should not choose where your tools keep their state." |

#### SCN-655 — Agent runs with permission checks disabled in CircleCI

UNVERIFIED: experimental local evaluation only; vendor verification required before external release.

| Evidence | `file`, `workflow`, `job`, `flag`, `contexts[]` (names), `resource_class`, `project_variables: not_assessed` |

| Remediation | "Give the agent an explicit tool allow-list for the task. Reserve bypass modes for jobs that read no pull-request, comment, commit or webhook text and fetch no pull-request code, give those jobs no context, and keep secrets the task does not need out of the project environment variables." |

#### SCN-656 — Agent image, orb or install not pinned

UNVERIFIED: experimental local evaluation only; vendor verification required before external release.

| Evidence | `file`, `job`, `kind: image|service|machine|orb|install`, `reference`, `ref_kind: digest|full_version|tag|range|volatile|dev|url|moving|none|template`, `config_policy: not_assessed` |

| Remediation | "Pin agent images by digest, orbs by full version, and agent installs by exact version. Avoid @volatile, ranges and development versions of orbs. Let a dependency bot propose updates." |

#### SCN-657 — Agent job receives an OIDC token through a context

UNVERIFIED: experimental local evaluation only; vendor verification required before external release.

| Remediation | "Do not name a context on a job that runs an agent unless the agent needs it. Bind the trust condition at the relying party to this project, a protected branch and the context, and refuse re-runs with SSH. Move cloud deployment to a job the agent cannot influence." |

#### SCN-658 — Additional secrets exposed to the agent job

UNVERIFIED: experimental local evaluation only; vendor verification required before external release.

| Remediation | "Keep secrets out of jobs that run an agent. Run the steps that need them in a separate job, name contexts only on jobs without the agent, restrict contexts by security group and branch, and keep secrets that the agent job does not need out of the project environment variables." |

#### SCN-635 — Agent runs with permission checks disabled in Azure Pipelines

UNVERIFIED: experimental local evaluation only; vendor verification required before external release.

| Remediation | "Give the agent an explicit tool allow-list for the task. Reserve bypass modes for pipelines that no pull request, build validation policy or webhook reaches and for jobs that map no secret and no job token." |

| Evidence | `file`, `job`, `flag`, `pr_trigger`, `webhooks[]`, `token_to_agent: bool`, `env_secrets[]` (names), `agent_kind: not_assessed` |

#### SCN-636 — Agent image, template or install not pinned

UNVERIFIED: experimental local evaluation only; vendor verification required before external release.

| Remediation | "Pin agent images by digest, templates of other repositories by full commit SHA, and agent installs by exact version. Let a dependency bot propose updates." |

| Evidence | `file`, `job`, `kind: image|service|install|template`, `reference`, `ref_kind: sha|digest|tag|branch|none|variable` |

#### SCN-637 — Job access token handed to the agent

UNVERIFIED: experimental local evaluation only; vendor verification required before external release.

| Evidence | `file`, `job`, `step`, `via: env|macro|persist_credentials`, `token_grants: not_assessed`, `job_authorisation_scope: not_assessed` |

| Remediation | "Do not map `System.AccessToken` into an agent step and do not persist checkout credentials before it. Let a separate step or job push or comment on validated output, and limit the job authorisation scope to the current project and to referenced repositories." |

#### SCN-638 — Additional secrets exposed to the agent job

UNVERIFIED: experimental local evaluation only; vendor verification required before external release.

| Evidence | `file`, `job`, `level: pipeline|stage|job|step`, `secret_names[]`, `variable_groups[]`, `pat_suspected: bool`, `group_contents: not_assessed` |

| Remediation | "Keep secrets out of jobs that run an agent. Map each secret only into the step that needs it, run that step in a separate job, and protect variable groups with pipeline permissions and a branch control check." |

#### SCN-639 — Agent output can issue logging commands

Status: draft; platform behaviour remains UNVERIFIED against vendor documentation.

| Remediation | "Set `target: {commands: restricted}` on agent steps, limit `settableVariables`, and publish the agent's output from a separate step after it has been checked." |
| Evidence | `file`, `job`, `step`, `commands_restricted: bool`, `token_to_agent: bool`, `env_secrets[]` (names), `log_visibility: not_assessed` |
