# Unattended mode

A session is unattended when no person is there to answer a prompt: a CI job, `claude -p`, `codex exec`, a
background agent. Guard decides the session mode for each call from the signals below; as soon as one says
unattended, the session is unattended.

| Signal | Clients | Unattended when |
|---|---|---|
| Explicit flag | all | the environment variable `SECRUNA_UNATTENDED` is `1` |
| CI environment | all | `CI` is set and not empty, `0` or `false`; or `GITHUB_ACTIONS=true`; or one of `GITLAB_CI`, `BUILDKITE`, `JENKINS_URL`, `TF_BUILD`, `CIRCLECI`, `TEAMCITY_VERSION`, `BITBUCKET_BUILD_NUMBER`, `CODEBUILD_BUILD_ID` is set |
| Client permission mode | Claude Code, Codex | the payload's permission mode is `bypassPermissions` or `dontAsk` |
| Client session record | Cursor | the session start marked the session as a background agent |
| Client process | Claude Code, Cursor CLI, Codex (macOS and Linux) | the client process runs with `-p` or `--print`, or is `codex exec` |

Otherwise the session is interactive. A run that sets none of these signals, such as Cursor CLI `--force` started
from a terminal, is treated as interactive ([What Guard cannot do](limits.md), item 4). Set
`SECRUNA_UNATTENDED=1` for such runs.

The client rows refer to the client versions in [Client compatibility](../compatibility.md); `secruna guard
status` reports `untested_version` for a client newer than the highest version that passed there.

## What changes in an unattended session

- Nobody can answer an Ask, so the `unattended` section of the policy applies: its `defaults`, `mcp.unlisted` and
  `rules` apply only to unattended sessions. The `unattended` template (`secruna guard init --template
  unattended`) is a starting point.
- In enforce mode an error that the hook reports blocks the call, and `settings.on_error` is ignored; in observe mode
  the call runs. What happens when the hook itself crashes or is killed depends on the client
  ([capability matrix](capabilities.md), row "Fail-closed on hook failure").
- A pause does not apply, and a local grant from an interactive session does not apply.

`secruna guard explain --mode unattended` shows the decision for an unattended session.
