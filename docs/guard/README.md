# Guard user guide

Guard turns one YAML policy into each agent client's native settings and hooks, and decides each tool call
locally: `auto` (the call runs), `ask` (a person confirms first) or `blocked`. It is part of the `secruna` binary.

> **Status: early access.** In this build `secruna guard apply` installs into Claude Code, Cursor and Codex at user
> scope (`--client`, default `claude-code`), and only into Claude Code at system scope (`--scope system`). See the
> [capability matrix](capabilities.md) for what each client version enforces. `remove` is not yet offered on the
> command line.

Read [What Guard cannot do](limits.md) first. Guard evaluates arguments, not traffic: it decides on the arguments
a client passes to its hook and does not see what a program does after it starts.

| Page | Content |
|---|---|
| [Quick start](quickstart.md) | `guard init`, `validate`, `apply --dry-run`, `apply`, `status`, `report`, switching to enforce |
| [Writing a policy](policy.md) | Structure, decisions, strictest-wins with examples, observe and enforce |
| [Layers and trust](layers.md) | Where policies come from, what a lower layer can change, repository policy trust |
| [Explaining a decision](explain.md) | `guard explain` |
| [Local grants](approve.md) | Ask without a native prompt, `guard approve` |
| [Exceptions and pause](exceptions.md) | Time-boxed exceptions, `guard except`, `guard pause` |
| [Unattended mode](unattended.md) | How Guard detects sessions without a person, and what changes |
| [The event log](event-log.md) | `guard log`, `guard log --verify` |
| [Troubleshooting with doctor](doctor.md) | `guard doctor` and common findings |
| [What Guard cannot do](limits.md) | The stated limits |
| [Capability matrix](capabilities.md) | What each client version supports; minimum versions (generated) |

Client versions tested by the weekly compatibility job are in [Client compatibility](../compatibility.md).
