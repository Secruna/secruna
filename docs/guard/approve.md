# Local grants and `guard approve`

In enforce mode an `ask` decision needs a person's confirmation before the call runs. Where the client has its
own prompt for that kind of call, Guard uses it. Where it has none, Guard uses a local grant: the hook blocks the
call, tells the agent and the person a decision id, and the person approves it in a terminal. Which calls get a
native prompt depends on the client and version ([capability matrix](capabilities.md), row "Native Ask"; tested
versions in [Client compatibility](../compatibility.md)):

| Client | Native prompt | Local grant |
|---|---|---|
| Claude Code | every tool | not needed |
| Cursor | shell and MCP calls, in the recorded modes | file reads, file writes and other tools |
| Codex | none (gap `no_native_ask`) | every `ask` decision |

Every row refers to the client versions and gap codes in [Client compatibility](../compatibility.md).

## Approving a call

When a call needs a grant, the hook writes a pending decision and the message names its id, for example
`d_7KQ2M9`. In a terminal of your own (not one the agent controls), run:

```text
secruna guard approve d_7KQ2M9
```

1. Guard checks that a person at an interactive terminal runs the command, not an agent.
2. It prints the call: client, kind, the redacted summary, working directory, repository, rule, reason and the time
   left.
3. It asks you to type the decision id, and then a code shown on the terminal.
4. It writes a grant and prints that the agent may retry the same call within 5 minutes.

A pending decision expires 5 minutes after it was created, and a grant 5 minutes after approval. A grant allows
one call whose fingerprint and deciding rule equal those of the approved one; it is consumed by that call. A grant
never applies to an unattended session, because the session mode is part of the fingerprint.

A grant relies on you reading the summary before you confirm ([What Guard cannot do](limits.md), item 6).

This build does not yet offer `secruna guard approve` on the command line; on a client without a native prompt an
`ask` decision in enforce mode therefore stays blocked.
