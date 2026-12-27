# Explaining a decision

`secruna guard explain` shows how the effective policy decides one call, without running it. It builds the call
as the given client would send it, classifies it as the hook does, evaluates it and prints the trace: the
classified action, the session, every matching rule with its decision and whether it was applied, shadowed or
rejected, the final decision, the rule that decided it, its reason and, per client, how the client enforces it.

```text
secruna guard explain --shell "git push origin main"
secruna guard explain --read ~/.aws/credentials
secruna guard explain --write ./dist/app.js --client codex
secruna guard explain --mcp SERVER.TOOL --args '{"key":"value"}'
secruna guard explain --fetch https://example.com/
secruna guard explain --shell "npm install" --mode unattended
```

| Flag | Meaning |
|---|---|
| `--shell`, `--read`, `--write`, `--mcp` with `--args`, `--fetch` | The call to explain; give exactly one |
| `--client` | `claude-code`, `cursor` or `codex`; default all three |
| `--mode` | `interactive` (default) or `unattended` |
| `--repo` | The directory the call runs in; default the current directory |
| `--at` | The evaluation time, RFC 3339; default now |
| `--policy FILE` | Evaluate with this file as the user layer instead of `~/.secruna/policy.yaml` |
| `--format` | `text` (default) or `json` |

`explain` writes no event, creates no grant and uses no network. Use it to check a rule before you switch to
enforce, and to understand a Blocked or Ask decision reported by `secruna guard log`.

The trace is the decision of the policy. An active pause and a grant given with `secruna guard approve` are not
taken into account; `secruna guard status` shows an active pause. For Cursor, the identity that a policy pins for
an MCP server is not checked, because Cursor sends the command or URL of the server only with a real call; the
Cursor note says so.

The output is redacted for display: values that look like secrets are replaced before they are printed.
