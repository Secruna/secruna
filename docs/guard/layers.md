# Layers and trust

Guard combines policy documents from several sources, called layers. A layer is fixed by where a document comes
from, never by its content. From the highest authority to the lowest:

| Layer | Source | Rule id prefix |
|---|---|---|
| `builtin` | Compiled into the binary: self-protection and protection of credential files | `builtin/` |
| `org` | The organisation policy distributed by Control; the system file `/etc/secruna/policy.yaml` (`C:\ProgramData\Secruna\policy.yaml` on Windows) | `org/`, `system/` |
| `team` | Team overlays distributed by Control whose `applies_to` matches | `team:<name>/` |
| `repo` | `<repository root>/.secruna/policy.yaml`, only while trusted | `repo/` |
| `user` | `~/.secruna/policy.yaml` and `~/.secruna/exceptions.yaml` | `user/` |

Without Control, a machine has the `builtin` layer, the `user` layer, and the `repo` layer of a trusted repository.

## What a lower layer can change

Strictest-wins applies across layers as well as inside one ([Writing a policy](policy.md)). A lower layer can add
rules and make any decision stricter. It can make a decision of a higher layer less strict only where the higher
layer allows it:

- a rule with `final: true` cannot be relaxed or tightened by a lower layer;
- a rule with `relaxable_by: [team, repo, user]` can be relaxed by a rule or an exception of a named layer that
  states `relaxes: <rule id>`, for the calls that both match;
- a default set by a higher layer (or the product default) cannot be loosened by a lower layer;
- a lower layer cannot disable secret patterns, change an MCP server pin, or set `on_error: allow` (`team` and
  `repo`).

`secruna guard validate --layers` validates the merged result of every layer on this machine. `secruna guard
explain` shows, for each matching rule, whether it was applied, shadowed by a stricter rule, or rejected as a
relaxation without permission ([Explaining a decision](explain.md)).

## Repository policies and trust

A repository can carry `.secruna/policy.yaml`. Guard applies it only after a person on this machine has trusted
that exact content: the trust store `~/.secruna/state/trust.json` records the repository root and the SHA-256 of
the file. It also records the git remote for information (host and path without credentials, or `<local>` without a
usable remote); the remote does not decide about trust. When the file changes, it is untrusted again until it is
trusted anew; the hook records `guard.untrusted` once per new content, and `guard status` shows the policy as
present but not trusted.

The command that trusts a repository policy, `secruna guard trust [PATH]`, validates the file, shows the rules it
adds, every attempted relaxation and the changes since the last trusted version, and asks for confirmation;
`--revoke` removes the entry. Both ask for a code that is shown on the terminal. `PATH` (default: the current
directory) can be any directory of the repository: the command uses the repository root, as the hook does.
