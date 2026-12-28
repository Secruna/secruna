# Writing a policy

A Guard policy is one YAML file. `secruna guard init` writes a commented starting point to
`~/.secruna/policy.yaml`; the templates are in [`policies/`](../../policies/). The examples in
[`docs/examples/policy/`](../examples/policy/) show every construct of the language.

## Structure

```yaml
version: 1
name: my-policy
mode: observe            # observe records decisions only; enforce acts on them

defaults:                # the decision for each class of action when no rule matches
  shell: { read: auto, local: auto, publish: ask, outbound: blocked, unknown: ask }
  file_read: { in_workspace: auto, elsewhere: ask }
  file_write: { in_workspace: auto, elsewhere: ask }
  net_fetch: ask

mcp:
  unlisted: ask          # MCP servers that the policy does not list

rules:
  - id: installs-ask
    when: { kind: shell, tags: [install] }
    then: ask
    reason: "Installing software changes what runs on this machine."

tests:                   # run by guard validate; a failed test makes the policy invalid
  - { action: { shell: "brew install jq" }, expect: ask }
  - { action: { shell: "git status" }, expect: auto }
```

There are three decisions: `auto` (the call runs), `ask` (a person confirms first) and `blocked` (the call does not
run). Every rule has an `id`, a `when` matcher, a `then` decision and a `reason`, which Guard shows to the person and
to the agent.

Run `secruna guard validate` after every change. It reports schema and language errors with their line and
column, and runs the `tests` of the file.

## Strictest wins

Guard collects every rule that matches a call and applies the strictest decision: `blocked` over `ask` over `auto`.
The order of rules in the file does not matter, and adding a rule does not make another rule less strict.

This differs from tools that apply the first matching rule. Take these two rules:

```yaml
rules:
  - id: git-is-fine
    when: { kind: shell, program: git }
    then: auto
    reason: "Routine version control."
  - id: pushes-ask
    when: { kind: shell, class: publish }
    then: ask
    reason: "Publishing leaves this machine."
```

With first-match semantics, `git push` would be `auto`, because `git-is-fine` comes first. With strictest-wins,
`git push` matches both rules and is `ask`; `git status` matches only `git-is-fine` and is `auto`. Moving
`pushes-ask` above `git-is-fine` changes nothing.

The cost is that an `auto` rule cannot carve an exception out of a stricter rule. Narrow the stricter rule instead,
so that the exception stays visible in the rule it weakens:

```yaml
rules:
  - id: pushes-ask
    when: { kind: shell, class: publish, args_match_none: ["feature/*"] }
    then: ask
    reason: "Publishing leaves this machine."
```

With `git-is-fine` unchanged, `git push origin feature/x` no longer matches `pushes-ask` and is `auto`, while
`git push origin main` still asks. For a time-boxed relaxation, use an exception ([Exceptions and
pause](exceptions.md)). The docs test `docs/guard/policy_test.go` validates the examples on this page and their
stated decisions.

## Observe and enforce

In `mode: observe`, Guard computes and records every decision but does not block or prompt; the event log marks its
`ask` and `blocked` decisions `enforced: false`. A rule with its own `mode: enforce` is enforced even in a policy with
`mode: observe`. `secruna guard report` then shows what enforce mode would have done. Switch to `mode: enforce` when
the report matches your intent ([Quick start](quickstart.md), step 7).

## Checking a decision

`secruna guard explain` shows how the policy decides a given call, without running it ([Explaining a
decision](explain.md)).
