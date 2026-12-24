# Optional Claude Code Guard plugin (prototype)

Design notes (private): guard-runtime §11.5 and claude-code notes §5.
Requirement: FR-3.25.

| | |
|---|---|
| Licence | Apache-2.0 |

This package is for the optional individual installation path. It is a packaging
prototype. **Do not install it yet:** its registrations carry no `--home`, the state
directory that `secruna guard hook` requires, so the hook refuses its command line and
blocks every tool call, in observe mode too, without writing an event. Use
`secruna guard apply --client claude-code --scope user`. No marketplace installation
is available from this repository.

The plugin ships no binary. Its generated hooks call `secruna guard hook`, resolving
`secruna` on `PATH`. The binary must be installed separately and visible to Claude
Code's process. `guard apply` writes the state directory into each registration; the
packaged file is the same for every user and cannot name one. How the plugin finds
its state directory is not decided.

This path is weaker than `guard apply`: the plugin cannot set a fail-closed switch
and writes no native settings, including `permissions.deny` or managed keys. If
`secruna` is missing from PATH, the hook fails to start and Claude Code proceeds.

`secruna guard status` does not look for the plugin: it lists what `guard apply`
recorded, so a client with only the plugin is shown as not installed. The detection
helper in `internal/guard/doctor` returns `installed: true`, `scope: user`,
`fail_closed: false` and gap `hook_failure_does_not_block` for an enabled, unmodified
package, but no command calls it, and its result is not evidence that a hook ran or
that protection is active.

Under `allowManagedHooksOnly`, plugin hooks do not run unless the plugin is
force-enabled in managed `enabledPlugins`, matching the full `plugin@marketplace`
identifier. The intended organisation path is `guard apply --scope system` or a
force-enabled plugin. The detection helper does not evaluate managed eligibility.

When two registrations with the same state directory receive one tool call, the hook
returns the recorded answer to the second and writes one event. The client suite tests
this with recorded payloads and a `--home` added to the plugin's registration; no
Claude Code session with both installed has been recorded.

The installed plugin directory below Claude Code's `plugins/` is in Guard's protected
set. `secruna scan --scope user` reports each hook of the installed plugin as SCN-108
with severity high. A scan of this package directory as a repository does not assess
its hooks, so an empty result there says nothing about them.

Regenerate `hooks/hooks.json` from the shared Claude compiler with
`tools/go run ./tools/gen/pluginguard` at the repository root. Do not edit it by hand.
The manifest version matches the source binary version; release stamping is pending.
