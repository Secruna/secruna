# Optional Claude Code Guard plugin (prototype)

Design notes (private): guard-runtime §11.5 and claude-code notes §5.
Requirement: FR-3.25.

| | |
|---|---|
| Licence | Apache-2.0 |

This package is for the optional individual installation path. It is a packaging
prototype, not a completed Guard installation. Hook execution, apply integration,
status CLI detection and runtime de-duplication still need integration evidence
before publication. No marketplace installation is available from this repository.

The plugin ships no binary. Its generated hooks call `secruna guard hook`, resolving
`secruna` on `PATH`. The binary must be installed separately and visible to Claude
Code's process. The intended runtime reads the usual policy layers, including
`$SECRUNA_HOME/policy.yaml`, repository policy and the organisation bundle.

This path is weaker than `guard apply`: the plugin cannot set a fail-closed switch
and writes no native settings, including `permissions.deny` or managed keys. If
`secruna` is missing from PATH, the hook fails to start and Claude Code proceeds.
The registration-detection helper reports `installed: true`, `scope: user`,
`fail_closed: false` and gap `hook_failure_does_not_block` for an enabled package;
this is not evidence that a hook ran or that protection is active.

Under `allowManagedHooksOnly`, plugin hooks do not run unless the plugin is
force-enabled in managed `enabledPlugins`, matching the full `plugin@marketplace`
identifier. The intended organisation path is `guard apply --scope system` or a
force-enabled plugin. The detection helper does not evaluate managed eligibility.

When both this plugin and user-scope apply are installed, the design requires the
runtime duplicate-registration rule to return the recorded answer and emit one
event per tool call. That runtime and its recorded-session proof remain pending;
this package does not itself de-duplicate invocations. Plugin-directory
self-protection, status CLI integration and the informational PATH-hook
Scan regression also remain pending. Empty Scan findings do not assess this
plugin's hooks.

Regenerate `hooks/hooks.json` from the shared Claude compiler with
`tools/go run ./tools/gen/pluginguard` at the repository root. Do not edit it by hand.
The manifest version matches the source binary version; release stamping is pending.
