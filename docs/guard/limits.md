# What Guard cannot do

Guard evaluates arguments, not traffic. It reads the arguments of each tool call that an agent client passes to
its hook, decides, and answers the client. It does not watch what a program does after it starts: a program
started by an allowed command can open connections Guard never sees. Guard is not an isolation mechanism and
does not stop a process that runs outside the hook path.

The limits below apply to every build of Guard. `secruna guard status --limits` prints the stated limits built
into the binary, in shorter wording than this page. What each client and version supports is in the
[capability matrix](capabilities.md); the versions tested by the weekly job are in
[Client compatibility](../compatibility.md), which every statement about a client on this page refers to.

## Limits of the hook model

<!-- claims:quote -->
1. Hooks are not a security boundary on any client. Guard is best-effort enforcement, with fail-closed where the client permits it ([capability matrix](capabilities.md), row "Fail-closed on hook failure").
2. Codex: there is no native Ask from hooks, and a crashed, killed or timed-out hook lets the call run. Without the hook, only the declarative exec-policy and `requirements.toml` layer applies, and whether its `forbidden` rules also apply inside the Codex sandbox is unverified ([capability matrix](capabilities.md), gaps `no_native_ask` and `hook_failure_does_not_block`).
3. Cursor: Ask is native at most for shell and MCP calls, and only in the modes Guard has recorded; file writes, reads and other tools fall back to the local grant ([Local grants](approve.md)). Whether `preToolUse` and the specific events both fire for one call is unverified ([capability matrix](capabilities.md), gaps `ask_not_enforced_on_preToolUse` and `ask_not_available_on_beforeReadFile`).
4. The session mode is inferred from signals. A non-interactive run that sets none of them (Cursor CLI `--force` started from a terminal; a wrapper that hides `-p`) is treated as interactive ([Unattended mode](unattended.md)).
5. The local event log is tamper-evident, not tamper-proof: a person with access to `SECRUNA_HOME` can delete the tail of the log unnoticed until the next upload to Control; for an enrolled device, the sequence number that Control has acknowledged bounds this ([The event log](event-log.md)).
6. The local grant and the client's native prompt rely on a person reading the action summary.
7. Actions outside the hook path are not seen: Claude Code `@file` mentions, Cursor Tab, Codex hosted tools and cloud agents ([capability matrix](capabilities.md), gap `hosted_tools_not_covered`).
8. The state-changing Guard commands do not all use the same confirmation. `approve`, `pause`, `except add`, `except remove`, `apply`, `remove`, `login` and `logout` ask for a code shown on the controlling terminal only; `approve` also asks for the decision id. `apply --yes` and `remove --yes` skip the terminal part of the caller check and the code when standard input is not a terminal and the effective user is root; the agent environment markers and agent ancestors are still checked. `apply --dry-run` changes no state and asks for no code. `trust` accepts `y` or `yes` at its prompt, so a process can answer it without reading the terminal. Blindly writing `y` does not satisfy a code prompt, but a process that drives a pseudo-terminal and reads its screen can see the code and type it back; Guard does not stop that case. The primary control is the built-in rule `builtin/guard-commands`, which applies to calls through the hook; calls outside the hook path (item 7) are not covered.

## Limits of classification

1. Guard evaluates the arguments of a tool call, not what a program does after it starts: a program run by an
   allowed command can open connections, read credentials or write anywhere its user can.
2. Classification is a heuristic over command text; an obfuscated command is at best `unknown`. Aliases, shell
   functions defined outside the command line, `PATH` lookups and the contents of scripts are not known.
3. Host extraction sees only syntactically visible destinations; configuration files (`.npmrc`, `~/.ssh/config`
   host aliases, `git` `insteadOf` in included files) are not followed beyond the repository's own `git`
   configuration, which Guard reads to identify the repository.
4. Path case folding is by operating system, not by volume.
5. Secret detection is pattern-based; a secret without a known shape, below the minimum length or under a key name
   that does not suggest a credential is not found. Redaction errs towards removing random-looking strings.
6. PowerShell and `cmd` command lines are classified by a coarse rule.
7. The Cursor file-tool input key names and the Codex `apply_patch` grammar are unverified; an input Guard cannot
   parse is treated as having unresolved paths.

## Limits of self-protection

1. A person with administrator rights, or any process not started through an agent's tool call, can remove Guard,
   edit its files or disable its hooks. Guard detects this only afterwards and only if Guard still runs; for an
   enrolled device, Control's drift report shows a device that has gone silent.
2. A program the agent was allowed to run (`python build.py`, `make`) can change protected files; Guard sees the
   command, not what the program does. The tamper check finds the result within 10 minutes of the next tool call.
3. Between two tamper checks a registration may be edited and restored unnoticed.
4. Agent actions that bypass the hooks altogether (item 7 of the first list) are outside self-protection.
5. Command-line overrides typed by the developer (for example `codex -c features.hooks=false`) are not visible to
   Guard.
6. The argument-shape matching of `builtin/guard-commands` and the read-only list are heuristics over command
   text: a program that builds its arguments at run time (`python -c`, a script the agent wrote) is not recognised
   by them; it is classified `unknown` with the tag `indirection` at best, and the typed code is the remaining
   control.

## Windows (tier 2)

Guard on Windows is tier 2: the unit and conformance suites run on Windows, and their failures are listed in the
release notes instead of blocking a release. Known gaps:

1. Session detection does not read the parent process's command line, so a `claude -p` or `codex exec` run that
   sets no other signal is treated as interactive.
2. PowerShell and `cmd` command lines are mostly classified `unknown`, which gives more Ask decisions.
3. Cursor runs hook commands through PowerShell, which adds start-up time to every hook call; the amount has not
   been measured ([Client compatibility](../compatibility.md)).
4. The hook latency budget is not a release gate on Windows.

## The Claude Code plugin

The optional `secruna-guard` plugin for Claude Code registers the same hooks as `secruna guard apply --client
claude-code --scope user`, without editing settings files. It is weaker than `guard apply`:

1. The plugin ships no binary. The hook runs `secruna` found on `PATH`; when it is missing, the hook cannot start
   and Claude Code runs the call, because a plugin cannot set the fail-closed option.
2. The plugin writes no native settings: no `permissions.deny`, no managed keys, no fail-closed configuration.
   `secruna guard status` does not look for the plugin: it lists what `guard apply` installed, so a client that has
   only the plugin is shown as not installed ([plugin reference](../../integrations/claude-plugin-guard/README.md)).
3. Under the managed setting `allowManagedHooksOnly`, plugin hooks do not run unless the organisation force-enables
   the plugin in the managed `enabledPlugins` ([plugin reference](../../integrations/claude-plugin-guard/README.md)).
   The other path is an installation at system scope (`guard apply --scope system`), which needs
   administrator rights.
