<!-- claims:quote -->
1. Hooks are not a security boundary on any client (`integrations/README.md` finding 1). Guard is best-effort
   enforcement with fail-closed where the client permits it.
2. Codex: no native Ask from hooks, and a crashed, killed or timed-out hook lets the call run; without the hook only
   the declarative exec-policy and `requirements.toml` layer of Part B applies, and whether those `forbidden` rules
   also apply inside the sandbox is **UNVERIFIED** (policy-language B.15, BA6).
3. Cursor: Ask is native at most for shell and MCP, and only in modes listed in `nativeprompt.yaml` (§4.4); file
   writes, reads and other tools degrade to the out-of-band grant. Whether `preToolUse` and the specific events both
   fire for one call is **UNVERIFIED** (§4.2).
4. Session mode is inferred from signals; a non-interactive run that sets none of them (Cursor CLI `--force` from a
   terminal; a wrapper that hides `-p`) is treated as interactive.
5. The local event log is tamper-evident, not tamper-proof: a person with access to `SECRUNA_HOME` can delete the
   tail unnoticed until the next upload; Control's acknowledged `seq` bounds this for enrolled devices.
6. The out-of-band grant and the native prompt rely on a person reading the action summary.
7. Actions outside the hook path (Claude Code `@file`, Cursor Tab, Codex hosted tools, cloud agents) are not seen.
8. The state-changing Guard commands (`approve`, `pause`, `trust`, `except add|remove`, `apply`, `remove`, `login`,
   `logout`) ask for a code shown on the controlling terminal only. This stops a process that writes to a terminal
   without reading it. A process that drives a pseudo-terminal and reads its screen can see the code and type it
   back; Guard does not stop that case. The primary control is that the hook blocks an agent's call of these
   commands (§10.2 `builtin/guard-commands`), which a call outside the hook path (item 7) does not meet.
