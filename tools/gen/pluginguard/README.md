# Guard plugin hook generator

Run `tools/go run ./tools/gen/pluginguard` from the repository root. The output is
`integrations/claude-plugin-guard/hooks/hooks.json`; do not edit it by hand.
`TestGeneratedHooks` compares it byte for byte with the shared compiler output.

Design: guard-runtime §11.5. Imports: the standard library and
`internal/guard/compile` under a project exception for shared generation code.
The manifest version follows the source binary version; release version stamping
and registration in the repository generation target remain release follow-ups.
