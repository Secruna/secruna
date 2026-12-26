# Guard plugin hook generator

Run `tools/go run ./tools/gen/pluginguard` from the repository root. The output is
`integrations/claude-plugin-guard/hooks/hooks.json`; do not edit it by hand.
`TestGeneratedHooks` compares it byte for byte with the shared compiler output.

Design: guard-runtime §11.5. Imports: the standard library and
`internal/guard/compile` under a project exception for shared generation code.
The manifest is not generated: `TestManifestVersion` compares its version with the
default in `cmd/secruna/main.go`. A release does not stamp it, and `make gen` does not
run this generator; the byte comparison in the unit tests detects drift.
