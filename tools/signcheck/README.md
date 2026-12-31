# `tools/signcheck`

Local interoperability test driver for policy-language C.9 and ADR 0012.
Imports `pkg/sign` and the standard library; subprocesses stay outside `pkg/sign`.

After setup, run `tools/go test ./tools/signcheck -run TestCrossImplementationPython -v`.
The test invokes the provisioned interpreter `$BIN/.venv/bin/python3` (default
`bin/.venv/bin/python3` at the repository root), or `python3` from PATH when that
environment does not exist, with `-I -B reference.py`, calling the shared bundle script's
`verify(env, keyset, purpose)` entry point for Ed25519. The adapter adds P-256
verification with the reference environment's existing `cryptography` dependency.
It returns Python-signed envelopes for Go to verify and checks mutations in both
languages. Acceptance by the reference verifier counts only when it returns the
envelope's payload. Go checks that the returned envelopes carry the Python key ids,
so an adapter that echoes its input fails. The bundle script is loaded under its own
module name, so its generator does not run; the test checks that no file under the
example, schema and adapter directories changes (name, time or content). An audit
hook in the adapter refuses sockets, name resolution and child processes
(`TestReferenceIsOffline`); it does not see system calls that a native library makes
itself.

Before tests, the trusted runner provisions the environment with CPython 3.13 or
3.14 on PATH:

```sh
make tools TOOLS=zizmor
PATH="${BIN:-$PWD/bin}/.venv/bin:$PATH" tools/go test -race ./pkg/sign ./tools/signcheck -run 'TestCrossImplementation|TestPayloadMutationProperty|TestPAEVectors' -count=1 -v
make check
```

The setup command recreates `bin/.venv` and installs `tools/python-requirements.txt`
using exact versions, SHA-256 hashes and wheels only. That manifest includes
`cryptography` (deterministic ECDSA), `jsonschema` and their dependencies for those
Python versions. It uses the first of `python3.14`, `python3.13` and `python3` on PATH
that is CPython 3.13 or 3.14, and stops without one (`TestPinsInterpreterSelection`).
Setup needs network access and a writable tool directory;
installation is never part of a test. The test finds that environment itself, so
gate targets that do not change PATH still use it.

Missing dependencies fail the test; the driver does not install packages or skip
verification. Isolated mode ignores Python environment variables and user site
packages. No parent-directory interpreter discovery is performed.
