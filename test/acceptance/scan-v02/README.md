# `test/acceptance/scan-v02`

Scan v0.2 acceptance suite: PRD §10.3 criteria 2 to 5, run against the built `secruna` binary wherever the
command exists.

| | |
|---|---|
| Module and licence | `github.com/secruna/secruna` — Apache-2.0 |
| First release | never released: test code only |
| May import (besides the standard library and approved libraries) | `internal/scan/{baseline,model,parse,report,rules,discover/gitindex}`, `internal/scan/introspect` (from `*_test.go` files only: rule R5 lets the scan engine and the test variant of this package import it), `internal/scan/rules/ruletest` (synthetic secrets), `internal/guard/selfprotect` (the built-in policy layer), `pkg/{action,mcpid,policy,schema}`; it runs the `secruna` binary it builds |
| Imported by | — |
| Design | Design notes (private): scan-engine §8.6, §8.7, §9 and §13.5 |
| Dependency rules | R1, R3, R4, R5 and R10 ([dependency rules](../../../docs/dependency-rules.md)) |
| Status | **Prototype** |

## Sub-tests of `TestAcceptance`

| Sub-test | Checks |
|---|---|
| `criterion-2` | A fixture MCP server on loopback (HTTPS, no container runtime) lists a tool whose description hides an instruction (an `<IMPORTANT>` block and the same text in Unicode tag characters). The introspection client (`introspect.Run`) lists it and records the hidden-character class `tag` on that tool; the listing becomes `mcp_tool` nodes (`model.MCPToolNode`), and SCN-510 and SCN-511 flag that tool and not the clean one. The servers are pinned (`secruna.lock`) with the surface and tool hashes of the introspection record, one description changes, introspection runs again, and the verification fails with exit 1 naming the server and the tool; the `lock_drift` detector (SCN-513) names them too |
| `criterion-3` | The multi-repository fixture (`testdata/fixtures/corpus/multi-client` and `redaction`, each a git work tree) is scanned by the binary. The starter policy of each repository passes `secruna guard validate` of the binary, and the hook payload corpus (`testdata/fixtures/hook-payloads`) evaluated against it prints `Blocked decisions: 0`. One repository gets a script that runs `npm publish`; its policy is also installed in a Guard home, and the corpus is sent to `secruna guard hook` of the binary in interactive and unattended sessions: every payload is let through, `secruna guard log` has one decision of the policy for each (a payload without one, or one that Guard let through after a failure of its own, is named with the time its call took and what was logged instead), none is an enforced Blocked, and the publish payload gets the Ask decision of the policy's publish rule |
| `criterion-4` | The binary renders the PDF of the multi-repository scan (`secruna report --format pdf`); `pdftotext` finds every section heading of the report outline and prints `secret occurrences: 0` over every secret planted in the fixture. On every machine the scan result is searched for the secrets, and its `not_assessed` records must name exactly the three files of the redaction fixture that do not parse by design (`input_unparsed`) and no detector error, truncation or limit |
| `criterion-5` | Records the platform and fails when criterion 2, 3 or 4 failed, did not run or has an unknown outcome on it; when one was not assessed, criterion 5 is `not assessed` too, naming it, in its log and in the summary, never `pass` |

The summary names the evidence file of criterion 1 (`evidence/criterion-1-org-run.md`, or
`SECRUNA_CRITERION1_EVIDENCE`) and shows it as pending until it exists with content (what the file says is not
judged); on a CI runner it is appended to the job summary (`GITHUB_STEP_SUMMARY`), with a link to the file in the
repository at the commit under test.

`TestNegativeControl` runs the same checks on broken input (a clean tool description, an unchanged pin, a fixture
server without a loopback port, one configured with a plain http URL, one that lists an invalid tool object, a policy
with blocked defaults, one in enforce mode, one that does not validate, a hook replay in enforce mode, hook records
that lack a decision, hold a Blocked one or only the record of a failure, an incomplete scan, report text without a section, a cover field, the
document status or the page header, or with a secret, a scan result with a secret) and requires each to fail or to be
not assessed. `TestReportOutline` checks the headings and cover fields the criterion-4 check looks for against the
report template.

## What the suite does not cover

- `secruna scan` does not list `--mcp-introspect`, `--write-lock`, `--verify-lock` or `--emit-policy` yet. Until it
  does, criteria 2 and 3 drive the library entry points in process (the rule engine, the pin file, the policy
  generator) and log `in-process: flag not wired`; `guard validate` and the scan of the fixture run through the
  binary. When `scan --help` lists the flags the suite takes the binary path, which assumes the flag names, outputs
  and exit codes of the design and has not run yet. On macOS and Windows that path is `not assessed`: the binary
  cannot be told to trust the fixture server's certificate there.
- Criterion 2 needs a loopback port for the fixture server. Where the machine refuses to bind one, criterion 2 fails;
  it has no other transport.
- Without Typst 0.14 or 0.15 and `pdftotext` on PATH, criterion 4 logs `not assessed: <tool> not on PATH` and checks
  only the scan result. Set `SECRUNA_ACCEPTANCE_STRICT=1` to make any `not assessed` a failure; the Windows job of
  `platforms.yml` sets it.
- The in-process half of criterion 2 runs the introspection client, but not the scan engine's wiring of it: the
  suite builds the introspection targets from the `mcp_server` nodes and the `mcp_tool` nodes from the record
  itself. Of the client's refusals only plain http and an invalid tool object are exercised; its limits are not.
- `secruna guard hook` runs under the starter policy of one repository only; the other one is evaluated with the
  policy library on a Linux device model. The binary takes the home of the operating-system account, so a payload
  path under the fixture's home counts as outside the home directory. Payloads whose working directory belongs to
  another platform are left out and counted. A decision that observe mode records as blocked and lets through is
  counted in the log line, not a failure, when the built-in layer or an unattended session makes it.
- The publish tooling of the starter policy is read from the script by the suite, since the scan result has no such
  inventory yet.
- Only text that `pdftotext` extracts is searched, not the PDF's metadata or outline objects.

Run: `tools/go test -count=1 -v ./test/acceptance/scan-v02/`.
