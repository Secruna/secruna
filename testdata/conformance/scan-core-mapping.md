# Scan core test mapping

Design notes, private: scan-core-status §2 and §7.1.

## 2. Model kinds (`scan-engine.md` §3.4)

Every kind except `mcp_tool` (v0.2 introspection) is populated by the corpus; `TestScanE2EModelKinds` fails when one
is missing. Paths are the stored fixture paths (`dot-` stands for a leading dot).

| Kind | Fixture that populates it |
|---|---|
| `unit` | `testdata/fixtures/corpus/multi-client/tree` (repository unit) and `testdata/fixtures/corpus/multi-client/home` (user unit) |
| `client` | `testdata/fixtures/corpus/multi-client/tree/dot-claude/settings.json` (one header node per unit; clients come from configuration presence) |
| `file` | `testdata/fixtures/corpus/multi-client/tree/dot-mcp.json` (every candidate yields one) |
| `settings` | `testdata/fixtures/corpus/multi-client/tree/dot-claude/settings.json` |
| `hook` | `testdata/fixtures/corpus/multi-client/tree/dot-claude/settings.json` |
| `permission_rule` | `testdata/fixtures/corpus/multi-client/tree/dot-claude/settings.json` |
| `mcp_server` | `testdata/fixtures/corpus/multi-client/tree/dot-mcp.json` |
| `command` | `testdata/fixtures/corpus/multi-client/tree/Makefile` |
| `agent_doc` | `testdata/fixtures/corpus/multi-client/tree/dot-claude/agents/reviewer.md` |
| `instruction_file` | `testdata/fixtures/corpus/multi-client/tree/dot-github/copilot-instructions.md` |
| `env_entry` | `testdata/fixtures/corpus/multi-client/tree/dot-env.example` (tracked) |
| `trust_entry` | `testdata/fixtures/corpus/multi-client/home/dot-codex/config.toml` |
| `workflow` | `testdata/fixtures/corpus/multi-client/tree/dot-github/workflows/ci.yml` |
| `job` | `testdata/fixtures/corpus/multi-client/tree/dot-github/workflows/ci.yml` |
| `step` | `testdata/fixtures/corpus/multi-client/tree/dot-github/workflows/ci.yml` (job `review` has an agent step) |

### 7.1 Rows of the Scan v0.1 core, with their tests

| # | Row | File | Test |
|---|---|---|---|
| 1 | Rule true positives and negatives | `internal/scan/rules/rules_test.go` | `TestRules`, `TestCatalogueRemediation`; `internal/cli/rules_test.go` `TestRulesCommands` |
| 2 | Discovery paths per client and OS, relocation | `internal/scan/discover/table_claude_test.go`, `table_cursor_codex_test.go`, `table_other_test.go` | `TestClaudeUserRowsPerOS`, `TestClaudeConfigDirRelocation`, `TestCursorCodexUserRowsPerOS`, `TestCursorConfigDirRelocatesOnlyCLIConfig`, `TestOtherUserRowsPerOS` |
| 3 | Walk skips, limits, binary detection, symlinks | `internal/scan/discover/walk_test.go`, `symlink_test.go` | `TestWalkSkipsEveryNamedDirectory`, `TestWalkRefusesLargeCandidatesUnread`, `TestWalkContentChecks`, `TestParseBombGoldens`, `TestNeverLeavesRoot`, `TestWalkLinksLimitsAndExclusions` |
| 4 | Git index reader | `internal/scan/discover/gitindex/index_test.go`, `split_test.go`, `sparse_test.go` | `TestRealGitIndexes`, `TestVersionsSignatureAndSize`, `TestObjectFormatFromConfig`, `FuzzGitIndex`, `TestSplitEqualsPlain`, `TestSparseDirectoryMarksPathsTracked` |
| 5 | `~/.claude.json` privacy reader | `internal/scan/parse/claudejson_test.go` | `TestClaudeJSONDiscards`, `FuzzClaudeJSON` |
| 6 | Parsers never crash; limits produce diagnostics | `internal/scan/parse/bombs_test.go` and the parser tests | `TestBombs`, `TestBombsNegativeControl`, `TestBombsEngine`, 13 `Fuzz*` targets (fuzz smoke of `make scan-core`) |
| 7 | Tri-state evaluation, Kleene combinators | `internal/scan/rules/eval_test.go`, `eval_prop_test.go` | `TestKleene`, `TestOperators`, `TestUnsupportedIsNotAssessed`, `TestEvalProperty` |
| 8 | Severity order | `internal/scan/engine/severity_test.go` | `TestSeverityOrder`, `TestCombinedNeverRaisesManaged`, `TestCombinedRaiseAndGroups` |
| 9 | Detector determinism | `internal/scan/rules/detect_gha_exposure_test.go`, `detect_mcp_shadowing_test.go` | `TestGHAExposureFixturesDeterministic`, `TestMCPShadowingDeterminism` |
| 10 | Fingerprint vectors and stability | `testdata/conformance/fingerprint/reference_test.py`; `internal/scan/engine/fingerprint_test.go`, `fingerprint_prop_test.go` | `test_reference_vectors`, `test_corrupt_vector`, `TestFingerprintVectors`, `TestFingerprintStabilityMatrix` |
| 11 | `launch_id`, `surface_hash`, `tool_hash` vectors | `testdata/conformance/mcpid/reference_test.py`; `pkg/mcpid/vectors_test.go`, `conformance_test.go` | `test_reference_vectors`, `test_corrupt_vector`, `TestVectors`, `TestConformanceJob` |
| 15 | Suppression, expiry, baseline, compare | `internal/scan/baseline/suppress_test.go`, `baseline_test.go` | `TestSuppressionSemantics`, `TestSuppressionExpiry`, `TestWriteThenApply`, `TestSeverityIncrease`, `TestFixed`, `FuzzRead` |
| 16 | Exit codes | `internal/cli/scan_test.go` | `TestScanExitCodes`, `TestScanStrict`, `TestScanSkeletonEndToEnd` |

Rows 10 and 11 now have executable reference tests beside the vectors; row 16 has its exit-code tests
in `scan_test.go`. The fingerprint reference test invokes `gen_vectors.py` in `--check` mode. MCP identity
Go coverage still excludes surface/tool hashes (v0.2); the Python reference covers their vectors.

### 7.2 End of core mapping
