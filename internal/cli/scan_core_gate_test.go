// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestScanCoreGate executes the real Make recipe with a synthetic Go driver.
// Broken driver transcripts are negative controls for the checkpoint itself.
func TestScanCoreGate(t *testing.T) {
	for _, scenario := range []string{
		"valid", "missing-corpus", "missing-inventory", "missing-rules", "missing-cli-rules",
		"missing-bombs", "missing-discovery-bombs", "no-test-files", "skipped-test",
		"test-failed", "list-failed", "package-list-failed", "empty-fuzz", "no-fuzz-match", "fuzz-failed",
		"too-few-fuzz", "fuzztime-override", "missing-fuzz-package",
	} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			root := openRoot(t, dir)
			for _, name := range []string{"Makefile", "go.mod"} {
				data, err := os.ReadFile(filepath.Join("../..", name))
				if err != nil {
					t.Fatal(err)
				}
				if err := root.WriteFile(name, data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			driver := filepath.Join(dir, "fake-go")
			if err := root.WriteFile("fake-go", []byte(scanCoreDriver), 0o700); err != nil {
				t.Fatal(err)
			}
			// The driver lists two targets; the minimum is lowered on the
			// command line, where the log shows it. FUZZTIME=1s in the
			// environment and on the command line must not shorten the
			// smoke: the driver refuses any -fuzztime but 30s.
			args := []string{"scan-core", "GO=" + filepath.ToSlash(driver), "SCAN_CORE_FUZZ_MIN=2"}
			switch scenario {
			case "too-few-fuzz":
				args[2] = "SCAN_CORE_FUZZ_MIN=3"
			case "fuzztime-override":
				args = append(args, "FUZZTIME=1s")
			case "missing-fuzz-package":
				args = append(args, "SCAN_CORE_FUZZ_PKGS=./internal/scan/... ./pkg/secrets ./pkg/mcpid")
			}
			cmd := exec.CommandContext(t.Context(), "make", args...)
			cmd.Dir = dir
			path := "/usr/bin:/bin"
			if runtime.GOOS == "windows" {
				// make for Windows runs the recipes with the sh of Git for
				// Windows, which it and the recipes find on the inherited PATH
				// with awk and the other POSIX tools.
				path = os.Getenv("PATH") //nolint:forbidigo // the runner's PATH for the child make, not configuration
			}
			cmd.Env = []string{"PATH=" + path, "SCAN_CORE_SCENARIO=" + scenario, "MAKEFLAGS=", "FUZZTIME=1s"}
			out, err := cmd.CombinedOutput()
			if scenario == "valid" || scenario == "fuzztime-override" {
				if err != nil || !strings.Contains(string(out), "fuzz smoke passed") {
					t.Fatalf("valid driver rejected: %v\n%s", err, out)
				}
				checkFuzzLogs(t, dir)
			} else if err == nil {
				t.Fatalf("broken driver %s accepted\n%s", scenario, out)
			} else if scenario == "missing-fuzz-package" && !strings.Contains(string(out), "fuzz packages lack ./pkg/classify") {
				t.Fatalf("missing fuzz package refused for another reason\n%s", out)
			} else if scenario == "too-few-fuzz" && !strings.Contains(string(out), "scan-core: 2 fuzz targets, fewer than 3") {
				t.Fatalf("too few fuzz targets refused for another reason\n%s", out)
			}
		})
	}
}

// checkFuzzLogs checks that the detail log of every fuzz target is kept, also
// for two targets with one name in different packages.
func checkFuzzLogs(t *testing.T, dir string) {
	t.Helper()
	for _, pkg := range []string{"parse", "secrets"} {
		name := "scan-core-fuzz-example.test_" + pkg + "-FuzzParse.log"
		data, err := os.ReadFile(filepath.Join(dir, ".cache", name))
		if err != nil {
			t.Errorf("the log of a fuzz target is not kept: %v", err)
			continue
		}
		if want := "fuzzing example.test/" + pkg + "\n"; !strings.Contains(string(data), want) {
			t.Errorf("%s does not hold %q:\n%s", name, want, data)
		}
	}
}

const scanCoreDriver = `#!/bin/sh
set -eu
mode=$SCAN_CORE_SCENARIO
if [ "$1" = list ]; then
  [ "$mode" != package-list-failed ] || exit 1
  # Every package that parses scanned text: the scan model classifies its
  # command and hook nodes with pkg/classify.
  for pkg in ./internal/scan/... ./pkg/secrets ./pkg/mcpid ./pkg/classify; do
    case " $* " in *" $pkg "*) ;; *) echo "fuzz packages lack $pkg" >&2; exit 1 ;; esac
  done
  echo example.test/parse
  echo example.test/secrets
  exit 0
fi
case " $* " in
  *" -list "*)
    if [ "$mode" = list-failed ]; then
      echo FuzzOrphan
      echo 'FAIL example.test/secrets [build failed]'
      echo FuzzParse
      echo 'ok example.test/parse 0.01s'
      exit 1
    fi
    [ "$mode" = empty-fuzz ] || echo FuzzParse
    echo 'ok example.test/parse 0.01s'
    exit 0 ;;
  *" -fuzz "*)
    [ "$mode" != fuzz-failed ] || exit 1
    for pkg in "$@"; do :; done
    echo "fuzzing $pkg"
    case " $* " in *" -fuzztime 30s "*) ;; *) echo "fuzztime is not 30s: $*"; exit 3 ;; esac
    if [ "$mode" = no-fuzz-match ]; then
      echo 'testing: warning: no fuzz tests to fuzz'
    else
      echo 'fuzz: elapsed: 30s, execs: 42'
    fi
    echo PASS
    echo 'ok example.test/parse 30.01s'
    exit 0 ;;
esac
[ "$mode" != test-failed ] || exit 1
names='TestScanE2E TestScanE2EInventory TestScanE2EModelKinds TestScanE2ENegativeControls TestScanE2EExecutableSentinels TestScanE2ETemporaryWriteNegativeControl TestScanE2EStrictIncomplete TestScanE2EUserModels TestScanE2ECleanAssessmentNegativeControl TestRules TestRulesCommands TestBombs TestBombsNegativeControl TestBombsGuard TestBombsModelLimit TestBombsEngine TestYAMLParseBombsGolden TestParseBombGoldens'
case "$mode" in
  missing-corpus) names='' ;;
  missing-inventory) names=$(echo "$names" | sed 's/TestScanE2EInventory//') ;;
  missing-rules) names=$(echo "$names" | sed 's/TestRules //') ;;
  missing-cli-rules) names=$(echo "$names" | sed 's/TestRulesCommands//') ;;
  missing-bombs) names=$(echo "$names" | sed 's/TestBombs //') ;;
  missing-discovery-bombs) names=$(echo "$names" | sed 's/TestParseBombGoldens//') ;;
  no-test-files) echo '? example.test/parse [no test files]'; exit 0 ;;
  skipped-test) echo '--- SKIP: TestScanE2E (0.00s)'; names='' ;;
esac
for name in $names; do echo "--- PASS: $name (0.00s)"; done
[ -n "$names" ] || echo 'testing: warning: no tests to run'
echo 'ok example.test/parse 0.01s'
`
