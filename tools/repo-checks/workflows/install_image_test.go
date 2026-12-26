// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// matrixDocker stands in for docker: `secruna version` prints the version, `secruna scan DIR`
// answers with SCAN_OUT and SCAN_EXIT, as docker run passes on the exit code of the container.
// It exits 125, the code of docker run itself, unless the run has no network and DIR is mounted
// read-only.
const matrixDocker = `#!/bin/sh
all=" $* "
case $all in *" --network none "*) ;; *) echo "network not cut: $*" >&2; exit 125 ;; esac
case $all in
*" secruna version ") echo "secruna 1.2.3 (test)" ;;
*" secruna scan "*)
    dir=${all##* secruna scan }; dir=${dir% }
    case $all in *" -v $dir:$dir:ro "*) ;; *) echo "sample not mounted read-only: $*" >&2; exit 125 ;; esac
    printf '%s\n' "$SCAN_OUT"; exit "$SCAN_EXIT" ;;
*) echo "unexpected: $*" >&2; exit 125 ;;
esac
`

// matrixSudo runs what `sudo unshare --net -- setpriv ... -- env ...` would run.
const matrixSudo = `#!/bin/sh
while [ "$1" != env ]; do shift; done
exec "$@"
`

// The CI image cell scans the sample repository inside the image, without network, and its row
// carries the exit code of that scan. A scan that does not find what it must fails the cell.
func TestInstallMatrixScansInTheCIImage(t *testing.T) {
	data, err := os.ReadFile("../../../.github/workflows/install-matrix.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]struct{ Steps []struct{ Name, Run string } }
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatal(err)
	}
	functions, step := "", ""
	for _, s := range workflow.Jobs["cell"].Steps {
		switch {
		case strings.Contains(s.Run, "# QS-BEGIN"):
			functions = s.Run
		case strings.HasPrefix(s.Name, "CI image install"):
			step = s.Run
		}
	}
	if functions == "" || step == "" {
		t.Fatal("install-matrix.yml has no quick start functions or no CI image step")
	}
	const run = `--network none -v "$QS_SAMPLE:$QS_SAMPLE:ro"`
	if strings.Count(step, run) != 1 {
		t.Fatalf("the CI image step does not run one container with %s", run)
	}
	for _, tc := range []struct {
		name, step, out, exit string
		ok                    bool
	}{
		{"findings", step, "SCN-601 high", "1", true},
		{"clean scan", step, "SCN-601 high", "0", false},
		{"scan did not run", step, "", "125", false},
		{"finding missing from the report", step, "no findings", "1", false},
		{"network of the scan not cut", strings.Replace(step, run, `-v "$QS_SAMPLE:$QS_SAMPLE:ro"`, 1), "SCN-601 high", "1", false},
		{"sample not mounted", strings.Replace(step, run, "--network none", 1), "SCN-601 high", "1", false},
		{"sample writable", strings.Replace(step, `:ro"`, `"`, 1), "SCN-601 high", "1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work := t.TempDir()
			for path, text := range map[string]string{
				"bin/docker": matrixDocker, "bin/sudo": matrixSudo, "bin/make": "#!/bin/sh\n",
				"integrations/ci/test/image_test.sh": "exit 0\n",
			} {
				file := filepath.Join(work, path)
				if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, []byte(text), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.CommandContext(t.Context(), "bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", functions+"\n"+tc.step)
			cmd.Dir = work
			cmd.Env = []string{
				"PATH=" + filepath.Join(work, "bin") + ":/usr/bin:/bin", "HOME=" + work, "RUNNER_TEMP=" + work, "RUNNER_OS=Linux",
				"QS_MODE=snapshot", "QS_VERSION=1.2.3", "QS_GOARCH=amd64", "QS_PLATFORM=linux x86_64", "QS_OFFLINE=unshare --net",
				"QS_SAMPLE=" + filepath.Join(work, "sample"), "SCAN_OUT=" + tc.out, "SCAN_EXIT=" + tc.exit,
			}
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.ok {
				t.Fatalf("step error = %v, want success %v\n%s", err, tc.ok, out)
			}
			rows, err := os.ReadFile(filepath.Join(work, "rows.md"))
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			want := ""
			if tc.ok {
				want = "| linux x86_64 | ci-image | - | 1 | docker --network none |\n"
			}
			if string(rows) != want {
				t.Fatalf("rows = %q, want %q\n%s", rows, want, out)
			}
		})
	}
}
