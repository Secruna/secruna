// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestInstallScriptContainerContract(t *testing.T) {
	t.Parallel()

	nvmrc, err := os.ReadFile(repo + "/.nvmrc")
	if err != nil {
		t.Fatal(err)
	}

	nodeVer := strings.TrimSpace(string(nvmrc))
	wantImage := "node:" + nodeVer + "-bookworm-slim"

	scriptBytes, err := os.ReadFile(repo + "/integrations/npm/test/install_test.sh")
	if err != nil {
		t.Fatal(err)
	}

	script := string(scriptBytes)
	for _, want := range []string{
		`docker run --rm --network none`,
		`-v "$work/tgz:/pkgs:ro"`,
		`-v "$root/integrations/npm/test/install_test.sh:/t/install_test.sh:ro"`,
		`-v "$root/testdata/fixtures/scan-action/high:/fx:ro"`,
		`"${SECRUNA_NODE_IMAGE:-` + wantImage + `}"`,
		`chmod -R u+w fx`,
		`npm install --ignore-scripts --offline --no-save`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("install_test.sh missing %q", want)
		}
	}

	for _, jobName := range []string{"build", "npm-publish"} {
		job := npmWorkflowJob(t, jobName)
		found := false

		for _, step := range job.Steps {
			if strings.Contains(step.Run, "docker pull "+wantImage) {
				found = true

				break
			}
		}

		if !found {
			t.Errorf("release.yml job %s does not pull %s (from .nvmrc)", jobName, wantImage)
		}
	}
}

func TestInstallScriptInsideReadOnlyFixtureAndFailsClosed(t *testing.T) {
	t.Parallel()

	scriptPath, err := filepath.Abs(filepath.Join(repo, "integrations", "npm", "test", "install_test.sh"))
	if err != nil {
		t.Fatal(err)
	}

	fixture := makeReadOnlyFixture(t)
	pkgs := t.TempDir()

	writeFile(t, filepath.Join(pkgs, "secruna-cli-"+testVersion+".tgz"), "cli")
	writeFile(t, filepath.Join(pkgs, "secruna-cli-linux-x64-"+testVersion+".tgz"), "linux-x64")

	t.Run("read-only fixture passes and cleans temp dir", func(t *testing.T) {
		t.Parallel()

		out, logText, tmpDir, err := runInstallInside(t, scriptPath, pkgs, fixture, nil)
		if err != nil {
			t.Fatalf("install_test.sh -inside failed: %v\noutput:\n%s", err, out)
		}

		if !strings.Contains(out, "install_test: install step passed") {
			t.Errorf("output missing pass line:\n%s", out)
		}

		wantInstall := "npm install --ignore-scripts --offline --no-save " +
			filepath.ToSlash(pkgs) + "/secruna-cli-" + testVersion + ".tgz " +
			filepath.ToSlash(pkgs) + "/secruna-cli-linux-x64-" + testVersion + ".tgz"
		if !strings.Contains(logText, wantInstall) {
			t.Errorf("npm invocation log = %q, want %q", logText, wantInstall)
		}

		entries, err := os.ReadDir(tmpDir)
		if err != nil {
			t.Fatal(err)
		}

		if len(entries) != 0 {
			t.Errorf("temp dir not cleaned up; remaining entries: %d", len(entries))
		}
	})

	for _, tc := range []struct {
		name string
		env  []string
		want string
	}{
		{"npm install fails", []string{"STUB_NPM_CODE=1"}, "npm install of the tarballs"},
		{"unexpected binding.gyp", []string{"STUB_EXTRA_FILE=binding.gyp"}, "unexpected files in node_modules"},
		{"version non-zero", []string{"STUB_VERSION_CODE=2"}, "npx secruna version exited 2"},
		{"version mismatch", []string{"STUB_VERSION_OUT=secruna 9.9.9 (commit x)"}, "want 'secruna " + testVersion},
		{"scan exits 0", []string{"STUB_SCAN_CODE=0"}, "secruna scan exited 0"},
		{"unsupported platform exits 0", []string{"STUB_UNSUPPORTED_CODE=0"}, "exited 0, want 2"},
		{"unsupported platform missing message", []string{"STUB_UNSUPPORTED_ERR=generic error"}, "does not name the platform"},
		{"missing platform package exits 0", []string{"STUB_MISSING_CODE=0"}, "without its platform package exited 0, want 2"},
		{"missing platform package message", []string{"STUB_MISSING_ERR=generic error"}, "does not say the platform package is missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			out, _, _, err := runInstallInside(t, scriptPath, pkgs, fixture, tc.env)
			if err == nil {
				t.Fatalf("expected failure containing %q, got success:\n%s", tc.want, out)
			}

			if !strings.Contains(out, tc.want) {
				t.Errorf("output = %q, want it to contain %q", out, tc.want)
			}
		})
	}
}

func makeReadOnlyFixture(t *testing.T) string {
	t.Helper()

	root := filepath.Join(t.TempDir(), "fx")
	githubDir := filepath.Join(root, ".github")
	sub := filepath.Join(githubDir, "workflows")

	if err := os.MkdirAll(sub, 0o750); err != nil {
		t.Fatal(err)
	}

	wf := filepath.Join(sub, "ci.yml")
	if err := os.WriteFile(wf, []byte("name: test\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		for _, p := range []struct {
			path string
			mode os.FileMode
		}{
			{root, 0o700},
			{githubDir, 0o700},
			{sub, 0o700},
			{wf, 0o600},
		} {
			_ = os.Chmod(p.path, p.mode)
		}
	})

	if runtime.GOOS != "windows" {
		for _, p := range []struct {
			path string
			mode os.FileMode
		}{
			{wf, 0o444},
			{sub, 0o555},
			{githubDir, 0o555},
			{root, 0o555},
		} {
			if err := os.Chmod(p.path, p.mode); err != nil {
				t.Fatal(err)
			}
		}
	}

	return root
}

func runInstallInside(t *testing.T, scriptPath, pkgs, fixture string, extraEnv []string) (string, string, string, error) {
	t.Helper()

	work := t.TempDir()
	shims := filepath.Join(work, "shims")
	tmpDir := filepath.Join(work, "tmp")
	logPath := filepath.Join(work, "calls.log")

	if err := os.MkdirAll(shims, 0o750); err != nil {
		t.Fatal(err)
	}

	if err := os.MkdirAll(tmpDir, 0o750); err != nil {
		t.Fatal(err)
	}

	writeShim(t, filepath.Join(shims, "node"), `#!/bin/sh
set -eu
if [ "${1:-}" = "-p" ]; then
	echo "linux-x64"
	exit 0
fi
if [ "${1:-}" = "node_modules/@secruna/cli/bin/secruna.js" ]; then
	if [ -e node_modules/@secruna/cli-linux-x64 ]; then echo "platform package still installed" >&2; exit 9; fi
	printf '%s\n' "${STUB_MISSING_ERR:-secruna: the package @secruna/cli-linux-x64 is not installed}" >&2
	exit "${STUB_MISSING_CODE:-2}"
fi
if [ "${1:-}" = "-r" ]; then
	printf '%s\n' "${STUB_UNSUPPORTED_ERR:-secruna: the platform aix-ppc64 is not supported by the npm package}" >&2
	exit "${STUB_UNSUPPORTED_CODE:-2}"
fi
exit 2
`)

	writeShim(t, filepath.Join(shims, "npm"), `#!/bin/sh
set -eu
printf 'npm %s\n' "$*" >> "$STUB_LOG"
if [ "${STUB_NPM_CODE:-0}" -ne 0 ]; then
	exit "$STUB_NPM_CODE"
fi
mkdir -p node_modules/@secruna/cli/bin node_modules/@secruna/cli-linux-x64/bin
: > node_modules/@secruna/cli/bin/secruna.js
if [ -n "${STUB_EXTRA_FILE:-}" ]; then
	: > "node_modules/$STUB_EXTRA_FILE"
fi
exit 0
`)

	checkWritable := ""
	if runtime.GOOS != "windows" {
		checkWritable = `if find fx ! -perm -u=w | grep -q .; then echo "fx is not user-writable" >&2; exit 9; fi`
	}

	writeShim(t, filepath.Join(shims, "npx"), `#!/bin/sh
set -eu
printf 'npx %s\n' "$*" >> "$STUB_LOG"
case "$*" in
*"secruna version"*)
	printf '%s\n' "${STUB_VERSION_OUT:-secruna `+testVersion+` (commit abc1234, built 2026-01-01T00:00:00Z)}"
	exit "${STUB_VERSION_CODE:-0}"
	;;
*"secruna scan --quiet fx"*)
	test -f fx/.git/HEAD
	`+checkWritable+`
	exit "${STUB_SCAN_CODE:-1}"
	;;
esac
exit 2
`)

	cmd := exec.CommandContext(
		t.Context(),
		"bash", "-eu", "-c",
		`PATH="$PWD/shims:$PATH" exec sh "$1" -inside "$2" "$3" "$4"`,
		"--",
		filepath.ToSlash(scriptPath),
		filepath.ToSlash(pkgs),
		testVersion,
		filepath.ToSlash(fixture),
	)
	cmd.Dir = work
	cmd.Env = append(os.Environ(),
		"TMPDIR="+filepath.ToSlash(tmpDir),
		"STUB_LOG="+filepath.ToSlash(logPath),
	)
	cmd.Env = append(cmd.Env, extraEnv...)

	raw, runErr := cmd.CombinedOutput()
	logBytes, _ := os.ReadFile(logPath)

	return string(raw), string(logBytes), tmpDir, runErr
}

func writeShim(t *testing.T, path, content string) {
	t.Helper()

	if err := os.WriteFile(path, []byte(content), 0o750); err != nil {
		t.Fatal(err)
	}
}

func TestInstallScriptRefusesAnUnpinnedHostNode(t *testing.T) {
	t.Parallel()

	root, err := filepath.Abs(repo)
	if err != nil {
		t.Fatal(err)
	}

	work := t.TempDir()
	shims := filepath.Join(work, "shims")

	if err := os.MkdirAll(shims, 0o750); err != nil {
		t.Fatal(err)
	}

	// A Node.js other than the one of .nvmrc; npm pack would run with its npm.
	writeShim(t, filepath.Join(shims, "node"), "#!/bin/sh\necho v0.0.1\n")

	cmd := exec.CommandContext(t.Context(), "bash", "-eu", "-c",
		`PATH="$1:$PATH" exec sh integrations/npm/test/install_test.sh "$2" `+testVersion,
		"--", filepath.ToSlash(shims), filepath.ToSlash(filepath.Join(work, "dist")))
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "TMPDIR="+filepath.ToSlash(work))

	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "host Node.js is 'v0.0.1'") || strings.Contains(string(out), "== 1.") {
		t.Fatalf("install_test.sh with an unpinned Node.js: %v, want a refusal before generating; output:\n%s", err, out)
	}
}
