// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package npmscripts_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/kit"
	"github.com/secruna/secruna/tools/repo-checks/npmscripts"
)

// writeFixture writes one package.json under dir at the given slash path and
// returns that path.
func writeFixture(t *testing.T, dir, name, content string) string {
	t.Helper()

	full := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	return name
}

// The negative control (NFR-0.6): a package.json under integrations/npm/
// whose scripts hold an install-time hook fails the check, and the report
// names the file and the hook.
func TestCheckRefusesInstallHooks(t *testing.T) {
	t.Parallel()

	for _, hook := range []string{"install", "preinstall", "postinstall", "preprepare", "prepare", "postprepare"} {
		t.Run(hook, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			clean := writeFixture(t, dir, "integrations/npm/cli/package.json",
				`{"name":"@secruna/cli","scripts":{"test":"node test.js"}}`)
			bad := writeFixture(t, dir, "integrations/npm/cli-linux-x64/package.json",
				`{"name":"@secruna/cli-linux-x64","scripts":{"`+hook+`":"node fetch.js"}}`)

			var stdout, stderr bytes.Buffer

			code := npmscripts.Check(dir, []string{clean, bad, "README.md"}, &stdout, &stderr)
			if code != kit.ExitViolation {
				t.Fatalf("exit code = %d, want %d:\n%s%s", code, kit.ExitViolation, stdout.String(), stderr.String())
			}

			want := `integrations/npm/cli-linux-x64/package.json: install-time script "` + hook + `" is not allowed`
			if !strings.Contains(stdout.String(), want) {
				t.Fatalf("stdout = %q, want it to contain %q", stdout.String(), want)
			}

			if strings.Contains(stdout.String(), "integrations/npm/cli/package.json:") {
				t.Fatalf("stdout = %q reports the clean package", stdout.String())
			}

			if !strings.Contains(stdout.String(), "npmscripts: 2 package.json files, 1 problems") {
				t.Fatalf("stdout = %q, want the summary line", stdout.String())
			}
		})
	}
}

// The generator's templates live in integrations/npm; a package.json in
// tools/gen/npm is scanned too. Files outside both are not this check's.
func TestCheckScansOnlyTheNpmPackages(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	gen := writeFixture(t, dir, "tools/gen/npm/template/package.json", `{"scripts":{"postinstall":"x"}}`)
	web := writeFixture(t, dir, "web/package.json", `{"scripts":{"postinstall":"x"}}`)
	clean := writeFixture(t, dir, "integrations/npm/cli/package.json", `{"name":"@secruna/cli"}`)

	var stdout, stderr bytes.Buffer

	if code := npmscripts.Check(dir, []string{clean, gen, web}, &stdout, &stderr); code != kit.ExitViolation {
		t.Fatalf("exit code = %d, want %d:\n%s%s", code, kit.ExitViolation, stdout.String(), stderr.String())
	}

	if !strings.Contains(stdout.String(), `tools/gen/npm/template/package.json: install-time script "postinstall"`) {
		t.Fatalf("stdout = %q, want the generator template reported", stdout.String())
	}

	if strings.Contains(stdout.String(), "web/package.json") {
		t.Fatalf("stdout = %q reports a file outside the npm packages", stdout.String())
	}
}

// A gate that cannot read its input has not passed: no package.json, an
// unparsable one, or scripts that are not an object exit with code 2.
func TestCheckFailsClosed(t *testing.T) {
	t.Parallel()

	for name, content := range map[string]string{
		"broken json":          `{"scripts":`,
		"scripts not object":   `{"scripts":["postinstall"]}`,
		"top level not object": `[]`,
		"null manifest":        `null`,
		"gypfile not boolean":  `{"gypfile":"true"}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			file := writeFixture(t, dir, "integrations/npm/cli/package.json", content)

			var stdout, stderr bytes.Buffer

			if code := npmscripts.Check(dir, []string{file}, &stdout, &stderr); code != kit.ExitCannotRun {
				t.Fatalf("exit code = %d, want %d:\n%s%s", code, kit.ExitCannotRun, stdout.String(), stderr.String())
			}

			if !strings.Contains(stderr.String(), "integrations/npm/cli/package.json") {
				t.Fatalf("stderr = %q, want the file named", stderr.String())
			}
		})
	}

	t.Run("no package.json", func(t *testing.T) {
		t.Parallel()

		var stdout, stderr bytes.Buffer

		if code := npmscripts.Check(t.TempDir(), []string{"README.md"}, &stdout, &stderr); code != kit.ExitCannotRun {
			t.Fatalf("exit code = %d, want %d", code, kit.ExitCannotRun)
		}
	})

	t.Run("missing file", func(t *testing.T) {
		t.Parallel()

		var stdout, stderr bytes.Buffer

		code := npmscripts.Check(t.TempDir(), []string{"integrations/npm/cli/package.json"}, &stdout, &stderr)
		if code != kit.ExitCannotRun {
			t.Fatalf("exit code = %d, want %d", code, kit.ExitCannotRun)
		}
	})

	t.Run("unknown argument", func(t *testing.T) {
		t.Parallel()

		var stdout, stderr bytes.Buffer

		code := npmscripts.Main(context.Background(), []string{"-root", "../../..", "extra"}, &stdout, &stderr)
		if code != kit.ExitCannotRun {
			t.Fatalf("exit code = %d, want %d", code, kit.ExitCannotRun)
		}
	})
}

func TestCheckRefusesImplicitInstall(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, manifest string
		binding        bool
		want           int
	}{
		{"gypfile enabled", `{"gypfile":true}`, false, kit.ExitViolation},
		{"gypfile disabled", `{"gypfile":false}`, false, kit.ExitClean},
		{"binding present", `{}`, true, kit.ExitViolation},
		{"binding with gypfile disabled", `{"gypfile":false}`, true, kit.ExitViolation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			for _, prefix := range []string{"integrations/npm/cli/", "tools/gen/npm/template/"} {
				dir := t.TempDir()
				file := writeFixture(t, dir, prefix+"package.json", tc.manifest)
				if tc.binding {
					writeFixture(t, dir, prefix+"binding.gyp", "{}")
				}
				var stdout, stderr bytes.Buffer
				if code := npmscripts.Check(dir, []string{file}, &stdout, &stderr); code != tc.want {
					t.Fatalf("exit code = %d, want %d: %s%s", code, tc.want, &stdout, &stderr)
				}
				if tc.want == kit.ExitViolation {
					marker := "gypfile"
					if tc.binding {
						marker = "binding.gyp"
					}
					if !strings.Contains(stdout.String(), file+":") || !strings.Contains(stdout.String(), marker) {
						t.Fatalf("missing package and cause: %s", &stdout)
					}
				}
			}
		})
	}
}

// The real packages pass: no package of integrations/npm declares an
// install-time hook (NFR-0.6), and all six are scanned.
func TestRepositoryNpmPackagesHaveNoInstallHooks(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer

	if code := npmscripts.Main(context.Background(), []string{"-root", "../../.."}, &stdout, &stderr); code != kit.ExitClean {
		t.Fatalf("exit code = %d, want %d:\n%s%s", code, kit.ExitClean, stdout.String(), stderr.String())
	}

	if !strings.Contains(stdout.String(), "npmscripts: 6 package.json files, 0 problems") {
		t.Fatalf("stdout = %q, want the six packages of integrations/npm scanned", stdout.String())
	}
}
