// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package typst_test

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/report/typst"
)

// call is one program start that the fake Exec recorded.
type call struct {
	bin, dir  string
	env, args []string
}

// fakeExec answers --version with version, fonts with fonts and fails with err; it starts no process.
func fakeExec(version, fonts string, err error, calls *[]call) typst.Exec {
	return func(_ context.Context, bin, dir string, env, args []string, stdout io.Writer) error {
		*calls = append(*calls, call{bin, dir, env, args})
		if err != nil {
			return err
		}

		switch args[0] {
		case "--version":
			_, _ = io.WriteString(stdout, version)
		case "fonts":
			_, _ = io.WriteString(stdout, fonts)
		}

		return nil
	}
}

// pathWithTypst returns a PATH whose first entry is relative and whose second, absolute entry
// holds a file named typst; the file is never run.
func pathWithTypst(t *testing.T) (path, bin string) {
	t.Helper()

	dir := t.TempDir()
	bin = filepath.Join(dir, "typst")

	if err := os.WriteFile(bin, []byte("not run"), 0o700); err != nil {
		t.Fatal(err)
	}

	return "relative" + string(filepath.ListSeparator) + dir, bin
}

func runner(path string, exec typst.Exec) typst.Runner {
	env := map[string]string{"PATH": path, "HOME": "/home/example"}

	return typst.Runner{Getenv: func(n string) string { return env[n] }, Timeout: time.Minute, Exec: exec}
}

// TestLocate: a supported version with a font is accepted; every other answer, a failed run and a
// missing Exec are refused with the fixed error, and each run gets PATH, HOME and
// SOURCE_DATE_EPOCH only.
func TestLocate(t *testing.T) {
	t.Parallel()

	failed := errors.New("exit status 1")
	cases := []struct {
		name, version, fonts string
		err                  error
		want                 error
	}{
		{"0.14", "typst 0.14.2 (b33de9de)\n", "Libertinus Serif\n", nil, nil},
		{"0.15", "typst 0.15.1\n", "New Computer Modern\n", nil, nil},
		{"pre-release", "typst 0.15.0-rc1\n", "Libertinus Serif\n", nil, nil},
		{"too new", "typst 0.16.0\n", "Libertinus Serif\n", nil, typst.ErrVersion},
		{"too old", "typst 0.13.1\n", "Libertinus Serif\n", nil, typst.ErrVersion},
		{"longer minor", "typst 0.140.0\n", "Libertinus Serif\n", nil, typst.ErrVersion},
		{"other program", "nottypst 0.14.0\n", "Libertinus Serif\n", nil, typst.ErrVersion},
		{"no version", "", "Libertinus Serif\n", nil, typst.ErrVersion},
		{"no font", "typst 0.14.0\n", " \n", nil, typst.ErrNoFonts},
		{"run fails", "", "", failed, typst.ErrVersion},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			path, bin := pathWithTypst(t)

			var calls []call

			got, err := runner(path, fakeExec(tc.version, tc.fonts, tc.err, &calls)).Locate(t.Context())
			if !errors.Is(err, tc.want) {
				t.Fatalf("Locate error %v, want %v", err, tc.want)
			}

			if tc.want == nil && got != bin {
				t.Errorf("Locate = %q, want %q (the relative PATH entry is skipped)", got, bin)
			}

			env := []string{"PATH=" + path, "HOME=/home/example", "SOURCE_DATE_EPOCH=0"}
			for _, c := range calls {
				if c.bin != bin || !slices.Equal(c.env, env) {
					t.Errorf("run %v: program %q, environment %q; want %q and %q", c.args, c.bin, c.env, bin, env)
				}
			}
		})
	}
}

// TestLocateRefusals: no typst on PATH is ErrNotFound with installation instructions and runs
// nothing; a Runner without Exec refuses instead of starting a process itself.
func TestLocateRefusals(t *testing.T) {
	t.Parallel()

	var calls []call

	_, err := runner(t.TempDir(), fakeExec("typst 0.14.0", "font", nil, &calls)).Locate(t.Context())
	if !errors.Is(err, typst.ErrNotFound) || !strings.Contains(err.Error(), "Install Typst") || len(calls) != 0 {
		t.Errorf("no typst: error %v after %d runs; want ErrNotFound with instructions and no run", err, len(calls))
	}

	path, _ := pathWithTypst(t)
	if _, err := runner(path, nil).Locate(t.Context()); !errors.Is(err, typst.ErrVersion) {
		t.Errorf("no Exec: error %v, want ErrVersion", err)
	}
}

// TestCompile: the compile command is the one of scan-engine §6.5 step 4, run in the temporary
// directory with the creation timestamp as SOURCE_DATE_EPOCH; a failed run is ErrRun.
func TestCompile(t *testing.T) {
	t.Parallel()

	var calls []call

	r := runner("/usr/bin", fakeExec("", "", nil, &calls))
	if err := r.Compile(t.Context(), "/usr/bin/typst", "/tmp/w", "/out/r.pdf", 1700000000); err != nil {
		t.Fatal(err)
	}

	want := []call{{"/usr/bin/typst", "/tmp/w", []string{"PATH=/usr/bin", "HOME=/home/example", "SOURCE_DATE_EPOCH=1700000000"}, []string{
		"compile", "--root", "/tmp/w", "--input", "data=data.json", "--ignore-system-fonts",
		"--package-path", "/tmp/w/no-packages", "--package-cache-path", "/tmp/w/no-packages",
		"--creation-timestamp", "1700000000", "--pdf-standard", "ua-1", "/tmp/w/main.typ", "/out/r.pdf",
	}}}
	if diff := cmp.Diff(want, calls, cmp.AllowUnexported(call{})); diff != "" {
		t.Errorf("compile run (-want +got):\n%s", diff)
	}

	r.Exec = fakeExec("", "", errors.New("exit status 1"), &calls)
	if err := r.Compile(t.Context(), "/usr/bin/typst", "/tmp/w", "/out/r.pdf", 0); !errors.Is(err, typst.ErrRun) {
		t.Errorf("failed compile: error %v, want ErrRun", err)
	}
}
