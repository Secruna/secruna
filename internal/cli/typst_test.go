// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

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

	"github.com/secruna/secruna/internal/cli"
)

// call is one program start that the fake Exec recorded.
type call struct {
	bin, dir  string
	env, args []string
}

// fakeExec answers --version with version, fonts with fonts and fails with err; it starts no process.
func fakeExec(version, fonts string, err error, calls *[]call) cli.TypstExec {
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

func runner(path string, exec cli.TypstExec) cli.TypstRunner {
	env := map[string]string{"PATH": path, "HOME": "/home/example"}

	return cli.TypstRunner{Getenv: func(n string) string { return env[n] }, Timeout: time.Minute, Exec: exec}
}

// TestLocate: a supported version with a font is accepted; every other answer and failed run
// is refused with the fixed error, and each run gets PATH, HOME and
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
		{"too new", "typst 0.16.0\n", "Libertinus Serif\n", nil, cli.ErrTypstVersion},
		{"too old", "typst 0.13.1\n", "Libertinus Serif\n", nil, cli.ErrTypstVersion},
		{"longer minor", "typst 0.140.0\n", "Libertinus Serif\n", nil, cli.ErrTypstVersion},
		{"other program", "nottypst 0.14.0\n", "Libertinus Serif\n", nil, cli.ErrTypstVersion},
		{"no version", "", "Libertinus Serif\n", nil, cli.ErrTypstVersion},
		{"no font", "typst 0.14.0\n", " \n", nil, cli.ErrTypstNoFonts},
		{"run fails", "", "", failed, cli.ErrTypstVersion},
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
// nothing; a file named typst that is no program (started with os/exec, the nil Exec) is refused,
// and every refusal is ErrUnavailable.
func TestLocateRefusals(t *testing.T) {
	t.Parallel()

	var calls []call

	_, err := runner(t.TempDir(), fakeExec("typst 0.14.0", "font", nil, &calls)).Locate(t.Context())
	if !errors.Is(err, cli.ErrTypstNotFound) || !errors.Is(err, cli.ErrTypstUnavailable) ||
		!strings.Contains(err.Error(), "Install Typst") || !strings.Contains(err.Error(), "brew install typst") || len(calls) != 0 {
		t.Errorf("no typst: error %v after %d runs; want ErrNotFound with instructions and no run", err, len(calls))
	}

	path, _ := pathWithTypst(t)
	if _, err := runner(path, nil).Locate(t.Context()); !errors.Is(err, cli.ErrTypstVersion) || !errors.Is(err, cli.ErrTypstUnavailable) {
		t.Errorf("not a program: error %v, want ErrVersion", err)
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
	if err := r.Compile(t.Context(), "/usr/bin/typst", "/tmp/w", "/out/r.pdf", 0); !errors.Is(err, cli.ErrTypstRun) {
		t.Errorf("failed compile: error %v, want ErrRun", err)
	}
}

// TestRender: the inputs are written into a private temporary directory only after a supported Typst
// was found, compile runs there with the epoch the writer returned, and the directory is removed. A
// refused Typst writes nothing; a failed write compiles nothing.
func TestRender(t *testing.T) {
	t.Parallel()

	path, _ := pathWithTypst(t)
	var calls []call
	var seen string

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}

	out, err := filepath.Rel(wd, filepath.Join(t.TempDir(), "r.pdf"))
	if err != nil {
		t.Fatal(err)
	}

	answer := fakeExec("typst 0.15.1\n", "Libertinus Serif\n", nil, &calls)
	r := runner(path, func(ctx context.Context, bin, dir string, env, args []string, stdout io.Writer) error {
		if args[0] == "compile" {
			if err := os.WriteFile(args[len(args)-1], []byte("%PDF-1.7\n"), 0o600); err != nil {
				return err
			}
		}

		return answer(ctx, bin, dir, env, args, stdout)
	})
	err = r.Render(t.Context(), out, func(dir string) (int64, error) {
		seen = dir
		fi, err := os.Stat(dir)
		if err != nil || fi.Mode().Perm() != 0o700 {
			t.Errorf("work directory %v, %v; want mode 0700", fi, err)
		}

		return 1700000000, nil
	})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	last := calls[len(calls)-1]
	if len(calls) != 3 || last.dir != seen || !slices.Contains(last.args, "1700000000") ||
		!filepath.IsAbs(last.args[len(last.args)-1]) {
		t.Errorf("runs %v; want --version, fonts and a compile in %s with epoch 1700000000 and an absolute output", calls, seen)
	}

	if _, err := os.Stat(seen); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("work directory left behind: %v", err)
	}

	if got, err := os.ReadFile(out); err != nil || string(got) != "%PDF-1.7\n" {
		t.Errorf("output %q, %v; want the compiled PDF", got, err)
	}

	write := func(string) (int64, error) { t.Error("inputs written although Typst was refused"); return 0, nil }
	if err := runner(t.TempDir(), nil).Render(t.Context(), "r.pdf", write); !errors.Is(err, cli.ErrTypstUnavailable) {
		t.Errorf("no typst: error %v, want ErrUnavailable", err)
	}

	calls = nil
	failed := errors.New("write failed")
	r = runner(path, fakeExec("typst 0.15.1\n", "Libertinus Serif\n", nil, &calls))
	if err := r.Render(t.Context(), "r.pdf", func(string) (int64, error) { return 0, failed }); !errors.Is(err, failed) || len(calls) != 2 {
		t.Errorf("failed write: error %v after %d runs; want the write error and no compile", err, len(calls))
	}
}
