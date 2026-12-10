// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package cli_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/scan/report"
)

// recordingTypst is a stand-in for the Typst CLI. It answers --version and fonts with the given
// texts; compile records its arguments, its environment, the mode of the root directory and the
// files in it into $HOME, copies data.json there and writes a stub PDF to its last argument.
const recordingTypst = `#!/bin/sh
case "$1" in
--version) printf '%s\n' "@VERSION@" ;;
fonts) printf '@FONTS@' ;;
compile)
	@COMPILE@
	printf '%s\n' "$@" > "$HOME/args.txt"
	env > "$HOME/env.txt"
	ls -ld "$3" > "$HOME/root.txt"
	(cd "$3" && find . -type f | sort) > "$HOME/files.txt"
	cp "$3/data.json" "$HOME/data.json"
	for last; do :; done
	printf '%%PDF-1.7 stub\n' > "$last"
	;;
*) exit 9 ;;
esac
`

type fakeSetup struct {
	version, fonts, compile string
}

// installFake writes the fake typst into a bin directory and returns a runner whose PATH holds
// only that directory and whose HOME is a fresh directory for the records.
func installFake(t *testing.T, s fakeSetup) (cli.TypstRunner, string) {
	t.Helper()

	dir := t.TempDir()
	bin, home := filepath.Join(dir, "bin"), filepath.Join(dir, "home")

	for _, d := range []string{bin, home} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	script := strings.NewReplacer("@VERSION@", s.version, "@FONTS@", s.fonts, "@COMPILE@", s.compile).Replace(recordingTypst)
	if err := os.WriteFile(filepath.Join(bin, "typst"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	r := cli.TypstRunner{Getenv: func(name string) string {
		switch name {
		case "PATH":
			return bin + ":/bin:/usr/bin"
		case "HOME":
			return home
		}

		return "leaked"
	}}

	return r, home
}

func readRecord(t *testing.T, home, name string) string {
	t.Helper()

	b, err := os.ReadFile(filepath.Join(home, name))
	if err != nil {
		t.Fatalf("typst compile left no %s: %v", name, err)
	}

	return string(b)
}

// TestRenderPDFCommand: the compile command is the one of scan-engine §6.5 step 4, run without
// a shell in an environment of PATH, HOME and SOURCE_DATE_EPOCH only, on a private temporary
// directory that holds data.json and the template and is removed afterwards.
func TestRenderPDFCommand(t *testing.T) {
	t.Setenv("SECRUNA_PDF_TEST_LEAK", "leaked") // not passed on: the environment is built, not inherited

	r, home := installFake(t, fakeSetup{version: "typst 0.15.1 (0123abcd)", fonts: "DejaVu Sans Mono\nLibertinus Serif\n"})
	opts := pdfOptions()
	out := filepath.Join(t.TempDir(), "r.pdf")
	res := readPDFResult(t)

	if err := renderPDF(t.Context(), res, out, opts, r); err != nil {
		t.Fatalf("render: %v", err)
	}

	args := strings.Split(strings.TrimSuffix(readRecord(t, home, "args.txt"), "\n"), "\n")
	if len(args) < 3 {
		t.Fatalf("args = %q", args)
	}

	root := args[2]
	want := []string{
		"compile", "--root", root, "--input", "data=data.json", "--ignore-system-fonts",
		"--package-path", root + "/no-packages", "--package-cache-path", root + "/no-packages",
		"--creation-timestamp", "0", "--pdf-standard", "ua-1", root + "/main.typ", out,
	}
	if diff := cmp.Diff(want, args); diff != "" {
		t.Errorf("compile arguments (-want +got):\n%s", diff)
	}

	var names []string
	for _, line := range strings.Split(strings.TrimSpace(readRecord(t, home, "env.txt")), "\n") {
		name, _, _ := strings.Cut(line, "=")
		if !slices.Contains([]string{"PWD", "OLDPWD", "SHLVL", "_"}, name) { // set by the shell itself
			names = append(names, line)
		}
	}

	slices.Sort(names)

	wantEnv := []string{"HOME=" + home, "PATH=" + filepath.Dir(home) + "/bin:/bin:/usr/bin", "SOURCE_DATE_EPOCH=0"}
	if diff := cmp.Diff(wantEnv, names); diff != "" {
		t.Errorf("environment of typst (-want +got):\n%s", diff)
	}

	if mode := readRecord(t, home, "root.txt"); !strings.HasPrefix(mode, "drwx------") {
		t.Errorf("temporary directory mode: %s", mode)
	}

	files := readRecord(t, home, "files.txt")
	for _, f := range []string{"./data.json", "./main.typ", "./sections/"} {
		if !strings.Contains(files, f) {
			t.Errorf("temporary directory lacks %s:\n%s", f, files)
		}
	}

	data, err := report.PDFData(res, opts)
	if err != nil {
		t.Fatal(err)
	}

	if got := readRecord(t, home, "data.json"); got != string(data) {
		t.Error("data.json handed to typst differs from PDFData")
	}

	if _, err := os.Stat(root); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("temporary directory left behind: %v", err)
	}

	if b, err := os.ReadFile(out); err != nil || !strings.HasPrefix(string(b), "%PDF") {
		t.Errorf("no PDF written: %v", err)
	}
}

// TestRenderPDFRefusals: a Typst outside the supported version range, one whose version does not
// parse, one that lists no font, one that fails, and one that does not finish in time are refused,
// and no output is claimed.
func TestRenderPDFRefusals(t *testing.T) {
	t.Parallel()

	fonts := "DejaVu Sans Mono\n"
	cases := []struct {
		name string
		s    fakeSetup
		want error
	}{
		{"too old", fakeSetup{version: "typst 0.13.1 (0123abcd)", fonts: fonts}, cli.ErrTypstUnavailable},
		{"too new", fakeSetup{version: "typst 0.16.0 (0123abcd)", fonts: fonts}, cli.ErrTypstUnavailable},
		{"unparsable version", fakeSetup{version: "typst version unknown", fonts: fonts}, cli.ErrTypstUnavailable},
		{"no fonts", fakeSetup{version: "typst 0.14.2 (0123abcd)", fonts: ""}, cli.ErrTypstUnavailable},
		{"compile fails", fakeSetup{version: "typst 0.14.2", fonts: fonts, compile: "exit 1"}, cli.ErrTypstRun},
	}

	res := readPDFResult(t)
	for _, tc := range cases {
		r, _ := installFake(t, tc.s)

		err := renderPDF(t.Context(), res, filepath.Join(t.TempDir(), "r.pdf"), pdfOptions(), r)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: error %v, want %v", tc.name, err, tc.want)
		}
	}
}

// TestRenderPDFTimeout: a compile that does not finish within the time limit is stopped and
// refused.
func TestRenderPDFTimeout(t *testing.T) {
	t.Parallel()

	// The fake compile sleeps far longer than the bound below, so returning within the bound proves
	// the stop. The bound is loose on purpose: the gate runs many -race packages in parallel and a
	// tight wall-clock bound failed there although the stop worked.
	r, _ := installFake(t, fakeSetup{version: "typst 0.15.1", fonts: "DejaVu Sans Mono\n", compile: "exec sleep 300"})
	r.Timeout = 5 * time.Second // each run; --version and fonts must finish within it under a loaded test run

	start := time.Now()
	err := renderPDF(t.Context(), readPDFResult(t), filepath.Join(t.TempDir(), "r.pdf"), pdfOptions(), r)

	if !errors.Is(err, cli.ErrTypstRun) {
		t.Errorf("error %v, want ErrRun", err)
	}

	if d := time.Since(start); d > 120*time.Second {
		t.Errorf("the render returned after %v", d)
	}
}
