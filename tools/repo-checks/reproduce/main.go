// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package reproduce

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// Main runs one subcommand and returns its exit code (0 clean or identical,
// 1 violation or difference, 2 could not run, 3 internal error):
//
//	sums -dist DIR [-out FILE]               checksums-unsigned.txt of a GoReleaser build
//	compare -want FILE (-got FILE | -dist DIR)  "5/5 identical", or each differing target
//	workflow [-file .github/workflows/release.yml]  the rebuild gate of release.yml
func Main(_ context.Context, args []string, stdout, stderr io.Writer) int {
	out, errOut := kit.NewPrinter(stdout), kit.NewPrinter(stderr)

	code := kit.ExitCannotRun

	if len(args) == 0 {
		errOut.Printf("reproduce: want a subcommand: sums, compare or workflow\n")
	} else {
		var err error

		switch args[0] {
		case "sums":
			err = sums(args[1:], out)
		case "compare":
			code, err = compare(args[1:], out)
		case "workflow":
			code, err = workflow(args[1:], out)
		default:
			err = errors.New("unknown subcommand; want sums, compare or workflow")
		}

		if err != nil {
			errOut.Printf("reproduce %s: %v\n", args[0], err)

			code = kit.ExitCannotRun
		} else if args[0] == "sums" {
			code = kit.ExitClean
		}
	}

	if out.Err() != nil || errOut.Err() != nil {
		return kit.ExitInternal
	}

	return code
}

func sums(args []string, out *kit.Printer) error {
	flags := flag.NewFlagSet("sums", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dist := flags.String("dist", "", "GoReleaser dist directory")
	file := flags.String("out", "", "write checksums-unsigned.txt here instead of stdout")

	if err := flags.Parse(args); err != nil || *dist == "" {
		return errors.New("usage: sums -dist DIR [-out FILE]")
	}

	list, err := Sums(os.DirFS(*dist))
	if err != nil {
		return err
	}

	if *file == "" {
		out.Printf("%s", Format(list))

		return nil
	}

	if err := os.WriteFile(*file, []byte(Format(list)), 0o644); err != nil { //nolint:gosec // G306: a public checksum list
		return fmt.Errorf("write the list: %w", err)
	}

	out.Printf("wrote %s (%d targets)\n", *file, len(list))

	return nil
}

func compare(args []string, out *kit.Printer) (int, error) {
	flags := flag.NewFlagSet("compare", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	wantFile := flags.String("want", "", "checksums-unsigned.txt to compare with")
	gotFile := flags.String("got", "", "a second checksums-unsigned.txt")
	dist := flags.String("dist", "", "or a GoReleaser dist directory to hash")

	if err := flags.Parse(args); err != nil || *wantFile == "" || (*gotFile == "") == (*dist == "") {
		return kit.ExitCannotRun, errors.New("usage: compare -want FILE (-got FILE | -dist DIR)")
	}

	want, err := readList(*wantFile)
	if err != nil {
		return kit.ExitCannotRun, fmt.Errorf("-want: %w", err)
	}

	var got map[string]string
	if *dist != "" {
		got, err = Sums(os.DirFS(*dist))
	} else {
		got, err = readList(*gotFile)
	}

	if err != nil {
		return kit.ExitCannotRun, err
	}

	differences := Compare(want, got)
	for _, d := range differences {
		out.Printf("DIFFERENT %s: want %s, got %s\n", d.Target, orAbsent(d.Want), orAbsent(d.Got))
	}

	out.Printf("%d/%d identical\n", len(Targets())-len(differences), len(Targets()))

	if len(differences) > 0 {
		return kit.ExitViolation, nil
	}

	return kit.ExitClean, nil
}

func workflow(args []string, out *kit.Printer) (int, error) {
	flags := flag.NewFlagSet("workflow", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	file := flags.String("file", ".github/workflows/release.yml", "the release workflow")

	if err := flags.Parse(args); err != nil {
		return kit.ExitCannotRun, errors.New("usage: workflow [-file FILE]")
	}

	content, err := os.ReadFile(*file)
	if err != nil {
		return kit.ExitCannotRun, fmt.Errorf("read the workflow: %w", err)
	}

	violations, err := CheckWorkflow(content)
	if err != nil {
		return kit.ExitCannotRun, err
	}

	for _, violation := range violations {
		out.Printf("%s: %s\n", *file, violation)
	}

	if len(violations) > 0 {
		return kit.ExitViolation, nil
	}

	out.Printf("%s: rebuild gate holds (sdl.md §5.3)\n", *file)

	return kit.ExitClean, nil
}

func readList(name string) (map[string]string, error) {
	file, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf("open the list: %w", err)
	}
	defer func() { _ = file.Close() }() // read only: a close error loses nothing

	return Parse(file)
}

func orAbsent(sum string) string {
	if sum == "" {
		return "absent"
	}

	return sum
}
