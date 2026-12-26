// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package langfreeze

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

const (
	frozenSchema = "schemas/frozen/policy-v1.schema.json"

	// frozenDigest is the SHA-256 of the frozen copy, so that the copy cannot follow a change of
	// the schema.
	frozenDigest = "cb9f57d4f670e4ae5da9e19ca94f16923eb703f608b3a1e0f5509f83b0cd4860"
)

// Report is what one run found and how much it looked at.
type Report struct {
	Findings                  []string
	Schemas, Cases, Decisions int
}

func (r *Report) add(format string, args ...any) {
	r.Findings = append(r.Findings, fmt.Sprintf(format, args...))
}

// Check compares the schemas and the corpus of the repository at the root of fsys with their
// frozen state. An input that is missing or cannot be read is an error, never "no finding".
func Check(fsys fs.FS) (Report, error) {
	var report Report

	frozen, err := fs.ReadFile(fsys, frozenSchema)
	if err != nil {
		return Report{}, err
	}

	if sum := sha256.Sum256(frozen); hex.EncodeToString(sum[:]) != frozenDigest {
		report.add("%s: the frozen copy changed; version 1 of the policy language does not", frozenSchema)
	}

	for _, name := range []string{"schemas/policy-v1.schema.json", "pkg/schema/schemas/policy-v1.schema.json"} {
		current, err := fs.ReadFile(fsys, name)
		if err != nil {
			return Report{}, err
		}

		findings, err := CompareSchema(frozen, current)
		if err != nil {
			return Report{}, fmt.Errorf("%s: %w", name, err)
		}

		for _, finding := range findings {
			report.add("%s#%s", name, finding)
		}

		report.Schemas++
	}

	c, err := openCorpus(fsys)
	if err != nil {
		return Report{}, err
	}

	if err := c.check(&report); err != nil {
		return Report{}, err
	}

	return report, nil
}

// Main runs the check on the repository at -root and returns its exit code. With -record it
// first adds the missing cases and decisions.
func Main(_ context.Context, args []string, stdout, stderr io.Writer) int {
	out, errOut := kit.NewPrinter(stdout), kit.NewPrinter(stderr)

	flags := flag.NewFlagSet("langfreeze", flag.ContinueOnError)
	flags.SetOutput(io.Discard)

	root := flags.String("root", ".", "repository root")
	record := flags.Bool("record", false, "add the missing cases and decisions; a recorded result never changes")

	if err := flags.Parse(args); err != nil || flags.NArg() > 0 {
		errOut.Printf("langfreeze: usage: langfreeze [-root DIR] [-record]\n")

		return exit(out, errOut, kit.ExitCannotRun)
	}

	if *record {
		written, err := Record(*root)
		if err != nil {
			errOut.Printf("langfreeze: -record failed: %v\n", err)

			return exit(out, errOut, kit.ExitCannotRun)
		}

		for _, name := range written {
			out.Printf("langfreeze: recorded %s\n", name)
		}
	}

	report, err := Check(os.DirFS(*root))
	if err != nil {
		errOut.Printf("langfreeze: the check did not run: %v\n", err)

		return exit(out, errOut, kit.ExitCannotRun)
	}

	for _, finding := range report.Findings {
		out.Printf("%s\n", finding)
	}

	if len(report.Findings) > 0 {
		errOut.Printf("langfreeze: %d finding(s): version 1 of the policy language is frozen; a change of meaning needs version 2\n", len(report.Findings))

		return exit(out, errOut, kit.ExitViolation)
	}

	out.Printf("langfreeze: ok: %d schemas, %d cases, %d decisions\n", report.Schemas, report.Cases, report.Decisions)

	return exit(out, errOut, kit.ExitClean)
}

// exit turns a failed write into an internal error: a result nobody can read is no result.
func exit(out, errOut *kit.Printer, code int) int {
	if out.Err() != nil || errOut.Err() != nil {
		return kit.ExitInternal
	}

	return code
}
