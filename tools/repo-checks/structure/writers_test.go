// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package structure

import (
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// SEC-19: scan output has one write path. The rule holds on the repository, on the
// clean base and where only the wrapper writes; a renderer that writes to a file without the wrapper fails it, and
// so does every other way to write that the rule names. Each control violates only this rule.
func TestSEC19ScanOutputIsWrittenOnlyThroughTheWrapper(t *testing.T) {
	t.Parallel()

	for _, dir := range []string{repositoryRoot, fixture(t, "base"), fixture(t, "sec19-wrapper")} {
		if code, out := check(t, dir); code != kit.ExitClean || !passed(out, "SEC-19") {
			t.Errorf("%s: exit code %d, want 0 and %q:\n%s", dir, code, "SEC-19: ok, ", out)
		}
	}

	const outside = " outside the wrapper internal/scan/report/safewriter.go"

	out := violates(t, "sec19-renderer-writes-file", "SEC-19", "internal/scan/sarif/sarif.go:6: os.Create writes scan output"+outside)
	if !hasLine(out, "SEC-19: FAIL, 1 violations: ") {
		t.Errorf("sec19-renderer-writes-file: want 1 violation:\n%s", out)
	}

	out = violates(t, "sec19-other-writes", "SEC-19", "internal/scan/report/table.go:11: fmt.Fprintln writes to a writer that is not a local buffer")
	for _, want := range []string{
		"internal/scan/report/table.go:13: fmt.Fprintf writes to a writer that is not a local buffer",
		"internal/scan/report/table.go:13: os.Stdout writes scan output" + outside,
		"internal/scan/report/table.go:14: fmt.Fprint writes to a writer that is not a local buffer",
		"internal/scan/report/table.go:14: os.Stderr writes scan output" + outside,
		"internal/scan/report/typst/typst.go:6: os.OpenFile writes scan output" + outside,
		"internal/scan/report/typst/typst.go:9: os.WriteFile writes scan output" + outside,
		"internal/scan/sarif/sarif.go:3: os is imported with a dot, so its use cannot be checked",
		"internal/scan/report/table.go:9: io.Writer is a writer that this code is handed",
		"FAIL, 9 violations: ",
	} {
		if !hasLine(out, "SEC-19: "+want) {
			t.Errorf("sec19-other-writes: want a line %q:\n%s", "SEC-19: "+want, out)
		}
	}

	out = violates(t, "sec19-more-writes", "SEC-19", "internal/scan/sarif/sarif.go:6: os.CreateTemp writes scan output"+outside)
	for _, want := range []string{
		"internal/scan/report/json.go:5: writeAtomic writes a file without the late scan: hand the bytes to SafeWriter.ToFile",
		"internal/scan/report/json.go:15: os.CreateTemp writes scan output" + outside,
		"internal/scan/report/md.go:5: log is imported: it writes to a standard stream or a file descriptor" + outside,
		"internal/scan/report/md.go:6: log/slog is imported: it writes to a standard stream or a file descriptor" + outside,
		"internal/scan/report/md.go:8: syscall is imported: it writes to a standard stream or a file descriptor" + outside,
		"internal/scan/report/md.go:11: os.File writes scan output" + outside,
		"internal/scan/report/md.go:12: fmt.Println writes to the standard output" + outside,
		"internal/scan/report/md.go:13: fmt.Printf writes to the standard output" + outside,
		"internal/scan/report/md.go:14: fmt.Print writes to the standard output" + outside,
		"internal/scan/report/md.go:15: println writes to the standard error stream" + outside,
		"internal/scan/report/md.go:16: print writes to the standard error stream" + outside,
		"internal/scan/report/md.go:17: os.NewFile writes scan output" + outside,
		"internal/scan/report/md.go:19: writeAtomic writes a file without the late scan: hand the bytes to SafeWriter.ToFile",
		"internal/scan/sarif/sarif.go:15: os.Rename writes scan output" + outside,
		"FAIL, 15 violations: ",
	} {
		if !hasLine(out, "SEC-19: "+want) {
			t.Errorf("sec19-more-writes: want a line %q:\n%s", "SEC-19: "+want, out)
		}
	}

	// The repository holds no bypass: WriteJSON writes through the wrapper and is checked like any other code.
	if _, out := check(t, repositoryRoot); !hasLine(out, "SEC-19: ok, ") || strings.Contains(out, "not checked") {
		t.Errorf("repository: SEC-19 is not ok, or its line names code that is not checked:\n%s", out)
	}

	violates(t, "sec19-no-wrapper", "SEC-19", "internal/scan/report/safewriter.go is absent, so no output is scanned")

	// The wrapper is known by what it does, not by its file name alone.
	violates(t, "sec19-hollow-wrapper", "SEC-19",
		"internal/scan/report/safewriter.go: it calls no Detect of github.com/secruna/secruna/pkg/secrets, so it does not scan the output it writes")

	// No file checked is no evidence: not a pass.
	violates(t, "sec19-nothing-checked", "SEC-19", "no Go file other than the wrapper under internal/scan/report or internal/scan/sarif, so the rule checked nothing")

	out = violates(t, "sec19-copies", "SEC-19", "internal/scan/report/render.go:13: io.Copy writes to a writer that is not a local buffer")
	for _, want := range []string{
		"internal/scan/report/render.go:9: io.Writer is a writer that this code is handed",
		"internal/scan/report/render.go:14: io.WriteString writes to a writer that is not a local buffer",
		"internal/scan/report/render.go:15: io.CopyN writes to a writer that is not a local buffer",
		"internal/scan/report/render.go:16: encoding/json.NewEncoder writes to a writer that is not a local buffer",
		"FAIL, 5 violations: ",
	} {
		if !hasLine(out, "SEC-19: "+want) {
			t.Errorf("sec19-copies: want a line %q:\n%s", "SEC-19: "+want, out)
		}
	}

	// The file name exempts only SafeWriter: other code in the wrapper file is checked like that of a renderer.
	out = violates(t, "sec19-wrapper-extra", "SEC-19", "internal/scan/report/safewriter.go:19: fmt.Println writes to the standard output"+outside)
	for _, want := range []string{
		"internal/scan/report/safewriter.go:5: log is imported",
		"internal/scan/report/safewriter.go:23: os.WriteFile writes scan output" + outside,
		"FAIL, 3 violations: ",
	} {
		if !hasLine(out, "SEC-19: "+want) {
			t.Errorf("sec19-wrapper-extra: want a line %q:\n%s", "SEC-19: "+want, out)
		}
	}

	out = violates(t, "sec19-handed-writers", "SEC-19", "internal/scan/report/handed.go:10: an interface with the method Write is a writer that this code is handed")
	for _, want := range []string{
		"internal/scan/report/handed.go:12: io.WriteCloser is a writer that this code is handed",
		"internal/scan/report/handed.go:14: bufio.Writer is a writer that this code is handed",
		"internal/scan/report/handed.go:16: encoding/json.Encoder is a writer that this code is handed",
		"internal/scan/report/handed.go:19: fmt.Println writes to the standard output" + outside,
		"internal/scan/report/handed.go:21: io.Copy is used as a value, so what it writes to cannot be checked",
		"internal/scan/report/handed.go:23: writeAtomic writes a file without the late scan",
		"internal/scan/report/handed.go:33: fmt.Println writes to the standard output" + outside,
		"internal/scan/sarif/tree.go:4: io/ioutil is imported",
		"internal/scan/sarif/tree.go:8: os.CopyFS writes scan output" + outside,
		"FAIL, 10 violations: ",
	} {
		if !hasLine(out, "SEC-19: "+want) {
			t.Errorf("sec19-handed-writers: want a line %q:\n%s", "SEC-19: "+want, out)
		}
	}

	// WriteJSON is for tests: no code that ships calls it, in the package, in another one or under another name.
	out = violates(t, "sec19-bypass-used", "SEC-19", "internal/cli/output.go:6: report.WriteJSON is for tests only")
	for _, want := range []string{
		"internal/cli/dot.go:3: internal/scan/report is imported with a dot, so its use cannot be checked",
		"internal/scan/report/all.go:3: WriteJSON is for tests only",
		"internal/scan/sarif/sarif.go:5: report.WriteJSON is for tests only",
		"FAIL, 4 violations: ",
	} {
		if !hasLine(out, "SEC-19: "+want) {
			t.Errorf("sec19-bypass-used: want a line %q:\n%s", "SEC-19: "+want, out)
		}
	}
}
