// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	darwinAMD64 = "dist/release/secruna_darwin_amd64_v1/secruna"
	darwinARM64 = "dist/release/secruna_darwin_arm64_v8.0/secruna"
)

// notaryLine is a log line of the pinned GoReleaser for one darwin binary: the
// message padded to a column, then the field. With colour, as under CI=true,
// escape codes surround the bullet and the name of the field.
func notaryLine(message, binary string, colour bool) string {
	message += strings.Repeat(" ", max(0, 49-len(message)))
	if colour {
		return "\x1b[1;94m  •\x1b[m " + message + "\x1b[1;94mbinary\x1b[m=" + binary + "\n"
	}

	return "  • " + message + "binary=" + binary + "\n"
}

// goreleaserDouble prints the log that the test wrote and exits with STATUS.
const goreleaserDouble = `#!/bin/sh
cat goreleaser-output.txt
exit "$STATUS"
`

// GoReleaser exits with 0 when the notary service did not answer in time and
// says so only in its log. The signing step of the job release, run here with
// a stand-in for GoReleaser, goes on only when the log reports both darwin
// binaries as notarised, with or without colour codes.
func TestSigningStepNeedsBothDarwinBinariesNotarised(t *testing.T) {
	t.Parallel()

	script := ""

	for _, step := range releaseModeWorkflow(t).Jobs["release"].Steps {
		if strings.HasPrefix(step.Name, "Build again, sign and notarise the darwin binaries") {
			script = step.Run
		}
	}

	if script == "" {
		t.Fatal("the job release has no step that signs and notarises the darwin binaries")
	}

	// Every binary is logged as signed and waited for before its result.
	results := func(colour bool, amd64, arm64 string) string {
		log := ""

		for _, binary := range [][2]string{{darwinAMD64, amd64}, {darwinARM64, arm64}} {
			log += notaryLine("signing", binary[0], colour) + notaryLine("notarizing and waiting - this might take a while", binary[0], colour)
			if binary[1] != "" {
				log += notaryLine(binary[1], binary[0], colour)
			}
		}

		return log
	}

	for _, tc := range []struct {
		name, log, status string
		ok                bool
	}{
		{"both notarised", results(false, "notarized", "notarized"), "0", true},
		{"both notarised, colour codes", results(true, "notarized", "notarized"), "0", true},
		{"one timed out", results(false, "notarized", "notarize timeout"), "0", false},
		{"one timed out, colour codes", results(true, "notarize timeout", "notarized"), "0", false},
		{"both timed out", results(false, "notarize timeout", "notarize timeout"), "0", false},
		{"one still pending", results(false, "notarize still pending", "notarized"), "0", false},
		{"one without a result", results(false, "notarized", ""), "0", false},
		{"signed, not submitted", results(false, "will not try to notarize", "will not try to notarize"), "0", false},
		{"empty log", "", "0", false},
		{"GoReleaser fails", results(false, "notarized", "notarized"), "1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir, sums := t.TempDir(), caskSums("1.2.3")

			for path, content := range map[string]string{
				"goreleaser-output.txt":                  tc.log,
				"checksums-compared.txt":                 sums,
				"checksums-unsigned.txt":                 sums,
				"dist/release/checksums.txt":             sums,
				"dist/release/homebrew/Casks/secruna.rb": caskFixture,
			} {
				file := filepath.Join(dir, filepath.FromSlash(path))
				if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
					t.Fatal(err)
				}

				writeMode(t, file, content, 0o600)
			}

			if err := os.Mkdir(filepath.Join(dir, "bin"), 0o700); err != nil {
				t.Fatal(err)
			}

			writeMode(t, filepath.Join(dir, "bin", "goreleaser"), goreleaserDouble, 0o700)

			cmd := exec.CommandContext(t.Context(), "bash", "-ec", script)
			cmd.Dir = dir
			cmd.Env = []string{"PATH=/usr/bin:/bin", "RUNNER_TEMP=" + dir, "STATUS=" + tc.status}

			if out, err := cmd.CombinedOutput(); (err == nil) != tc.ok {
				t.Fatalf("err = %v, want ok = %v; output:\n%s", err, tc.ok, out)
			}
		})
	}
}
