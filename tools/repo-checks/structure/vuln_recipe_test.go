// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package structure

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The vuln job of security.yml installs Go, Node.js and the pinned scanners only; a runner image
// without jq made `make vuln` fail after every scanner had passed. The recipe reads the
// osv-scanner report with node, which the same recipe needs for pnpm audit, and still refuses a
// report that does not list the packages of the extension's lock (an empty or partial scan).
func TestVulnRecipeNeedsNoJq(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile("../../../Makefile")
	if err != nil {
		t.Fatal(err)
	}

	recipe, in := "", false

	for _, line := range strings.Split(string(data), "\n") {
		switch {
		case strings.HasPrefix(line, "vuln:"):
			in = true
		case in && !strings.HasPrefix(line, "\t"):
			in = false
		case in:
			recipe += line + "\n"
		}
	}

	if recipe == "" {
		t.Fatal("the Makefile has no vuln recipe")
	}

	if jq := regexp.MustCompile(`(^|[\s;|&(])jq\s`); jq.MatchString(recipe) {
		t.Error("the vuln recipe runs jq, which the vuln job does not install")
	}

	for _, want := range []string{"@node -e '$(OSV_LISTS)' .cache/osv-azure.json azure-pipelines-task-lib tfx-cli", "vulns -report .cache/osv-azure.json"} {
		if !strings.Contains(recipe, want) {
			t.Errorf("the vuln recipe lacks %q", want)
		}
	}

	// The script exits 2 for a package the report does not list; a report it cannot read throws.
	for _, want := range []string{"OSV_LISTS = ", "JSON.parse(", "if (!names.has(n))", "did not scan", "process.exit(2)"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("the Makefile lacks %q in OSV_LISTS", want)
		}
	}
}
