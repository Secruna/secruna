// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cirecipes

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
)

// selfScanImage is a syntactically pinned image reference; the self-scan
// reads the pipeline files and never pulls it.
const selfScanImage = "ghcr.io/secruna/secruna-ci@sha256:" +
	"0000000000000000000000000000000000000000000000000000000000000000"

// selfScanUnit is one repository the self-scan builds: the pipeline files of
// a wrapper or a recipe at the paths Scan discovers, the rule family of
// their CI system, and a true-positive fixture of that family that must fail
// the same check at the same path.
type selfScanUnit struct {
	name     string
	family   string            // the first two digits of the rule ids, "62" for SCN-62x
	files    map[string]string // destination path -> content
	positive [2]string         // fixture file below rules/, destination path
	// notAssessed are the rules that cannot judge the pipeline file
	// (rule_skipped). They are reported as not assessed, never as clean, and
	// the list is exact: a rule that starts or stops assessing the file
	// fails the test until the list and docs/ci/README.md are updated.
	notAssessed []string
}

// TestWrapperSelfScan checks that no rule of the GitLab CI, Azure Pipelines,
// Bitbucket Pipelines and CircleCI families (SCN-621 to SCN-659) reports a
// finding on the CI wrappers and the recipes of docs/ci. The scan engine of
// this release does not read these files yet, so the check runs the rules
// through the rule-test harness, which does; a CLI scan would be empty
// without assessing anything. The positive control replaces each pipeline
// with a true-positive fixture at the same path, which must fail: without it
// an empty result could mean that the file was never read. The committed
// wrapper directories are also scanned with the CLI, each as a repository of
// its own, for the rules the engine does run.
func TestWrapperSelfScan(t *testing.T) {
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	read := func(path string) string {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(path)))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	recipe := func(system string) string {
		blocks := regexp.MustCompile("(?ms)^```yaml\n(.*?)^```$").FindAllStringSubmatch(read("docs/ci/"+system+".md"), -1)
		if len(blocks) != 1 {
			t.Fatalf("%s: expected one YAML snippet", system)
		}
		return strings.ReplaceAll(blocks[0][1], "@@CI_IMAGE@@", selfScanImage)
	}
	// The orb sources packed into one configuration, as a project that
	// copies the orb's executor, command and job would have it.
	orb := map[string]any{"version": 2.1, "workflows": map[string]any{"scan": map[string]any{"jobs": []any{"scan"}}}}
	pins := strings.NewReplacer("@@CI_IMAGE@@", selfScanImage, "@@VERSION@@", "0.2.0")
	for _, kind := range []string{"executors", "commands", "jobs"} {
		entries, err := os.ReadDir(filepath.Join(root, "integrations/circleci-orb/src", kind))
		if err != nil {
			t.Fatal(err)
		}
		section := map[string]any{}
		for _, entry := range entries {
			var node any
			if err := yaml.Unmarshal([]byte(pins.Replace(read("integrations/circleci-orb/src/"+kind+"/"+entry.Name()))), &node); err != nil {
				t.Fatalf("orb %s/%s: %v", kind, entry.Name(), err)
			}
			section[strings.TrimSuffix(entry.Name(), ".yml")] = node
		}
		orb[kind] = section
	}
	packed, err := yaml.Marshal(orb)
	if err != nil {
		t.Fatal(err)
	}

	gitlab := [2]string{"SCN-625.tests/tp-1-skip-permissions/tree/dot-gitlab-ci.yml", ".gitlab-ci.yml"}
	azure := [2]string{"SCN-635.tests/tp-1-token/tree/azure-pipelines.yml", "azure-pipelines.yml"}
	bitbucket := [2]string{"SCN-645.tests/tp-1-skip-permissions/tree/bitbucket-pipelines.yml", "bitbucket-pipelines.yml"}
	circleci := [2]string{"SCN-655.tests/tp-1-flags/tree/dot-circleci/config.yml", ".circleci/config.yml"}
	units := []selfScanUnit{
		{"recipe gitlab", "62", map[string]string{".gitlab-ci.yml": recipe("gitlab")}, gitlab, nil},
		{
			// The job extends templates whose names hold component inputs.
			"gitlab component", "62",
			map[string]string{".gitlab-ci.yml": read("integrations/gitlab-component/templates/scan.yml")},
			gitlab,
			[]string{"SCN-621", "SCN-622"},
		},
		{
			"recipe azure-pipelines", "63",
			map[string]string{"azure-pipelines.yml": recipe("azure-pipelines")},
			azure,
			[]string{"SCN-635", "SCN-636"},
		},
		{"recipe bitbucket", "64", map[string]string{"bitbucket-pipelines.yml": recipe("bitbucket")}, bitbucket, nil},
		{"recipe circleci", "65", map[string]string{".circleci/config.yml": recipe("circleci")}, circleci, nil},
		{
			"circleci orb", "65",
			map[string]string{".circleci/config.yml": string(packed)},
			circleci,
			[]string{"SCN-654", "SCN-655", "SCN-656", "SCN-657", "SCN-658"},
		},
	}

	var cat rules.Catalogue
	set, err := cat.All()
	if err != nil {
		t.Fatal(err)
	}
	// The units and the CLI scans are independent and spend most of their
	// time in the engine, so they run in parallel to stay within the package
	// timeout under -race.
	for _, unit := range units {
		fixture := read("rules/" + unit.positive[0])
		t.Run(unit.name, func(t *testing.T) {
			t.Parallel()
			var family []*rules.Rule
			for _, r := range set {
				if strings.HasPrefix(r.ID, "SCN-"+unit.family) {
					family = append(family, r)
				}
			}
			if len(family) < 6 {
				t.Fatalf("family SCN-%sx has %d rules; want at least 6", unit.family, len(family))
			}
			for _, r := range family {
				if err := selfScanCase(t, set, r, unit.files, unit.notAssessed); err != nil {
					t.Errorf("self-scan: %v", err)
				}
			}
			// The positive control: the file is read and the family fires.
			files := map[string]string{}
			for path, content := range unit.files {
				files[path] = content
			}
			files[unit.positive[1]] = fixture
			fired := false
			for _, r := range family {
				fired = fired || selfScanCase(t, set, r, files, nil) != nil
			}
			if !fired {
				t.Errorf("positive control: no rule of SCN-%sx fired on %s", unit.family, unit.positive[0])
			}
		})
	}

	binary := filepath.Join(t.TempDir(), "secruna")
	build := exec.CommandContext(t.Context(), filepath.Join(root, "tools/go"), "build", "-trimpath", "-o", binary, "./cmd/secruna")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	for _, source := range []string{
		"integrations/ci", "integrations/gitlab-component", "integrations/azure-devops",
		"integrations/bitbucket-pipe", "integrations/circleci-orb", "docs/ci",
	} {
		t.Run(source, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if err := os.CopyFS(dir, os.DirFS(filepath.Join(root, source))); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.CommandContext(t.Context(), "git", "init", "-q", "--template=", dir).CombinedOutput(); err != nil {
				t.Fatalf("git init: %v\n%s", err, out)
			}
			code, above, out := selfScanCLI(t, binary, dir)
			if code != 0 || above != 0 {
				t.Fatalf("self-scan: exit %d, %d findings above info; want 0 and 0\n%s", code, above, out)
			}
		})
	}
}

// selfScanCase runs rule r through the rule-test harness as a true-negative
// case over files: an error means a finding, an unexpected or a missing
// not_assessed record, or a harness failure. A rule listed in notAssessed
// must yield rule_skipped for every file.
func selfScanCase(t *testing.T, set []*rules.Rule, r *rules.Rule, files map[string]string, notAssessed []string) error {
	t.Helper()
	dir := t.TempDir()
	tc := rules.Test{Case: "self-scan", Kind: ruletest.KindTrueNegative}
	caseDir := filepath.Join(dir, r.ID+".tests", tc.Case)
	write := func(path, content string) {
		target := filepath.Join(caseDir, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("expected.json", "[]\n")
	if slices.Contains(notAssessed, r.ID) {
		var records []string
		for path := range files {
			records = append(records, r.ID+" "+path+": rule_skipped")
		}
		slices.Sort(records)
		data, err := json.Marshal(map[string]any{"expected_not_assessed": records})
		if err != nil {
			t.Fatal(err)
		}
		write("case.yaml", string(data)+"\n") // JSON is YAML
	}
	for path, content := range files {
		// Fixture trees name a leading dot "dot-" (rule-test harness).
		parts := strings.Split(path, "/")
		for i, part := range parts {
			if rest, ok := strings.CutPrefix(part, "."); ok {
				parts[i] = "dot-" + rest
			}
		}
		write("tree/"+strings.Join(parts, "/"), content)
	}
	_, err := ruletest.Verify(t.Context(), set, ruletest.NewCase(dir, r, tc), t.TempDir())
	return err //nolint:wrapcheck // the harness error names the rule and the case
}

// selfScanCLI scans dir with the built binary and returns the exit code and
// the count of findings above info. A result without the four severities
// counts as a finding, never as clean.
func selfScanCLI(t *testing.T, binary, dir string) (int, int, string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), binary, "scan", "--experimental", "--deterministic", "--today", "2026-12-03",
		"--scope", "repo", "--min-severity", "info", "--fail-on", "low", "--format", "json", "--", dir)
	cmd.Env = []string{"HOME=" + t.TempDir()} // a repository scan reads no user configuration and runs no program
	out, err := cmd.Output()
	code := 0
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatal(err)
		}
		code = exit.ExitCode()
	}
	var report struct {
		Summary struct {
			BySeverity map[string]int `json:"by_severity"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatalf("scan output is not JSON (exit %d): %v\n%s", code, err, out)
	}
	above := 0
	for _, level := range []string{"low", "medium", "high", "critical"} {
		n, ok := report.Summary.BySeverity[level]
		if !ok {
			return code, -1, string(out)
		}
		above += n
	}
	return code, above, string(out)
}
