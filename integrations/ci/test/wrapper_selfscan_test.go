// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cirecipes

import (
	"encoding/json"
	"errors"
	"maps"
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

// selfScanControl is a true-positive fixture of a rule: the case directory
// <rule>.tests/<name> below rules/ and the one pipeline file of its tree.
type selfScanControl struct {
	rule, name string
	fixture    string // the file below tree/
	path       string // the path Scan discovers it at
}

// selfScanUnit is one repository the self-scan builds: the pipeline files of
// a wrapper or a recipe at the paths Scan discovers, the rule family of
// their CI system, and a true-positive fixture of that family that must yield
// its findings at the same path.
type selfScanUnit struct {
	name     string
	family   string            // the first two digits of the rule ids, "62" for SCN-62x
	files    map[string]string // destination path -> content
	positive selfScanControl
	// notAssessed are the rules that cannot judge the pipeline file, each
	// with the reason it reports. They are reported as not assessed, never as
	// clean, and the map is exact: a rule that starts or stops assessing the
	// file fails the test until the map and docs/ci/README.md are updated.
	notAssessed map[string]string
}

// TestWrapperSelfScan checks that no rule of the GitLab CI, Azure Pipelines,
// Bitbucket Pipelines and CircleCI families (SCN-621 to SCN-659) reports a
// finding on the CI wrappers and the recipes of docs/ci. The scan engine of
// this release does not read these files yet, so the check runs the rules
// through the rule-test harness, which does; a CLI scan would be empty
// without assessing anything. The positive control replaces each pipeline
// with a true-positive fixture at the same path, whose rule must yield exactly
// the findings of the fixture's expected.json: without it an empty result
// could mean that the file was never read. The committed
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
	gitlab := selfScanControl{"SCN-625", "tp-1-skip-permissions", "dot-gitlab-ci.yml", ".gitlab-ci.yml"}
	azure := selfScanControl{"SCN-635", "tp-1-token", "azure-pipelines.yml", "azure-pipelines.yml"}
	bitbucket := selfScanControl{"SCN-645", "tp-1-skip-permissions", "bitbucket-pipelines.yml", "bitbucket-pipelines.yml"}
	circleci := selfScanControl{"SCN-655", "tp-1-flags", "dot-circleci/config.yml", ".circleci/config.yml"}
	// SCN-635 and SCN-636 cannot tell the shell's $(command) from the Azure
	// macro $(variable), so they do not judge a script with a substitution as
	// written. Each Azure pipeline therefore has a second unit that spells its
	// substitutions with backquotes, which the shell reads alike, so that both
	// rules judge the rest of the script.
	backquoted := func(name, pipeline string) string {
		out := regexp.MustCompile(`\$\(([^()]*)\)`).ReplaceAllString(pipeline, "`$1`")
		if out == pipeline || strings.Contains(out, "$(") {
			t.Fatalf("%s: the command substitutions were not rewritten", name)
		}
		return out
	}
	azureRecipe := recipe("azure-pipelines")
	// The Azure DevOps task and the Bitbucket pipe have no pipeline file. Each
	// unit is a pipeline with the wrapper's shell script as an inline step,
	// because the Azure rules do not look into a task that is only referenced.
	// SCN-639 judges no script that names a program through a variable, as
	// scan.sh does for the installed binary.
	azureTask := selfScanPipeline(t, map[string]any{"steps": []any{
		map[string]any{"checkout": "self", "fetchDepth": 2, "persistCredentials": false},
		map[string]any{"script": read("integrations/azure-devops/scan.sh")},
	}})
	// The script hands the download of the binary to install-ci.sh, whose
	// commands the Azure rules do not read. Without that one call, SCN-635 and
	// SCN-636 judge everything else the script runs.
	const installerCall = "sh \"$SECRUNA_TASK/install-ci.sh\"\n"
	azureScript := read("integrations/azure-devops/scan.sh")
	if strings.Count(azureScript, installerCall) != 1 {
		t.Fatal("azure task script: expected one call of the installer")
	}
	azureTaskNoInstaller := selfScanPipeline(t, map[string]any{"steps": []any{
		map[string]any{"checkout": "self", "fetchDepth": 2, "persistCredentials": false},
		map[string]any{"script": strings.Replace(azureScript, installerCall, "", 1)},
	}})
	bitbucketPipe := selfScanPipeline(t, map[string]any{"pipelines": map[string]any{"pull-requests": map[string]any{"**": []any{
		map[string]any{"step": map[string]any{"image": selfScanImage, "script": []any{read("integrations/bitbucket-pipe/pipe.sh")}}},
	}}}})
	units := []selfScanUnit{
		{"recipe gitlab", "62", map[string]string{".gitlab-ci.yml": recipe("gitlab")}, gitlab, nil},
		{
			// The job extends templates whose names hold component inputs.
			"gitlab component", "62",
			map[string]string{".gitlab-ci.yml": read("integrations/gitlab-component/templates/scan.yml")},
			gitlab,
			map[string]string{"SCN-621": "rule_skipped", "SCN-622": "rule_skipped"},
		},
		{
			"recipe azure-pipelines", "63",
			map[string]string{"azure-pipelines.yml": azureRecipe},
			azure,
			map[string]string{"SCN-635": "rule_skipped", "SCN-636": "rule_skipped"},
		},
		{
			"recipe azure-pipelines, backquoted", "63",
			map[string]string{"azure-pipelines.yml": backquoted("recipe azure-pipelines", azureRecipe)},
			azure, nil,
		},
		{
			"azure task script", "63",
			map[string]string{"azure-pipelines.yml": azureTask},
			azure,
			map[string]string{"SCN-635": "rule_skipped", "SCN-636": "rule_skipped", "SCN-639": "input_unparsed"},
		},
		{
			// The task script runs install-ci.sh. SCN-635 and SCN-636 do not
			// judge a step that hands work to a script they cannot read: not
			// assessed, never a silent pass.
			"azure task script, backquoted", "63",
			map[string]string{"azure-pipelines.yml": backquoted("azure task script", azureTask)},
			azure,
			map[string]string{"SCN-635": "rule_skipped", "SCN-636": "rule_skipped", "SCN-639": "input_unparsed"},
		},
		{
			"azure task script, backquoted, without the installer", "63",
			map[string]string{"azure-pipelines.yml": backquoted("azure task script", azureTaskNoInstaller)},
			azure,
			map[string]string{"SCN-639": "input_unparsed"},
		},
		{"recipe bitbucket", "64", map[string]string{"bitbucket-pipelines.yml": recipe("bitbucket")}, bitbucket, nil},
		// The pipe's step runs a shell scope SCN-642 does not read yet: not assessed, never a silent pass.
		{"bitbucket pipe script", "64", map[string]string{"bitbucket-pipelines.yml": bitbucketPipe}, bitbucket, map[string]string{"SCN-642": "rule_skipped"}},
		{"recipe circleci", "65", map[string]string{".circleci/config.yml": recipe("circleci")}, circleci, nil},
		{"circleci orb", "65", map[string]string{".circleci/config.yml": resolvedOrb(t, root)}, circleci, nil},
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
		control := unit.positive
		caseDir := "rules/" + control.rule + ".tests/" + control.name + "/"
		fixture, findings := read(caseDir+"tree/"+control.fixture), read(caseDir+"expected.json")
		t.Run(unit.name, func(t *testing.T) {
			t.Parallel()
			family := ciFamily(t, set, unit.family)
			for _, r := range family {
				want := selfScanWant{kind: ruletest.KindTrueNegative, findings: "[]", notAssessed: unit.notAssessed[r.ID]}
				if err := selfScanCase(t, set, r, unit.files, want); err != nil {
					t.Errorf("self-scan: %v", err)
				}
			}
			// The positive control: the file at this path is read and judged.
			i := slices.IndexFunc(family, func(r *rules.Rule) bool { return r.ID == control.rule })
			if i < 0 {
				t.Fatalf("positive control: %s is not a rule of SCN-%sx", control.rule, unit.family)
			}
			want := selfScanWant{kind: ruletest.KindTruePositive, findings: findings}
			if err := selfScanCase(t, set, family[i], map[string]string{control.path: fixture}, want); err != nil {
				t.Errorf("positive control: %v", err)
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

// ciFamily returns the rules of a CI family. The ids are exact, so a rule that
// is lost or added fails the test until the list is updated.
func ciFamily(t *testing.T, set []*rules.Rule, family string) []*rules.Rule {
	t.Helper()
	want := map[string][]string{
		"62": {"SCN-621", "SCN-622", "SCN-624", "SCN-625", "SCN-626", "SCN-627", "SCN-628"},
		"63": {"SCN-631", "SCN-632", "SCN-634", "SCN-635", "SCN-636", "SCN-637", "SCN-638", "SCN-639"},
		"64": {"SCN-642", "SCN-644", "SCN-645", "SCN-646", "SCN-647", "SCN-648"},
		"65": {"SCN-652", "SCN-654", "SCN-655", "SCN-656", "SCN-657", "SCN-658"},
	}[family]
	var out []*rules.Rule
	var got []string
	for _, r := range set {
		if strings.HasPrefix(r.ID, "SCN-"+family) {
			out, got = append(out, r), append(got, r.ID)
		}
	}
	slices.Sort(got)
	if len(want) == 0 || !slices.Equal(got, want) {
		t.Fatalf("family SCN-%sx has the rules %v, want %v", family, got, want)
	}
	return out
}

// selfScanPipeline renders a pipeline file.
func selfScanPipeline(t *testing.T, pipeline map[string]any) string {
	t.Helper()
	data, err := yaml.Marshal(pipeline)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// resolvedOrb packs the orb sources into one configuration as CircleCI
// resolves them for a project that runs the orb's job with every parameter at
// its default: the scripts are included and no parameter reference is left. It
// stands in for `orb pack` of the CircleCI CLI, which is not a test dependency,
// and refuses a source entry it does not pack.
func resolvedOrb(t *testing.T, root string) string {
	t.Helper()
	src := filepath.Join(root, "integrations/circleci-orb/src")
	read := func(path string) string {
		data, err := os.ReadFile(filepath.Join(src, filepath.FromSlash(path)))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	// scripts/ is packed through the includes; @orb.yml holds only the version
	// and the description.
	sources, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range sources {
		if !slices.Contains([]string{"@orb.yml", "commands", "executors", "jobs", "scripts"}, entry.Name()) {
			t.Fatalf("orb: %s is not packed, so the self-scan would not cover it", entry.Name())
		}
	}
	var header map[string]any
	if err := yaml.Unmarshal([]byte(read("@orb.yml")), &header); err != nil {
		t.Fatalf("orb @orb.yml: %v", err)
	}
	if keys := slices.Sorted(maps.Keys(header)); !slices.Equal(keys, []string{"description", "version"}) {
		t.Fatalf("orb @orb.yml has the keys %v, want only description and version", keys)
	}
	pins := strings.NewReplacer("@@CI_IMAGE@@", selfScanImage, "@@VERSION@@", "0.2.0")
	include := regexp.MustCompile(`^<<include\((scripts/[a-z]+\.sh)\)>>$`)
	parameter := regexp.MustCompile(`<< parameters\.([a-z-]+) >>`)
	orb := map[string]any{"version": 2.1, "workflows": map[string]any{"scan": map[string]any{"jobs": []any{"scan"}}}}
	for _, kind := range []string{"executors", "commands", "jobs"} {
		entries, err := os.ReadDir(filepath.Join(src, kind))
		if err != nil {
			t.Fatal(err)
		}
		section := map[string]any{}
		for _, entry := range entries {
			file := kind + "/" + entry.Name()
			var node map[string]any
			if err := yaml.Unmarshal([]byte(pins.Replace(read(file))), &node); err != nil {
				t.Fatalf("orb %s: %v", file, err)
			}
			parameters, _ := node["parameters"].(map[string]any)
			section[strings.TrimSuffix(entry.Name(), ".yml")] = resolveOrbNode(node, func(text string) string {
				if m := include.FindStringSubmatch(text); m != nil {
					return read(m[1])
				}
				return parameter.ReplaceAllStringFunc(text, func(ref string) string {
					declared, _ := parameters[parameter.FindStringSubmatch(ref)[1]].(map[string]any)
					value, ok := declared["default"].(string)
					if !ok {
						t.Fatalf("orb %s: %s has no default", file, ref)
					}
					return value
				})
			})
		}
		orb[kind] = section
	}
	packed, err := yaml.Marshal(orb)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(packed), "<<") {
		t.Fatal("orb: a template is left unresolved")
	}
	return string(packed)
}

// resolveOrbNode applies resolve to every string value below v.
func resolveOrbNode(v any, resolve func(string) string) any {
	switch v := v.(type) {
	case map[string]any:
		for k := range v {
			v[k] = resolveOrbNode(v[k], resolve)
		}
	case []any:
		for i := range v {
			v[i] = resolveOrbNode(v[i], resolve)
		}
	case string:
		return resolve(v)
	}
	return v
}

// selfScanWant is the expected result of one rule over one unit.
type selfScanWant struct {
	kind        string // ruletest.KindTruePositive or KindTrueNegative
	findings    string // the content of expected.json
	notAssessed string // the reason the rule reports for every file; empty when it judges them
}

// selfScanCase runs rule r through the rule-test harness over files: an error
// means other findings than expected, an unexpected or a missing not_assessed
// record, or a harness failure.
func selfScanCase(t *testing.T, set []*rules.Rule, r *rules.Rule, files map[string]string, want selfScanWant) error {
	t.Helper()
	dir := t.TempDir()
	tc := rules.Test{Case: "self-scan", Kind: want.kind}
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
	write("expected.json", want.findings)
	if want.notAssessed != "" {
		var records []string
		for path := range files {
			records = append(records, r.ID+" "+path+": "+want.notAssessed)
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
