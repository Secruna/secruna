// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cirecipes

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/sarif"
	"github.com/secruna/secruna/pkg/schema"
)

func appSecRead(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// appSecFields checks the collector subset, not the complete SARIF schema.
func appSecFields(data []byte) error {
	var log sarif.Log
	if err := json.Unmarshal(data, &log); err != nil {
		return fmt.Errorf("decode SARIF: %w", err)
	}
	if log.Version != "2.1.0" || len(log.Runs) == 0 {
		return fmt.Errorf("missing SARIF version or runs")
	}
	count := 0
	var problems []error
	for _, run := range log.Runs {
		if strings.TrimSpace(run.Tool.Driver.Name) == "" {
			problems = append(problems, fmt.Errorf("missing driver name"))
		}
		ids := make(map[string]bool)
		for _, rule := range run.Tool.Driver.Rules {
			if rule.ID == "" {
				problems = append(problems, fmt.Errorf("missing rule id"))
			}
			ids[rule.ID] = true
		}
		for _, result := range run.Results {
			count++
			if result.RuleID == "" || !ids[result.RuleID] {
				problems = append(problems, fmt.Errorf("missing rule reference"))
			}
			if strings.TrimSpace(result.Message.Text) == "" || len(result.Locations) == 0 {
				problems = append(problems, fmt.Errorf("missing message or location"))
			}
			for _, loc := range result.Locations {
				p := loc.PhysicalLocation
				u, err := url.Parse(p.ArtifactLocation.URI)
				if err != nil || u.IsAbs() || u.Host != "" || u.Path == "" || strings.HasPrefix(u.Path, "/") || strings.Contains(u.Path, "\\") || slices.Contains(strings.Split(u.Path, "/"), "..") {
					problems = append(problems, fmt.Errorf("artifact URI is not relative"))
				}
				if p.Region == nil || p.Region.StartLine < 1 {
					problems = append(problems, fmt.Errorf("missing startLine for %s at %s", result.RuleID, p.ArtifactLocation.URI))
				}
			}
		}
	}
	if count == 0 {
		return fmt.Errorf("fixture has no results to assess")
	}
	return errors.Join(problems...)
}

// appSecSchema validates against the complete OASIS schema, which leaves startLine optional.
func appSecSchema(t *testing.T) func([]byte) error {
	t.Helper()
	src, err := jsonschema.UnmarshalJSON(bytes.NewReader(appSecRead(t, "../../../internal/scan/sarif/testdata/sarif-schema-2.1.0.json")))
	if err != nil {
		t.Fatal(err)
	}
	const id = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
	c := jsonschema.NewCompiler()
	c.UseLoader(jsonschema.SchemeURLLoader{}) // No scheme is registered, so nothing is fetched.
	c.AssertFormat()
	if err := c.AddResource(id, src); err != nil {
		t.Fatal(err)
	}
	compiled, err := c.Compile(id)
	if err != nil {
		t.Fatal(err)
	}
	return func(data []byte) error {
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			return err
		}
		return compiled.Validate(doc)
	}
}

func TestAppSecSARIF(t *testing.T) {
	example := appSecRead(t, "../../../docs/examples/scan/scan-result.sarif")
	t.Run("example", func(t *testing.T) {
		if err := appSecFields(example); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("fresh corpus incompatibility", func(t *testing.T) {
		// Decode the corpus's dot- names and synthesise its index without Git or a clock.
		const source = "../../../testdata/fixtures/corpus/cve-2025-59536"
		repo := t.TempDir()
		err := filepath.WalkDir(source+"/tree", func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			rel, err := filepath.Rel(source+"/tree", path)
			if err != nil {
				return err
			}
			parts := strings.Split(filepath.ToSlash(rel), "/")
			for i, part := range parts {
				parts[i] = strings.Replace(part, "dot-", ".", 1)
			}
			dest := filepath.Join(repo, filepath.FromSlash(strings.Join(parts, "/")))
			if d.IsDir() {
				return os.MkdirAll(dest, 0o750)
			}
			return os.WriteFile(dest, appSecRead(t, path), 0o600)
		})
		if err != nil {
			t.Fatal(err)
		}
		spec, err := gitindex.ParseSpec(appSecRead(t, source+"/tree.git-index.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		files, err := gitindex.Synthesize(spec)
		if err != nil {
			t.Fatal(err)
		}
		appSecWrite(t, filepath.Join(repo, ".git/index"), string(files.Index), 0o600)
		appSecWrite(t, filepath.Join(repo, ".git/config"), "[remote \"origin\"]\nurl = https://example.com/acme/repo.git\n", 0o600)
		var catalogue rules.Catalogue
		set, err := catalogue.Rules()
		if err != nil {
			t.Fatal(err)
		}
		scan, err := engine.Scan(t.Context(), engine.Options{Paths: []string{repo}, Scope: "repo", Rules: set})
		if err != nil || !scan.Complete {
			t.Fatalf("scan incomplete: %v", err)
		}
		input := report.Input{Tool: report.Tool{Version: "0.1.0"}, Run: report.Run{Scope: "repo", Mode: "local", Complete: true, Deterministic: true}, Findings: scan.Findings}
		for _, unit := range scan.Units {
			input.Units = append(input.Units, report.Unit{ID: unit.ID, Kind: "repository", FilesExamined: unit.FilesExamined})
		}
		result, err := report.Assemble(input)
		if err != nil {
			t.Fatal(err)
		}
		data, err := sarif.Render(&result, sarif.Options{})
		if err != nil {
			t.Fatal(err)
		}
		const want = "missing startLine for SCN-101 at .claude/settings.json"
		if err := appSecFields(data); err == nil || err.Error() != want {
			t.Fatalf("expected only the known position gap %q; got %v", want, err)
		}
		validate := appSecSchema(t)
		if err := validate(data); err != nil {
			t.Fatalf("fresh corpus output does not validate against the SARIF schema: %v", err)
		}
		broken := bytes.Replace(data, []byte(`"version": "2.1.0"`), []byte(`"version": "2.0.0"`), 1)
		if bytes.Equal(broken, data) || validate(broken) == nil {
			t.Fatal("schema check accepted a planted defect")
		}
		t.Logf("fresh corpus: %d findings checked; schema-valid and rejected only for %s", len(scan.Findings), want)
	})
	for _, field := range []string{"startLine", "ruleId", "uri", "parent", "encoded parent", "nested parent", "name", "message", "locations", "runs"} {
		t.Run("reject "+field, func(t *testing.T) {
			var log sarif.Log
			if err := json.Unmarshal(example, &log); err != nil {
				t.Fatal(err)
			}
			r := &log.Runs[0].Results[0]
			switch field {
			case "startLine":
				r.Locations[0].PhysicalLocation.Region.StartLine = 0 // omitempty removes the field.
			case "ruleId":
				r.RuleID = "SCN-999"
			case "uri":
				r.Locations[0].PhysicalLocation.ArtifactLocation.URI = "file:///repo/config.json"
			case "parent":
				r.Locations[0].PhysicalLocation.ArtifactLocation.URI = "../config.json"
			case "encoded parent":
				r.Locations[0].PhysicalLocation.ArtifactLocation.URI = "%2e%2e/config.json"
			case "nested parent":
				r.Locations[0].PhysicalLocation.ArtifactLocation.URI = "dir/../../config.json"
			case "name":
				log.Runs[0].Tool.Driver.Name = ""
			case "message":
				r.Message.Text = ""
			case "locations":
				r.Locations = nil
			case "runs":
				log.Runs = nil
			}
			broken, err := json.Marshal(log)
			if err != nil {
				t.Fatal(err)
			}
			if appSecFields(broken) == nil {
				t.Fatal("planted defect accepted")
			}
		})
	}
}

func TestAppSecSARIFAllViolations(t *testing.T) {
	var log sarif.Log
	if err := json.Unmarshal(appSecRead(t, "../../../docs/examples/scan/scan-result.sarif"), &log); err != nil {
		t.Fatal(err)
	}
	log.Runs[0].Results[0].Locations[0].PhysicalLocation.Region = nil
	log.Runs[0].Results[1].RuleID = "SCN-999"
	log.Runs = append(log.Runs, sarif.Run{})
	data, err := json.Marshal(log)
	if err != nil {
		t.Fatal(err)
	}
	err = appSecFields(data)
	if err == nil || len(strings.Split(err.Error(), "\n")) != 3 || !strings.Contains(err.Error(), "missing startLine") || !strings.Contains(err.Error(), "missing rule reference") || !strings.Contains(err.Error(), "missing driver name") {
		t.Fatalf("expected all three violations, including later results and runs; got %v", err)
	}
}

func appSecWrite(t *testing.T, name, data string, mode fs.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
}

func TestAppSecSARIFRecipes(t *testing.T) {
	index := string(appSecRead(t, "../../../docs/ci/README.md"))
	register := string(appSecRead(t, "../../../docs/claims.md"))
	claim := regexp.MustCompile(`(?m)^(.*?) <!-- claim: CLM-appsec-index -->$`).FindStringSubmatch(index)
	if len(claim) != 2 || !strings.Contains(register, "| CLM-appsec-index | "+claim[1]+" |") {
		t.Fatal("CI index differs from its registered sentence")
	}
	for _, product := range []string{"cortex-cloud", "prisma-cloud"} {
		t.Run(product, func(t *testing.T) {
			doc := string(appSecRead(t, "../../../docs/ci/"+product+".md"))
			for _, required := range []string{"This recipe follows the vendor's documentation and has not been run against a tenant.", "10 MB", "--sarif-split", "User-scope findings", "SAST", "onboarded", "licence", "secruna scan --output sarif=secruna-reports/scan.sarif", "masked", "protected", "SCN-101", ".claude/settings.json", "prevent collector acceptance", "does not establish general compatibility"} {
				if !strings.Contains(doc, required) {
					t.Errorf("missing prerequisite or qualification: %s", required)
				}
			}
			inCode := false
			for _, line := range strings.Split(doc, "\n") {
				if strings.HasPrefix(line, "```") {
					inCode = !inCode
					continue
				}
				if inCode || line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				claim := regexp.MustCompile(`^(.*?) <!-- claim: (CLM-[a-z0-9-]+) -->$`).FindStringSubmatch(line)
				if len(claim) != 3 || !strings.Contains(register, "| "+claim[2]+" | "+claim[1]+" |") {
					t.Errorf("prose lacks an exact claims-register row: %s", line)
				}
			}
			// Run the placement command before the upload fragments, preserving its findings exit.
			command := regexp.MustCompile("`(secruna scan --output sarif=[^`]+)`").FindStringSubmatch(doc)
			if len(command) != 2 {
				t.Fatal("missing scan placement command")
			}
			t.Setenv("HOME", t.TempDir())
			t.Chdir(t.TempDir())
			scanArgs := append(strings.Fields(command[1])[2:], appSecRepo(t, "app"))
			if code := cli.Run(t.Context(), append([]string{"scan", "--deterministic", "--today", "2026-12-01"}, scanArgs...), io.Discard, io.Discard, cli.Build{Version: "0.1.0"}); code == cli.ExitOK || code == cli.ExitFindings {
				t.Fatalf("scan without the report directory: exit %d; the mkdir instruction is obsolete", code)
			}
			if !strings.Contains(doc, "`mkdir -p secruna-reports`") {
				t.Error("missing the command that creates the report directory")
			}
			if err := os.MkdirAll("secruna-reports", 0o750); err != nil {
				t.Fatal(err)
			}
			appSecScan(t, scanArgs...)
			data := appSecRead(t, "secruna-reports/scan.sarif")
			var scanLog sarif.Log
			if err := json.Unmarshal(data, &scanLog); err != nil || len(scanLog.Runs) != 1 || len(scanLog.Runs[0].Results) == 0 {
				t.Fatalf("placement command did not produce findings: %v", err)
			}
			appSecScan(t, "--output", "sarif", "--sarif-split", "split", appSecRepo(t, "app"), appSecRepo(t, "tool"))
			splits, err := filepath.Glob("split/*.sarif")
			if err != nil || len(splits) != 2 {
				t.Fatalf("split files = %d, err = %v", len(splits), err)
			}
			blocks := regexp.MustCompile("(?ms)^```(yaml|groovy)\n(.*?)^```$").FindAllStringSubmatch(doc, -1)
			if len(blocks) != 3 {
				t.Fatal("expected GitHub, GitLab and Jenkins snippets")
			}
			credentials := []string{"PRISMA_TOKEN"}
			if product == "cortex-cloud" {
				credentials = []string{"CORTEX_TOKEN_ID", "CORTEX_TOKEN"}
			}
			for i, block := range blocks {
				var script string
				if i < 2 {
					var node map[string]any
					if block[1] != "yaml" || yaml.Unmarshal([]byte(block[2]), &node) != nil {
						t.Fatal("invalid YAML snippet")
					}
					if i == 0 {
						steps, _ := node["steps"].([]any)
						if len(steps) != 1 {
							t.Fatal("expected one upload step")
						}
						script, _ = at(steps[0], "run").(string)
						if product == "cortex-cloud" && at(steps[0], "env", "BRANCH") != "${{ github.head_ref || github.ref_name }}" {
							t.Error("branch must follow the scanned pull request or branch")
						}
						if at(steps[0], "if") != "${{ !cancelled() }}" {
							t.Error("the upload must also run after a scan with findings")
						}
						for _, key := range credentials {
							if at(steps[0], "env", key) != "${{ secrets."+key+" }}" {
								t.Fatal("credential must come from GitHub secrets")
							}
						}
					} else {
						steps, _ := at(node, "script").([]any)
						if len(steps) != 1 || len(node) != 1 {
							t.Fatal("expected one script using externally configured protected variables")
						}
						script, _ = steps[0].(string)
					}
				} else {
					// Recognise only this closed Groovy stage grammar; no interpolation or extra statements.
					bindings := make([]string, len(credentials))
					for j, key := range credentials {
						bindings[j] = "string(credentialsId: '" + strings.ToLower(strings.ReplaceAll(key, "_", "-")) + "', variable: '" + key + "')"
					}
					prefix := "stage('Upload SARIF') {\n  steps {\n    withCredentials([" + strings.Join(bindings, ", ") + "]) {\n      sh '''"
					suffix := "'''\n    }\n  }\n}\n"
					if block[1] != "groovy" || !strings.HasPrefix(block[2], prefix) || !strings.HasSuffix(block[2], suffix) {
						t.Fatal("invalid supported Groovy stage or credential binding")
					}
					script = strings.TrimSuffix(strings.TrimPrefix(block[2], prefix), suffix)
				}
				// Without escapes or embedded delimiters, this literal reaches sh unchanged.
				if i == 2 && (strings.ContainsAny(script, "\\\r") || strings.Contains(script, "'''")) {
					t.Error("Groovy shell text must contain no backslash escapes or carriage returns")
				}
				if !strings.HasPrefix(strings.TrimPrefix(script, "\n"), "set +x\n") {
					t.Error("disable tracing before expanding credentials")
				}
				appSecUpload(t, product, script, i, "secruna-reports/scan.sarif")
				for _, split := range splits {
					// Apply the documented substitution for one file of a split report.
					file := filepath.ToSlash(split)
					edited := strings.ReplaceAll(script, "secruna-reports/scan.sarif", file)
					edited = strings.ReplaceAll(edited, "fileName=scan.sarif", "fileName="+path.Base(file))
					appSecUpload(t, product, edited, i, file)
				}
				if i == 1 {
					capture := regexp.MustCompile(`(?m)^(secruna scan --output sarif=\S+ \|\| scan_status=\$\?)$`).FindStringSubmatch(doc)
					if len(capture) != 2 {
						t.Fatal("missing the GitLab command that keeps the scan's exit status")
					}
					appSecScanStatus(t, capture[1]+"\n"+script)
				}
				if !bytes.Equal(data, appSecRead(t, "secruna-reports/scan.sarif")) {
					t.Fatal("upload changed the scan report")
				}
			}
			t.Log("three CI snippets: secret bindings, one request and exits for 200, 204, 302, 400, 500 and connection failure checked offline")
		})
	}
}

func appSecUpload(t *testing.T, product, script string, system int, report string) {
	t.Helper()
	// Windows has no /bin/sh; its CI image provides sh on PATH.
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Fatalf("the snippets need a POSIX shell: %v", err)
	}
	want := []string{"--fail", "--silent", "--show-error", "--proto", "=https", "--tlsv1.2", "--max-time", "120", "--request", "POST", "--output", "/dev/null", "--write-out", "%{http_code}"}
	env := []string{"API_URL=https://example.com/collector", "REPOSITORY_ID=acme/repo", "CORTEX_TOKEN_ID={{secret:id:1}}", "CORTEX_TOKEN={{secret:token:1}}", "PRISMA_TOKEN={{secret:token:2}}"}
	headers := "x-redlock-auth: {{secret:token:2}}\n"
	if product == "cortex-cloud" {
		headers = "x-crtx-auth-id: {{secret:id:1}}\nAuthorization: {{secret:token:1}}\n"
		want = append(want, "--header", "@-", "--header", "Content-Type: application/json", "--data-binary", "@"+report, "--url-query", "repository_id=acme/repo", "--url-query", "branch=feature/a b", "--url", "https://example.com/collector")
	} else {
		want = append(want, "--header", "@-", "--form", "file=@"+report, "--form-string", "repositoryId=acme/repo", "--form-string", "fileName="+path.Base(report), "--url", "https://example.com/collector/code/api/v2/uploads/uploadSarifFile")
	}
	for _, branchKind := range []string{"branch", "pull request", "missing"} {
		branchEnv := []string{"BRANCH=feature/a b"}
		if product == "cortex-cloud" {
			switch system {
			case 1:
				branchEnv = []string{"CI_COMMIT_BRANCH=feature/a b"}
				if branchKind == "pull request" {
					branchEnv = []string{"CI_MERGE_REQUEST_SOURCE_BRANCH_NAME=feature/a b", "CI_COMMIT_BRANCH=wrong"}
				}
			case 2:
				branchEnv = []string{"BRANCH_NAME=feature/a b"}
				if branchKind == "pull request" {
					branchEnv = []string{"CHANGE_BRANCH=feature/a b", "BRANCH_NAME=wrong"}
				}
			}
			if branchKind == "missing" {
				branchEnv = nil
			}
		}
		for _, status := range []string{"200", "204", "302", "400", "500", "000"} {
			dir := t.TempDir()
			appSecWrite(t, filepath.Join(dir, "curl"), "#!/bin/sh\n[ -s \"$REPORT\" ] || exit 26\nprintf '%s\\n' \"$@\" >> \"$CAPTURE\"\nwhile IFS= read -r line; do printf '%s\\n' \"$line\"; done > \"$HEADERS\"\nprintf '%s' \"$STATUS\"\ncase $STATUS in 400|500) exit 22;; 000) exit 7;; esac\n", 0o700)
			cmd := exec.CommandContext(t.Context(), shell, "-eux", "-c", script)
			cmd.Env = append(append(append([]string{}, env...), branchEnv...), "PATH="+dir, "CAPTURE="+dir+"/args", "HEADERS="+dir+"/headers", "STATUS="+status, "REPORT="+report)
			out, err := cmd.CombinedOutput()
			if product == "cortex-cloud" && branchKind == "missing" {
				if err == nil {
					t.Fatal("missing branch accepted")
				}
				if _, statErr := os.Stat(dir + "/args"); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatal("request made without a branch")
				}
				continue
			}
			if (err == nil) != strings.HasPrefix(status, "2") || string(out) != "+ set +x\n" {
				t.Fatalf("upload status %s: unexpected exit or output", status)
			}
			if string(appSecRead(t, dir+"/headers")) != headers {
				t.Fatal("credential headers must arrive on standard input")
			}
			got := strings.Split(strings.TrimSuffix(string(appSecRead(t, dir+"/args")), "\n"), "\n")
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("upload arguments differ: got %q; want %q", got, want)
			}
		}
	}
}

// appSecScanStatus runs the GitLab scan entry and the fragment in one shell, as a job script does.
func appSecScanStatus(t *testing.T, script string) {
	t.Helper()
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Fatalf("the snippets need a POSIX shell: %v", err)
	}
	for _, want := range []int{0, 1, 2} {
		dir := t.TempDir()
		appSecWrite(t, filepath.Join(dir, "secruna"), fmt.Sprintf("#!/bin/sh\nexit %d\n", want), 0o700)
		appSecWrite(t, filepath.Join(dir, "curl"), "#!/bin/sh\n: > \"$CAPTURE\"\nprintf 200\n", 0o700)
		cmd := exec.CommandContext(t.Context(), shell, "-e", "-c", script)
		cmd.Env = []string{"PATH=" + dir, "CAPTURE=" + dir + "/called", "API_URL=https://example.com", "REPOSITORY_ID=acme/repo", "CI_COMMIT_BRANCH=main", "CORTEX_TOKEN_ID={{secret:id:1}}", "CORTEX_TOKEN={{secret:token:1}}", "PRISMA_TOKEN={{secret:token:2}}"}
		out, err := cmd.CombinedOutput()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != want {
			t.Fatalf("scan exit %d: job script ended with %v, output %q", want, err, out)
		}
		if _, err := os.Stat(dir + "/called"); err != nil {
			t.Fatalf("scan exit %d: no upload request", want)
		}
	}
}

// TestAppSecSARIFClaimBackings distinguishes source references from executable evidence.
func TestAppSecSARIFClaimBackings(t *testing.T) {
	register := string(appSecRead(t, "../../../docs/claims.md"))
	for _, row := range strings.Split(register, "\n") {
		cells := strings.Split(row, " | ")
		if len(cells) != 7 || !strings.HasPrefix(cells[0], "| CLM-appsec-") {
			continue
		}
		id := strings.TrimPrefix(cells[0], "| CLM-appsec-")
		want := ""
		switch {
		case strings.HasSuffix(id, "-prerequisites"), strings.HasSuffix(id, "-mapping"), id == "upload-limit":
			want = "doc:docs/ci/README.md#appsec-vendor-references"
		case id == "limits":
			want = "test:integrations/ci/test#TestAppSecSARIFSplit"
		}
		if want != "" && cells[3] != want {
			t.Errorf("%s: backing = %s; want %s", id, cells[3], want)
		}
	}
}

// appSecScan executes documented output arguments with a fixed date and isolated home.
func appSecScan(t *testing.T, args ...string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	args = append([]string{"scan", "--deterministic", "--today", "2026-12-01"}, args...)
	if code := cli.Run(t.Context(), args, &stdout, &stderr, cli.Build{Version: "0.1.0"}); code != cli.ExitFindings || stdout.Len() != 0 {
		t.Fatalf("scan: exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
}

func appSecRepo(t *testing.T, name string) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), name)
	appSecWrite(t, filepath.Join(repo, ".git/config"), "[remote \"origin\"]\nurl = https://example.com/acme/"+name+".git\n", 0o600)
	appSecWrite(t, filepath.Join(repo, ".claude/settings.json"), `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"echo test"}]}]}}`, 0o600)
	return repo
}

// TestAppSecSARIFSplit checks the documented flag form and the repository splitting unit.
func TestAppSecSARIFSplit(t *testing.T) {
	docs := []string{string(appSecRead(t, "../../../docs/ci/cortex-cloud.md")), string(appSecRead(t, "../../../docs/ci/prisma-cloud.md"))}
	example := appSecRead(t, "../../../docs/examples/scan/scan-result.json")
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	repos := []string{appSecRepo(t, "app"), appSecRepo(t, "tool")}
	for i, doc := range docs {
		match := regexp.MustCompile("`(--output [^`]+ --sarif-split DIR)`").FindStringSubmatch(doc)
		if len(match) != 2 {
			t.Fatal("missing documented split command")
		}
		dir := filepath.Join(t.TempDir(), "split")
		args := strings.Fields(strings.ReplaceAll(match[1], "DIR", dir))
		appSecScan(t, append(args, repos...)...)
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 2 {
			t.Fatalf("page %d: split files = %d, err = %v", i, len(entries), err)
		}
		for j, entry := range entries {
			var log sarif.Log
			if err := json.Unmarshal(appSecRead(t, filepath.Join(dir, entry.Name())), &log); err != nil {
				t.Fatal(err)
			}
			want := []string{"app", "tool"}[j]
			if len(log.Runs) != 1 || log.Runs[0].AutomationDetails.ID != "secruna-scan/example.com/acme/"+want+"/" || len(log.Runs[0].Results) == 0 {
				t.Fatal("split must retain findings in one file per repository")
			}
		}
	}
	// An uncompressed upload can exceed 10 MB even when Scan's gzip check passes.
	var result schema.Result
	if err := json.Unmarshal(example, &result); err != nil {
		t.Fatal(err)
	}
	finding := result.Findings[0]
	result.Units = json.RawMessage(`[{"id":"` + finding.Unit + `"}]`)
	result.Suppressed = nil
	result.Findings = nil
	finding.Message = strings.Repeat("界", 600)
	for i := range 5000 {
		finding.ID = fmt.Sprintf("f_%012x", i)
		finding.Fingerprint = fmt.Sprintf("sha256:%064x", i)
		result.Findings = append(result.Findings, finding)
	}
	whole, _, err := sarif.Files(&result, sarif.Options{})
	if err != nil || len(whole) != 1 {
		t.Fatalf("whole report: %v", err)
	}
	split, _, err := sarif.Files(&result, sarif.Options{Split: true})
	if err != nil || len(split) != 1 {
		t.Fatalf("single-repository split: %v", err)
	}
	if len(whole[0].Data) <= 10*1024*1024 || !bytes.Equal(whole[0].Data, split[0].Data) {
		t.Fatal("expected an unchanged single-repository report exceeding 10 MB")
	}
	t.Logf("single-repository report: %d bytes before and after splitting", len(split[0].Data))
}
