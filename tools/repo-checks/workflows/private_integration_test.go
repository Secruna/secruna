// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/workflows"
	"go.yaml.in/yaml/v3"
)

// The default test build checks both committed workflow files without signing
// or contacting a registry. Executable signing checks use the integration tag.
func TestPrivateReleaseIntegration(t *testing.T) {
	for _, file := range []string{".github/workflows/release.yml", signingFile} {
		path := file
		if file == signingFile {
			path = signingTree + "/" + file
		}
		content := readRepositoryFile(t, path)
		if got := privateReleaseProblems(file, content); len(got) != 0 {
			t.Fatalf("%s: %v", file, got)
		}
		for _, operation := range []string{
			"npm publish dist/npm", "gh api repos/acme/homebrew-tap/contents/cask.rb",
			"docker push ghcr.io/acme/app", "rekor-cli upload --artifact checksums.txt",
			"gh attestation verify archive",
		} {
			for _, condition := range []string{"", "${{ vars.RELEASE_MODE == '' || vars.RELEASE_MODE == 'private' }}", "${{ vars.RELEASE_MODE != 'public' }}", "${{ vars.RELEASE_MODE == 'public' || true }}"} {
				t.Run(file+"/"+operation+"/"+condition, func(t *testing.T) {
					planted := content + "\n  planted:\n    runs-on: ubuntu-24.04\n    steps:\n      - if: " + condition + "\n        run: " + operation + "\n"
					if got := privateReleaseProblems(file, planted); !slices.Contains(got, workflows.RulePrivate) {
						t.Fatal("private-mode public operation accepted")
					}
				})
			}
		}
		planted := content + "\n  planted:\n    steps:\n      - uses: actions/attest@0123456789abcdef0123456789abcdef01234567\n"
		if got := privateReleaseProblems(file, planted); !slices.Contains(got, workflows.RulePrivate) {
			t.Fatal("private-mode attestation action accepted")
		}
	}
	signer := readRepositoryFile(t, signingTree+"/"+signingFile)
	for _, cut := range []string{
		"--tlog-upload=false", "--use-signing-config=false", "--insecure-ignore-tlog=true",
		"--output-signature dist/release/checksums.txt.sig", "bin/cosign verify-blob --key release/cosign.pub",
		"dist/release/checksums.txt.sig ", "dist/release/secruna_*.spdx.json",
	} {
		t.Run("private artefact/"+cut, func(t *testing.T) {
			broken := replaceJobText(t, signer, "release", cut, "")
			if len(privateReleaseProblems(signingFile, broken)) == 0 {
				t.Fatal("missing private artefact protection accepted")
			}
		})
	}
	broken := replaceJobText(t, signer, "release", "        id: private-verify\n", "        id: removed-private-verify\n")
	if len(privateReleaseProblems(signingFile, broken)) == 0 {
		t.Fatal("missing private checksum step accepted")
	}
	for _, text := range []string{"", "jobs: [", "jobs: {}"} {
		if len(privateReleaseProblems(signingFile, text)) == 0 {
			t.Fatal("absent or invalid workflow accepted")
		}
	}
}

func privateReleaseProblems(file, content string) []string {
	var problems []string
	for _, v := range workflows.Check(file, content, nil) {
		if v.Rule == workflows.RulePrivate {
			problems = append(problems, v.Rule)
		}
	}
	var w modeWorkflow
	if err := yaml.Unmarshal([]byte(content), &w); err != nil || len(w.Jobs) == 0 {
		return append(problems, "missing or invalid jobs")
	}
	if file != signingFile {
		return problems
	}
	job, ok := w.Jobs["release"]
	if !ok {
		return append(problems, "missing release job")
	}
	previous := -1
	for _, required := range []struct {
		id        string
		fragments []string
	}{
		{"private-sign", []string{"sign-blob --yes --key env://COSIGN_PRIVATE_KEY", "--tlog-upload=false", "--use-signing-config=false", "--output-signature dist/release/checksums.txt.sig dist/release/checksums.txt", "verify-blob --key release/cosign.pub --signature dist/release/checksums.txt.sig --insecure-ignore-tlog=true dist/release/checksums.txt"}},
		{"private-verify", []string{"sha256sum --check --strict checksums.txt", `test -s "$archive.spdx.json"`}},
		{"private-draft", []string{"gh release create", "--draft --verify-tag", "dist/release/secruna_*.tar.gz dist/release/secruna_*.zip dist/release/secruna_*.spdx.json", "dist/release/checksums.txt dist/release/checksums.txt.sig dist/release/checksums-unsigned.txt"}},
	} {
		found := false
		for i, step := range job.Steps {
			if step.ID != required.id {
				continue
			}
			found = true
			if i <= previous || step.If != "${{ vars.RELEASE_MODE == '' || vars.RELEASE_MODE == 'private' }}" {
				problems = append(problems, "private step order or mode")
			}
			previous = i
			for _, fragment := range required.fragments {
				if !strings.Contains(step.Run, fragment) {
					problems = append(problems, required.id+" missing required command")
				}
			}
		}
		if !found {
			problems = append(problems, "missing "+required.id)
		}
	}
	return problems
}

// Restrict mutations to one job, leaving the rest of the committed workflow intact.
func replaceJobText(t *testing.T, content, job, old, replacement string) string {
	t.Helper()
	start := strings.Index(content, "\n  "+job+":\n")
	if start < 0 {
		t.Fatalf("missing job %s", job)
	}
	end := len(content)
	for _, line := range strings.SplitAfter(content[start+1:], "\n") {
		if strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") && strings.HasSuffix(strings.TrimSpace(line), ":") && !strings.HasPrefix(line, "  "+job+":") {
			end = start + 1 + strings.Index(content[start+1:], line)
			break
		}
	}
	block := content[start:end]
	if !strings.Contains(block, old) {
		t.Fatalf("job %s lacks mutation target %q", job, old)
	}
	return content[:start] + strings.Replace(block, old, replacement, 1) + content[end:]
}

func TestReleaseGovernanceRegistered(t *testing.T) {
	var manifest struct {
		Tests []struct {
			Package, Test string
			Requirements  []string
		}
	}
	if err := yaml.Unmarshal([]byte(readRepositoryFile(t, "testdata/required-tests.yaml")), &manifest); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"TestPrivateReleaseIntegration", "TestNPMSignedTagDependency"} {
		found := false
		for _, test := range manifest.Tests {
			if test.Package == "github.com/secruna/secruna/tools/repo-checks/workflows" && test.Test == name && slices.Contains(test.Requirements, "NFR-0.6") {
				found = true
			}
		}
		if !found {
			t.Errorf("%s is not registered for NFR-0.6", name)
		}
	}
}
