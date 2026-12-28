// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"reflect"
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
		job := "self-scan"
		if file == signingFile {
			job = "release"
		}
		for _, operation := range []string{
			"run: npm publish dist/npm", "run: gh api repos/acme/homebrew-tap/contents/cask.rb",
			"run: docker push ghcr.io/acme/app", "run: rekor-cli upload --artifact checksums.txt",
			"run: gh attestation verify archive", "uses: actions/attest@0123456789abcdef0123456789abcdef01234567",
		} {
			for _, target := range []string{"new job", job} {
				for _, condition := range []string{"", "${{ vars.RELEASE_MODE == '' || vars.RELEASE_MODE == 'private' }}", "${{ vars.RELEASE_MODE != 'public' }}", "${{ vars.RELEASE_MODE == 'public' || true }}", "${{ vars.RELEASE_MODE == 'public' }}"} {
					t.Run(file+"/"+target+"/"+operation+"/"+condition, func(t *testing.T) {
						const marker = "      - name: Planted operation\n"
						step := marker + "        if: " + condition + "\n        " + operation + "\n"
						planted := content + "\n  planted:\n    runs-on: ubuntu-24.04\n    steps:\n" + step
						if target != "new job" {
							planted = replaceJobText(t, content, target, "    steps:\n", "    steps:\n"+step)
						}
						line := strings.Count(planted[:strings.Index(planted, marker)], "\n") + 1
						var want []workflows.Violation
						if condition != "${{ vars.RELEASE_MODE == 'public' }}" {
							want = []workflows.Violation{{File: file, Line: line, Rule: workflows.RulePrivate, Text: "public channel steps require vars.RELEASE_MODE == 'public'"}}
						}
						var got []workflows.Violation
						for _, v := range workflows.Check(file, planted, nil) {
							if v.Rule == workflows.RulePrivate {
								got = append(got, v)
							}
						}
						if !reflect.DeepEqual(got, want) {
							t.Fatalf("private-mode violations = %v, want %v", got, want)
						}
					})
				}
			}
		}
	}
	signer := readRepositoryFile(t, signingTree+"/"+signingFile)
	for _, cut := range []string{
		"--tlog-upload=false", "--use-signing-config=false", "--new-bundle-format=false", "--insecure-ignore-tlog=true",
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
	for _, tc := range []struct{ name, step, command, replacement string }{
		{"checksum check in a comment", "private-verify", "sha256sum --check", "# sha256sum --check"},
		{"checksum check with a fallback", "private-verify", "--strict checksums.txt", "--strict checksums.txt || echo failed"},
		{"SBOM check in a comment", "private-verify", "test -s", "# test -s"},
		{"no installer signature check", "private-installer-sign", "bin/cosign verify-blob", "echo bin/cosign verify-blob"},
		{"no installer signature in the draft", "private-draft", " dist/release/install-ci.sh.sig", ""},
	} {
		t.Run("private artefact/"+tc.name, func(t *testing.T) {
			before, after, ok := strings.Cut(signer, "        id: "+tc.step+"\n")
			if !ok || !strings.Contains(after, tc.command) {
				t.Fatalf("step %s lacks mutation target %q", tc.step, tc.command)
			}
			broken := before + "        id: " + tc.step + "\n" + strings.Replace(after, tc.command, tc.replacement, 1)
			if len(privateReleaseProblems(signingFile, broken)) == 0 {
				t.Fatal("broken private artefact step accepted")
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
		id       string
		commands []string
	}{
		{"private-sign", []string{
			"bin/cosign sign-blob --yes --key env://COSIGN_PRIVATE_KEY --tlog-upload=false --use-signing-config=false --new-bundle-format=false --output-signature dist/release/checksums.txt.sig dist/release/checksums.txt",
			"bin/cosign verify-blob --key release/cosign.pub --signature dist/release/checksums.txt.sig --insecure-ignore-tlog=true dist/release/checksums.txt",
		}},
		{"private-verify", []string{"sha256sum --check --strict checksums.txt", `grep -q "  $archive\$" checksums.txt`, `test -s "$archive.spdx.json"`}},
		{"private-installer-sign", []string{
			"bin/cosign sign-blob --yes --key env://COSIGN_PRIVATE_KEY --tlog-upload=false --use-signing-config=false --new-bundle-format=false --output-signature dist/release/install-ci.sh.sig dist/release/install-ci.sh",
			"bin/cosign verify-blob --key release/cosign.pub --signature dist/release/install-ci.sh.sig --insecure-ignore-tlog=true dist/release/install-ci.sh",
		}},
		{"private-draft", []string{`gh release create "$GITHUB_REF_NAME" --draft --verify-tag --title "$GITHUB_REF_NAME" --notes-file dist/release/release-notes.md ` +
			"dist/release/secruna_*.tar.gz dist/release/secruna_*.zip dist/release/secruna_*.spdx.json " +
			"dist/release/checksums.txt dist/release/checksums.txt.sig dist/release/checksums-unsigned.txt " +
			"dist/release/install-ci.sh dist/release/install-ci.sh.sha256 dist/release/install-ci.sh.sig"}},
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
			// Whole lines: a command in a comment or with a fallback after it does not count.
			lines := strings.Split(step.Run, "\n")
			for i := range lines {
				lines[i] = strings.TrimSpace(lines[i])
			}
			for _, command := range required.commands {
				if !slices.Contains(lines, command) {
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
