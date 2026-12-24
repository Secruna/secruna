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

func TestNPMSignedTagDependency(t *testing.T) {
	caller := readRepositoryFile(t, ".github/workflows/release.yml")
	signer := releaseText(t)
	tree := map[string]string{".github/workflows/platforms.yml": readRepositoryFile(t, ".github/workflows/platforms.yml")}
	if got := npmReleaseProblems(caller, tree); len(got) != 0 {
		t.Fatal(got)
	}
	for _, tc := range []struct{ name, job, old, replacement string }{
		{"no reusable signing call", "build-sign", "Secruna/release-workflows/.github/workflows/build-sign.yml@", "acme/pipelines/.github/workflows/build.yml@"},
		{"no signing dependency", "npm-publish", ", build-sign]", "]"},
		{"no successful signing", "npm-publish", "needs.build-sign.result == 'success'", "needs.build-sign.result != 'failure'"},
		{"no public guard", "npm-publish", "vars.RELEASE_MODE == 'public' && ", ""},
		{"dispatch on any branch", "npm-publish", "github.ref == 'refs/heads/main' && ", ""},
		{"dispatch after failure", "npm-publish", "needs.build-sign.result == 'skipped'", "needs.build-sign.result != 'success'"},
		{"draft accepted", "npm-publish", `test "$(gh release view "$TAG" --json isDraft --jq .isDraft)" = false`, "true"},
		{"wrong signing identity", "npm-publish", `release-workflows/\.github/workflows/build-sign\.yml`, `secruna/\.github/workflows/release\.yml`},
		{"no caller identity", "npm-publish", "--certificate-github-workflow-repository Secruna/secruna", ""},
		{"no tag identity", "npm-publish", `--certificate-github-workflow-ref "refs/tags/$TAG"`, ""},
		{"no issuer", "npm-publish", "--certificate-oidc-issuer https://token.actions.githubusercontent.com", ""},
		{"checksum directory changed", "npm-publish", "working-directory: ${{ runner.temp }}/npm-release", "working-directory: dist"},
		{"signature failure ignored", "npm-publish", `"$RUNNER_TEMP/npm-release/checksums.txt"`, `"$RUNNER_TEMP/npm-release/checksums.txt" || true`},
		{"no archive verification", "npm-publish", "sha256sum --check --strict --ignore-missing checksums.txt", "true"},
		{"verification on push only", "npm-publish", "if: github.event_name == 'workflow_dispatch'", "if: github.event_name == 'push'"},
		{"signature step may fail", "npm-publish", "      - name: Verify the checksum signature from the reusable signing workflow\n", "      - name: Verify the checksum signature from the reusable signing workflow\n        continue-on-error: ${{ true }}\n"},
		{"checksum step may fail", "npm-publish", "        run: sha256sum --check --strict --ignore-missing checksums.txt\n", "        continue-on-error: ${{ true }}\n        run: sha256sum --check --strict --ignore-missing checksums.txt\n"},
		{"no supported publication", "npm-publish", "npm publish --provenance", "./publish-packages --provenance"},
		{"early npm publication", "npm-publish", "    steps:\n", "    steps:\n      - run: npm publish\n"},
		{"early pnpm publication", "npm-publish", "    steps:\n", "    steps:\n      - run: pnpm publish dist/npm\n"},
		{"early yarn publication", "npm-publish", "    steps:\n", "    steps:\n      - run: yarn npm publish\n"},
		{"early bun publication", "npm-publish", "    steps:\n", "    steps:\n      - run: bun publish\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			broken := replaceJobText(t, caller, tc.job, tc.old, tc.replacement)
			if len(npmReleaseProblems(broken, tree)) == 0 {
				t.Fatal("unsafe npm publication accepted")
			}
			// These protections must also hold in the checks of the workflows, without
			// relying on the committed-file assertions in the helper below.
			got := workflows.Check("release.yml", broken, callerAllowed())
			got = append(got, workflows.CheckCaller("release.yml", broken, tree)...)
			if !slices.ContainsFunc(got, func(v workflows.Violation) bool {
				return v.Rule == workflows.RuleRelease || v.Rule == workflows.RuleEnvironment || v.Rule == workflows.RulePrivate
			}) {
				t.Fatal("the checks of the workflows accepted unsafe npm publication")
			}
		})
	}
	for _, command := range []string{"npm publish", "pnpm publish"} {
		t.Run("verified publication/"+command, func(t *testing.T) {
			// A bare command has no trailing space; both package managers
			// still count as publication after the required verification.
			valid := replaceJobText(t, caller, "npm-publish", `npm publish --provenance --access public --ignore-scripts "dist/npm/$pkg"`, command)
			if got := npmReleaseProblems(valid, tree); len(got) != 0 {
				t.Fatalf("verified publication refused: %v", got)
			}
		})
	}
	for _, tc := range []struct{ name, job, old, replacement string }{
		{"build without tag", "build", "    needs: [tag]\n", ""},
		{"build after failed tag", "build", "    needs: [tag]\n", "    needs: [tag]\n    if: always()\n"},
		{"build with success fallback", "build", "    needs: [tag]\n", "    needs: [tag]\n    if: ${{ success() || needs.tag.result == 'failure' }}\n"},
		{"build with folded status", "build", "    needs: [tag]\n", "    needs: [tag]\n    if: >-\n      always()\n"},
		{"build with literal status", "build", "    needs: [tag]\n", "    needs: [tag]\n    if: |\n      success() ||\n      needs.tag.result == 'failure'\n"},
		{"build with mixed case status", "build", "    needs: [tag]\n", "    needs: [tag]\n    if: ${{ SUCCESS() || needs.tag.result == 'failure' }}\n"},
		{"release with success fallback", "release", "    needs: [tag, rebuild]\n", "    needs: [tag, rebuild]\n    if: ${{ success() || needs.tag.result == 'failure' }}\n"},
		{"release with folded status", "release", "    needs: [tag, rebuild]\n", "    needs: [tag, rebuild]\n    if: >-\n      always()\n"},
		{"release without tag chain", "release", "    needs: [tag, rebuild]\n", ""},
		{"tag verification removed", "tag", "tag-verify -repo", "workflows -repo"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			broken := replaceJobText(t, signer, tc.job, tc.old, tc.replacement)
			if !slices.Contains(rulesOf(workflows.CheckSigning(signingFile, broken, nil)), workflows.RuleRelease) {
				t.Fatal("broken signed-tag chain accepted")
			}
		})
	}
	if slices.Contains(rulesOf(workflows.CheckSigning(signingFile, signer, nil)), workflows.RuleRelease) {
		t.Fatal("committed signed-tag chain refused")
	}
	for _, condition := range []string{"", "    if: github.event_name == 'push'\n", "    if: >-\n      github.event_name == 'push'\n", "    if: ${{ success() || needs.tag.result == 'failure' }}\n", "    if: >-\n      always()\n"} {
		t.Run("intermediate dependency/"+condition, func(t *testing.T) {
			broken := replaceJobText(t, signer, "build", "    needs: [tag]\n", "    needs: [bridge]\n")
			broken += "\n  bridge:\n    needs: [tag]\n" + condition + "    runs-on: ubuntu-24.04\n    steps:\n      - run: echo bridge\n"
			refused := slices.Contains(rulesOf(workflows.CheckSigning(signingFile, broken, nil)), workflows.RuleRelease)
			wantRefused := strings.Contains(condition, "success()") || strings.Contains(condition, "always()")
			if refused != wantRefused {
				t.Fatalf("intermediate dependency refused=%v, want %v", refused, wantRefused)
			}
		})
	}
}

// Validate the real npm job's dispatch verification as well as the dependency
// rules. This stays specific to the committed release contract, not arbitrary shell.
func npmReleaseProblems(content string, tree map[string]string) []string {
	var problems []string
	for _, v := range workflows.Check("release.yml", content, nil) {
		if v.Rule == workflows.RuleRelease || v.Rule == workflows.RuleEnvironment || v.Rule == workflows.RulePrivate {
			problems = append(problems, v.Rule)
		}
	}
	for _, v := range workflows.CheckCaller("release.yml", content, tree) {
		problems = append(problems, v.Rule)
	}
	var w modeWorkflow
	if err := yaml.Unmarshal([]byte(content), &w); err != nil {
		return append(problems, "invalid workflow")
	}
	job, ok := w.Jobs["npm-publish"]
	if !ok || !slices.Contains(job.Needs, "build-sign") || job.If != workflows.ChannelGuard("npm-publish", job.Needs) {
		problems = append(problems, "missing npm guard or signing dependency")
	}
	signature, checksums := false, false
	for _, step := range job.Steps {
		if step.If == "" && strings.Contains(step.Run, "bin/cosign verify-blob --bundle") {
			want := strings.Join([]string{
				`bin/cosign verify-blob --bundle "$RUNNER_TEMP/npm-release/checksums.txt.sigstore.json"`,
				`--certificate-identity-regexp '^https://github\.com/Secruna/release-workflows/\.github/workflows/build-sign\.yml@[0-9a-f]{40}$'`,
				"--certificate-github-workflow-repository Secruna/secruna",
				`--certificate-github-workflow-ref "refs/tags/$TAG"`,
				"--certificate-oidc-issuer https://token.actions.githubusercontent.com",
				`"$RUNNER_TEMP/npm-release/checksums.txt"`,
			}, " ")
			command := strings.Join(strings.Fields(strings.ReplaceAll(step.Run, "\\\n", " ")), " ")
			signature = command == want
		}
		if signature && step.WorkingDirectory == "${{ runner.temp }}/npm-release" && step.If == "github.event_name == 'workflow_dispatch'" && strings.TrimSpace(step.Run) == "sha256sum --check --strict --ignore-missing checksums.txt" {
			checksums = true
		}
		if strings.Contains(step.Run, "npm publish ") && (!signature || !checksums) {
			problems = append(problems, "npm publication before verification")
		}
	}
	if !signature || !checksums {
		problems = append(problems, "missing signature or dispatch checksum verification")
	}
	return problems
}
