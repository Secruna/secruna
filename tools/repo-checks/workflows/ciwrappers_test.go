// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/workflows"
	"go.yaml.in/yaml/v3"
)

func TestWrapperReleaseBoundary(t *testing.T) {
	data, err := os.ReadFile("../../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	var w struct {
		Jobs map[string]struct {
			If          string
			Needs       []string
			Environment string
			Uses        string
			Permissions map[string]string
			Env         map[string]string
			Strategy    struct{ Matrix struct{ System []string } }
			Steps       []struct {
				Name, Run, Uses string
				Env             map[string]string
			}
		}
	}
	if err := yaml.Unmarshal(data, &w); err != nil {
		t.Fatal(err)
	}
	job, ok := w.Jobs["ciwrappers"]
	if !ok {
		t.Fatal("missing wrapper preparation jobs")
	}
	if job.If != workflows.ChannelGuard("ciwrappers", job.Needs) || job.Environment != "release" {
		t.Fatal("signing-capable preparation requires public mode and release approval")
	}
	if job.Env["RELEASE_MODE"] != "${{ vars.RELEASE_MODE }}" {
		t.Fatal("packaging must receive the configured release mode")
	}
	if !reflect.DeepEqual(job.Strategy.Matrix.System, []string{"gitlab", "azure", "bitbucket", "circleci"}) {
		t.Fatal("missing wrapper job")
	}
	if !reflect.DeepEqual(job.Permissions, map[string]string{"contents": "read", "id-token": "write"}) {
		t.Fatal("unexpected preparation permissions")
	}
	commands := ""
	for _, step := range job.Steps {
		commands += step.Run + "\n"
		for _, value := range step.Env {
			if strings.Contains(value, "secrets.") {
				t.Fatal("preparation uses secrets")
			}
		}
	}
	for _, required := range []string{"--json isDraft", "--pattern ciwrappers.json", "--tag \"$TAG\"", "tools/gen/ciwrappers/package.sh", "--dry-run", "--cosign bin/cosign"} {
		if !strings.Contains(commands, required) {
			t.Fatalf("missing preparation boundary: %s", required)
		}
	}
	// The pinned CircleCI CLI is checked against its SHA-256 before it is installed, and the
	// packages are signed under the ref of the run: the tag on a push, main on a dispatch.
	cli := map[string]string{}
	signerRef := ""
	for _, step := range job.Steps {
		if step.Env["CLI_VERSION"] != "" {
			cli = step.Env
		}
		if ref, ok := step.Env["WRAPPER_SIGNER_REF"]; ok {
			signerRef = ref
		}
	}
	if cli["CLI_VERSION"] != "0.1.31151" || cli["CLI_SHA256"] != "682d6e63cab8109d09dd456942ff10a3ef2c57a02d0f14ad37a509e7e5825070" ||
		!strings.Contains(commands, `sha256sum --check --strict`) {
		t.Fatalf("the CircleCI CLI is not the pinned, checked one: %v", cli)
	}
	if signerRef != "${{ github.ref }}" {
		t.Fatalf("WRAPPER_SIGNER_REF = %q, want the ref of the run", signerRef)
	}
	if strings.Contains(commands, "--snapshot-key") {
		t.Fatal("production uses snapshot trust")
	}
	for _, job := range w.Jobs {
		// A job that calls the signing workflow cannot name an environment; the jobs of that
		// workflow name the environment release themselves (TestSigningJobsNeedReleaseApproval).
		if job.Permissions["id-token"] == "write" && job.Environment != "release" && !strings.HasPrefix(job.Uses, workflows.SigningWorkflow+"@") {
			t.Fatal("production signing identity requires release approval")
		}
		for _, step := range job.Steps {
			if line := publishing(cataloguePublication, step.Run); line != "" && (!strings.HasPrefix(job.Environment, "publish-") || job.If != "${{ vars.RELEASE_MODE == 'public' }}") {
				t.Fatalf("wrapper publication outside owner environment: %s", line)
			}
		}
	}
	// The preparation job leaves the runner with nothing: neither its steps, nor the scripts they
	// start, nor an action publishes, uploads or pushes.
	for _, step := range job.Steps {
		if line := publishing(outwardCommand, step.Run); line != "" {
			t.Errorf("preparation step %q publishes: %s", step.Name, line)
		}
		if name, _, _ := strings.Cut(step.Uses, "@"); name != "" && !slices.Contains([]string{"step-security/harden-runner", "actions/checkout", "actions/setup-go", "actions/setup-node"}, name) {
			t.Errorf("preparation uses the action %s", name)
		}
	}
	for _, script := range []string{"tools/gen/ciwrappers/package.sh", "tools/gen/ciwrappers/rehearse.sh", "integrations/circleci-orb/tool.sh"} {
		if line := publishing(outwardCommand, readRepositoryFile(t, script)); line != "" {
			t.Errorf("%s publishes: %s", script, line)
		}
	}
	policy, err := os.ReadFile("../../../" + workflows.PolicyFile)
	if err != nil {
		t.Fatal(err)
	}
	if got := workflows.Check("release.yml", string(data), workflows.AllowedActions(string(policy))); len(got) != 0 {
		t.Fatalf("workflow violations: %v", got)
	}
}

// cataloguePublication matches a write to one of the four wrapper catalogues; outwardCommand also
// matches every other known command that writes to a registry, a release or a remote. They know
// commands by name, so they are a check of reviewed scripts and no analysis of arbitrary shell.
var (
	cataloguePublication = regexp.MustCompile(`\btfx(\.cmd)?"? extension (publish|share|install|unpublish|unshare)\b|` +
		`\borb"? (publish|create|unlist|add-to-category)\b|\bnamespace create\b|` +
		`\bgitlab\.com[/:]secruna\b|\bglab"? (release|repo|api)\b|\brelease-cli\b|` +
		`\b(docker|podman|buildah|nerdctl)( image| manifest)? push\b.*secruna/scan-pipe\b|` +
		`\bmarketplace\.visualstudio\.com\b|\bbitbucket\.org/secruna/scan-pipe\b`)
	outwardCommand = regexp.MustCompile(cataloguePublication.String() + `|` +
		`\b(docker|podman|buildah|nerdctl)( image| manifest)? push\b|\b(docker|podman|buildah|nerdctl) login\b|` +
		`\bimagetools create\b|--push\b|\bpush=true\b|\btype=registry\b|` +
		`(^|[ /;&|(])(crane|gcrane|skopeo|oras|regctl)( |$)|` +
		`\bcosign"? (sign|attest|attach|copy|upload)( |$)|` +
		`\bgit( -[^ ]+( [^ -][^ ]*)?)* push\b|\bgh release (create|upload|edit|delete)\b|` +
		`\b(npm|pnpm|yarn) publish\b|\bcurl\b.* (-X|--request|-d|--data[a-z-]*|-F|--form|-T|--upload-file)\b`)
)

// publishing returns the first command line of a script that matches, or nothing. Continued
// lines are joined, white space is normalised and comment lines do not count.
func publishing(known *regexp.Regexp, script string) string {
	for _, raw := range strings.Split(strings.ReplaceAll(script, "\\\n", " "), "\n") {
		line := strings.Join(strings.Fields(raw), " ")
		if !strings.HasPrefix(line, "#") && known.MatchString(line) {
			return line
		}
	}
	return ""
}

func TestWrapperPublicationForms(t *testing.T) {
	for _, command := range []string{
		"tfx extension publish --vsix azure.vsix", `"$tree/node_modules/.bin/tfx" extension  publish`, "tfx extension \\\n  publish",
		"circleci orb publish orb.yml secruna/scan@1.2.3", "circleci --skip-update-check orb create secruna/scan",
		"git push https://gitlab.com/secruna/scan main", "git push git@gitlab.com:secruna/scan main", "glab release create v1.2.3",
		"docker push secruna/scan-pipe:1.2.3", "docker image push docker.io/secruna/scan-pipe:1.2.3",
	} {
		if publishing(cataloguePublication, command) == "" {
			t.Errorf("catalogue publication not recognised: %s", command)
		}
	}
	for _, command := range []string{
		"docker push example.com/acme:1", "docker buildx build --push .", "crane copy a b", "bin/cosign sign --yes image", "bin/cosign attest image",
		"git push origin main", "git -C tree -c a=b push", "gh release upload v1.2.3 orb.yml", "npm publish",
		"curl -fsS -X POST https://example.com", "curl https://example.com --upload-file orb.yml", "docker login example.com",
	} {
		if publishing(outwardCommand, command) == "" {
			t.Errorf("publication not recognised: %s", command)
		}
	}
	for _, command := range []string{
		"# tfx extension publish", "tfx extension create --output-path azure.vsix", "circleci orb pack src", "circleci orb validate orb.yml",
		"bin/cosign sign-blob --yes file", "bin/cosign verify image", "docker save --output a.tar tag", "docker pull image", "gh release download v1.2.3",
		"curl -fsSL --proto '=https' -o file https://example.com/file", "corepack pnpm install --frozen-lockfile",
	} {
		if line := publishing(outwardCommand, command); line != "" {
			t.Errorf("preparation command refused: %s", line)
		}
	}
}

// The private dry run reaches no package registry: no Node, no npm, no wrapper
// packaging. Snapshot wrapper rehearsals run on a prepared host, not here.
func TestPrivateSelfTestHasNoPackageEgress(t *testing.T) {
	data, err := os.ReadFile(signingPath)
	if err != nil {
		t.Fatal(err)
	}
	var w struct {
		Jobs map[string]struct {
			Steps []struct {
				Run, Uses string
				With      map[string]any
			}
		}
	}
	if err := yaml.Unmarshal(data, &w); err != nil {
		t.Fatal(err)
	}
	job, ok := w.Jobs["private-self-test"]
	if !ok || len(job.Steps) == 0 {
		t.Fatal("missing private-self-test")
	}
	for _, step := range job.Steps {
		endpoints, _ := step.With["allowed-endpoints"].(string)
		for _, banned := range []string{"registry.npmjs.org", "nodejs.org", "ghcr.io"} {
			if strings.Contains(endpoints, banned) {
				t.Errorf("private-self-test egress allows %s", banned)
			}
		}
		if strings.Contains(step.Uses, "setup-node") || strings.Contains(step.Run, "pnpm") || strings.Contains(step.Run, "tools/gen/ciwrappers") {
			t.Errorf("private-self-test runs package tooling: %s%s", step.Uses, step.Run)
		}
	}
}

// The signing workflow verifies its own signatures as the published commands do: with
// the identity of the reusable workflow at a commit, the calling repository and the
// requested tag. The identity of release.yml, which signed before, is refused everywhere
// in both workflows.
func TestReleaseVerifiesExactTagIdentity(t *testing.T) {
	data, err := os.ReadFile(signingPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	published := `--certificate-identity-regexp '^https://github\.com/Secruna/release-workflows/\.github/workflows/build-sign\.yml@[0-9a-f]{40}$' \` + "\n" +
		`            --certificate-github-workflow-repository Secruna/secruna --certificate-github-workflow-ref "refs/tags/$GITHUB_REF_NAME" \`
	if got := strings.Count(text, published); got != 2 {
		t.Fatalf("published identity, calling repository and tag in %d checksum and installer verifications, want 2", got)
	}
	caller := readRepositoryFile(t, ".github/workflows/release.yml")
	// The channel jobs of release.yml read the tag from TAG: on a tag push or a channels-only dispatch.
	channel := strings.Replace(published, "$GITHUB_REF_NAME", "$TAG", 1)
	if got := strings.Count(caller, channel); got != 2 {
		t.Fatalf("published identity, calling repository and tag in %d verifications of the jobs npm-publish and cask-publish, want 2", got)
	}
	for name, workflow := range map[string]string{"build-sign.yml": text, "release.yml": caller} {
		if strings.Contains(workflow, "/workflows/release.yml@") || strings.Contains(workflow, `/workflows/release\.yml@`) || strings.Contains(workflow, "@refs/tags/") {
			t.Errorf("%s names the identity of release.yml or of a tag of the signing workflow", name)
		}
	}
}

// Every job of the signing workflow that may request the signing identity waits for the
// approval of the environment release.
func TestSigningJobsNeedReleaseApproval(t *testing.T) {
	jobs := releaseModeWorkflow(t).Jobs
	var w struct {
		Jobs map[string]struct {
			Environment string
			Permissions map[string]string
		}
	}
	data, err := os.ReadFile(signingPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &w); err != nil {
		t.Fatal(err)
	}
	if w.Jobs["release"].Permissions["id-token"] != "write" || w.Jobs["release"].Permissions["attestations"] != "write" || jobs["release"].Environment != "release" {
		t.Fatal("job release of the signing workflow must hold the signing permissions in the environment release")
	}
	for id, job := range w.Jobs {
		if id != "release" && (job.Permissions["id-token"] != "" || job.Permissions["attestations"] != "" || job.Permissions["packages"] != "") {
			t.Errorf("job %s of the signing workflow holds a signing or publishing permission", id)
		}
	}
}
