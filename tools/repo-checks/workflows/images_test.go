// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"fmt"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/workflows"
	"go.yaml.in/yaml/v3"
)

func imageRelease(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(signingPath)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestReleaseImagesHaveSignaturesAndSBOMs(t *testing.T) {
	text := imageRelease(t)
	if !strings.Contains(text, "id: publish-images") {
		t.Fatal("missing public image publication step")
	}
	for _, v := range workflows.Check("release.yml", text, nil) {
		if strings.HasPrefix(v.Rule, "W14 ") {
			t.Error(v)
		}
	}
}

const (
	localDigestCheck = `docker image inspect "$tag" --format '{{join .RepoDigests "\n"}}' | grep -Fxq "$repo@$digest"`
	fixedIdentity    = `identity='^https://github\.com/Secruna/release-workflows/\.github/workflows/build-sign\.yml@[0-9a-f]{40}$'`
)

// After the push, no step reads an image digest back from a tag except publish-images, which
// compares it with the pushed image; the wrapper mapping takes the signed index from its file.
func TestImageDigestsAreNotReadFromTagsAfterSigning(t *testing.T) {
	var workflow struct {
		Jobs map[string]struct{ Steps []struct{ ID, Run string } }
	}
	if err := yaml.Unmarshal([]byte(imageRelease(t)), &workflow); err != nil {
		t.Fatal(err)
	}
	bound := false
	for _, job := range workflow.Jobs {
		for _, step := range job.Steps {
			if step.ID != "publish-images" && strings.Contains(step.Run, "imagetools inspect") {
				t.Errorf("step %q reads an image digest from the registry outside publish-images", step.ID)
			}
			bound = bound || strings.Contains(step.Run, `image=$(cat dist/release/secruna-ci.ref)`)
		}
	}
	if !bound {
		t.Error("the wrapper mapping does not take the signed index recorded by publish-images")
	}
}

func TestReleaseImagesRejectMissingProtection(t *testing.T) {
	text := imageRelease(t)
	for _, tc := range []struct{ name, old, replacement string }{
		{"unsigned architecture", `bin/cosign sign --yes "$ref"`, `echo "$ref"`},
		{"unsigned index", `bin/cosign sign --yes "$index"`, `echo "$index"`},
		{"missing architecture SBOM", `bin/cosign attest --yes --type spdxjson --predicate "$sbom" "$ref"`, `echo "$ref"`},
		{"missing index SBOM", `bin/cosign attest --yes --type spdxjson --predicate "$sbom" "$index"`, `echo "$index"`},
		{"missing SBOM generation", `bin/syft scan "registry:$ref" --output "spdx-json=$sbom"`, `echo "$ref"`},
		{"wrong signature subject", `bin/cosign sign --yes "$ref"`, `bin/cosign sign --yes "$index"`},
		{"missing CI image", "for image in secruna secruna-ci; do", "for image in secruna; do"},
		{"missing convenience image", "for image in secruna secruna-ci; do", "for image in secruna-ci; do"},
		{"draft before the images", "      - name: Publish images, sign", "      - run: gh release create \"$GITHUB_REF_NAME\" --draft\n      - name: Publish images, sign"},
		{"draft in a job without the images", "\njobs:\n", "\njobs:\n  early-draft:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: |\n          gh release \\\n            create \"$GITHUB_REF_NAME\" --draft\n"},
		{"skipped signature", `bin/cosign sign --yes "$ref"`, `if false; then bin/cosign sign --yes "$ref"; fi`},
		{"commented signature", `bin/cosign sign --yes "$ref"`, `# bin/cosign sign --yes "$ref"`},
		{"registry digest not compared with the pushed image", localDigestCheck, `# compared`},
		{"index not compared with the architecture digests", `test "$listed" = "$signed"`, `# compared`},
		{"index contents not read by digest", `listed=$(docker buildx imagetools inspect "$index" --raw | jq -r '.manifests[].digest' | sort)`, `listed=$(docker buildx imagetools inspect "$repo:$version" --raw | jq -r '.manifests[].digest' | sort)`},
		{"identity of the running job", fixedIdentity, `identity="https://github.com/$GITHUB_REPOSITORY/.github/workflows/release.yml@$GITHUB_REF"`},
		{"identity of the product workflow", fixedIdentity, `identity="https://github.com/Secruna/secruna/.github/workflows/release.yml@refs/tags/$GITHUB_REF_NAME"`},
		{"signature of any calling tag", `caller="refs/tags/$GITHUB_REF_NAME"`, `caller="refs/tags/v.*"`},
		{"signature of any calling repository", `--certificate-github-workflow-repository Secruna/secruna --certificate-github-workflow-ref "$caller" --certificate-oidc-issuer "$issuer" "$index"`, `--certificate-oidc-issuer "$issuer" "$index"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(text, tc.old) {
				t.Fatalf("missing test precondition %q", tc.old)
			}
			broken := strings.Replace(text, tc.old, tc.replacement, 1)
			refused := false
			for _, v := range workflows.Check("release.yml", broken, nil) {
				refused = refused || strings.HasPrefix(v.Rule, "W14 ")
			}
			if !refused {
				t.Fatal("accepted missing image protection")
			}
		})
	}
}

func TestPrivateModeRejectsImageOperations(t *testing.T) {
	for _, operation := range []string{
		`docker push "$ref"`, `docker manifest push "$tag"`,
		`bin/cosign sign --yes "$ref"`, `bin/cosign attest --yes --type spdxjson --predicate "$sbom" "$ref"`,
		`bin/goreleaser release --clean --skip=publish,announce`,
	} {
		for _, condition := range []string{"", "${{ vars.RELEASE_MODE != 'private' }}", publicCondition} {
			text := goodRelease + "  images:\n    needs: [platforms]\n    runs-on: ubuntu-24.04\n    steps:\n      - if: " + condition + "\n        run: " + operation + "\n"
			refused := false
			for _, v := range workflows.Check("release.yml", text, nil) {
				refused = refused || strings.HasPrefix(v.Rule, "W13 ")
			}
			if refused != (condition != publicCondition) {
				t.Errorf("operation %q guard %q refused=%v", operation, condition, refused)
			}
		}
	}
}

func TestSnapshotBuildsAndSmokesBothArchitectures(t *testing.T) {
	if err := snapshotCoverage(snapshotWorkflow(t)); err != nil {
		t.Fatal(err)
	}
}

func snapshotWorkflow(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func snapshotCoverage(text string) error {
	var workflow struct {
		Jobs map[string]struct {
			Name     string
			RunsOn   string `yaml:"runs-on"`
			If       string
			Strategy struct {
				Matrix struct {
					Include []map[string]string
				}
			}
			Steps []struct{ If, Run string }
		}
	}
	if err := yaml.Unmarshal([]byte(text), &workflow); err != nil {
		return fmt.Errorf("parse snapshot workflow: %w", err)
	}
	j := workflow.Jobs["release-snapshot"]
	want := []map[string]string{
		{"runner": "ubuntu-24.04", "arch": "amd64"},
		{"runner": "ubuntu-24.04-arm", "arch": "arm64"},
	}
	if j.Name != "release-snapshot (${{ matrix.arch }})" || j.RunsOn != "${{ matrix.runner }}" ||
		j.If != "" || !reflect.DeepEqual(j.Strategy.Matrix.Include, want) {
		return fmt.Errorf("snapshot must run both native architectures with distinct check names")
	}
	// Archive evidence and the cask audit run before the images, so that an image failure
	// (for example an unresolved base digest) never hides them; the image steps are unconditional.
	order := []string{
		`make snapshot-repro SNAPSHOT_SKIP=docker 2>&1 | tee "$RUNNER_TEMP/snapshot.log"`,
		`if ! LC_ALL=C sed "s/$esc\[[0-9;]*m//g" "$RUNNER_TEMP/snapshot.log" | grep -Eq 'echo notarisation skipped: snapshot[[:space:]"]*$'; then`,
		`"$brew" audit --cask secruna/snapshot/secruna`,
		"make snapshot-repro SNAPSHOT_SKIP=",
		"make image-binaries",
		"make snapshot-image-smoke",
	}
	last := -1
	for n, command := range order {
		at := -1
		for i, step := range j.Steps {
			if step.If != "" && n != 2 { // the cask audit runs on amd64 only
				continue
			}
			for _, line := range strings.Split(step.Run, "\n") {
				if strings.TrimSpace(line) == command && at < 0 {
					at = i
				}
			}
		}
		if at < 0 {
			return fmt.Errorf("snapshot missing unconditional command %q", command)
		}
		if at < last || (n == 3 && at == last) {
			return fmt.Errorf("snapshot command %q out of order", command)
		}
		last = at
	}
	return nil
}

func TestSnapshotRejectsIncompleteArchitectureCoverage(t *testing.T) {
	text := snapshotWorkflow(t)
	if err := snapshotCoverage(text); err != nil {
		t.Fatalf("test precondition: %v", err)
	}
	for _, tc := range []struct{ name, old, replacement string }{
		{"missing amd64", "          - runner: ubuntu-24.04\n            arch: amd64\n", ""},
		{"missing arm64", "          - runner: ubuntu-24.04-arm\n            arch: arm64\n", ""},
		{"wrong arm64 runner", "runner: ubuntu-24.04-arm", "runner: ubuntu-24.04"},
		{"wrong amd64 runner", "runner: ubuntu-24.04\n", "runner: ubuntu-24.04-arm\n"},
		{"duplicate architecture", "arch: arm64", "arch: amd64"},
		{"shared check name", "name: release-snapshot (${{ matrix.arch }})", "name: release-snapshot"},
		{"missing archive build", "make snapshot-repro SNAPSHOT_SKIP=docker 2>&1", "echo snapshot-repro SNAPSHOT_SKIP=docker 2>&1"},
		{"archives need images", "make snapshot-repro SNAPSHOT_SKIP=docker 2>&1", "make snapshot-repro SNAPSHOT_SKIP= 2>&1"},
		{"missing image build", "          make snapshot-repro SNAPSHOT_SKIP=\n", "          echo snapshot-repro\n"},
		{"missing image binaries", "          make image-binaries\n", "          echo image-binaries\n"},
		{"missing smoke", "run: make snapshot-image-smoke", "run: echo snapshot-image-smoke"},
		{"commented smoke", "        run: make snapshot-image-smoke", "        # run: make snapshot-image-smoke"},
		{"smoke in a later job", "        run: make snapshot-image-smoke\n", "        run: echo moved\n  later:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: make snapshot-image-smoke\n"},
		{"fixed runner", "    runs-on: ${{ matrix.runner }}\n", ""},
		{"conditional build", "      - name: Snapshot twice,", "      - if: matrix.arch == 'amd64'\n        name: Snapshot twice,"},
		{"conditional image build", "      - name: Both images twice,", "      - if: matrix.arch == 'amd64'\n        name: Both images twice,"},
		{"conditional smoke", "        run: make snapshot-image-smoke", "        if: matrix.arch == 'amd64'\n        run: make snapshot-image-smoke"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(text, tc.old) {
				t.Fatalf("missing test precondition %q", tc.old)
			}
			if err := snapshotCoverage(strings.Replace(text, tc.old, tc.replacement, 1)); err == nil {
				t.Fatal("accepted incomplete snapshot coverage")
			}
		})
	}
}

func refusedByW14(text string) bool {
	for _, v := range workflows.Check("release.yml", text, nil) {
		if strings.HasPrefix(v.Rule, "W14 ") {
			return true
		}
	}
	return false
}

func TestUnrecognisedImagePublicationIsRefused(t *testing.T) {
	for _, command := range []string{
		`docker push "$other"`, `docker manifest push "$other"`, `docker buildx build --push .`,
		`docker image push ghcr.io/secruna/secruna-ci:1.2.3`, "docker\tpush ghcr.io/secruna/secruna:1.2.3",
		`docker  push ghcr.io/secruna/secruna:1.2.3`, `docker buildx imagetools create --tag x y`,
		`docker buildx build --output=type=registry .`, `docker buildx build --output type=image,push=true .`,
		`podman push ghcr.io/secruna/secruna:1.2.3`, `crane copy a b`, `bin/crane push img.tar ref`,
		`skopeo copy docker-daemon:a docker://b`, `oras push ref file`, `regctl image copy a b`,
		`bin/goreleaser release --clean --skip=announce`, `bin/goreleaser release --clean`,
		`bin/goreleaser release --clean --skip announce,docker`, `bin/goreleaser publish`,
		"docker \\\n  push ghcr.io/secruna/secruna:1.2.3", "bin/goreleaser \\\n  release --clean",
		`docker --config "$dir" push ghcr.io/secruna/secruna:1.2.3`, `docker compose push`,
		"echo 'a\n # b'; docker push \"$other\"", `bin/goreleaser release --clean # --skip=publish`,
	} {
		text := goodRelease + "  images:\n    if: " + publicCondition + "\n    needs: [platforms]\n    steps:\n      - run: " + strconv.Quote(command) + "\n"
		if !refusedByW14(text) {
			t.Errorf("unprotected publication accepted: %s", command)
		}
	}
	for _, command := range []string{
		`bin/goreleaser release --clean --skip=publish,docker,announce`,
		`bin/goreleaser release --snapshot --clean --skip=docker`,
		`docker buildx imagetools inspect "$tag" --format x`,
		"bin/goreleaser release --clean \\\n  --skip=publish,docker,announce",
		`docker image inspect "$tag"; git push origin x`, `docker run --rm "$image" --no-push`,
	} {
		text := goodRelease + "  images:\n    if: " + publicCondition + "\n    needs: [platforms]\n    steps:\n      - run: " + strconv.Quote(command) + "\n"
		if refusedByW14(text) {
			t.Errorf("non-publishing command refused: %s", command)
		}
	}
}

func TestActionImagePublicationIsRefused(t *testing.T) {
	for _, step := range []string{
		"uses: docker/build-push-action@0000000000000000000000000000000000000000\n        with:\n          push: true",
		"uses: docker/bake-action@0000000000000000000000000000000000000000",
		"uses: goreleaser/goreleaser-action@0000000000000000000000000000000000000000\n        with:\n          args: release --clean",
		"uses: acme/any-action@0000000000000000000000000000000000000000\n        with:\n          push: \"true\"",
	} {
		text := goodRelease + "  images:\n    if: " + publicCondition + "\n    needs: [platforms]\n    steps:\n      - " + step + "\n"
		if !refusedByW14(text) {
			t.Errorf("action publication accepted: %s", step)
		}
	}
}

// The step that builds the images compares the binaries of its own run with rebuild
// and the binary inside each image with them (sdl.md §5.3).
func TestImageBuildIsComparedWithRebuild(t *testing.T) {
	text := imageRelease(t)
	if refusedByW14(text) {
		t.Fatal("test precondition: release.yml refused")
	}
	for _, tc := range []struct{ name, old, replacement string }{
		{"GoReleaser publishes", "--skip=publish,announce\n", "--skip=announce\n"},
		{"image binaries not compared", "make image-binaries", "echo image-binaries"},
		{"image run not compared with rebuild", `make rebuild-compare WANT="$RUNNER_TEMP/image-rebuild-sums.txt"`, `echo "$RUNNER_TEMP/image-rebuild-sums.txt"`},
		{"image run sums not written", "          make release-sums\n          printf '%s\\n' \"$IMAGE_REBUILD_SUMS\" > \"$RUNNER_TEMP/image-rebuild-sums.txt\"", "          printf '%s\\n' \"$IMAGE_REBUILD_SUMS\" > \"$RUNNER_TEMP/image-rebuild-sums.txt\""},
		{"wrong rebuild sums", "IMAGE_REBUILD_SUMS: ${{ needs.rebuild.outputs.sums }}", "IMAGE_REBUILD_SUMS: ${{ needs.build.outputs.sums }}"},
		{"comparison before build", "        run: |\n          bin/goreleaser release --clean --skip=publish,announce\n", "        run: |\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(text, tc.old) {
				t.Fatalf("missing test precondition %q", tc.old)
			}
			if !refusedByW14(strings.Replace(text, tc.old, tc.replacement, 1)) {
				t.Fatal("accepted an image build that is not compared")
			}
		})
	}
}

// GoReleaser renders the images but can never push them: publish-images is the only
// publication path, and it signs and attests every digest.
func TestGoReleaserNeverPushesImages(t *testing.T) {
	data, err := os.ReadFile("../../../.goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := goreleaserPushes(string(data)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, old, replacement string }{
		{"pushing image", "    skip_push: \"true\"\n", ""},
		{"manifest", "dockers:\n", "docker_manifests:\n  - name_template: x\n    image_templates: [y]\ndockers:\n"},
		{"dockers_v2", "dockers:\n", "dockers_v2:\n  - images: [x]\ndockers:\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := string(data)
			if !strings.Contains(text, tc.old) {
				t.Fatalf("missing test precondition %q", tc.old)
			}
			if goreleaserPushes(strings.Replace(text, tc.old, tc.replacement, 1)) == nil {
				t.Fatal("accepted a GoReleaser image push")
			}
		})
	}
}

func goreleaserPushes(text string) error {
	var config struct {
		Dockers []struct {
			ID       string
			SkipPush string `yaml:"skip_push"`
		}
		Manifests []any `yaml:"docker_manifests"`
		DockersV2 []any `yaml:"dockers_v2"`
		Kos       []any
	}
	if err := yaml.Unmarshal([]byte(text), &config); err != nil {
		return fmt.Errorf("parse .goreleaser.yaml: %w", err)
	}
	if len(config.Dockers) != 4 {
		return fmt.Errorf("want 4 dockers entries, got %d", len(config.Dockers))
	}
	for _, d := range config.Dockers {
		if d.SkipPush != "true" {
			return fmt.Errorf("dockers %s may push", d.ID)
		}
	}
	if len(config.Manifests)+len(config.DockersV2)+len(config.Kos) != 0 {
		return fmt.Errorf("GoReleaser must not create or push manifests or images")
	}
	return nil
}

// Archive and npm quick starts never depend on the image build; the image cell builds its own.
func TestInstallMatrixArchivesIndependentOfImages(t *testing.T) {
	data, err := os.ReadFile("../../../.github/workflows/install-matrix.yml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if err := installMatrixImages(text); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, old, replacement string }{
		{"archives need images", `          "bin/goreleaser$QS_EXE" release --snapshot --clean --skip=docker`, "          make snapshot"},
		{"image not built", "            make snapshot\n            image=", "            image="},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(text, tc.old) {
				t.Fatalf("missing test precondition %q", tc.old)
			}
			if installMatrixImages(strings.Replace(text, tc.old, tc.replacement, 1)) == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func installMatrixImages(text string) error {
	var workflow struct {
		Jobs map[string]struct{ Steps []struct{ Name, Run string } }
	}
	if err := yaml.Unmarshal([]byte(text), &workflow); err != nil {
		return err
	}
	harness, image := "", ""
	for _, step := range workflow.Jobs["cell"].Steps {
		switch {
		case strings.HasPrefix(step.Name, "Harness: build the snapshot"):
			harness = step.Run
		case strings.HasPrefix(step.Name, "CI image install"):
			image = step.Run
		}
	}
	lines := func(run string) []string {
		var out []string
		for _, line := range strings.Split(run, "\n") {
			out = append(out, strings.TrimSpace(line))
		}
		return out
	}
	h := lines(harness)
	if !slices.Contains(h, `"bin/goreleaser$QS_EXE" release --snapshot --clean --skip=docker`) || slices.Contains(h, "make snapshot") {
		return fmt.Errorf("the archive snapshot must skip images on every platform")
	}
	if !slices.Contains(lines(image), "make snapshot") {
		return fmt.Errorf("the CI image cell must build the images")
	}
	return nil
}

// The CI image directory is scanned as its own unit; nothing above info is accepted.
func TestSelfScanCoversCIImage(t *testing.T) {
	text := snapshotWorkflow(t)
	if err := selfScanUnits(text); err != nil {
		t.Fatal(err)
	}
	broken := strings.Replace(text, " integrations/ci;", ";", 1)
	if broken == text || selfScanUnits(broken) == nil {
		t.Fatal("accepted a self-scan without integrations/ci")
	}
}

func selfScanUnits(text string) error {
	var workflow struct {
		Jobs map[string]struct {
			Steps []struct{ Name, Run, If string }
		}
	}
	if err := yaml.Unmarshal([]byte(text), &workflow); err != nil {
		return err
	}
	for _, step := range workflow.Jobs["self-scan"].Steps {
		if !strings.HasPrefix(step.Name, "Scan the integrations as separate units") || step.If != "" {
			continue
		}
		for _, line := range strings.Split(step.Run, "\n") {
			fields := strings.Fields(strings.TrimSuffix(strings.TrimSpace(line), "; do"))
			if len(fields) > 3 && fields[0] == "for" && fields[1] == "dir" && fields[2] == "in" &&
				slices.Contains(fields[3:], "integrations/ci") && strings.Contains(step.Run, "--fail-on low") {
				return nil
			}
		}
	}
	return fmt.Errorf("self-scan must scan integrations/ci as a unit with --fail-on low")
}
