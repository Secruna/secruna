// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// RuleImages requires signatures and SPDX attestations for released image digests.
const RuleImages = "W14 image signatures and SBOMs"

// checkReleaseImages checks the deliberately fixed publication loop. W13 enforces
// public-only execution. This is a structure check, not a general shell interpreter;
// changing the publication protocol requires changing its negative tests too.
func checkReleaseImages(content string, report func(int, string, string)) {
	var workflow struct {
		Jobs map[string]struct {
			Steps []struct {
				ID, Run, Uses string
				Env           map[string]string
				With          map[string]any
			}
		}
	}
	if err := yaml.Unmarshal([]byte(content), &workflow); err != nil {
		return
	} // W13 reports invalid YAML.
	imageBuilds, publications, earlyDrafts := 0, 0, 0
	for _, id := range slices.Sorted(maps.Keys(workflow.Jobs)) {
		job := workflow.Jobs[id]
		published := false
		for _, step := range job.Steps {
			if !published && slices.ContainsFunc(logicalLines(step.Run), releaseCreate.MatchString) {
				earlyDrafts++
			}
			if step.ID != "publish-images" {
				if publishesImage(step.Run) || publishingAction(step.Uses, step.With) {
					report(1, RuleImages, "image publication must use the checked publish-images protocol")
				}
				if buildsImages(step.Run) {
					imageBuilds++
					checkImageBuild(step.Run, step.Env, report)
				}
				continue
			}
			publications++
			published = true
			lines := strings.Split(step.Run, "\n")
			// Every signing and SBOM command must be an executable whole line, in the
			// prescribed order, inside the loops covering both repositories and platforms.
			required := []string{
				"set -euo pipefail",
				// The published identity: the reusable workflow at a commit, called by this repository at the tag.
				`identity='^https://github\.com/Secruna/release-workflows/\.github/workflows/build-sign\.yml@[0-9a-f]{40}$'`,
				`caller="refs/tags/$GITHUB_REF_NAME"`,
				"for image in secruna secruna-ci; do",
				"repo=ghcr.io/secruna/$image",
				"for arch in amd64 arm64; do",
				"tag=$repo:$version-$arch",
				`docker push "$tag"`,
				`digest=$(docker buildx imagetools inspect "$tag" --format '{{.Manifest.Digest}}')`,
				// The digest read from the tag must be the one this run pushed.
				`docker image inspect "$tag" --format '{{join .RepoDigests "\n"}}' | grep -Fxq "$repo@$digest"`,
				"ref=$repo@$digest",
				`printf '%s\n' "$ref" > "dist/release/$image-$arch.ref"`,
				"sbom=dist/release/$image-$arch.spdx.json",
				`bin/syft scan "registry:$ref" --output "spdx-json=$sbom"`,
				`test -s "$sbom"`,
				`bin/cosign sign --yes "$ref"`,
				`bin/cosign attest --yes --type spdxjson --predicate "$sbom" "$ref"`,
				`bin/cosign verify --certificate-identity-regexp "$identity" --certificate-github-workflow-repository Secruna/secruna --certificate-github-workflow-ref "$caller" --certificate-oidc-issuer "$issuer" "$ref" >/dev/null`,
				`bin/cosign verify-attestation --type spdxjson --certificate-identity-regexp "$identity" --certificate-github-workflow-repository Secruna/secruna --certificate-github-workflow-ref "$caller" --certificate-oidc-issuer "$issuer" "$ref" >/dev/null`,
				"done",
				`docker buildx imagetools create --tag "$repo:$version" "$(cat "dist/release/$image-amd64.ref")" "$(cat "dist/release/$image-arm64.ref")"`,
				`digest=$(docker buildx imagetools inspect "$repo:$version" --format '{{.Manifest.Digest}}')`,
				"index=$repo@$digest",
				// The index, read by its digest, lists exactly the two signed digests.
				`signed=$(sed 's/.*@//' "dist/release/$image-amd64.ref" "dist/release/$image-arm64.ref" | sort)`,
				`listed=$(docker buildx imagetools inspect "$index" --raw | jq -r '.manifests[].digest' | sort)`,
				`test "$listed" = "$signed"`,
				`printf '%s\n' "$index" > "dist/release/$image.ref"`,
				`bin/cosign sign --yes "$index"`,
				"for arch in amd64 arm64; do",
				"sbom=dist/release/$image-$arch.spdx.json",
				`bin/cosign attest --yes --type spdxjson --predicate "$sbom" "$index"`,
				"done",
				`bin/cosign verify --certificate-identity-regexp "$identity" --certificate-github-workflow-repository Secruna/secruna --certificate-github-workflow-ref "$caller" --certificate-oidc-issuer "$issuer" "$index" >/dev/null`,
				`bin/cosign verify-attestation --type spdxjson --certificate-identity-regexp "$identity" --certificate-github-workflow-repository Secruna/secruna --certificate-github-workflow-ref "$caller" --certificate-oidc-issuer "$issuer" "$index" >/dev/null`,
				"done",
			}
			next := 0
			for _, raw := range lines {
				line := strings.TrimSpace(raw)
				if next < len(required) && line == required[next] {
					next++
					continue
				}
				// Only these ancillary commands are allowed around the protocol;
				// unknown shell syntax could bypass the required signing commands.
				if line != "" && !strings.HasPrefix(line, "#") && !slices.Contains(imageAncillaryLines(), line) {
					report(1, RuleImages, "unexpected command in image publication protocol")
				}
			}
			if next != len(required) {
				report(1, RuleImages, "image publication must sign and attest both architectures and indexes in order")
			}
		}
	}
	// The draft names the image digests, so they are signed and verified before it exists.
	if publications > 0 && earlyDrafts > 0 {
		report(1, RuleImages, "gh release create must follow publish-images in the same job")
	}
	if imageBuilds > 1 || (publications > 0 && imageBuilds != 1) {
		report(1, RuleImages, "the images are built in exactly one step, the one compared with rebuild")
	}
}

// Publication outside publish-images, in any spelling the check knows; continued lines are
// joined and whitespace is normalised first, so neither hides a push. The word push anywhere
// in the arguments of a container client counts, whatever options or subcommand precede it.
var imagePush = regexp.MustCompile(`\b(docker|podman|buildah|nerdctl)( [^;&|]*)? push\b|` +
	`\bimagetools create\b|--push\b|\bpush=true\b|\btype=registry\b|` +
	`(^|[ /;&|(])(crane|gcrane|skopeo|oras|regctl)( |$)`)

// goreleaserRun matches a GoReleaser invocation and its subcommand.
var goreleaserRun = regexp.MustCompile(`(^|[ /;&|(])goreleaser(\$\w+|\.exe)? (release|publish)\b([^;&|]*)`)

var goreleaserSkip = regexp.MustCompile(`--skip[= ]([A-Za-z0-9_,-]+)`)

// commandLines returns the lines of a script with continued lines joined and whitespace
// normalised, once with and once without comments: a "#" inside a quoted text of several
// lines must not hide a command, and a comment must not lend an option to one.
func commandLines(run string) []string {
	lines := strings.Split(strings.ReplaceAll(run, "\\\n", " "), "\n")
	lines = append(lines, logicalLines(run)...)
	for i, line := range lines {
		lines[i] = strings.Join(strings.Fields(line), " ")
	}
	return lines
}

func publishesImage(run string) bool {
	for _, line := range commandLines(run) {
		if imagePush.MatchString(line) {
			return true
		}
		for _, m := range goreleaserRun.FindAllStringSubmatch(line, -1) {
			if m[3] == "publish" {
				return true
			}
			if strings.Contains(m[4], "--snapshot") {
				continue
			}
			if !slices.Contains(goreleaserSkips(m[4]), "publish") {
				return true
			}
		}
	}
	return false
}

func goreleaserSkips(args string) []string {
	var skips []string
	for _, m := range goreleaserSkip.FindAllStringSubmatch(args, -1) {
		skips = append(skips, strings.Split(m[1], ",")...)
	}
	return skips
}

// buildsImages reports a non-snapshot GoReleaser run that does not skip docker.
func buildsImages(run string) bool {
	for _, line := range commandLines(run) {
		for _, m := range goreleaserRun.FindAllStringSubmatch(line, -1) {
			if m[3] == "release" && !strings.Contains(m[4], "--snapshot") && !slices.Contains(goreleaserSkips(m[4]), "docker") {
				return true
			}
		}
	}
	return false
}

// checkImageBuild requires that the run which builds the images compares its own binaries
// with rebuild and the binary inside every image with them (sdl.md §5.3), in this order.
func checkImageBuild(run string, env map[string]string, report func(int, string, string)) {
	required := []string{
		"bin/goreleaser release --clean --skip=publish,announce",
		"make release-sums",
		`printf '%s\n' "$IMAGE_REBUILD_SUMS" > "$RUNNER_TEMP/image-rebuild-sums.txt"`,
		`make rebuild-compare WANT="$RUNNER_TEMP/image-rebuild-sums.txt"`,
		"make image-binaries",
	}
	next := 0
	for _, raw := range strings.Split(run, "\n") {
		if next < len(required) && strings.TrimSpace(raw) == required[next] {
			next++
		}
	}
	if next != len(required) || env["IMAGE_REBUILD_SUMS"] != "${{ needs.rebuild.outputs.sums }}" {
		report(1, RuleImages, "the image build must compare its binaries with rebuild and the image binaries with them")
	}
}

// publishingAction refuses actions that build and push images or run GoReleaser, and any
// action given a push input that is not false.
func publishingAction(uses string, with map[string]any) bool {
	name := strings.ToLower(strings.SplitN(uses, "@", 2)[0])
	for _, known := range []string{"build-push-action", "bake-action", "push-to-registry", "goreleaser-action", "ko-build", "setup-crane", "skopeo", "oras"} {
		if strings.Contains(name, known) {
			return true
		}
	}
	if value, ok := with["push"]; ok {
		switch v := value.(type) {
		case bool:
			return v
		case string:
			return strings.TrimSpace(strings.ToLower(v)) != "false"
		default:
			return true
		}
	}
	return false
}

func imageAncillaryLines() []string {
	return []string{
		`printf '%s' "$GH_TOKEN" | docker login ghcr.io --username "$REGISTRY_USER" --password-stdin`,
		`trap 'docker logout ghcr.io' EXIT`,
		`version=${GITHUB_REF_NAME#v}`,
		`issuer=https://token.actions.githubusercontent.com`,
		`notes=dist/release/image-digests.md`,
		`printf 'Container image digests (linux amd64 and arm64)\n\n' > "$notes"`,
		`printf '%s\n' "$digest" | grep -Eq '^sha256:[0-9a-f]{64}$'`,
		`printf '* %s: ` + "`" + `%s` + "`" + `\n' "$arch" "$ref" >> "$notes"`,
		`printf '* multi-architecture: ` + "`" + `%s` + "`" + `\n' "$index" >> "$notes"`,
		`cat "$notes"`,
	}
}
