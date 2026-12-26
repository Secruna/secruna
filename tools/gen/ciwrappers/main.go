// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

type verifier func(context.Context, string, string, string) error

type pins struct {
	Version string `json:"version"`
	Image   string `json:"image"`
}

func main() {
	release := flag.String("release", "dist/release", "verified release input directory")
	tag := flag.String("tag", "", "requested release tag (required, independent of input)")
	out := flag.String("out", "dist/ciwrappers", "new output directory")
	cosign := flag.String("cosign", "bin/cosign", "pinned verifier executable")
	snapshotKey := flag.String("snapshot-key", "", "throw-away public key; explicitly labelled snapshot rehearsal only")
	compareOrb := flag.String("compare-orb", "", "only compare the packed orb under --out with this pack of the CircleCI CLI")
	dry := flag.Bool("dry-run", false, "prepare local trees only (required)")
	flag.Parse()
	if !*dry || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "ciwrappers: --dry-run is required; no publication mode")
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if *compareOrb != "" {
		if err := sameOrb(ctx, filepath.Join(*out, "circleci-orb/orb.yml"), *compareOrb); err != nil {
			fmt.Fprintf(os.Stderr, "ciwrappers: refused: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if *tag == "" {
		fmt.Fprintln(os.Stderr, "ciwrappers: --tag vX.Y.Z is required: the requested release, independent of the input")
		os.Exit(2)
	}
	suffix := ".sigstore.json"
	if *snapshotKey != "" {
		suffix = ".sig"
	}
	verify := func(ctx context.Context, payload, signature, tag string) error {
		cmd := exec.CommandContext(ctx, *cosign, verificationArgs(payload, signature, tag, *snapshotKey)...) //nolint:gosec // G204: explicit local verifier, fixed arguments, no shell.
		if err := cmd.Run(); err != nil {
			return errors.New("signature verification failed")
		}
		return nil
	}
	if err := render(ctx, *release, "integrations", *out, *tag, suffix, verify); err != nil {
		fmt.Fprintf(os.Stderr, "ciwrappers: refused: %v\n", err)
		os.Exit(1)
	}
	message := "ciwrappers: four verified pinned trees; no publication"
	if *snapshotKey != "" {
		message = "SNAPSHOT REHEARSAL ONLY: four pinned trees; no production trust or publication"
	}
	if _, err := fmt.Fprintln(os.Stdout, message); err != nil {
		os.Exit(1)
	}
}

func verificationArgs(payload, signature, tag, key string) []string {
	if key != "" {
		return []string{"verify-blob", "--key", key, "--signature", signature, "--insecure-ignore-tlog=true", payload}
	}
	// The signer is the reusable signing workflow at a commit, called by this repository at the requested tag.
	return []string{
		"verify-blob", "--bundle", signature,
		"--certificate-identity-regexp", `^https://github\.com/Secruna/release-workflows/\.github/workflows/build-sign\.yml@[0-9a-f]{40}$`,
		"--certificate-github-workflow-repository", "Secruna/secruna", "--certificate-github-workflow-ref", "refs/tags/" + tag,
		"--certificate-oidc-issuer", "https://token.actions.githubusercontent.com", payload,
	}
}

// Verify private copies of both payloads before parsing or rendering them. The
// signed manifest binds the CI image digest to the independently requested tag.
func render(ctx context.Context, release, source, out, tag, suffix string, verify verifier) error {
	if len(tag) > 64 || !regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`).MatchString(tag) {
		return errors.New("expected stable release tag")
	}
	scratch, err := os.MkdirTemp("", "ciwrappers-verify-")
	if err != nil {
		return errors.New("verification directory unavailable")
	}
	defer func() { _ = os.RemoveAll(scratch) }()
	payloads := make(map[string][]byte)
	for _, name := range []string{"checksums.txt", "ciwrappers.json"} {
		for _, file := range []string{name, name + suffix} {
			data, err := readBounded(ctx, filepath.Join(release, file))
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(scratch, file), data, 0o600); err != nil {
				return errors.New("verification copy failed")
			}
			if file == name {
				payloads[name] = data
			}
		}
		if err := verify(ctx, filepath.Join(scratch, name), filepath.Join(scratch, name+suffix), tag); err != nil {
			return errors.New("release signature refused")
		}
	}
	var pin pins
	decoder := json.NewDecoder(strings.NewReader(string(payloads["ciwrappers.json"])))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&pin); err != nil {
		return errors.New("invalid image metadata")
	}
	if !errors.Is(decoder.Decode(new(any)), io.EOF) || pin.Version != strings.TrimPrefix(tag, "v") || !regexp.MustCompile(`^ghcr\.io/secruna/secruna-ci@sha256:[0-9a-f]{64}$`).MatchString(pin.Image) {
		return errors.New("image metadata does not match release")
	}
	sums, err := archiveSums(payloads["checksums.txt"], pin.Version)
	if err != nil {
		return err
	}
	files, err := trees(ctx, source, pin, sums)
	if err != nil {
		return err
	}
	if suffix == ".sig" {
		files["SNAPSHOT-ONLY.txt"] = []byte("Snapshot rehearsal only. Do not publish these packages.\n")
	}
	// Input trust is resolved before any output is created. Refuse stale trees.
	if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
		return errors.New("output parent unavailable")
	}
	if err := os.Mkdir(out, 0o700); err != nil {
		return errors.New("output must be a new directory")
	}
	success := false
	defer func() {
		if !success {
			_ = os.RemoveAll(out)
		}
	}()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		dest := filepath.Join(out, name)
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			return errors.New("tree directory failed")
		}
		if err := os.WriteFile(dest, files[name], 0o600); err != nil {
			return errors.New("tree write failed")
		}
	}
	success = true
	return nil
}

func archiveSums(data []byte, version string) (string, error) {
	expected := []string{"darwin_amd64.tar.gz", "darwin_arm64.tar.gz", "linux_amd64.tar.gz", "linux_arm64.tar.gz", "windows_amd64.zip"}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != 5 {
		return "", errors.New("expected five archives")
	}
	seen := make(map[string]string)
	pattern := regexp.MustCompile(`^([0-9a-f]{64})  secruna_` + regexp.QuoteMeta(version) + `_(.+)$`)
	for _, line := range lines {
		m := pattern.FindStringSubmatch(line)
		if m == nil || seen[m[2]] != "" {
			return "", errors.New("malformed or mismatched checksums")
		}
		seen[m[2]] = line
	}
	var azure []string
	for _, platform := range expected {
		line := seen[platform]
		if line == "" {
			return "", errors.New("missing archive")
		}
		if !strings.HasPrefix(platform, "windows") {
			azure = append(azure, line)
		}
	}
	return strings.Join(azure, "\n") + "\n", nil
}

func trees(ctx context.Context, source string, pin pins, sums string) (map[string][]byte, error) {
	files := make(map[string][]byte)
	paths := []string{
		"gitlab-component/templates/scan.yml", "gitlab-component/README.md",
		"bitbucket-pipe/Dockerfile.tmpl", "bitbucket-pipe/pipe.sh", "bitbucket-pipe/pipe.yml", "bitbucket-pipe/README.md",
		"circleci-orb/src/@orb.yml", "circleci-orb/src/jobs/scan.yml", "circleci-orb/src/commands/scan.yml", "circleci-orb/src/executors/default.yml", "circleci-orb/src/scripts/scan.sh", "circleci-orb/src/scripts/result.sh",
		"azure-devops/package.cjs", "azure-devops/package.json", "azure-devops/pnpm-lock.yaml", "azure-devops/pnpm-workspace.yaml", "azure-devops/vss-extension.json", "azure-devops/task.json", "azure-devops/index.js", "azure-devops/scan.sh", "azure-devops/README.md",
		"ci/install-ci.sh.tmpl", "ci/secruna-pr-base",
	}
	replace := strings.NewReplacer("@@VERSION@@", pin.Version, "['@@VERSIONS@@']", `["`+pin.Version+`"]`, "# @@IMAGE_JOBS@@", ".secruna-image-"+pin.Version+":\n  image: "+pin.Image, "@@CI_IMAGE@@", pin.Image)
	for _, path := range paths {
		data, err := readBounded(ctx, filepath.Join(source, path))
		if err != nil {
			return nil, err
		}
		text := replace.Replace(string(data))
		check := text
		if path == "bitbucket-pipe/pipe.yml" {
			// pipe.yml names the pipe image by version and digest, known only after the image is pushed; it stays a
			// release source template here and render.py --pipe-yml fills it (integrations/bitbucket-pipe).
			check = strings.Replace(check, "image: '@@PIPE_IMAGE@@'\n", "", 1)
		}
		if strings.Contains(check, "@@") {
			return nil, errors.New("unfilled template marker")
		}
		if path == "bitbucket-pipe/Dockerfile.tmpl" {
			path = "bitbucket-pipe/Dockerfile"
		}
		files[path] = []byte(text)
	}
	azure, err := json.MarshalIndent(struct {
		Version   string `json:"version"`
		Checksums string `json:"checksums"`
	}{pin.Version, sums}, "", "  ")
	if err != nil {
		return nil, errors.New("encode release metadata")
	}
	files["azure-devops/release.json"] = append(azure, '\n')
	mapping, _ := json.Marshal(map[string]string{pin.Version: strings.TrimPrefix(pin.Image, "ghcr.io/secruna/secruna-ci@")})
	files["gitlab-component/digests.json"] = append(mapping, '\n')
	files["ciwrappers.json"], _ = json.Marshal(pin)
	// The orb has one command, executor and job. Pack this fixed ODK shape
	// offline; include each script as a YAML literal scalar, never as a template.
	orb := string(files["circleci-orb/src/@orb.yml"])
	for _, entry := range []struct{ kind, name, path string }{{"commands", "scan", "commands/scan.yml"}, {"executors", "default", "executors/default.yml"}, {"jobs", "scan", "jobs/scan.yml"}} {
		data := string(files["circleci-orb/src/"+entry.path])
		for _, include := range orbInclude.FindAllStringSubmatch(data, -1) {
			script, ok := files["circleci-orb/src/"+include[1]]
			if !ok {
				return nil, errors.New("orb includes an unknown script")
			}
			data = strings.Replace(data, include[0], "|\n"+strings.TrimSuffix(indent(string(script), 8), "\n"), 1)
		}
		orb += "\n" + entry.kind + ":\n  " + entry.name + ":\n" + indent(data, 4)
	}
	if strings.Contains(orb, "<<include") {
		return nil, errors.New("unresolved orb include")
	}
	files["circleci-orb/orb.yml"] = []byte(orb)
	return files, nil
}

var orbInclude = regexp.MustCompile(`<<include\(([a-z/.-]+)\)>>`)

// sameOrb refuses unless both files hold the same YAML content: one non-empty mapping each.
func sameOrb(ctx context.Context, packed, cli string) error {
	var orbs [2]map[string]any
	for i, path := range []string{packed, cli} {
		data, err := readBounded(ctx, path)
		if err != nil {
			return err
		}
		decoder := yaml.NewDecoder(strings.NewReader(string(data)))
		if err := decoder.Decode(&orbs[i]); err != nil || len(orbs[i]) == 0 {
			return errors.New("packed orb is not a YAML mapping")
		}
		if !errors.Is(decoder.Decode(new(any)), io.EOF) {
			return errors.New("packed orb has more than one document")
		}
	}
	if !reflect.DeepEqual(orbs[0], orbs[1]) {
		return errors.New("packed orb differs from the pack of the CircleCI CLI")
	}
	return nil
}

func indent(text string, n int) string {
	prefix := strings.Repeat(" ", n)
	return prefix + strings.ReplaceAll(strings.TrimSuffix(text, "\n"), "\n", "\n"+prefix) + "\n"
}

func readBounded(ctx context.Context, path string) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, errors.New("input cancelled")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return nil, errors.New("input missing, nonregular or oversized")
	}
	f, err := os.Open(path) //nolint:gosec // G304: caller-selected local source, fixed relative names; size bounded.
	if err != nil {
		return nil, errors.New("input unavailable")
	}
	defer func() { _ = f.Close() }()
	// The opened file must be the regular file checked above, not a later swap.
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, errors.New("input changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return nil, errors.New("input read refused")
	}
	return data, nil
}
