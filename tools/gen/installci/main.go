// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], "integrations/ci", os.Stdout, os.Stderr, cosignVerifier))
}

// verifier checks the signature over a private copy of checksums.txt.
type verifier func(ctx context.Context, sums, bundle, version string) error

// run renders the installer after verification. A release run writes RELEASE/install-ci.sh (or --out);
// a dry run prints the script (or writes --out) and never creates the release asset.
func run(ctx context.Context, args []string, source string, stdout, stderr io.Writer, newVerifier func(cosign, key string) verifier) int {
	flags := flag.NewFlagSet("installci", flag.ContinueOnError)
	flags.SetOutput(stderr)
	release := flags.String("release", "dist/release", "directory containing checksums.txt and its Sigstore bundle")
	out := flags.String("out", "", "output script (default: RELEASE/install-ci.sh; standard output with --dry-run)")
	cosign := flags.String("cosign", "bin/cosign", "pinned cosign executable")
	key := flags.String("key", "", "private-release verification public key (otherwise verify keyless identity)")
	dry := flags.Bool("dry-run", false, "rehearse: verify and print the script instead of creating the release asset")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	signature := "checksums.txt.sigstore.json"
	if *key != "" {
		signature = "checksums.txt.sig"
	}
	script, err := render(ctx, *release, source, signature, newVerifier(*cosign, *key))
	if err == nil {
		switch {
		case *out != "":
			err = writeNew(*out, script)
		case *dry:
			_, err = io.WriteString(stdout, script)
		default:
			err = writeNew(filepath.Join(*release, "install-ci.sh"), script)
		}
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "installci: refused: %v\n", err)
		return 1
	}
	return 0
}

// render verifies private copies of the input bytes before producing any script.
func render(ctx context.Context, release, source, signature string, verify verifier) (string, error) {
	sums, err := readBounded(ctx, filepath.Join(release, "checksums.txt"))
	if err != nil {
		return "", err
	}
	version, err := parseChecksums(sums)
	if err != nil {
		return "", err
	}
	bundle, err := readBounded(ctx, filepath.Join(release, signature))
	if err != nil {
		return "", err
	}
	scratch, err := os.MkdirTemp("", "installci-verify-")
	if err != nil {
		return "", fmt.Errorf("verification directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(scratch) }()
	sumsPath, bundlePath := filepath.Join(scratch, "checksums.txt"), filepath.Join(scratch, "checksums.txt.sigstore.json")
	if err := os.WriteFile(sumsPath, sums, 0o600); err != nil {
		return "", fmt.Errorf("copy checksums: %w", err)
	}
	if err := os.WriteFile(bundlePath, bundle, 0o600); err != nil {
		return "", fmt.Errorf("copy signature: %w", err)
	}
	if err := verify(ctx, sumsPath, bundlePath, version); err != nil {
		return "", fmt.Errorf("signature does not verify: %w", err)
	}
	tmpl, err := readBounded(ctx, filepath.Join(source, "install-ci.sh.tmpl"))
	if err != nil {
		return "", err
	}
	helper, err := readBounded(ctx, filepath.Join(source, "secruna-pr-base"))
	if err != nil {
		return "", err
	}
	for _, marker := range []string{"@VERSION@", "@CHECKSUMS@", "@HELPER@"} {
		if strings.Count(string(tmpl), marker) != 1 {
			return "", errors.New("invalid template markers")
		}
	}
	if strings.Contains(string(helper), "SECRUNA_HELPER_END") {
		return "", errors.New("helper delimiter collision")
	}
	return strings.NewReplacer("@VERSION@", version, "@CHECKSUMS@", strings.TrimSuffix(string(sums), "\n"), "@HELPER@", strings.TrimSuffix(string(helper), "\n")).Replace(string(tmpl)), nil
}

// writeNew writes a local output path and never overwrites an existing artifact.
func writeNew(out, script string) error {
	file, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: explicit local generator output, not scanned input.
	if err != nil {
		return fmt.Errorf("create script: %w", err)
	}
	_, writeErr := io.WriteString(file, script)
	closeErr := file.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		_ = os.Remove(out)
		return fmt.Errorf("write script: %w", err)
	}
	return nil
}

func parseChecksums(data []byte) (string, error) {
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	platforms := []string{"darwin_amd64.tar.gz", "darwin_arm64.tar.gz", "linux_amd64.tar.gz", "linux_arm64.tar.gz", "windows_amd64.zip"}
	if len(lines) != len(platforms) {
		return "", errors.New("checksums: expected five platform archives")
	}
	pattern := regexp.MustCompile(`^([0-9a-f]{64})  secruna_([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)_(.+)$`)
	version := ""
	seen := make(map[string]bool)
	for _, line := range lines {
		m := pattern.FindStringSubmatch(line)
		if m == nil || len(m[2]) > 64 || (version != "" && version != m[2]) || seen[m[3]] {
			return "", errors.New("checksums: malformed, duplicate or mixed release")
		}
		version, seen[m[3]] = m[2], true
	}
	for _, platform := range platforms {
		if !seen[platform] {
			return "", errors.New("checksums: missing platform")
		}
	}
	return version, nil
}

func readBounded(ctx context.Context, path string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("read cancelled: %w", err)
	}
	file, err := os.Open(path) //nolint:gosec // G304: local release/template path supplied by the generator caller.
	if err != nil {
		return nil, fmt.Errorf("open generator input: %w", err)
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	if err != nil {
		return nil, fmt.Errorf("read generator input: %w", err)
	}
	if len(data) > 1<<20 {
		return nil, errors.New("generator input exceeds 1 MiB")
	}
	return data, nil
}

func cosignVerifier(path, key string) verifier {
	return func(ctx context.Context, sums, bundle, version string) error {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		// The signer is the reusable signing workflow at a commit, called by this repository at the tag of the version.
		args := []string{
			"verify-blob", "--bundle", bundle,
			"--certificate-identity-regexp", `^https://github\.com/secruna/release-workflows/\.github/workflows/build-sign\.yml@[0-9a-f]{40}$`,
			"--certificate-github-workflow-repository", "secruna/secruna", "--certificate-github-workflow-ref", "refs/tags/v" + version,
			"--certificate-oidc-issuer", "https://token.actions.githubusercontent.com", sums,
		}
		if key != "" {
			args = []string{"verify-blob", "--key", key, "--signature", bundle, "--insecure-ignore-tlog=true", sums}
		}
		cmd := exec.CommandContext(ctx, path, args...) //nolint:gosec // G204: caller-selected pinned verifier, fixed arguments, no shell.
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("cosign verify-blob: %w", err)
		}
		return nil
	}
}
