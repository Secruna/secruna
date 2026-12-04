// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package reproduce

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"slices"
	"strings"
)

// Limits: checksums-unsigned.txt holds five lines of about 80 bytes; a
// release binary is far below 512 MiB.
const (
	maxListBytes   = 64 << 10
	maxBinaryBytes = 512 << 20
)

var (
	// GoReleaser v2 writes each binary into <build id>_<os>_<arch>[_<variant>].
	targetDir = regexp.MustCompile(`^secruna_([a-z0-9]+)_([a-z0-9]+)(_[0-9A-Za-z.]+)?$`)
	listLine  = regexp.MustCompile(`^([0-9a-f]{64})  ([a-z0-9]+/[a-z0-9]+)$`)
)

// Targets are the five release targets (tech-stack.md §4), sorted.
func Targets() []string {
	return []string{"darwin/amd64", "darwin/arm64", "linux/amd64", "linux/arm64", "windows/amd64"}
}

// Sums hashes the binary of every target in a GoReleaser dist directory
// (dist/release). It fails unless each of the five targets has exactly one
// directory holding its binary, and on any directory for another target.
func Sums(fsys fs.FS) (map[string]string, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("read the dist directory: %w", err)
	}

	sums := map[string]string{}

	for _, entry := range entries {
		match := targetDir.FindStringSubmatch(entry.Name())
		if !entry.IsDir() || match == nil {
			continue
		}

		target := match[1] + "/" + match[2]
		if !slices.Contains(Targets(), target) {
			return nil, fmt.Errorf("directory %s: not a release target", entry.Name())
		}

		if _, seen := sums[target]; seen {
			return nil, fmt.Errorf("target %s: more than one build directory", target)
		}

		binary := "secruna"
		if match[1] == "windows" {
			binary = "secruna.exe"
		}

		sum, err := hashFile(fsys, entry.Name()+"/"+binary)
		if err != nil {
			return nil, fmt.Errorf("target %s: %w", target, err)
		}

		sums[target] = sum
	}

	for _, target := range Targets() {
		if _, ok := sums[target]; !ok {
			return nil, fmt.Errorf("target %s: no binary in the dist directory", target)
		}
	}

	return sums, nil
}

func hashFile(fsys fs.FS, name string) (string, error) {
	file, err := fsys.Open(name)
	if err != nil {
		return "", fmt.Errorf("open the binary: %w", err)
	}
	defer func() { _ = file.Close() }() // read only: a close error loses nothing

	digest := sha256.New()

	n, err := io.Copy(digest, io.LimitReader(file, maxBinaryBytes+1))
	if err != nil {
		return "", fmt.Errorf("read the binary: %w", err)
	}

	if n > maxBinaryBytes {
		return "", errors.New("binary larger than 512 MiB")
	}

	return hex.EncodeToString(digest.Sum(nil)), nil
}

// Format writes sums as checksums-unsigned.txt: one "<sha256>  <os>/<arch>"
// line per target, sorted by target.
func Format(sums map[string]string) string {
	targets := make([]string, 0, len(sums))
	for target := range sums {
		targets = append(targets, target)
	}

	slices.Sort(targets)

	var out strings.Builder
	for _, target := range targets {
		fmt.Fprintf(&out, "%s  %s\n", sums[target], target)
	}

	return out.String()
}

// Parse reads checksums-unsigned.txt. A line that is not of the form Format
// writes, an unknown or repeated target and a list over 64 KiB are errors;
// an error names the line number, never its text.
func Parse(r io.Reader) (map[string]string, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxListBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read the list: %w", err)
	}

	if len(data) > maxListBytes {
		return nil, errors.New("list larger than 64 KiB")
	}

	sums := map[string]string{}
	scanner := bufio.NewScanner(strings.NewReader(strings.TrimSuffix(string(data), "\n")))

	for number := 1; scanner.Scan(); number++ {
		match := listLine.FindStringSubmatch(scanner.Text())

		switch {
		case match == nil:
			return nil, fmt.Errorf("line %d: want \"<sha256 in lower-case hex>  <os>/<arch>\"", number)
		case !slices.Contains(Targets(), match[2]):
			return nil, fmt.Errorf("line %d: not a release target", number)
		case sums[match[2]] != "":
			return nil, fmt.Errorf("line %d: target %s listed twice", number, match[2])
		}

		sums[match[2]] = match[1]
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read the list: %w", err)
	}

	return sums, nil
}

// Difference is one target whose binaries differ; an empty Want or Got
// means the target is absent from that side.
type Difference struct{ Target, Want, Got string }

// Compare returns, in target order, every release target whose hashes differ
// or that is absent from either side: absent is never identical.
func Compare(want, got map[string]string) []Difference {
	var differences []Difference

	for _, target := range Targets() {
		if want[target] == "" || want[target] != got[target] {
			differences = append(differences, Difference{Target: target, Want: want[target], Got: got[target]})
		}
	}

	return differences
}
