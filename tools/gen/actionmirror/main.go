// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// File names, the default pins file, the token variable and the signer of a
// release: the issuer, the reusable signing workflow at a commit and the
// repository that calls it.
const (
	sumsName         = "checksums.txt"
	bundleName       = "checksums.txt.sigstore.json"
	defaultPins      = "tools/gen/actionmirror/pins.txt"
	tokenEnv         = "ACTION_MIRROR_TOKEN"
	signerIssuer     = "https://token.actions.githubusercontent.com"
	signerIdentity   = `^https://github\.com/Secruna/release-workflows/\.github/workflows/build-sign\.yml@[0-9a-f]{40}$`
	signerRepository = "Secruna/secruna"
)

// Limits of the inputs and of the child processes.
const (
	maxFile      = 1 << 20
	maxFiles     = 200
	maxArchive   = 512 << 20
	maxYAMLDepth = 64
	childTimeout = 2 * time.Minute
)

var (
	sumLine      = regexp.MustCompile(`^([0-9a-f]{64})  (\S+)$`)
	archiveName  = regexp.MustCompile(`^secruna_([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)_(?:darwin|linux|windows)_(?:amd64|arm64)\.(?:tar\.gz|zip)$`)
	releaseForm  = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	usesLine     = regexp.MustCompile(`^([ \t]*(?:- )?uses:[ \t]+)(\S+?)@(\S+?)(?:[ \t]+#.*)?[ \t]*$`)
	actionPath   = regexp.MustCompile(`^([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(?:/[A-Za-z0-9_./-]+)?$`)
	commitHash   = regexp.MustCompile(`^[0-9a-f]{40}$`)
	repositoryID = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	pinForm      = regexp.MustCompile(`^([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[^=\s#]+)=([0-9a-f]{40})$`)
	pinLine      = regexp.MustCompile(`^([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[^=\s#]+)=([0-9a-f]{40})(?:[ \t]+#.*)?$`)
)

// Options are the inputs of Mirror.
type Options struct {
	Source      string            // integrations/scan-action
	Release     string            // directory with checksums.txt and its bundle (a snapshot: with its archives)
	Out         string            // output directory; must not exist (unused when PublishTree is set)
	PublishTree string            // existing tested mirror directory to verify byte-for-byte and publish
	Version     string            // when set, the only version accepted in checksums.txt (without "v")
	DryRun      bool              // write the tree, publish nothing
	Remote      string            // git URL of the action repository
	Token       string            // token for Remote; empty for a local path
	Pins        map[string]string // "owner/repository@tag" to 40-char commit; required for every non-commit uses:
	CommitDate  string            // author and committer date of the mirror commit; empty: now
}

// Deps are the effects of Mirror; tests replace them.
type Deps struct {
	// Verify returns nil only when the bundle is a valid signature of the checksums file
	// by a certificate whose identity matches the identity regular expression.
	Verify func(ctx context.Context, sums, bundle, identity string) error
	// Git runs git with extra environment entries and returns its standard output.
	Git func(ctx context.Context, env []string, args ...string) (string, error)
}

func main() {
	token := os.Getenv(tokenEnv)
	_ = os.Unsetenv(tokenEnv) // no child process inherits the token

	os.Exit(run(context.Background(), os.Args[1:], token, os.Stderr))
}

func run(ctx context.Context, args []string, token string, stderr io.Writer) int {
	var (
		opts                     = Options{Pins: map[string]string{}}
		name, cosignAt, pinsFile string
	)

	flags := flag.NewFlagSet("actionmirror", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.BoolVar(&opts.DryRun, "dry-run", false, "write the tree and publish nothing")
	flags.StringVar(&opts.Release, "release", "dist/release", "directory with checksums.txt and checksums.txt.sigstore.json (a snapshot: with its archives)")
	flags.StringVar(&opts.Source, "source", "integrations/scan-action", "source directory of the action")
	flags.StringVar(&opts.Out, "out", "dist/action-mirror", "output directory (must not exist)")
	flags.StringVar(&opts.PublishTree, "publish-tree", "", "publish an already-tested mirror directory after verifying it matches the signed inputs")
	flags.StringVar(&opts.Version, "version", "", "refuse a checksums.txt of another version (without v)")
	flags.StringVar(&name, "repository", "", "owner/name of the action repository on github.com (required without --dry-run)")
	flags.StringVar(&cosignAt, "cosign", "bin/cosign", "the pinned cosign")
	flags.StringVar(&pinsFile, "pins", defaultPins, "file of reviewed owner/repository@tag=<commit> pins")
	flags.Func("pin", "owner/repository@tag=<commit>: pin this reference (repeatable)", func(value string) error {
		match := pinForm.FindStringSubmatch(value)
		if match == nil {
			return errors.New("want owner/repository@tag=<40 lowercase hexadecimal digits>")
		}

		if _, exists := opts.Pins[match[1]]; exists {
			return fmt.Errorf("%s was passed more than once", match[1])
		}

		opts.Pins[match[1]] = match[2]

		return nil
	})

	if err := flags.Parse(args); err != nil || flags.NArg() > 0 {
		return 2
	}

	if opts.DryRun && opts.PublishTree != "" {
		_, _ = fmt.Fprintln(stderr, "gen actionmirror: --publish-tree cannot be combined with --dry-run")

		return 2
	}

	if !opts.DryRun {
		if !repositoryID.MatchString(name) || token == "" {
			_, _ = fmt.Fprintf(stderr, "gen actionmirror: without --dry-run, --repository owner/name and the variable %s are required\n", tokenEnv)

			return 2
		}

		opts.Remote, opts.Token = "https://github.com/"+name+".git", token
	}

	if pinsFile != "" {
		filePins, err := readPins(pinsFile)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "gen actionmirror: refused: %v\n", err)

			return 1
		}

		for ref, commit := range filePins {
			if _, overridden := opts.Pins[ref]; !overridden {
				opts.Pins[ref] = commit
			}
		}
	}

	deps := Deps{Verify: cosignVerifier(cosignAt), Git: runGit}
	if err := Mirror(ctx, opts, deps, stderr); err != nil {
		_, _ = fmt.Fprintf(stderr, "gen actionmirror: refused: %v\n", err)

		return 1
	}

	return 0
}

type file struct {
	data []byte
	mode os.FileMode
}

// Mirror writes the tree into opts.Out and, outside a dry run, publishes it.
// When opts.PublishTree is set, it verifies that existing directory
// byte-for-byte against the verified inputs and publishes it directly.
// Every input is read and verified before the first write or push.
func Mirror(ctx context.Context, opts Options, deps Deps, log io.Writer) error {
	if opts.PublishTree != "" && opts.DryRun {
		return errors.New("publish-tree cannot be combined with dry-run")
	}

	if opts.PublishTree == "" {
		if _, err := os.Lstat(opts.Out); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("the output directory %s exists or cannot be checked", opts.Out)
		}
	}

	version, sums, signed, err := verifiedChecksums(ctx, opts, deps.Verify)
	if err != nil {
		return err
	}

	tag, tagErr := actionTag(version)
	if tagErr != nil && !opts.DryRun {
		return tagErr
	}

	files, err := readSource(opts.Source)
	if err != nil {
		return err
	}

	action, ok := files["action.yml"]
	if !ok {
		return fmt.Errorf("%s has no action.yml", opts.Source)
	}

	defVersion, err := versionDefault(action.data)
	if err != nil {
		return err
	}

	if signed && defVersion != version {
		return fmt.Errorf("action.yml inputs.version.default is %q, not %q: update the default before releasing", defVersion, version)
	}

	pinned, notes, err := pinUses(action.data, opts.Pins)
	if err != nil {
		return err
	}

	header := "# SHA-256 digests of the secruna " + version + " release archives that this action tag may install\n" +
		"# (scan-engine.md §10.1): the lines of the release's checksums.txt, copied after its cosign\n" +
		"# signature verified. install.sh refuses any version without lines here.\n"
	state := "signature of " + sumsName + " verified"

	if !signed {
		header = "# UNSIGNED SNAPSHOT " + version + ": a dry run of the mirror, not a release. Never publish this file.\n"
		state = "UNSIGNED SNAPSHOT, archives equal " + sumsName
	}

	files["action.yml"] = file{pinned, action.mode}
	files[sumsName] = file{append([]byte(header), sums...), 0o644}

	if opts.PublishTree != "" {
		if err := equalTree(opts.PublishTree, files); err != nil {
			return err
		}

		_, _ = fmt.Fprintf(log, "actionmirror: secruna %s (%s)\n", version, state)
		_, _ = fmt.Fprintf(log, "actionmirror: verified %d files in %s match the signed release inputs\n", len(files), opts.PublishTree)

		return publish(ctx, opts, opts.PublishTree, deps.Git, version, tag, log)
	}

	if err := writeTree(opts.Out, files); err != nil {
		return err
	}

	_, _ = fmt.Fprintf(log, "actionmirror: secruna %s (%s)\n", version, state)
	if !signed && defVersion != version {
		_, _ = fmt.Fprintf(log, "actionmirror: note: action.yml inputs.version.default is %s, not snapshot %s\n", defVersion, version)
	}

	for _, note := range notes {
		_, _ = fmt.Fprintf(log, "actionmirror: pinned %s\n", note)
	}

	_, _ = fmt.Fprintf(log, "actionmirror: wrote %d files to %s\n", len(files), opts.Out)

	if opts.DryRun {
		if tagErr != nil {
			_, _ = fmt.Fprintf(log, "actionmirror: dry run: nothing published; this version cannot be published (%v)\n", tagErr)
		} else {
			_, _ = fmt.Fprintf(log, "actionmirror: dry run: nothing published; the tag would be %s\n", tag)
		}

		return nil
	}

	return publish(ctx, opts, opts.Out, deps.Git, version, tag, log)
}

// readPins reads reviewed owner/repository@tag=<commit> pins from path.
// Comments and blank lines are ignored; any other line, repeated reference or
// unreadable file is refused.
func readPins(path string) (map[string]string, error) {
	data, err := readBounded(path)
	if err != nil {
		return nil, fmt.Errorf("read pins %s: %w", path, err)
	}

	pins := make(map[string]string)

	for index, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		match := pinLine.FindStringSubmatch(line)
		if match == nil {
			return nil, fmt.Errorf("pins %s line %d: want owner/repository@tag=<40 lowercase hexadecimal digits>", path, index+1)
		}

		if _, exists := pins[match[1]]; exists {
			return nil, fmt.Errorf("pins %s line %d: %s is listed more than once", path, index+1, match[1])
		}

		pins[match[1]] = match[2]
	}

	return pins, nil
}

// versionDefault returns the non-empty inputs.version.default of action.yml.
func versionDefault(data []byte) (string, error) {
	if len(data) > maxFile {
		return "", fmt.Errorf("action.yml exceeds %d bytes", maxFile)
	}

	var doc struct {
		Inputs map[string]struct {
			Default string `yaml:"default"`
		} `yaml:"inputs"`
	}

	if err := yaml.Unmarshal(data, &doc); err != nil {
		return "", fmt.Errorf("parse action.yml: %w", err)
	}

	input, ok := doc.Inputs["version"]
	if !ok || strings.TrimSpace(input.Default) == "" {
		return "", errors.New("action.yml has no non-empty inputs.version.default")
	}

	return input.Default, nil
}

// verifiedChecksums returns the version and the text of the release's
// checksums.txt. The file is read once; with a bundle beside it, a private copy
// of those bytes is verified against the identity of the tag of the version
// they name, and only those bytes are returned. Without a bundle, only a
// snapshot in a dry run is accepted, and only when every archive beside the
// file has the listed digest.
func verifiedChecksums(ctx context.Context, opts Options, verify func(context.Context, string, string, string) error) (string, []byte, bool, error) {
	path, bundle := filepath.Join(opts.Release, sumsName), filepath.Join(opts.Release, bundleName)

	_, statErr := os.Lstat(bundle)
	signed := statErr == nil

	if !signed && !errors.Is(statErr, os.ErrNotExist) {
		return "", nil, false, fmt.Errorf("the signature bundle cannot be checked: %w", statErr)
	}

	data, err := readBounded(path)
	if err != nil {
		return "", nil, false, err
	}

	version, sums, err := parseChecksums(data)
	if err != nil {
		return "", nil, false, err
	}

	if opts.Version != "" && opts.Version != version {
		return "", nil, false, fmt.Errorf("%s is of version %s, not of the version %s asked for", sumsName, version, opts.Version)
	}

	if signed {
		if err := verifyCopy(ctx, data, bundle, releaseIdentity(version), verify); err != nil {
			return "", nil, false, fmt.Errorf("the signature of %s does not verify: %w", sumsName, err)
		}

		return version, data, true, nil
	}

	switch {
	case !strings.Contains(version, "-SNAPSHOT-"):
		return "", nil, false, fmt.Errorf("%s has no signature bundle %s: unverified checksums are not used", sumsName, bundleName)
	case !opts.DryRun:
		return "", nil, false, errors.New("an unsigned snapshot is accepted in a dry run only")
	}

	for _, name := range archiveNames(version) {
		got, err := hashFile(filepath.Join(opts.Release, name))
		if err != nil {
			return "", nil, false, err
		}

		if got != sums[name] {
			return "", nil, false, fmt.Errorf("%s: the snapshot archive does not have the digest of %s", name, sumsName)
		}
	}

	return version, data, false, nil
}

// verifyCopy writes data and the bundle into a new private directory and
// verifies that copy, so that the bytes verified are the bytes used.
func verifyCopy(ctx context.Context, data []byte, bundle, identity string, verify func(context.Context, string, string, string) error) error {
	bundleData, err := readBounded(bundle)
	if err != nil {
		return err
	}

	dir, err := os.MkdirTemp("", "actionmirror-verify-")
	if err != nil {
		return fmt.Errorf("temporary directory: %w", err)
	}

	defer func() { _ = os.RemoveAll(dir) }()

	sumsCopy, bundleCopy := filepath.Join(dir, sumsName), filepath.Join(dir, bundleName)
	if err := os.WriteFile(sumsCopy, data, 0o600); err != nil {
		return fmt.Errorf("copy %s: %w", sumsName, err)
	}

	if err := os.WriteFile(bundleCopy, bundleData, 0o600); err != nil {
		return fmt.Errorf("copy %s: %w", bundleName, err)
	}

	return verify(ctx, sumsCopy, bundleCopy, identity)
}

// releaseIdentity is the tag of version, at which the calling repository must
// have run the signing workflow, so that a signature made for another release
// does not verify.
func releaseIdentity(version string) string {
	return "refs/tags/v" + version
}

// archiveNames follows name_template and format_overrides of .goreleaser.yaml:
// the five platform archives of a release.
func archiveNames(version string) []string {
	prefix := "secruna_" + version + "_"

	return []string{
		prefix + "darwin_amd64.tar.gz", prefix + "darwin_arm64.tar.gz",
		prefix + "linux_amd64.tar.gz", prefix + "linux_arm64.tar.gz",
		prefix + "windows_amd64.zip",
	}
}

// parseChecksums accepts exactly one "<sha256>  <archive>" line for each
// platform archive of one version, and nothing else.
func parseChecksums(data []byte) (string, map[string]string, error) {
	sums := make(map[string]string)
	version := ""

	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		match := sumLine.FindStringSubmatch(line)
		if match == nil {
			return "", nil, fmt.Errorf("%s: a line is not '<sha256>  <file>'", sumsName)
		}

		name := archiveName.FindStringSubmatch(match[2])
		if _, twice := sums[match[2]]; name == nil || twice || (version != "" && name[1] != version) {
			return "", nil, fmt.Errorf("%s: want one line for each platform archive of one version, and no other line", sumsName)
		}

		version, sums[match[2]] = name[1], match[1]
	}

	want := archiveNames(version)
	if len(sums) != len(want) || slices.ContainsFunc(want, func(name string) bool { return sums[name] == "" }) {
		return "", nil, fmt.Errorf("%s: want one line for each platform archive of one version, and no other line", sumsName)
	}

	return version, sums, nil
}

type usesNode struct {
	key  *yaml.Node
	val  *yaml.Node
	flow bool
}

// parseSingleYAML decodes one YAML document, refusing invalid YAML or multiple documents.
func parseSingleYAML(data []byte) (*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))

	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}

		return nil, fmt.Errorf("parse action.yml: %w", err)
	}

	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("action.yml must contain a single YAML document")
	}

	return &doc, nil
}

// collectUses walks the entire YAML tree and returns every mapping entry whose
// key is "uses". Aliases, merge keys and deep nesting are refused.
func collectUses(node *yaml.Node, depth int, inFlow bool) ([]usesNode, error) {
	if depth > maxYAMLDepth {
		return nil, fmt.Errorf("action.yml exceeds maximum YAML nesting depth %d", maxYAMLDepth)
	}

	if node == nil {
		return nil, nil
	}

	flow := inFlow || node.Style&yaml.FlowStyle != 0

	var found []usesNode

	switch node.Kind {
	case yaml.AliasNode:
		return nil, fmt.Errorf("action.yml line %d: YAML aliases are not allowed", node.Line)
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			k, v := node.Content[i], node.Content[i+1]
			if k.Kind == yaml.ScalarNode && k.Value == "<<" {
				return nil, fmt.Errorf("action.yml line %d: YAML merge keys are not allowed", k.Line)
			}

			if k.Kind == yaml.ScalarNode && strings.EqualFold(k.Value, "uses") {
				found = append(found, usesNode{key: k, val: v, flow: flow})
			}

			childK, err := collectUses(k, depth+1, flow)
			if err != nil {
				return nil, err
			}

			childV, err := collectUses(v, depth+1, flow)
			if err != nil {
				return nil, err
			}

			found = append(found, childK...)
			found = append(found, childV...)
		}
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, child := range node.Content {
			sub, err := collectUses(child, depth+1, flow)
			if err != nil {
				return nil, err
			}

			found = append(found, sub...)
		}
	case yaml.ScalarNode:
		return nil, nil
	default:
		return nil, fmt.Errorf("action.yml line %d: unsupported YAML node kind %d", node.Line, node.Kind)
	}

	return found, nil
}

// verifyPinnedYAML re-parses the rewritten action.yml and asserts that every
// uses entry in the YAML tree carries a full 40-character lowercase commit.
func verifyPinnedYAML(data []byte) error {
	root, err := parseSingleYAML(data)
	if err != nil {
		return fmt.Errorf("verify pinned action.yml: %w", err)
	}

	entries, err := collectUses(root, 0, false)
	if err != nil {
		return fmt.Errorf("verify pinned action.yml: %w", err)
	}

	for _, entry := range entries {
		if entry.flow || entry.val.Kind != yaml.ScalarNode || entry.val.Style != 0 || entry.val.Tag != "!!str" {
			return fmt.Errorf("action.yml line %d: uses entry is not a plain block scalar after pinning", entry.key.Line)
		}

		path, ref, ok := strings.Cut(entry.val.Value, "@")
		if !ok || !actionPath.MatchString(path) || !commitHash.MatchString(ref) {
			return fmt.Errorf("action.yml line %d: uses entry is not pinned to a 40-character commit", entry.key.Line)
		}
	}

	return nil
}

// pinUses parses action.yml as YAML and replaces the tag of every uses:
// reference by its reviewed commit from pins, with the tag in a comment.
// Invalid YAML, non-canonical uses: forms and references absent from pins are
// refused, so no uses: entry leaves without a 40-character lowercase commit.
func pinUses(data []byte, pins map[string]string) ([]byte, []string, error) {
	if len(data) > maxFile {
		return nil, nil, fmt.Errorf("action.yml exceeds %d bytes", maxFile)
	}

	root, err := parseSingleYAML(data)
	if err != nil {
		return nil, nil, err
	}

	if root == nil {
		return data, nil, nil
	}

	entries, err := collectUses(root, 0, false)
	if err != nil {
		return nil, nil, err
	}

	lines := strings.Split(string(data), "\n")
	seenLine := make(map[int]bool, len(entries))

	var notes []string

	for _, entry := range entries {
		if entry.flow {
			return nil, nil, fmt.Errorf("action.yml line %d: a flow mapping uses: reference cannot be pinned", entry.key.Line)
		}

		if entry.key.Style != 0 || entry.val.Kind != yaml.ScalarNode || entry.val.Style != 0 || entry.val.Tag != "!!str" || entry.key.Line != entry.val.Line {
			return nil, nil, fmt.Errorf("action.yml line %d: a uses: reference must be a plain single-line scalar", entry.key.Line)
		}

		lineNum := entry.key.Line
		if lineNum < 1 || lineNum > len(lines) || seenLine[lineNum] {
			return nil, nil, fmt.Errorf("action.yml line %d: invalid or repeated uses: line", lineNum)
		}

		seenLine[lineNum] = true
		line := lines[lineNum-1]

		match := usesLine.FindStringSubmatch(line)
		if match == nil {
			return nil, nil, fmt.Errorf("action.yml line %d: a uses: reference without canonical owner/repository@ref cannot be pinned", lineNum)
		}

		if entry.val.Value != match[2]+"@"+match[3] {
			return nil, nil, fmt.Errorf("action.yml line %d: uses: value disagrees with line syntax", lineNum)
		}

		path, ref := actionPath.FindStringSubmatch(match[2]), match[3]
		if path == nil {
			return nil, nil, fmt.Errorf("action.yml line %d: a uses: reference without owner/repository@ref cannot be pinned", lineNum)
		}

		if commitHash.MatchString(ref) {
			continue
		}

		commit, given := pins[path[1]+"@"+ref]
		if !given {
			return nil, nil, fmt.Errorf("action.yml line %d: %s@%s has no reviewed pin (add it to %s or pass --pin)", lineNum, path[1], ref, defaultPins)
		}

		if !commitHash.MatchString(commit) {
			return nil, nil, fmt.Errorf("action.yml line %d: the commit of %s@%s is not 40 lowercase hexadecimal digits", lineNum, path[1], ref)
		}

		lines[lineNum-1] = match[1] + match[2] + "@" + commit + " # " + ref
		notes = append(notes, match[2]+"@"+ref+" -> "+commit)
	}

	out := []byte(strings.Join(lines, "\n"))
	if err := verifyPinnedYAML(out); err != nil {
		return nil, nil, err
	}

	return out, notes, nil
}

// actionTag maps a secruna release 0.X.Y to the action tag v0.X.Y, the same
// version as the release, so the action and the binary it installs carry one
// number. Pre-releases, snapshots and 1.0.0 or later have none.
func actionTag(version string) (string, error) {
	match := releaseForm.FindStringSubmatch(version)

	switch {
	case match == nil:
		return "", fmt.Errorf("version %q is not MAJOR.MINOR.PATCH: pre-releases and snapshots are not published", version)
	case match[1] != "0":
		return "", fmt.Errorf("no action tag is defined for secruna %s: the rule covers 0.X.Y only", version)
	}

	return "v0." + match[2] + "." + match[3], nil
}

// cosignVerifier verifies the bundle with the cosign at path against the
// reusable signing workflow, called by this repository at the given tag
// (identity). Any failure to run it is a refusal.
func cosignVerifier(path string) func(context.Context, string, string, string) error {
	return func(ctx context.Context, sums, bundle, identity string) error {
		ctx, cancel := context.WithTimeout(ctx, childTimeout)
		defer cancel()

		//nolint:gosec // G204: the release workflow names the pinned cosign and the files by flag; no shell.
		cmd := exec.CommandContext(ctx, path, "verify-blob", "--bundle", bundle,
			"--certificate-identity-regexp", signerIdentity, "--certificate-github-workflow-repository", signerRepository,
			"--certificate-github-workflow-ref", identity, "--certificate-oidc-issuer", signerIssuer, sums)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("cosign verify-blob: %w: %s", err, tail(out))
		}

		return nil
	}
}

// runGit runs git without the system and user configuration and without a
// prompt, and returns its standard output.
func runGit(ctx context.Context, env []string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, childTimeout)
	defer cancel()

	var stdout, stderr bytes.Buffer

	cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // G204: fixed executable; the arguments are built by this tool, no shell.
	cmd.Env = append(append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull), env...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr

	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git: %w: %s", err, tail(stderr.Bytes()))
	}

	return stdout.String(), nil
}

// publish commits the tree in treeDir on top of main of the action
// repository and pushes, in one atomic push, main, the new version tag and the
// moved major tag. An existing version tag is never moved: git refuses it
// without force, and it is refused here first with a clear message.
func publish(ctx context.Context, opts Options, treeDir string, git func(context.Context, []string, ...string) (string, error), version, tag string, log io.Writer) error {
	var auth []string

	if opts.Token != "" {
		basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + opts.Token))
		auth = []string{"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http." + opts.Remote + ".extraheader", "GIT_CONFIG_VALUE_0=Authorization: Basic " + basic}
	}

	refs, err := git(ctx, auth, "ls-remote", opts.Remote)
	if err != nil {
		return err
	}

	hasMain := false

	for _, line := range strings.Split(refs, "\n") {
		switch _, name, _ := strings.Cut(line, "\t"); name {
		case "refs/heads/main":
			hasMain = true
		case "refs/tags/" + tag:
			return fmt.Errorf("the tag %s exists in the action repository: a version tag is never moved", tag)
		}
	}

	tree, err := filepath.Abs(treeDir)
	if err != nil {
		return fmt.Errorf("output directory: %w", err)
	}

	// The git directory sits one level below a private temporary directory: a git directory
	// directly in the shared temporary directory makes that directory look like a work tree to
	// tools that refuse to write Content inside one (benchhook import --out).
	scratch, err := os.MkdirTemp("", "actionmirror-git-")
	if err != nil {
		return fmt.Errorf("temporary directory: %w", err)
	}

	defer func() { _ = os.RemoveAll(scratch) }()

	gitDir := filepath.Join(scratch, "git")

	identity := []string{
		"GIT_AUTHOR_NAME=secruna release", "GIT_AUTHOR_EMAIL=release@secruna.invalid",
		"GIT_COMMITTER_NAME=secruna release", "GIT_COMMITTER_EMAIL=release@secruna.invalid",
	}
	if opts.CommitDate != "" {
		identity = append(identity, "GIT_AUTHOR_DATE="+opts.CommitDate, "GIT_COMMITTER_DATE="+opts.CommitDate)
	}

	major, _, _ := strings.Cut(tag, ".")
	steps := []struct {
		env  []string
		args []string
		skip bool
	}{
		{args: []string{"init", "-q"}},
		{env: auth, args: []string{"fetch", "-q", "--depth", "1", opts.Remote, "refs/heads/main"}, skip: !hasMain},
		{args: []string{"update-ref", "HEAD", "FETCH_HEAD"}, skip: !hasMain},
		{args: []string{"add", "-A"}},
		{env: identity, args: []string{"-c", "commit.gpgsign=false", "commit", "-q", "-m", "secruna v" + version}},
		{env: auth, args: []string{"push", "-q", "--atomic", opts.Remote, "HEAD:refs/heads/main", "HEAD:refs/tags/" + tag, "+HEAD:refs/tags/" + major}},
	}

	for _, step := range steps {
		if step.skip {
			continue
		}

		if _, err := git(ctx, step.env, append([]string{"--git-dir", gitDir, "--work-tree", tree}, step.args...)...); err != nil {
			return err
		}
	}

	_, _ = fmt.Fprintf(log, "actionmirror: published secruna %s as %s; %s moved to it\n", version, tag, major)

	return nil
}

// equalTree verifies that dir contains the exact files, modes and bytes in want
// (and no symlinks, extra files or missing files).
func equalTree(dir string, want map[string]file) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("inspect publish tree %s: %w", dir, err)
	}

	if !info.IsDir() {
		return fmt.Errorf("publish tree %s is not a directory", dir)
	}

	got, err := readSource(dir)
	if err != nil {
		return fmt.Errorf("read publish tree %s: %w", dir, err)
	}

	if len(got) != len(want) {
		return fmt.Errorf("publish tree %s has %d files, want %d: refusing to publish a modified tree", dir, len(got), len(want))
	}

	for _, name := range slices.Sorted(maps.Keys(want)) {
		actual, ok := got[name]
		if !ok {
			return fmt.Errorf("publish tree %s is missing %s", dir, name)
		}

		if actual.mode != want[name].mode {
			return fmt.Errorf("publish tree %s: %s mode is %o, want %o", dir, name, actual.mode, want[name].mode)
		}

		if !bytes.Equal(actual.data, want[name].data) {
			return fmt.Errorf("publish tree %s: %s differs from the verified mirror tree", dir, name)
		}
	}

	return nil
}

// readSource reads the regular files under dir by slash path. A link or any
// other kind of entry is refused.
func readSource(dir string) (map[string]file, error) {
	files := make(map[string]file)

	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}

		info, err := entry.Info()
		if err != nil {
			return err
		}

		if !info.Mode().IsRegular() || len(files) >= maxFiles {
			return fmt.Errorf("%s: not a regular file, or more than %d files", path, maxFiles)
		}

		data, err := readBounded(path)
		if err != nil {
			return err
		}

		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}

		mode := os.FileMode(0o644)
		if info.Mode()&0o111 != 0 {
			mode = 0o755
		}

		files[filepath.ToSlash(rel)] = file{data, mode}

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read the action source: %w", err)
	}

	return files, nil
}

// writeTree writes the files under out; on an error out is removed.
func writeTree(out string, files map[string]file) (err error) {
	defer func() {
		if err != nil {
			_ = os.RemoveAll(out)
		}
	}()

	for _, name := range slices.Sorted(maps.Keys(files)) {
		path := filepath.Join(out, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return fmt.Errorf("create %s: %w", name, err)
		}

		err := os.WriteFile(path, files[name].data, files[name].mode)
		if err == nil {
			err = os.Chmod(path, files[name].mode) // WriteFile's mode is subject to the umask
		}

		if err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
	}

	return nil
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the caller names the release directory by flag; reading it is the purpose
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()

	hash := sha256.New()
	if n, err := io.Copy(hash, io.LimitReader(f, maxArchive+1)); err != nil || n > maxArchive {
		return "", fmt.Errorf("%s: unreadable or larger than %d bytes", path, maxArchive)
	}

	return hex.EncodeToString(hash.Sum(nil)), nil
}

// readBounded reads at most maxFile bytes of path and refuses a larger file.
func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the caller names the inputs by flag; reading them is the purpose
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil || len(data) > maxFile {
		return nil, fmt.Errorf("%s: unreadable or larger than %d bytes", path, maxFile)
	}

	return data, nil
}

// tail is the end of a child's output, on one line, for an error message.
func tail(out []byte) string {
	text := strings.Join(strings.Fields(string(out)), " ")
	if len(text) > 300 {
		text = text[len(text)-300:]
	}

	return text
}
