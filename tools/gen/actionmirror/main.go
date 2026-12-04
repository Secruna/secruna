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
)

// File names, the token variable and the signing identity of release.yml
// (releasing, "Verification of a release").
const (
	sumsName       = "checksums.txt"
	bundleName     = "checksums.txt.sigstore.json"
	tokenEnv       = "ACTION_MIRROR_TOKEN"
	signerIssuer   = "https://token.actions.githubusercontent.com"
	signerIdentity = `^https://github\.com/secruna/secruna/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`
)

// Limits of the inputs and of the child processes.
const (
	maxFile      = 1 << 20
	maxFiles     = 200
	maxArchive   = 512 << 20
	childTimeout = 2 * time.Minute
)

var (
	sumLine      = regexp.MustCompile(`^([0-9a-f]{64})  (\S+)$`)
	archiveName  = regexp.MustCompile(`^secruna_([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)_(?:darwin|linux|windows)_(?:amd64|arm64)\.(?:tar\.gz|zip)$`)
	releaseForm  = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	anyUses      = regexp.MustCompile(`^\s*(?:- )?uses:`)
	usesLine     = regexp.MustCompile(`^(\s*(?:- )?uses:\s+)(\S+?)@(\S+?)(?:\s+#.*)?\s*$`)
	actionPath   = regexp.MustCompile(`^([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(?:/[A-Za-z0-9_./-]+)?$`)
	commitHash   = regexp.MustCompile(`^[0-9a-f]{40}$`)
	repositoryID = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	pinForm      = regexp.MustCompile(`^([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[^=\s]+)=([0-9a-f]{40})$`)
)

// Options are the inputs of Mirror.
type Options struct {
	Source     string            // integrations/scan-action
	Release    string            // directory with checksums.txt and its bundle (a snapshot: with its archives)
	Out        string            // output directory; must not exist
	Version    string            // when set, the only version accepted in checksums.txt (without "v")
	DryRun     bool              // write the tree, publish nothing
	Remote     string            // git URL of the action repository
	Token      string            // token for Remote; empty for a local path
	Pins       map[string]string // "owner/repository@tag" to commit, used before Resolve
	CommitDate string            // author and committer date of the mirror commit; empty: now
}

// Deps are the effects of Mirror; tests replace them.
type Deps struct {
	// Verify returns nil only when the bundle is a valid signature of the checksums file by release.yml.
	Verify func(ctx context.Context, sums, bundle string) error
	// Resolve returns the commit of a tag of an action repository.
	Resolve func(ctx context.Context, repository, ref string) (string, error)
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
		opts           = Options{Pins: map[string]string{}}
		name, cosignAt string
	)

	flags := flag.NewFlagSet("actionmirror", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.BoolVar(&opts.DryRun, "dry-run", false, "write the tree and publish nothing")
	flags.StringVar(&opts.Release, "release", "dist/release", "directory with checksums.txt and checksums.txt.sigstore.json (a snapshot: with its archives)")
	flags.StringVar(&opts.Source, "source", "integrations/scan-action", "source directory of the action")
	flags.StringVar(&opts.Out, "out", "dist/action-mirror", "output directory (must not exist)")
	flags.StringVar(&opts.Version, "version", "", "refuse a checksums.txt of another version (without v)")
	flags.StringVar(&name, "repository", "", "owner/name of the action repository on github.com (required without --dry-run)")
	flags.StringVar(&cosignAt, "cosign", "bin/cosign", "the pinned cosign")
	flags.Func("pin", "owner/repository@tag=<commit>: pin this reference without asking github.com (repeatable)", func(value string) error {
		match := pinForm.FindStringSubmatch(value)
		if match == nil {
			return errors.New("want owner/repository@tag=<40 hexadecimal digits>")
		}

		opts.Pins[match[1]] = match[2]

		return nil
	})

	if err := flags.Parse(args); err != nil || flags.NArg() > 0 {
		return 2
	}

	if !opts.DryRun {
		if !repositoryID.MatchString(name) || token == "" {
			_, _ = fmt.Fprintf(stderr, "gen actionmirror: without --dry-run, --repository owner/name and the variable %s are required\n", tokenEnv)

			return 2
		}

		opts.Remote, opts.Token = "https://github.com/"+name+".git", token
	}

	deps := Deps{Verify: cosignVerifier(cosignAt), Resolve: gitResolver(runGit), Git: runGit}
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
// Every input is read and verified before the first write.
func Mirror(ctx context.Context, opts Options, deps Deps, log io.Writer) error {
	if _, err := os.Lstat(opts.Out); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("the output directory %s exists or cannot be checked", opts.Out)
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

	pinned, notes, err := pinUses(ctx, action.data, opts.Pins, deps.Resolve)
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

	if err := writeTree(opts.Out, files); err != nil {
		return err
	}

	_, _ = fmt.Fprintf(log, "actionmirror: secruna %s (%s)\n", version, state)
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

	return publish(ctx, opts, deps.Git, version, tag, log)
}

// verifiedChecksums returns the version and the text of the release's
// checksums.txt. With a bundle beside it, the signature must verify before the
// file is read. Without one, only a snapshot in a dry run is accepted, and
// only when every archive beside the file has the listed digest.
func verifiedChecksums(ctx context.Context, opts Options, verify func(context.Context, string, string) error) (string, []byte, bool, error) {
	path, bundle := filepath.Join(opts.Release, sumsName), filepath.Join(opts.Release, bundleName)

	_, statErr := os.Lstat(bundle)
	signed := statErr == nil

	switch {
	case signed:
		if err := verify(ctx, path, bundle); err != nil {
			return "", nil, false, fmt.Errorf("the signature of %s does not verify: %w", sumsName, err)
		}
	case !errors.Is(statErr, os.ErrNotExist):
		return "", nil, false, fmt.Errorf("the signature bundle cannot be checked: %w", statErr)
	}

	data, err := readBounded(path, maxFile)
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

// pinUses replaces the tag of every uses: reference by its commit, with the
// tag in a comment. A reference that is not owner/repository[/path]@ref is
// refused, so no uses: line leaves without a commit. The second result lists
// the replacements.
func pinUses(ctx context.Context, data []byte, pins map[string]string, resolve func(context.Context, string, string) (string, error)) ([]byte, []string, error) {
	var notes []string

	lines := strings.Split(string(data), "\n")
	for index, line := range lines {
		if !anyUses.MatchString(line) {
			continue
		}

		match := usesLine.FindStringSubmatch(line)
		if match == nil {
			return nil, nil, fmt.Errorf("action.yml line %d: a uses: reference without owner/repository@ref cannot be pinned", index+1)
		}

		path, ref := actionPath.FindStringSubmatch(match[2]), match[3]
		if path == nil {
			return nil, nil, fmt.Errorf("action.yml line %d: a uses: reference without owner/repository@ref cannot be pinned", index+1)
		}

		if commitHash.MatchString(ref) {
			continue
		}

		commit, given := pins[path[1]+"@"+ref]
		if !given {
			var err error
			if commit, err = resolve(ctx, path[1], ref); err != nil {
				return nil, nil, fmt.Errorf("action.yml line %d: the commit of %s@%s: %w", index+1, path[1], ref, err)
			}
		}

		if !commitHash.MatchString(commit) {
			return nil, nil, fmt.Errorf("action.yml line %d: the commit of %s@%s is not 40 hexadecimal digits", index+1, path[1], ref)
		}

		lines[index] = match[1] + match[2] + "@" + commit + " # " + ref
		notes = append(notes, match[2]+"@"+ref+" -> "+commit)
	}

	return []byte(strings.Join(lines, "\n")), notes, nil
}

// gitResolver asks github.com for the commit of a tag with git ls-remote.
func gitResolver(git func(context.Context, []string, ...string) (string, error)) func(context.Context, string, string) (string, error) {
	return func(ctx context.Context, repository, ref string) (string, error) {
		out, err := git(ctx, nil, "ls-remote", "https://github.com/"+repository, "refs/tags/"+ref, "refs/tags/"+ref+"^{}")
		if err != nil {
			return "", err
		}

		return parseLsRemote(out, ref)
	}
}

// parseLsRemote returns the commit of the tag ref: the peeled line of an
// annotated tag, otherwise the tag's own line. Only tags are resolved.
func parseLsRemote(out, ref string) (string, error) {
	var direct, peeled []string

	for _, line := range strings.Split(out, "\n") {
		switch hash, name, _ := strings.Cut(line, "\t"); name {
		case "refs/tags/" + ref:
			direct = append(direct, hash)
		case "refs/tags/" + ref + "^{}":
			peeled = append(peeled, hash)
		}
	}

	pick := direct
	if len(peeled) > 0 {
		pick = peeled
	}

	if len(direct) != 1 || len(pick) != 1 || !commitHash.MatchString(pick[0]) {
		return "", fmt.Errorf("the tag %s does not name exactly one commit", ref)
	}

	return pick[0], nil
}

// actionTag maps a secruna release 0.X.Y to the action tag v1.X.Y
// (releasing). Pre-releases, snapshots and 1.0.0 or later have none.
func actionTag(version string) (string, error) {
	match := releaseForm.FindStringSubmatch(version)

	switch {
	case match == nil:
		return "", fmt.Errorf("version %q is not MAJOR.MINOR.PATCH: pre-releases and snapshots are not published", version)
	case match[1] != "0":
		return "", fmt.Errorf("no action tag is defined for secruna %s: the rule covers 0.X.Y only", version)
	}

	return "v1." + match[2] + "." + match[3], nil
}

// cosignVerifier verifies the bundle with the cosign at path against the
// signing identity of release.yml. Any failure to run it is a refusal.
func cosignVerifier(path string) func(context.Context, string, string) error {
	return func(ctx context.Context, sums, bundle string) error {
		ctx, cancel := context.WithTimeout(ctx, childTimeout)
		defer cancel()

		//nolint:gosec // G204: the release workflow names the pinned cosign and the files by flag; no shell.
		cmd := exec.CommandContext(ctx, path, "verify-blob", "--bundle", bundle,
			"--certificate-identity-regexp", signerIdentity, "--certificate-oidc-issuer", signerIssuer, sums)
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

// publish commits the tree in opts.Out on top of main of the action
// repository and pushes, in one atomic push, main, the new version tag and the
// moved major tag. An existing version tag is never moved: git refuses it
// without force, and it is refused here first with a clear message.
func publish(ctx context.Context, opts Options, git func(context.Context, []string, ...string) (string, error), version, tag string, log io.Writer) error {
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

	tree, err := filepath.Abs(opts.Out)
	if err != nil {
		return fmt.Errorf("output directory: %w", err)
	}

	gitDir, err := os.MkdirTemp("", "actionmirror-git-")
	if err != nil {
		return fmt.Errorf("temporary directory: %w", err)
	}

	defer func() { _ = os.RemoveAll(gitDir) }()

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

		data, err := readBounded(path, maxFile)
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

func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the caller names the inputs by flag; reading them is the purpose
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, fmt.Errorf("%s: unreadable or larger than %d bytes", path, limit)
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
