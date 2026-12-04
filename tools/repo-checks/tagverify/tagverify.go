// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package tagverify

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

const (
	typeEd25519  = "ssh-ed25519"
	typeSK       = "sk-ssh-ed25519@openssh.com"
	namespace    = "git"
	beginSSH     = "-----BEGIN SSH SIGNATURE-----"
	endSSH       = "-----END SSH SIGNATURE-----"
	maxSigners   = 64 << 10
	maxTagObject = 1 << 20
	userPresent  = 0x01
)

var (
	// ErrRefused is the cause of every refusal of a tag.
	ErrRefused = errors.New("tag refused")
	// ErrNoSigners means the allowed-signers list holds no usable key.
	ErrNoSigners = errors.New("the allowed-signers list holds no usable ed25519 or ed25519-sk key")

	errCannotRun = errors.New("cannot run")
	tagName      = regexp.MustCompile(`^v[0-9][0-9A-Za-z.+-]*$`)
	objectID     = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	gitOnly      = regexp.MustCompile(`^namespaces="([a-z0-9,-]*)"$`)
	// beginMarker is every signature start that git recognises; the last one
	// in a tag object starts its signature.
	beginMarker = regexp.MustCompile(`^-----BEGIN (SSH SIGNATURE|PGP SIGNATURE|PGP MESSAGE|SIGNED MESSAGE)-----$`)
)

// Key is one trusted public key, as its SSH wire-format blob.
type Key struct{ Blob []byte }

// ParseAllowedSigners reads an allowed-signers list (ssh-keygen(1), ALLOWED
// SIGNERS). An entry is trusted only in the form "principals [namespaces=…]
// keytype key [comment]", with an ed25519 or ed25519-sk key and, when
// namespaces is given, "git" among them. Every other entry (certificate
// authority, validity window, other key types) is skipped: it never widens
// the trust. No trusted entry is ErrNoSigners.
func ParseAllowedSigners(reader io.Reader) ([]Key, error) {
	data, err := io.ReadAll(io.LimitReader(reader, maxSigners+1))
	if err != nil {
		return nil, fmt.Errorf("read the allowed-signers list: %w", err)
	}

	if len(data) > maxSigners {
		return nil, fmt.Errorf("the allowed-signers list exceeds %d bytes", maxSigners)
	}

	var keys []Key

	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		if key, ok := parseEntry(scanner.Text()); ok {
			keys = append(keys, key)
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read the allowed-signers list: %w", err)
	}

	if len(keys) == 0 {
		return nil, ErrNoSigners
	}

	return keys, nil
}

func parseEntry(line string) (Key, bool) {
	fields := strings.Fields(line)
	if len(fields) < 3 || strings.HasPrefix(fields[0], "#") {
		return Key{}, false
	}

	at := 1
	if fields[1] != typeEd25519 && fields[1] != typeSK {
		match := gitOnly.FindStringSubmatch(fields[1])
		if match == nil || !slices.Contains(strings.Split(match[1], ","), namespace) || len(fields) < 4 {
			return Key{}, false
		}

		at = 2
	}

	blob, err := base64.StdEncoding.DecodeString(fields[at+1])
	if err != nil {
		return Key{}, false
	}

	if keyType, _, err := parseKey(blob); err != nil || keyType != fields[at] {
		return Key{}, false
	}

	return Key{Blob: blob}, true
}

// parseKey returns the type and the ed25519 key of a public key blob, and the
// application of an sk key.
func parseKey(blob []byte) (string, []byte, error) {
	r := reader{data: blob}
	keyType, key := string(r.string()), r.string()

	var application []byte
	if keyType == typeSK {
		application = r.string()
	}

	switch {
	case r.err != nil || len(r.data) != 0:
		return "", nil, errors.New("a malformed public key")
	case keyType != typeEd25519 && keyType != typeSK:
		return "", nil, fmt.Errorf("unsupported key type %q", keyType)
	case len(key) != ed25519.PublicKeySize:
		return "", nil, errors.New("an ed25519 key of the wrong size")
	}

	return keyType, application, nil
}

// VerifyTag verifies the text of an annotated tag object, as `git cat-file
// tag` prints it: its tag header is name, it points at a commit, and its last
// signature is an SSH signature in namespace "git" over the rest of the
// object, made by one of keys. It returns the commit the tag names.
func VerifyTag(object []byte, name string, keys []Key) (string, error) {
	header, _, found := bytes.Cut(object, []byte("\n\n"))
	if !found {
		return "", fmt.Errorf("%w: not an annotated tag object", ErrRefused)
	}

	fields := map[string]string{}

	for index, line := range strings.Split(string(header), "\n") {
		key, value, _ := strings.Cut(line, " ")
		if want := []string{"object", "type", "tag", "tagger"}; index >= len(want) || key != want[index] {
			return "", fmt.Errorf("%w: unexpected tag header %q", ErrRefused, key)
		}

		fields[key] = value
	}

	switch {
	case fields["tag"] != name:
		return "", fmt.Errorf("%w: the tag object is named %q, not %q", ErrRefused, fields["tag"], name)
	case fields["type"] != "commit" || !objectID.MatchString(fields["object"]):
		return "", fmt.Errorf("%w: the tag does not point at a commit", ErrRefused)
	}

	payload, armored, err := splitSignature(object)
	if err != nil {
		return "", err
	}

	if err := verifySSHSIG(payload, armored, keys); err != nil {
		return "", err
	}

	return fields["object"], nil
}

// splitSignature cuts the object at the start of its last signature, as git
// does (parse_signed_buffer).
func splitSignature(object []byte) (payload, armored []byte, err error) {
	start, offset := -1, 0

	for _, line := range bytes.SplitAfter(object, []byte("\n")) {
		if beginMarker.Match(bytes.TrimRight(line, "\n")) {
			start = offset
		}

		offset += len(line)
	}

	switch {
	case start < 0:
		return nil, nil, fmt.Errorf("%w: the tag is not signed", ErrRefused)
	case !bytes.HasPrefix(object[start:], []byte(beginSSH+"\n")):
		return nil, nil, fmt.Errorf("%w: the tag signature is not an SSH signature", ErrRefused)
	}

	return object[:start], object[start:], nil
}

func verifySSHSIG(payload, armored []byte, keys []Key) error {
	lines := strings.Split(strings.TrimRight(string(armored), "\n"), "\n")
	if len(lines) < 3 || lines[len(lines)-1] != endSSH {
		return fmt.Errorf("%w: the SSH signature is not armored", ErrRefused)
	}

	blob, err := base64.StdEncoding.DecodeString(strings.Join(lines[1:len(lines)-1], ""))
	if err != nil {
		return fmt.Errorf("%w: the SSH signature is not base64", ErrRefused)
	}

	r := reader{data: blob}
	magic, version := r.bytes(6), r.uint32()
	publicKey := r.string()
	rawSpace, space := r.field()
	rawReserved, _ := r.field()
	rawHash, hashName := r.field()
	signature := r.string()

	switch {
	case r.err != nil || len(r.data) != 0 || string(magic) != "SSHSIG" || version != 1:
		return fmt.Errorf("%w: a malformed SSH signature", ErrRefused)
	case string(space) != namespace:
		return fmt.Errorf("%w: the signature is for namespace %q, not %q", ErrRefused, space, namespace)
	case !slices.ContainsFunc(keys, func(key Key) bool { return bytes.Equal(key.Blob, publicKey) }):
		return fmt.Errorf("%w: the signing key is not in the allowed-signers list", ErrRefused)
	}

	var digest []byte

	switch string(hashName) {
	case "sha256":
		sum := sha256.Sum256(payload)
		digest = sum[:]
	case "sha512":
		sum := sha512.Sum512(payload)
		digest = sum[:]
	default:
		return fmt.Errorf("%w: unsupported hash %q", ErrRefused, hashName)
	}

	// The signed data repeats the fields of the signature, length prefixes
	// included (PROTOCOL.sshsig), then the digest.
	signed := append([]byte("SSHSIG"), rawSpace...)
	signed = append(append(signed, rawReserved...), rawHash...)
	signed = append(binary.BigEndian.AppendUint32(signed, digestSize(hashName)), digest...)

	return verifySignature(publicKey, signature, signed)
}

func verifySignature(publicKey, signature, signed []byte) error {
	keyType, application, err := parseKey(publicKey)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRefused, err)
	}

	key := reader{data: publicKey}
	key.string()
	public := ed25519.PublicKey(key.string())

	r := reader{data: signature}
	format, raw := string(r.string()), r.string()
	message := signed

	if keyType == typeSK {
		flags, counter := r.bytes(1), r.uint32()
		if r.err == nil && flags[0]&userPresent == 0 {
			return fmt.Errorf("%w: the security key signature lacks user presence", ErrRefused)
		}

		appHash, dataHash := sha256.Sum256(application), sha256.Sum256(signed)
		message = append(append(appHash[:], flags...), binary.BigEndian.AppendUint32(nil, counter)...)
		message = append(message, dataHash[:]...)
	}

	if r.err != nil || len(r.data) != 0 || format != keyType || len(raw) != ed25519.SignatureSize {
		return fmt.Errorf("%w: a malformed %s signature", ErrRefused, keyType)
	}

	if !ed25519.Verify(public, message, raw) {
		return fmt.Errorf("%w: the signature does not verify", ErrRefused)
	}

	return nil
}

// reader decodes the SSH wire format (RFC 4251 §5); the first error sticks.
type reader struct {
	data []byte
	err  error
}

func (r *reader) bytes(n int) []byte {
	if r.err != nil || n < 0 || len(r.data) < n {
		r.err = errors.New("truncated")

		return nil
	}

	out := r.data[:n]
	r.data = r.data[n:]

	return out
}

func (r *reader) uint32() uint32 {
	if b := r.bytes(4); b != nil {
		return binary.BigEndian.Uint32(b)
	}

	return 0
}

func (r *reader) string() []byte {
	_, value := r.field()

	return value
}

// field returns one string with its length prefix (raw) and without it.
func (r *reader) field() (raw, value []byte) {
	start := r.data

	n := r.uint32()
	if r.err != nil || int64(n) > int64(len(r.data)) {
		r.err = errors.New("truncated")

		return nil, nil
	}

	value = r.bytes(int(n))

	return start[:4+len(value)], value
}

func digestSize(hashName []byte) uint32 {
	if string(hashName) == "sha256" {
		return sha256.Size
	}

	return sha512.Size
}

// Main runs the check and returns its exit code: 0 the tag is verified, 1 it
// is refused, 2 the check cannot run (flags, signer list, git). Never 0 on an
// error.
func Main(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	out, errOut := kit.NewPrinter(stdout), kit.NewPrinter(stderr)

	message, err := run(ctx, args, stderr)

	switch {
	case err == nil:
		out.Printf("tag-verify: %s\n", message)
	case errors.Is(err, ErrRefused):
		errOut.Printf("tag-verify: %v\n", err)

		return kit.ExitViolation
	default:
		errOut.Printf("tag-verify: %v\n", err)

		return kit.ExitCannotRun
	}

	if out.Err() != nil {
		return kit.ExitInternal
	}

	return kit.ExitClean
}

func run(ctx context.Context, args []string, stderr io.Writer) (string, error) {
	flags := flag.NewFlagSet("tag-verify", flag.ContinueOnError)
	flags.SetOutput(stderr)

	repo := flags.String("repo", ".", "the repository")
	tag := flags.String("tag", "", "the tag name (vX.Y.Z)")
	commit := flags.String("commit", "", "the commit that is built (GITHUB_SHA)")
	mainRef := flags.String("main", "refs/remotes/origin/main", "the ref of main")
	signers := flags.String("signers", "", "the allowed-signers file")

	if err := flags.Parse(args); err != nil {
		return "", fmt.Errorf("%w: %w", errCannotRun, err)
	}

	switch {
	case !tagName.MatchString(*tag):
		return "", fmt.Errorf("%w: -tag must be a version tag vX.Y.Z", errCannotRun)
	case !objectID.MatchString(*commit):
		return "", fmt.Errorf("%w: -commit must be a full commit hash", errCannotRun)
	case !strings.HasPrefix(*mainRef, "refs/"):
		return "", fmt.Errorf("%w: -main must be a full ref", errCannotRun)
	}

	list, err := os.ReadFile(*signers)
	if err != nil {
		return "", fmt.Errorf("%w: read the allowed-signers file: %w", errCannotRun, err)
	}

	keys, err := ParseAllowedSigners(bytes.NewReader(list))
	if err != nil {
		return "", fmt.Errorf("%w: %w", errCannotRun, err)
	}

	ref := "refs/tags/" + *tag
	if kind, err := git(ctx, *repo, "cat-file", "-t", ref); err != nil || strings.TrimSpace(string(kind)) != "tag" {
		return "", fmt.Errorf("%w: %s is absent or not an annotated tag", ErrRefused, ref)
	}

	object, err := git(ctx, *repo, "cat-file", "tag", ref)
	if err != nil {
		return "", fmt.Errorf("%w: read %s: %w", errCannotRun, ref, err)
	}

	if len(object) > maxTagObject {
		return "", fmt.Errorf("%w: %s exceeds %d bytes", ErrRefused, ref, maxTagObject)
	}

	target, err := VerifyTag(object, *tag, keys)
	if err != nil {
		return "", err
	}

	if target != *commit {
		return "", fmt.Errorf("%w: the tag points at %s, the build is of %s", ErrRefused, target, *commit)
	}

	if _, err := git(ctx, *repo, "merge-base", "--is-ancestor", target, *mainRef); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 1 {
			return "", fmt.Errorf("%w: %s is not an ancestor of %s", ErrRefused, target, *mainRef)
		}

		return "", fmt.Errorf("%w: check the ancestry: %w", errCannotRun, err)
	}

	return fmt.Sprintf("%s verified: signed by an allowed key, %s is an ancestor of %s", *tag, target, *mainRef), nil
}

func git(ctx context.Context, repo string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", repo}, args...)...)

	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %w", args[0], err)
	}

	return out, nil
}
