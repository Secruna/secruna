// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package tagverify_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/tools/repo-checks/kit"
	"github.com/secruna/secruna/tools/repo-checks/tagverify"
)

const (
	typeEd25519 = "ssh-ed25519"
	typeSK      = "sk-ssh-ed25519@openssh.com"
	application = "ssh:"
)

// signer is a fixture key from a fixed seed: no randomness, no real key.
type signer struct {
	keyType string
	private ed25519.PrivateKey
}

func newSigner(keyType string, seed byte) signer {
	return signer{keyType: keyType, private: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))}
}

func sshString(data []byte) []byte {
	size := len(data)
	if size < 0 || size > math.MaxUint32 {
		panic("a fixture field longer than 4 GiB")
	}

	out := binary.BigEndian.AppendUint32(nil, uint32(size))

	return append(out, data...)
}

func (s signer) blob() []byte {
	out := append(sshString([]byte(s.keyType)), sshString(s.private.Public().(ed25519.PublicKey))...)
	if s.keyType == typeSK {
		out = append(out, sshString([]byte(application))...)
	}

	return out
}

func (s signer) allowedLine(principal string) string {
	return principal + " " + s.keyType + " " + base64.StdEncoding.EncodeToString(s.blob()) + " fixture\n"
}

// sign returns the armored SSHSIG over payload (PROTOCOL.sshsig), as
// `git tag -s` with gpg.format=ssh appends it. flags is the FIDO flags byte of
// an sk key.
func (s signer) sign(payload []byte, namespace string, flags byte) string {
	return s.signWith(payload, namespace, "sha512", flags)
}

// signWith signs with the named SSHSIG hash ("sha256" or "sha512").
func (s signer) signWith(payload []byte, namespace, hash string, flags byte) string {
	var digest []byte

	if hash == "sha256" {
		sum := sha256.Sum256(payload)
		digest = sum[:]
	} else {
		sum := sha512.Sum512(payload)
		digest = sum[:]
	}

	var signed []byte
	signed = append(signed, "SSHSIG"...)
	signed = append(signed, sshString([]byte(namespace))...)
	signed = append(signed, sshString(nil)...)
	signed = append(signed, sshString([]byte(hash))...)
	signed = append(signed, sshString(digest)...)

	var signature []byte

	if s.keyType == typeSK {
		appHash, dataHash := sha256.Sum256([]byte(application)), sha256.Sum256(signed)
		message := append(append(appHash[:], flags), binary.BigEndian.AppendUint32(nil, 7)...)
		message = append(message, dataHash[:]...)
		signature = append(sshString([]byte(typeSK)), sshString(ed25519.Sign(s.private, message))...)
		signature = append(append(signature, flags), binary.BigEndian.AppendUint32(nil, 7)...)
	} else {
		signature = append(sshString([]byte(typeEd25519)), sshString(ed25519.Sign(s.private, signed))...)
	}

	var blob []byte
	blob = append(blob, "SSHSIG"...)
	blob = binary.BigEndian.AppendUint32(blob, 1)
	blob = append(blob, sshString(s.blob())...)
	blob = append(blob, sshString([]byte(namespace))...)
	blob = append(blob, sshString(nil)...)
	blob = append(blob, sshString([]byte(hash))...)
	blob = append(blob, sshString(signature)...)

	encoded := base64.StdEncoding.EncodeToString(blob)

	var armored strings.Builder

	armored.WriteString("-----BEGIN SSH SIGNATURE-----\n")

	for len(encoded) > 70 {
		armored.WriteString(encoded[:70] + "\n")
		encoded = encoded[70:]
	}

	armored.WriteString(encoded + "\n-----END SSH SIGNATURE-----\n")

	return armored.String()
}

// repository is a git repository in a temporary directory with a commit on
// main and a commit on a side branch, at fixed times.
type repository struct {
	t          *testing.T
	dir        string
	main, side string
}

func (r repository) git(stdin string, args ...string) string {
	r.t.Helper()

	cmd := exec.CommandContext(context.Background(), "git", append([]string{"-C", r.dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_AUTHOR_NAME=Fixture", "GIT_AUTHOR_EMAIL=fixture@example.com", "GIT_AUTHOR_DATE=2026-01-01T00:00:00Z",
		"GIT_COMMITTER_NAME=Fixture", "GIT_COMMITTER_EMAIL=fixture@example.com", "GIT_COMMITTER_DATE=2026-01-01T00:00:00Z")
	cmd.Stdin = strings.NewReader(stdin)

	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %q: %v: %s", args, err, out)
	}

	return strings.TrimSpace(string(out))
}

func newRepository(t *testing.T) repository {
	t.Helper()

	r := repository{t: t, dir: t.TempDir()}
	r.git("", "init", "-q", "-b", "main")
	r.git("", "commit", "-q", "--allow-empty", "-m", "on main")
	r.main = r.git("", "rev-parse", "HEAD")
	r.git("", "checkout", "-q", "-b", "side")
	r.git("", "commit", "-q", "--allow-empty", "-m", "not on main")
	r.side = r.git("", "rev-parse", "HEAD")
	r.git("", "checkout", "-q", "main")

	return r
}

// tagObject is the unsigned text of an annotated tag.
func tagObject(commit, name, message string) string {
	return "object " + commit + "\ntype commit\ntag " + name +
		"\ntagger Fixture <fixture@example.com> 1767225600 +0000\n\n" + message + "\n"
}

// tag writes a tag object with git mktag and points refs/tags/<ref> at it.
func (r repository) tag(ref, object string) {
	r.t.Helper()

	r.git("", "update-ref", "refs/tags/"+ref, r.git(object, "mktag"))
}

func fixtureSigners() (owner, ownerSK, other signer) {
	return newSigner(typeEd25519, 1), newSigner(typeSK, 2), newSigner(typeEd25519, 3)
}

// verify runs the check as the release workflow does.
func verify(t *testing.T, r repository, signers, tag, commit string) (int, string) {
	t.Helper()

	list := filepath.Join(t.TempDir(), "allowed_signers")
	if err := os.WriteFile(list, []byte(signers), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	code := tagverify.Main(context.Background(), []string{
		"-repo", r.dir, "-tag", tag, "-commit", commit, "-main", "refs/heads/main", "-signers", list,
	}, &stdout, &stderr)

	return code, stdout.String() + stderr.String()
}

// SEC-129, sdl.md §5.1: the tag check accepts a
// tag signed by an allowed key on a commit of main, and refuses everything
// else; a refusal is never exit 0.
func TestVerifyRefusesEveryTagThatIsNotSignedByAnAllowedKeyOnMain(t *testing.T) {
	t.Parallel()

	r := newRepository(t)
	owner, ownerSK, other := fixtureSigners()
	signers := "# owner keys\n" + owner.allowedLine("owner@example.com") + ownerSK.allowedLine("owner@example.com")
	signed := func(s signer, commit, name, namespace string, flags byte) string {
		object := tagObject(commit, name, "Release "+name)

		return object + s.sign([]byte(object), namespace, flags)
	}

	r.tag("v1.0.0", signed(owner, r.main, "v1.0.0", "git", 0))
	r.tag("v1.0.1", signed(ownerSK, r.main, "v1.0.1", "git", 0x01))
	r.tag("v1.0.2", signed(ownerSK, r.main, "v1.0.2", "git", 0x00))
	r.tag("v2.0.0", tagObject(r.main, "v2.0.0", "unsigned"))
	r.git("", "update-ref", "refs/tags/v2.0.1", r.main)
	r.tag("v2.0.2", signed(other, r.main, "v2.0.2", "git", 0))
	r.tag("v2.0.3", signed(owner, r.side, "v2.0.3", "git", 0))
	r.tag("v2.0.4", strings.Replace(signed(owner, r.main, "v2.0.4", "git", 0), "Release v2.0.4", "Release v2.0.5", 1))
	r.tag("v2.0.6", signed(owner, r.main, "v1.0.0", "git", 0))
	r.tag("v2.0.7", signed(owner, r.main, "v2.0.7", "file", 0))
	r.tag("v2.0.8", tagObject(r.main, "v2.0.8", "PGP\n-----BEGIN PGP SIGNATURE-----\nAAAA\n-----END PGP SIGNATURE-----"))

	for name, tc := range map[string]struct {
		signers, tag, commit string
		want                 int
	}{
		"signed by an allowed ed25519 key":         {signers, "v1.0.0", r.main, kit.ExitClean},
		"signed by an allowed ed25519-sk key":      {signers, "v1.0.1", r.main, kit.ExitClean},
		"sk signature without user presence":       {signers, "v1.0.2", r.main, kit.ExitViolation},
		"unsigned annotated tag":                   {signers, "v2.0.0", r.main, kit.ExitViolation},
		"lightweight tag":                          {signers, "v2.0.1", r.main, kit.ExitViolation},
		"signed by an unknown key":                 {signers, "v2.0.2", r.main, kit.ExitViolation},
		"commit not an ancestor of main":           {signers, "v2.0.3", r.side, kit.ExitViolation},
		"message changed after signing":            {signers, "v2.0.4", r.main, kit.ExitViolation},
		"signed tag object under another name":     {signers, "v2.0.6", r.main, kit.ExitViolation},
		"signature for another namespace":          {signers, "v2.0.7", r.main, kit.ExitViolation},
		"PGP signature":                            {signers, "v2.0.8", r.main, kit.ExitViolation},
		"tag of another commit than the built one": {signers, "v1.0.0", r.side, kit.ExitViolation},
		"absent tag":                               {signers, "v9.9.9", r.main, kit.ExitViolation},
		"empty signer list":                        {"", "v1.0.0", r.main, kit.ExitCannotRun},
		"comments only":                            {"# none\n\n", "v1.0.0", r.main, kit.ExitCannotRun},
		"certificate authority entry only":         {strings.Replace(owner.allowedLine("*"), "* ", "* cert-authority ", 1), "v1.0.0", r.main, kit.ExitCannotRun},
		"expiring entry only":                      {strings.Replace(owner.allowedLine("o"), "o ", `o valid-before="20270101" `, 1), "v1.0.0", r.main, kit.ExitCannotRun},
		"entry for another namespace only":         {strings.Replace(owner.allowedLine("o"), "o ", `o namespaces="file" `, 1), "v1.0.0", r.main, kit.ExitCannotRun},
		"entry restricted to git":                  {strings.Replace(owner.allowedLine("o"), "o ", `o namespaces="git" `, 1), "v1.0.0", r.main, kit.ExitClean},
		"option-like tag name":                     {signers, "--help", r.main, kit.ExitCannotRun},
		"commit that is not a hash":                {signers, "v1.0.0", "main", kit.ExitCannotRun},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			code, output := verify(t, r, tc.signers, tc.tag, tc.commit)
			if code != tc.want {
				t.Fatalf("exit code = %d, want %d; output:\n%s", code, tc.want, output)
			}

			if code == kit.ExitClean && !strings.Contains(output, "verified") {
				t.Fatalf("a passing run does not say what it verified:\n%s", output)
			}
		})
	}
}

// A signature over a tag object is refused when the key in the signature is
// swapped for an allowed one: the check verifies, it does not only compare
// keys.
func TestVerifyTagRefusesAnAllowedKeyWithAForeignSignature(t *testing.T) {
	t.Parallel()

	owner, _, other := fixtureSigners()
	object := tagObject(strings.Repeat("a", 40), "v1.0.0", "Release")
	forged := object + other.sign([]byte(object), "git", 0)

	keys, err := tagverify.ParseAllowedSigners(strings.NewReader(owner.allowedLine("o")))
	if err != nil {
		t.Fatal(err)
	}

	// Replace the embedded public key of "other" by the owner's, keeping
	// other's signature bytes.
	armor := forged[len(object):]
	body := strings.Join(strings.Split(strings.TrimSpace(armor), "\n")[1:len(strings.Split(strings.TrimSpace(armor), "\n"))-1], "")

	blob, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		t.Fatal(err)
	}

	swapped := bytes.Replace(blob, other.blob(), owner.blob(), 1)
	forged = object + "-----BEGIN SSH SIGNATURE-----\n" + base64.StdEncoding.EncodeToString(swapped) + "\n-----END SSH SIGNATURE-----\n"

	if _, err := tagverify.VerifyTag([]byte(forged), "v1.0.0", keys); err == nil {
		t.Fatal("VerifyTag accepted a signature that the allowed key did not make")
	}

	if commit, err := tagverify.VerifyTag([]byte(object+owner.sign([]byte(object), "git", 0)), "v1.0.0", keys); err != nil || commit != strings.Repeat("a", 40) {
		t.Fatalf("VerifyTag = %q, %v; want the commit and no error", commit, err)
	}
}

// The sha256 form of SSHSIG (ssh-keygen -Y sign -O hashalg=sha256) is
// verified like sha512: a valid signature by an allowed key passes, and a
// changed message, a foreign signature under the allowed key, a sha512
// signature relabelled as sha256 and an unknown hash are refused.
func TestVerifyTagChecksTheSHA256FormOfTheSignature(t *testing.T) {
	t.Parallel()

	owner, ownerSK, other := fixtureSigners()
	commit := strings.Repeat("b", 40)
	object := tagObject(commit, "v1.0.0", "Release")

	keys, err := tagverify.ParseAllowedSigners(strings.NewReader(owner.allowedLine("o") + ownerSK.allowedLine("o")))
	if err != nil {
		t.Fatal(err)
	}

	// rewrite decodes an armored signature, applies change to its blob and
	// armors it again.
	rewrite := func(armor string, change func([]byte) []byte) string {
		lines := strings.Split(strings.TrimSpace(armor), "\n")

		blob, err := base64.StdEncoding.DecodeString(strings.Join(lines[1:len(lines)-1], ""))
		if err != nil {
			t.Fatal(err)
		}

		return "-----BEGIN SSH SIGNATURE-----\n" + base64.StdEncoding.EncodeToString(change(blob)) + "\n-----END SSH SIGNATURE-----\n"
	}
	foreign := rewrite(other.signWith([]byte(object), "git", "sha256", 0), func(blob []byte) []byte {
		return bytes.Replace(blob, other.blob(), owner.blob(), 1)
	})
	relabelled := rewrite(owner.signWith([]byte(object), "git", "sha512", 0), func(blob []byte) []byte {
		return bytes.Replace(blob, []byte("sha512"), []byte("sha256"), 1)
	})

	for name, tc := range map[string]struct {
		tag  string
		pass bool
	}{
		"sha256 by an allowed ed25519 key":    {object + owner.signWith([]byte(object), "git", "sha256", 0), true},
		"sha256 by an allowed ed25519-sk key": {object + ownerSK.signWith([]byte(object), "git", "sha256", 0x01), true},
		"sha256, message changed":             {strings.Replace(object, "Release", "Changed", 1) + owner.signWith([]byte(object), "git", "sha256", 0), false},
		"sha256, foreign signature":           {object + foreign, false},
		"sha512 relabelled as sha256":         {object + relabelled, false},
		"unknown hash":                        {object + owner.signWith([]byte(object), "git", "sha384", 0), false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := tagverify.VerifyTag([]byte(tc.tag), "v1.0.0", keys)

			switch {
			case tc.pass && (err != nil || got != commit):
				t.Fatalf("VerifyTag = %q, %v; want %q and no error", got, err, commit)
			case !tc.pass && (err == nil || !errors.Is(err, tagverify.ErrRefused)):
				t.Fatalf("VerifyTag = %q, %v; want a refusal", got, err)
			}
		})
	}
}
