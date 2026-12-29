// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/secruna/secruna/pkg/canon"
)

// MaxInputSize is the largest tool input InputSHA256 accepts, in bytes: the cap on the hook
// input (guard-runtime, pipeline step "Read input").
const MaxInputSize = 8 << 20

// ErrInput is wrapped by the error of InputSHA256 for a tool input that is too large or is not
// one JSON object with a canonical form. The message never carries input content.
var ErrInput = errors.New("action: the tool input is too large or not a JSON object with a canonical form")

// ErrMember is wrapped by the error of Fingerprint for an action with a fingerprint member that
// is absent, unknown or has no canonical form. The message names the member, never its value.
var ErrMember = errors.New("action: a fingerprint member is absent, unknown or has no canonical form")

// members is the canonical object of the action fingerprint (conventions §4.2). JCS orders
// the members; the order here is the order of the document.
type members struct {
	V           int    `json:"v"`
	Client      string `json:"client"`
	Kind        string `json:"kind"`
	NativeTool  string `json:"native_tool"`
	InputSHA256 string `json:"input_sha256"`
	CWD         string `json:"cwd"`
	RepoRemote  string `json:"repo_remote"`
	SessionMode string `json:"session_mode"`
}

// membersOf returns the version-1 fingerprint members of a.
func membersOf(a Action) members {
	return members{
		V:           1,
		Client:      a.Client,
		Kind:        a.Kind,
		NativeTool:  a.NativeTool,
		InputSHA256: a.InputSHA256,
		CWD:         a.CWD,
		RepoRemote:  a.Repo.Remote,
		SessionMode: a.Session.Mode,
	}
}

// check reports the first member that is absent, outside its enumeration in the schema
// action-v1 or not a digest. An absent input_sha256 passes, because the embedded tests of a
// policy evaluate a synthetic action that has no raw input. It does not check the form of
// native_tool, cwd and repo_remote.
func (m members) check() error {
	kinds := []string{kindShell, kindFileRead, kindFileWrite, kindMCP, kindFetch, kindSubagent, kindOther}

	tests := []struct {
		member string
		ok     bool
	}{
		{"client", knownClient(m.Client)},
		{"kind", slices.Contains(kinds, m.Kind)},
		{"native_tool", m.NativeTool != ""},
		{"input_sha256", m.InputSHA256 == "" || isDigest(m.InputSHA256)},
		{"cwd", m.CWD != ""},
		{"repo_remote", m.RepoRemote != ""},
		{"session_mode", m.SessionMode == "interactive" || m.SessionMode == "unattended"},
	}

	for _, tt := range tests {
		if !tt.ok {
			return fmt.Errorf("%w: %s", ErrMember, tt.member)
		}
	}

	return nil
}

// digest returns "sha256:" and the hexadecimal SHA-256 of the JCS form of m.
func (m members) digest() (string, error) {
	doc, err := canon.Marshal(m)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrMember, err)
	}

	return render(doc), nil
}

// render returns the hash rendering of conventions §4 for canonical bytes.
func render(canonical []byte) string {
	sum := sha256.Sum256(canonical)

	return "sha256:" + hex.EncodeToString(sum[:])
}

// InputSHA256 returns the member input_sha256 of an Action: "sha256:" and the hexadecimal
// SHA-256 of the RFC 8785 (JCS) form of toolInput, the raw tool input object of the client
// (guard-classification §2.1). White space, member order and escapes of the input do not
// change it. Numbers are IEEE 754 doubles in JCS, so integers beyond 2^53 that round to the same
// double have the same digest. It returns no digest and an error for input that is larger than
// MaxInputSize, is not one JSON object or has no canonical form (invalid JSON or UTF-8,
// duplicate member names, nesting deeper than 512).
func InputSHA256(toolInput []byte) (string, error) {
	if len(toolInput) > MaxInputSize {
		return "", fmt.Errorf("%w: larger than %d bytes", ErrInput, MaxInputSize)
	}

	doc, err := canon.Transform(toolInput)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInput, err)
	}

	if len(doc) == 0 || doc[0] != '{' {
		return "", ErrInput
	}

	return render(doc), nil
}

// Fingerprint returns the version-1 action fingerprint of conventions §4.2, which binds a
// local grant to one exact action: the SHA-256 of the JCS form of the object with the members
// v (1), client, kind, native_tool, input_sha256, cwd, repo_remote (repo.remote) and
// session_mode (session.mode) of a. No other member of a is read. It returns no fingerprint and
// an error that wraps ErrMember when a member is absent, is not a known client, kind or session
// mode, is not a digest (input_sha256) or has no canonical form (invalid UTF-8).
//
// repo_remote is repo.remote as it stands, including the markers RemoteLocal and RemoteNone, so
// that a grant given outside a repository does not cover a repository without a remote.
//
// Strings are hashed as they stand: NFC is the producer's job (conventions §4), and Normalise
// refuses a working directory that is not known to be in NFC. native_tool stays as the client
// wrote it. Two Unicode forms of one name have two fingerprints, so a grant never covers more
// than the form it was given for.
//
// An absent input_sha256 is not refused: such a fingerprint does not tell two inputs of one
// tool apart and must not bind a grant. Normalise always sets the member, and Validate refuses
// an action without it.
func Fingerprint(a Action) (string, error) {
	m := membersOf(a)
	if err := m.check(); err != nil {
		return "", err
	}

	return m.digest()
}
