// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/secruna/secruna/pkg/canon"
)

// MaxInputSize is the largest tool input InputSHA256 accepts, in bytes: the cap on the hook
// input (guard-runtime, pipeline step "Read input").
const MaxInputSize = 8 << 20

// ErrInput is wrapped by the error of InputSHA256 for a tool input that is too large or is not
// one JSON object with a canonical form. The message never carries input content.
var ErrInput = errors.New("action: the tool input is too large or not a JSON object with a canonical form")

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

// digest returns "sha256:" and the hexadecimal SHA-256 of the JCS form of m.
func (m members) digest() (string, error) {
	doc, err := canon.Marshal(m)
	if err != nil {
		return "", fmt.Errorf("action: fingerprint: %w", err)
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
// change it. It returns no digest and an error for input that is larger than MaxInputSize, is
// not one JSON object or has no canonical form (invalid JSON or UTF-8, duplicate member names,
// nesting deeper than 512).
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
// session_mode (session.mode) of a. No other member of a is read. It does not validate a; it
// returns no fingerprint and an error when a member has no canonical form (invalid UTF-8).
func Fingerprint(a Action) (string, error) {
	return membersOf(a).digest()
}
