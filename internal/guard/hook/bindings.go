// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"fmt"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema"
)

// ApproverBinding is what the approver route needs of the content bindings (guard-runtime
// §4.6): the version-2 fingerprint that the request and the grant are bound to, the bindings
// it was computed over, their digest for the consumption, and the card material. It holds
// hashes, a commit id, a remote URL without credentials, file names and variable names; it
// never holds a file content or a variable value.
type ApproverBinding struct {
	Bindings    schema.Bindings `json:"bindings"`
	Fingerprint string          `json:"action_fingerprint"` // F2
	Digest      string          `json:"bindings_sha256"`

	// The members of bindings_display: what the card shows and no hash covers.
	Commit      string   `json:"commit,omitempty"` // the first seven characters of git.head
	Remote      string   `json:"remote,omitempty"`
	Files       []string `json:"files"`     // the names of the bound files; never nil
	EnvNames    []string `json:"env_names"` // the names of the set variables; never nil
	FileUnbound bool     `json:"-"`         // the card says that file content is not bound
}

// BindApprover computes the bindings of a and its version-2 fingerprint from the state of
// the device now (§4.4 step 3.3). It runs on the approver path only: it reads the git
// directory and hashes files, which the budget of the local decision path has no room for.
// On an error no request may be created.
func BindApprover(a schema.Action, env func(string) string) (ApproverBinding, error) {
	b, err := action.ComputeBindings(a, env)
	if err != nil {
		return ApproverBinding{}, fmt.Errorf("hook: bindings: %w", err)
	}

	out := ApproverBinding{Bindings: b, Remote: b.GitRemoteURL, Files: []string{}, FileUnbound: b.FileUnbound != nil && *b.FileUnbound}

	if out.Fingerprint, err = action.FingerprintV2(a, b); err != nil {
		return ApproverBinding{}, fmt.Errorf("hook: bindings: %w", err)
	}

	if out.Digest, err = action.BindingsSHA256(b); err != nil {
		return ApproverBinding{}, fmt.Errorf("hook: bindings: %w", err)
	}

	if _, out.EnvNames, err = action.EnvSHA256(env); err != nil {
		return ApproverBinding{}, fmt.Errorf("hook: bindings: %w", err)
	}

	if len(b.GitHead) >= 7 {
		out.Commit = b.GitHead[:7]
	}

	for _, f := range b.FileSHA256 {
		out.Files = append(out.Files, f.Path)
	}

	return out, nil
}

// Binder returns the BindFunc of a for the approvals client: BindApprover at the moment of
// each call. Building it computes nothing, so the local decision path pays nothing for it.
func Binder(a schema.Action, env func(string) string) BindFunc {
	return func() (string, string, schema.Bindings, []string, error) {
		b, err := BindApprover(a, env)
		return b.Fingerprint, b.Digest, b.Bindings, b.EnvNames, err
	}
}

// Recheck computes the bindings of a again when the grant is consumed (§4.4 step 3.5) and
// returns them with the names of the members that differ from b. With no difference the
// fingerprint is the one of the request and the grant may be consumed. With a difference, or
// on an error (every member of b is then named), the grant is not consumed: the caller
// records approval.fingerprint_mismatch with the names and creates a new request.
func (b ApproverBinding) Recheck(a schema.Action, env func(string) string) (now ApproverBinding, changed []string, err error) {
	now, err = BindApprover(a, env)
	if err != nil {
		return ApproverBinding{}, action.ChangedBindings(b.Bindings, schema.Bindings{}), err
	}

	changed = action.ChangedBindings(b.Bindings, now.Bindings)
	if len(changed) == 0 && now.Fingerprint != b.Fingerprint {
		changed = []string{"action"} // another action than the one of the request
	}

	return now, changed, nil
}
