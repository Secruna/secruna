// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package chain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"

	"github.com/secruna/secruna/pkg/canon"
)

// GenesisHash is the prev_hash of the first record of a chain (conventions §4.1).
const GenesisHash = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// MaxRecordBytes bounds one stored record. A longer line fails verification with
// ReasonParseError, and Append refuses to produce one. The value is this package's own memory
// bound for both logs, not part of the chain construction: a caller whose records are smaller by
// design (guard-runtime §8.6 bounds an event at 16 KiB) checks the length of the line itself.
const MaxRecordBytes = 1 << 20

// Members that the construction itself owns.
const (
	memberSeq      = "seq"
	memberPrevHash = "prev_hash"
	memberHash     = "hash"
)

// ErrSpec is wrapped by the errors of NewAppender, NewVerifier and Append for a spec, a start
// link or a record that cannot describe a chain.
var ErrSpec = errors.New("chain: invalid chain description")

// Link names one position of a chain: the seq and hash of a record. The position before the
// first record is GenesisLink; a tombstone or anchor of a pruned prefix is the Link of the last
// pruned record.
type Link struct {
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"`
}

// GenesisLink is the position before the first record of a chain: seq 0 and GenesisHash.
func GenesisLink() Link { return Link{Hash: GenesisHash} }

// Spec declares the members of a chain's records that the hash input leaves out, besides "hash".
type Spec struct {
	// Excluded members are left out of the hash input and not represented in it.
	Excluded []string
	// Detached is the one member that is left out of the hash input and represented in it by
	// its digest, stored in the member Digest. Both are empty, or both are set.
	Detached string
	// Digest is the member that carries "sha256:" + hex(SHA-256(JCS(Detached))).
	Digest string
}

// EventLog is the spec of the local event log: the member local is excluded
// (guard-runtime §8.2 rule 1); there is no detached member.
func EventLog() Spec { return Spec{Excluded: []string{"local"}} }

// AuditLog is the spec of the audit log: payload is detached as payload_sha256 (ADR 0005
// decision 2).
func AuditLog() Spec { return Spec{Detached: "payload", Digest: "payload_sha256"} }

func (s Spec) validate() error {
	if (s.Detached == "") != (s.Digest == "") || (s.Detached != "" && s.Detached == s.Digest) {
		return fmt.Errorf("%w: a detached member needs a distinct digest member", ErrSpec)
	}

	if slices.Contains(s.Excluded, "") {
		return fmt.Errorf("%w: the empty member name cannot be left out of the hash input", ErrSpec)
	}

	names := append(slices.Clone(s.Excluded), s.Detached, s.Digest)
	for i, name := range names {
		if name == memberSeq || name == memberPrevHash || name == memberHash {
			return fmt.Errorf("%w: %s cannot be left out of the hash input", ErrSpec, name)
		}

		if name != "" && slices.Contains(names[i+1:], name) {
			return fmt.Errorf("%w: member %s is declared twice", ErrSpec, name)
		}
	}

	return nil
}

func (l Link) validate() error {
	ok := l.Seq >= 0 && l.Seq < math.MaxInt64 && isHash(l.Hash) && (l.Seq > 0 || l.Hash == GenesisHash)
	if !ok {
		return fmt.Errorf("%w: start link is not a seq and a sha256 hash, or seq 0 is not genesis", ErrSpec)
	}

	return nil
}

func isHash(s string) bool {
	hexPart, ok := strings.CutPrefix(s, "sha256:")
	if !ok || len(hexPart) != 64 {
		return false
	}

	return strings.Trim(hexPart, "0123456789abcdef") == ""
}

// digest renders the SHA-256 of b in the form of conventions §4.
func digest(b []byte) string {
	sum := sha256.Sum256(b)

	return "sha256:" + hex.EncodeToString(sum[:])
}

// recordHash returns the hash of a record given as its members: the digest of the JCS form of
// the record without hash, the excluded members and the detached member. members is not changed.
func (s Spec) recordHash(members map[string]json.RawMessage) (string, error) {
	hashed := maps.Clone(members)
	delete(hashed, memberHash)

	if s.Detached != "" {
		delete(hashed, s.Detached)
	}

	for _, name := range s.Excluded {
		delete(hashed, name)
	}

	raw, err := json.Marshal(hashed)
	if err != nil {
		return "", fmt.Errorf("chain: hash input: %w", err)
	}

	// encoding/json sorts by bytes and escapes HTML; Transform gives the RFC 8785 form.
	canonical, err := canon.Transform(raw)
	if err != nil {
		return "", fmt.Errorf("chain: hash input: %w", err)
	}

	return digest(canonical), nil
}

// Appender builds a chain one record at a time. It is not safe for concurrent use; the caller
// serialises appends (files, locks and rotation are the caller's, guard-runtime §8.5).
type Appender struct {
	spec Spec
	head Link
}

// NewAppender returns an appender whose next record follows head: GenesisLink for a new chain,
// or the stored head of an existing one.
func NewAppender(spec Spec, head Link) (*Appender, error) {
	if err := spec.validate(); err != nil {
		return nil, err
	}

	if err := head.validate(); err != nil {
		return nil, err
	}

	spec.Excluded = slices.Clone(spec.Excluded)

	return &Appender{spec: spec, head: head}, nil
}

// Append sets seq, prev_hash, the digest of the detached member and hash on a copy of record and
// returns the stored record as one line of canonical JSON, without the newline. The members seq,
// prev_hash, hash and the digest member of record are overwritten. A record without its
// detached member, or one that has no canonical form, is refused and the head does not move.
// Strings are hashed as given: the caller normalises them to NFC first (conventions §4).
func (a *Appender) Append(record map[string]any) ([]byte, error) {
	if a.head.Seq == math.MaxInt64 {
		return nil, fmt.Errorf("%w: sequence exhausted", ErrSpec)
	}

	out := maps.Clone(record)
	if out == nil {
		out = map[string]any{}
	}

	delete(out, memberHash)
	out[memberSeq] = a.head.Seq + 1
	out[memberPrevHash] = a.head.Hash

	if a.spec.Detached != "" {
		detached, ok := out[a.spec.Detached]
		if !ok {
			return nil, fmt.Errorf("%w: record has no member %s", ErrSpec, a.spec.Detached)
		}

		b, err := canon.Marshal(detached)
		if err != nil {
			return nil, fmt.Errorf("chain: %s: %w", a.spec.Detached, err)
		}

		out[a.spec.Digest] = digest(b)
	}

	members, err := membersOf(out)
	if err != nil {
		return nil, err
	}

	h, err := a.spec.recordHash(members)
	if err != nil {
		return nil, err
	}

	out[memberHash] = h

	line, err := canon.Marshal(out)
	if err != nil {
		return nil, fmt.Errorf("chain: record: %w", err)
	}

	if len(line) > MaxRecordBytes {
		return nil, fmt.Errorf("%w: record is larger than %d bytes", ErrSpec, MaxRecordBytes)
	}

	a.head = Link{Seq: a.head.Seq + 1, Hash: h}

	return line, nil
}

// Head is the position of the last appended record, or the start link before the first append.
func (a *Appender) Head() Link { return a.head }

func membersOf(record map[string]any) (map[string]json.RawMessage, error) {
	canonical, err := canon.Marshal(record)
	if err != nil {
		return nil, fmt.Errorf("chain: record: %w", err)
	}

	var members map[string]json.RawMessage
	if err := json.Unmarshal(canonical, &members); err != nil {
		return nil, fmt.Errorf("chain: record: %w", err)
	}

	return members, nil
}
