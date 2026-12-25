// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package chain

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"

	"github.com/secruna/secruna/pkg/canon"
)

// Reason names why a record failed verification.
type Reason string

// Reasons of a Failure. The checks of one record run in this order: parse, seq, prev_hash,
// hash, detached member.
const (
	// ReasonParseError: the line is longer than MaxRecordBytes, has no canonical JSON form
	// (invalid JSON or UTF-8, duplicate member names, too deep), is not an object, or lacks an
	// integer seq, a string prev_hash or hash, or the string digest of the detached member; or
	// the detached member is absent and its digest is not a sha256 hash, so that nothing shows
	// what was erased.
	ReasonParseError Reason = "parse_error"
	// ReasonSeqGap: seq is larger than the previous seq + 1 (a removed or reordered record).
	ReasonSeqGap Reason = "seq_gap"
	// ReasonSeqRepeat: seq is not larger than the previous seq (a repeated or reordered record).
	ReasonSeqRepeat Reason = "seq_repeat"
	// ReasonPrevHashMismatch: prev_hash is not the previous record's hash (or the start link's).
	// A malformed prev_hash, hash or digest of a present member is a mismatch, not a parse error.
	ReasonPrevHashMismatch Reason = "prev_hash_mismatch"
	// ReasonHashMismatch: the recomputed hash is not the stored hash (a modified record).
	ReasonHashMismatch Reason = "hash_mismatch"
	// ReasonPayloadMismatch: the detached member is present and its digest is not the stored
	// digest. An absent detached member is not a failure: it is reported as erased.
	ReasonPayloadMismatch Reason = "payload_mismatch"
)

// ErrNoRecords is returned by Finish when the verifier saw no record: an empty chain is not
// evidence of an intact one. A caller that expects an empty remainder after a tombstone tests
// for it with errors.Is.
var ErrNoRecords = errors.New("chain: no record verified")

// Failure is the first record that failed verification. Seq is the position at which the
// chain broke: the seq that the record at that position should have carried (the previous
// seq + 1), whatever its own seq member says. The error text carries no input content.
type Failure struct {
	Seq    int64
	Reason Reason
	// Record is the number of the failing record among those given to the Verifier, from 1: its
	// line, when the caller verifies one file from its first line.
	Record int
	// Got is the record's own seq, or 0 when it carries no integer seq that can be read.
	Got int64
}

func (f *Failure) Error() string {
	return fmt.Sprintf("chain: record at seq %d: %s", f.Seq, f.Reason)
}

// Verified describes one record that verified.
type Verified struct {
	Seq  int64
	Hash string
	// Erased is true when the spec has a detached member and the record does not carry it.
	Erased bool
}

// Result summarises a verification.
type Result struct {
	// Head is the position of the last verified record (the start link when none was).
	Head Link
	// Records is the number of verified records; Erased the number of them whose detached
	// member was absent.
	Records int
	Erased  int
}

// Verifier verifies a chain one record at a time, so that a caller can verify a file of any
// size. It is not safe for concurrent use.
type Verifier struct {
	spec Spec
	res  Result
	fail *Failure
}

// NewVerifier returns a verifier whose first record must follow from: GenesisLink for a
// complete chain, or the tombstone or anchor of a pruned prefix (the seq and hash of the last
// pruned record).
func NewVerifier(spec Spec, from Link) (*Verifier, error) {
	if err := spec.validate(); err != nil {
		return nil, err
	}

	if err := from.validate(); err != nil {
		return nil, err
	}

	spec.Excluded = slices.Clone(spec.Excluded)

	return &Verifier{spec: spec, res: Result{Head: from}}, nil
}

// Verify checks the next record of the chain, one line without its newline. It returns a
// *Failure for the first record that does not verify, and the same *Failure for every later
// call: nothing verifies after a break.
func (v *Verifier) Verify(line []byte) (Verified, error) {
	if v.fail != nil {
		return Verified{}, v.fail
	}

	want := v.res.Head.Seq + 1

	rec, reason := v.check(line, want)
	if reason != "" {
		if v.res.Head.Seq == math.MaxInt64 {
			want = math.MaxInt64
		}

		v.fail = &Failure{Seq: want, Reason: reason, Record: v.res.Records + 1, Got: rec.Seq}

		return Verified{}, v.fail
	}

	v.res.Head = Link{Seq: rec.Seq, Hash: rec.Hash}
	v.res.Records++

	if rec.Erased {
		v.res.Erased++
	}

	return rec, nil
}

// check verifies one record against the head and returns it, or the reason of its failure with
// the record's own seq as far as it was read.
func (v *Verifier) check(line []byte, want int64) (Verified, Reason) {
	if len(line) > MaxRecordBytes || v.res.Head.Seq == math.MaxInt64 {
		return Verified{}, ReasonParseError
	}

	canonical, err := canon.Transform(line)
	if err != nil {
		return Verified{}, ReasonParseError
	}

	var members map[string]json.RawMessage
	if json.Unmarshal(canonical, &members) != nil || members == nil {
		return Verified{}, ReasonParseError
	}

	seq, seqErr := strconv.ParseInt(string(members[memberSeq]), 10, 64)
	if seqErr != nil {
		seq = 0 // ParseInt returns the nearest int64 for a number out of range.
	}

	failed := Verified{Seq: seq}
	prev, prevOK := stringMember(members, memberPrevHash)
	stored, hashOK := stringMember(members, memberHash)

	digestOK := true

	var storedDigest string
	if v.spec.Detached != "" {
		storedDigest, digestOK = stringMember(members, v.spec.Digest)
	}

	switch {
	case seqErr != nil || !prevOK || !hashOK || !digestOK:
		return failed, ReasonParseError
	case seq > want:
		return failed, ReasonSeqGap
	case seq < want:
		return failed, ReasonSeqRepeat
	case prev != v.res.Head.Hash:
		return failed, ReasonPrevHashMismatch
	}

	computed, err := v.spec.recordHash(members)
	if err != nil {
		return failed, ReasonParseError
	}

	if computed != stored {
		return failed, ReasonHashMismatch
	}

	rec := Verified{Seq: seq, Hash: stored}

	if v.spec.Detached != "" {
		detached, present := members[v.spec.Detached]

		switch {
		case !present && !isHash(storedDigest):
			return failed, ReasonParseError
		case !present:
			rec.Erased = true
		case digest(detached) != storedDigest: // detached is canonical: it is part of canonical.
			return failed, ReasonPayloadMismatch
		}
	}

	return rec, ""
}

func stringMember(members map[string]json.RawMessage, name string) (string, bool) {
	raw, ok := members[name]
	if !ok {
		return "", false
	}

	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", false
	}

	return s, true
}

// Finish returns the result of the verification: the first *Failure if there was one,
// ErrNoRecords if no record was verified, and the result otherwise.
func (v *Verifier) Finish() (Result, error) {
	switch {
	case v.fail != nil:
		return Result{}, v.fail
	case v.res.Records == 0:
		return v.res, ErrNoRecords
	default:
		return v.res, nil
	}
}
