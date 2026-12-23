// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package chain

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"math/rand/v2"
	"strconv"
	"testing"
)

// checksFlag is the number of random chains per property run. The flag carries the name of
// pgregory.net/rapid's flag, so that a command written for rapid works unchanged; rapid itself is
// not a dependency of the module yet, and the flag is only registered when nothing else has.
// Each run draws a new seed and logs it; -chain.seed repeats a run. There is no shrinking.
const (
	checksFlag = "rapid.checks"
	seedFlag   = "chain.seed"
)

func TestMain(m *testing.M) {
	if flag.Lookup(checksFlag) == nil {
		flag.Int(checksFlag, 100, "number of random chains per property")
	}

	flag.Uint64(seedFlag, 0, "seed of the property generator; 0 draws a new one")
	m.Run()
}

// seed returns the -chain.seed value, or a new random seed when it is 0.
func seed(t *testing.T) uint64 {
	t.Helper()

	s, ok := flag.Lookup(seedFlag).Value.(flag.Getter).Get().(uint64)
	if !ok {
		t.Fatalf("-%s must be an unsigned integer", seedFlag)
	}

	for s == 0 {
		s = rand.Uint64() //nolint:gosec // G404: test generator seed, not a secret
	}

	return s
}

func checks(t *testing.T) int {
	t.Helper()

	n, ok := flag.Lookup(checksFlag).Value.(flag.Getter).Get().(int)
	if !ok || n < 1 {
		t.Fatalf("-%s must be a positive integer", checksFlag)
	}

	return n
}

// mutation kinds of the property.
const (
	mutModify = iota
	mutPayload
	mutRemove
	mutSwap
	mutRenumber
	mutDuplicate
	mutRelink
	mutKinds
)

// TestPropertySingleMutationDetectedAtItsSeq checks NFR-4.6 (SEC-30): for a random chain, one
// random modification, removal or reordering of a record is detected, and the reported seq is
// the position of the mutation. An intact chain verifies to the appender's head. The removal of
// the last record is not generated: truncation at the tail is not detectable from the chain
// alone (conventions §4.1).
func TestPropertySingleMutationDetectedAtItsSeq(t *testing.T) {
	t.Parallel()

	s, n := seed(t), checks(t)
	t.Logf("%d checks, -%s=%d", n, seedFlag, s)

	r := rand.New(rand.NewPCG(s, s)) //nolint:gosec // G404: seeded test generator, not a secret

	for i := range n {
		spec, from := EventLog(), GenesisLink()
		if r.IntN(2) == 0 {
			spec = AuditLog()
		}

		if r.IntN(3) == 0 {
			from = Link{Seq: int64(r.IntN(5000) + 1), Hash: "sha256:" + hex64(r)}
		}

		lines, head := genChain(t, r, spec, from)

		if got, err := verifyAll(spec, from, lines); err != nil || got != head {
			t.Fatalf("check %d (-%s=%d): intact chain = %+v, %v; want head %+v", i, seedFlag, s, got, err, head)
		}

		mutated, at, what := mutate(t, r, spec, lines, from.Seq)

		_, err := verifyAll(spec, from, mutated)

		var f *Failure
		if !errors.As(err, &f) || f.Seq != at {
			t.Fatalf("check %d (-%s=%d): %s at seq %d: verify = %v, want a failure at seq %d", i, seedFlag, s, what, at, err, at)
		}
	}
}

func hex64(r *rand.Rand) string {
	const digits = "0123456789abcdef"

	b := make([]byte, 64)
	for i := range b {
		b[i] = digits[r.IntN(16)]
	}

	return string(b)
}

// genChain builds a chain of 2 to 12 random records after from.
func genChain(t *testing.T, r *rand.Rand, spec Spec, from Link) ([][]byte, Link) {
	t.Helper()

	a, err := NewAppender(spec, from)
	if err != nil {
		t.Fatalf("NewAppender: %v", err)
	}

	n := 2 + r.IntN(11)
	lines := make([][]byte, 0, n)

	for range n {
		rec := map[string]any{
			"schema": "secruna.test/v1",
			"type":   "t." + strconv.Itoa(r.IntN(50)),
			"n":      r.IntN(1 << 20),
			"tags":   []any{"a", strconv.Itoa(r.IntN(9))},
		}
		if r.IntN(2) == 0 {
			rec["local"] = map[string]any{"level": "full", "x": r.IntN(100)}
		}

		if spec.Detached != "" {
			rec[spec.Detached] = map[string]any{"v": r.IntN(1000), "s": "ä€😀"}
		}

		line, err := a.Append(rec)
		if err != nil {
			t.Fatalf("Append: %v", err)
		}

		lines = append(lines, line)
	}

	return lines, a.Head()
}

// mutate applies one random mutation and returns the mutated chain, the seq at which
// verification must fail and a description.
func mutate(t *testing.T, r *rand.Rand, spec Spec, lines [][]byte, base int64) ([][]byte, int64, string) {
	t.Helper()

	n := len(lines)
	out := append([][]byte(nil), lines...)

	kind := r.IntN(mutKinds)
	if kind == mutPayload && spec.Detached == "" {
		kind = mutModify
	}

	switch kind {
	case mutPayload:
		k := r.IntN(n)
		rec := decode(t, out[k])
		rec[spec.Detached] = map[string]any{"v": -1}
		out[k] = encode(t, rec)

		return out, base + int64(k) + 1, "payload changed"
	case mutRemove:
		k := r.IntN(n - 1)

		return append(out[:k], out[k+1:]...), base + int64(k) + 1, "record removed"
	case mutSwap:
		k := r.IntN(n - 1)
		j := k + 1 + r.IntN(n-k-1)
		out[k], out[j] = out[j], out[k]

		return out, base + int64(k) + 1, "records swapped"
	case mutRenumber:
		k := r.IntN(n - 1)
		out = append(out[:k], out[k+1:]...)

		for i := k; i < len(out); i++ {
			rec := decode(t, out[i])
			rec["seq"] = json.Number(strconv.FormatInt(base+int64(i)+1, 10))
			out[i] = encode(t, rec)
		}

		return out, base + int64(k) + 1, "record removed and renumbered"
	case mutRelink:
		// The record after the removed one takes its seq and a matching hash: only its
		// prev_hash still shows the removal.
		k := r.IntN(n - 1)
		out = append(out[:k], out[k+1:]...)
		rec := decode(t, out[k])
		rec["seq"] = json.Number(strconv.FormatInt(base+int64(k)+1, 10))
		rehash(t, spec, rec)
		out[k] = encode(t, rec)

		return out, base + int64(k) + 1, "record removed, the next one renumbered and hashed again"
	case mutDuplicate:
		k := r.IntN(n)
		out = append(out[:k+1], append([][]byte{lines[k]}, out[k+1:]...)...)

		return out, base + int64(k) + 2, "record repeated"
	default:
		k := r.IntN(n)
		rec := decode(t, out[k])
		what := modifyMember(r, rec)
		out[k] = encode(t, rec)

		return out, base + int64(k) + 1, what
	}
}

// modifyMember changes one hashed member of rec, so that the record differs from the original.
func modifyMember(r *rand.Rand, rec map[string]any) string {
	switch r.IntN(8) {
	case 7:
		rec[""] = "member with the empty name"

		return "member with the empty name added"
	case 0:
		rec["n"] = json.Number(strconv.Itoa(-1 - r.IntN(10)))

		return "member n changed"
	case 1:
		rec["extra"] = true

		return "member added"
	case 2:
		delete(rec, "type")

		return "member removed"
	case 3:
		seq, _ := strconv.ParseInt(string(rec["seq"].(json.Number)), 10, 64)
		rec["seq"] = json.Number(strconv.FormatInt(seq+1+int64(r.IntN(3)), 10))

		return "seq changed"
	case 4:
		rec["prev_hash"] = "sha256:" + hex64(r)

		return "prev_hash changed"
	case 5:
		rec["hash"] = "sha256:" + hex64(r)

		return "hash changed"
	default:
		rec["tags"] = []any{"a", "changed"}

		return "nested member changed"
	}
}

// rehash sets the hash that the changed members of rec call for.
func rehash(t *testing.T, spec Spec, rec map[string]any) {
	t.Helper()

	members, err := membersOf(rec)
	if err != nil {
		t.Fatalf("membersOf: %v", err)
	}

	h, err := spec.recordHash(members)
	if err != nil {
		t.Fatalf("recordHash: %v", err)
	}

	rec["hash"] = h
}

func decode(t *testing.T, line []byte) map[string]any {
	t.Helper()

	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()

	var rec map[string]any
	if err := dec.Decode(&rec); err != nil {
		t.Fatalf("decode: %v", err)
	}

	return rec
}

func encode(t *testing.T, rec map[string]any) []byte {
	t.Helper()

	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	return b
}

// verifyAll verifies lines from from and returns the head, or the first failure.
func verifyAll(spec Spec, from Link, lines [][]byte) (Link, error) {
	v, err := NewVerifier(spec, from)
	if err != nil {
		return Link{}, err
	}

	for _, line := range lines {
		if _, err := v.Verify(line); err != nil {
			return Link{}, err
		}
	}

	res, err := v.Finish()

	return res.Head, err
}
