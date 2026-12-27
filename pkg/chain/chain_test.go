// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package chain

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"strings"
	"testing"
)

// TestGenesis is the all-zero genesis prev_hash of conventions §4.1.
func TestGenesis(t *testing.T) {
	t.Parallel()

	if want := "sha256:" + strings.Repeat("0", 64); GenesisHash != want || GenesisLink() != (Link{Hash: want}) {
		t.Errorf("genesis = %q, %+v; want %q at seq 0", GenesisHash, GenesisLink(), want)
	}
}

// TestHashIsSHA256OfJCSWithoutHash pins the hash construction on a record whose JCS form is
// written out by hand: members sorted, no white space, hash, excluded and detached members left
// out, the digest of the detached member in.
func TestHashIsSHA256OfJCSWithoutHash(t *testing.T) {
	t.Parallel()

	a, err := NewAppender(AuditLog(), GenesisLink())
	if err != nil {
		t.Fatalf("NewAppender: %v", err)
	}

	line, err := a.Append(map[string]any{"type": "x.y", "payload": map[string]any{"b": 1, "a": "é"}})
	if err != nil {
		t.Fatalf("Append: %v", err)
	}

	// The JCS form of the payload, and of the hashed record that carries its digest.
	hashed := `{"payload_sha256":"` + sha([]byte(`{"a":"é","b":1}`)) + `","prev_hash":"` + GenesisHash +
		`","seq":1,"type":"x.y"}`
	if want := sha([]byte(hashed)); a.Head().Hash != want || a.Head().Seq != 1 {
		t.Errorf("head = %+v, want seq 1 and %s (sha256 of %s)", a.Head(), want, hashed)
	}

	if !bytes.Contains(line, []byte(`"payload":{"a":"é","b":1}`)) || !bytes.Contains(line, []byte(a.Head().Hash)) {
		t.Errorf("stored line %s lacks the payload or the hash", line)
	}
}

func sha(b []byte) string {
	sum := sha256.Sum256(b)

	return "sha256:" + hex.EncodeToString(sum[:])
}

// TestAppendThenVerify builds chains of both kinds from genesis and from a tombstone, and
// verifies them back to the appender's head.
func TestAppendThenVerify(t *testing.T) {
	t.Parallel()

	tombstone := Link{Seq: 1000, Hash: "sha256:" + strings.Repeat("ab", 32)}

	for _, tc := range []struct {
		name string
		spec Spec
		from Link
	}{
		{"event log from genesis", EventLog(), GenesisLink()},
		{"audit log from genesis", AuditLog(), GenesisLink()},
		{"audit log from a tombstone at seq 1000", AuditLog(), tombstone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			a, err := NewAppender(tc.spec, tc.from)
			if err != nil {
				t.Fatalf("NewAppender: %v", err)
			}

			v, err := NewVerifier(tc.spec, tc.from)
			if err != nil {
				t.Fatalf("NewVerifier: %v", err)
			}

			for i := range 3 {
				rec := map[string]any{"schema": "secruna.test/v1", "i": i, "local": map[string]any{"x": i}}
				if tc.spec.Detached != "" {
					rec["payload"] = map[string]any{"i": i}
				}

				line, err := a.Append(rec)
				if err != nil {
					t.Fatalf("Append: %v", err)
				}

				got, err := v.Verify(line)
				if err != nil || got.Seq != tc.from.Seq+int64(i)+1 || got.Erased {
					t.Fatalf("Verify(%s) = %+v, %v", line, got, err)
				}
			}

			res, err := v.Finish()
			if err != nil || res.Head != a.Head() || res.Records != 3 || res.Head.Seq != tc.from.Seq+3 {
				t.Errorf("Finish = %+v, %v; want head %+v and 3 records", res, err, a.Head())
			}
		})
	}
}

// TestEmptyMemberNameIsHashed: the member whose name is "" is part of the hash input of a chain
// without a detached member, so that changing it is detected (conventions §4.1).
func TestEmptyMemberNameIsHashed(t *testing.T) {
	t.Parallel()

	for _, spec := range []Spec{EventLog(), AuditLog()} {
		a, err := NewAppender(spec, GenesisLink())
		if err != nil {
			t.Fatalf("NewAppender: %v", err)
		}

		line, err := a.Append(map[string]any{"": "a", "payload": 1})
		if err != nil {
			t.Fatalf("Append: %v", err)
		}

		mod := bytes.Replace(line, []byte(`"":"a"`), []byte(`"":"b"`), 1)

		v, err := NewVerifier(spec, GenesisLink())
		if err != nil {
			t.Fatalf("NewVerifier: %v", err)
		}

		var f *Failure
		if _, err := v.Verify(mod); !errors.As(err, &f) || f.Reason != ReasonHashMismatch {
			t.Errorf("spec %+v: Verify of a changed empty-name member = %v, want hash_mismatch", spec, err)
		}
	}
}

// TestAppendRefusesARecordWithoutItsDetachedMember: an audit record is appended with its payload.
func TestAppendRefusesARecordWithoutItsDetachedMember(t *testing.T) {
	t.Parallel()

	a, err := NewAppender(AuditLog(), GenesisLink())
	if err != nil {
		t.Fatalf("NewAppender: %v", err)
	}

	if _, err := a.Append(map[string]any{"type": "x.y"}); err == nil {
		t.Error("Append without payload succeeded")
	}

	if a.Head() != GenesisLink() {
		t.Errorf("head moved to %+v after a refused append", a.Head())
	}
}

// TestAppendRefusesARecordAboveTheLimit: Append stores a line of exactly MaxRecordBytes, which
// verifies, and refuses one more byte without moving the head, so that it never writes a record
// that Verify refuses for its size.
func TestAppendRefusesARecordAboveTheLimit(t *testing.T) {
	t.Parallel()

	a, err := NewAppender(EventLog(), GenesisLink())
	if err != nil {
		t.Fatalf("NewAppender: %v", err)
	}

	empty, err := a.Append(map[string]any{"text": ""})
	if err != nil {
		t.Fatalf("Append: %v", err)
	}

	// The second record has the same members, and a seq of as many digits as the first.
	fill, head := MaxRecordBytes-len(empty), a.Head()

	line, err := a.Append(map[string]any{"text": strings.Repeat("a", fill+1)})
	if !errors.Is(err, ErrSpec) || line != nil || a.Head() != head {
		t.Fatalf("Append above the limit: %d bytes, error %v, head %+v; want ErrSpec and head %+v", len(line), err, a.Head(), head)
	}

	line, err = a.Append(map[string]any{"text": strings.Repeat("a", fill)})
	if err != nil || len(line) != MaxRecordBytes {
		t.Fatalf("Append at the limit: %d bytes, error %v; want %d bytes", len(line), err, MaxRecordBytes)
	}

	if got, err := verifyAll(EventLog(), GenesisLink(), [][]byte{empty, line}); err != nil || got != a.Head() {
		t.Errorf("Verify at the limit = %+v, %v; want head %+v", got, err, a.Head())
	}
}

func TestAppendRefusesSeqOverflow(t *testing.T) {
	t.Parallel()

	for _, spec := range []Spec{EventLog(), AuditLog()} {
		// Inject an exhausted head: canon currently rejects MaxInt64 as an
		// inexact JCS number, so ordinary appends cannot reach this state.
		head := Link{Seq: math.MaxInt64, Hash: GenesisHash}
		a := &Appender{spec: spec, head: head}
		for range 2 {
			line, err := a.Append(map[string]any{"payload": map[string]any{}})
			if !errors.Is(err, ErrSpec) || line != nil {
				t.Errorf("Append at exhausted head: error = %v, returned record = %t; want ErrSpec and no record", err, line != nil)
			}

			if a.Head() != head {
				t.Errorf("head moved after refused append: got %+v, want %+v", a.Head(), head)
			}
		}
	}
}

// TestAppendKeepsStringsAsGiven: Append does not normalise to NFC, so the two spellings of one
// text are two records with two hashes; normalising is the producer's.
func TestAppendKeepsStringsAsGiven(t *testing.T) {
	t.Parallel()

	hashes := map[string]bool{}

	for _, text := range []string{"\u00e9", "e\u0301"} {
		a, err := NewAppender(EventLog(), GenesisLink())
		if err != nil {
			t.Fatalf("NewAppender: %v", err)
		}

		line, err := a.Append(map[string]any{"text": text})
		if err != nil {
			t.Fatalf("Append: %v", err)
		}

		if !bytes.Contains(line, []byte(`"text":"`+text+`"`)) {
			t.Errorf("stored line %s does not hold %+q as given", line, text)
		}

		hashes[a.Head().Hash] = true
	}

	if len(hashes) != 2 {
		t.Errorf("%d hashes for two spellings, want 2", len(hashes))
	}
}

// TestInvalidStartOrSpecIsRefused: a start link or a spec that cannot describe a chain is an
// error, never a verifier that passes.
func TestInvalidStartOrSpecIsRefused(t *testing.T) {
	t.Parallel()

	good := "sha256:" + strings.Repeat("0a", 32)

	for _, tc := range []struct {
		name string
		spec Spec
		from Link
	}{
		{"negative seq", EventLog(), Link{Seq: -1, Hash: good}},
		{"hash without prefix", EventLog(), Link{Seq: 3, Hash: strings.Repeat("0a", 32)}},
		{"upper-case hash", EventLog(), Link{Seq: 3, Hash: strings.ToUpper(good)}},
		{"short hash", EventLog(), Link{Seq: 3, Hash: good[:20]}},
		{"seq 0 that is not genesis", EventLog(), Link{Seq: 0, Hash: good}},
		{"seq that no record can follow", EventLog(), Link{Seq: math.MaxInt64, Hash: good}},
		{"detached member without digest", Spec{Detached: "payload"}, GenesisLink()},
		{"digest without detached member", Spec{Digest: "payload_sha256"}, GenesisLink()},
		{"excluded seq", Spec{Excluded: []string{"seq"}}, GenesisLink()},
		{"detached hash", Spec{Detached: "hash", Digest: "d"}, GenesisLink()},
		{"digest equal to detached", Spec{Detached: "p", Digest: "p"}, GenesisLink()},
		{"excluded empty name", Spec{Excluded: []string{""}}, GenesisLink()},
	} {
		if _, err := NewVerifier(tc.spec, tc.from); err == nil {
			t.Errorf("%s: NewVerifier succeeded", tc.name)
		}

		if _, err := NewAppender(tc.spec, tc.from); err == nil {
			t.Errorf("%s: NewAppender succeeded", tc.name)
		}
	}
}

// TestVerifyFailsClosed covers the parse_error cases, the sticky first failure, a verifier that
// saw no record, and error messages that never echo the input.
func TestVerifyFailsClosed(t *testing.T) {
	t.Parallel()

	a, err := NewAppender(AuditLog(), GenesisLink())
	if err != nil {
		t.Fatalf("NewAppender: %v", err)
	}

	first, err := a.Append(map[string]any{"type": "x.y", "payload": map[string]any{}})
	if err != nil {
		t.Fatalf("Append: %v", err)
	}

	const marker = "SECRET-MARKER"
	// Whitespace preserves the complete record and its hash. At the limit it
	// verifies; one more byte must fail solely because of the size check.
	atLimit := string(first) + strings.Repeat(" ", MaxRecordBytes-len(first))
	for _, line := range []string{string(first), atLimit} {
		if head, err := verifyAll(AuditLog(), GenesisLink(), [][]byte{[]byte(line)}); err != nil || head != a.Head() {
			t.Fatalf("valid control record: head = %+v, error = %v; want %+v", head, err, a.Head())
		}
	}

	for _, tc := range []struct {
		name   string
		line   string
		reason Reason
	}{
		{"not JSON", `{"` + marker, ReasonParseError},
		{"not an object", `["` + marker + `"]`, ReasonParseError},
		{"duplicate member", strings.Replace(string(first), `"seq":1`, `"seq":1,"seq":1`, 1), ReasonParseError},
		{"duplicate conflicting member", strings.Replace(string(first), `"seq":1`, `"seq":2,"seq":1`, 1), ReasonParseError},
		{"no seq", `{"prev_hash":"` + GenesisHash + `","hash":"` + GenesisHash + `","payload_sha256":"x"}`, ReasonParseError},
		{"seq not an integer", `{"seq":"1","prev_hash":"` + GenesisHash + `","hash":"h","payload_sha256":"x"}`, ReasonParseError},
		{"seq fraction", `{"seq":1.5,"prev_hash":"` + GenesisHash + `","hash":"h","payload_sha256":"x"}`, ReasonParseError},
		{"no hash", `{"seq":1,"prev_hash":"` + GenesisHash + `","payload_sha256":"x"}`, ReasonParseError},
		{"no prev_hash", `{"seq":1,"hash":"h","payload_sha256":"x"}`, ReasonParseError},
		{"no digest", `{"seq":1,"prev_hash":"` + GenesisHash + `","hash":"h","m":"` + marker + `"}`, ReasonParseError},
		{"too large", atLimit + " ", ReasonParseError},
	} {
		v, err := NewVerifier(AuditLog(), GenesisLink())
		if err != nil {
			t.Fatalf("NewVerifier: %v", err)
		}

		_, err = v.Verify([]byte(tc.line))

		var f *Failure
		if !errors.As(err, &f) || f.Seq != 1 || f.Reason != tc.reason {
			t.Errorf("%s: Verify = %v, want %s at seq 1", tc.name, err, tc.reason)

			continue
		}

		if strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), "aaaa") {
			t.Errorf("%s: error %q echoes the input", tc.name, err)
		}

		// The first failure is sticky: a valid record after it does not verify.
		if _, again := v.Verify(first); !errors.As(again, &f) || f.Seq != 1 || f.Reason != tc.reason {
			t.Errorf("%s: Verify after a failure = %v, want the first failure", tc.name, again)
		}

		if _, fin := v.Finish(); !errors.As(fin, &f) || f.Reason != tc.reason {
			t.Errorf("%s: Finish = %v, want the first failure", tc.name, fin)
		}
	}

	v, err := NewVerifier(EventLog(), GenesisLink())
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	if _, err := v.Finish(); !errors.Is(err, ErrNoRecords) {
		t.Errorf("Finish without records = %v, want ErrNoRecords", err)
	}
}

// TestFailureLocatesTheRecord: a Failure carries the number of the record among those given to the
// verifier and the record's own seq, next to the position where the chain broke.
func TestFailureLocatesTheRecord(t *testing.T) {
	t.Parallel()

	from := Link{Seq: 1000, Hash: "sha256:" + strings.Repeat("ab", 32)}
	lines := auditLines(t, from, 3)

	for _, tc := range []struct {
		name  string
		lines [][]byte
		want  Failure
	}{
		{"removed", [][]byte{lines[0], lines[2]}, Failure{Seq: 1002, Reason: ReasonSeqGap, Record: 2, Got: 1003}},
		{"repeated", [][]byte{lines[0], lines[1], lines[0]}, Failure{Seq: 1003, Reason: ReasonSeqRepeat, Record: 3, Got: 1001}},
		{
			"modified",
			[][]byte{lines[0], bytes.Replace(lines[1], []byte("x.y"), []byte("x.z"), 1)},
			Failure{Seq: 1002, Reason: ReasonHashMismatch, Record: 2, Got: 1002},
		},
		{"no hash", [][]byte{[]byte(`{"seq":1007}`)}, Failure{Seq: 1001, Reason: ReasonParseError, Record: 1, Got: 1007}},
		{"no seq", [][]byte{lines[0], []byte(`{}`)}, Failure{Seq: 1002, Reason: ReasonParseError, Record: 2}},
		{"seq above int64", [][]byte{[]byte(`{"seq":1e20}`)}, Failure{Seq: 1001, Reason: ReasonParseError, Record: 1}},
		{"not JSON", [][]byte{[]byte(`{"seq":1001`)}, Failure{Seq: 1001, Reason: ReasonParseError, Record: 1}},
	} {
		_, err := verifyAll(AuditLog(), from, tc.lines)

		var f *Failure
		if !errors.As(err, &f) {
			t.Errorf("%s: error = %v, want a *Failure", tc.name, err)

			continue
		}

		if *f != tc.want {
			t.Errorf("%s: failure at record %d with seq %d: %v; want %+v", tc.name, f.Record, f.Got, f, tc.want)
		}
	}
}

// TestOnlyPrevHashShowsARelinkedRemoval: when the record after a removed one takes its seq and a
// matching hash, prev_hash is the only member that shows the removal. The same record verifies
// after a link that carries its prev_hash.
func TestOnlyPrevHashShowsARelinkedRemoval(t *testing.T) {
	t.Parallel()

	from := Link{Seq: 1000, Hash: "sha256:" + strings.Repeat("ab", 32)}

	rec := decode(t, auditLines(t, from, 2)[1])
	rec["seq"] = from.Seq + 1
	rehash(t, AuditLog(), rec)
	line := [][]byte{encode(t, rec)}

	_, err := verifyAll(AuditLog(), from, line)

	var f *Failure
	if !errors.As(err, &f) || f.Seq != 1001 || f.Reason != ReasonPrevHashMismatch {
		t.Errorf("Verify after the removal = %v, want prev_hash_mismatch at seq 1001", err)
	}

	prev, ok := rec["prev_hash"].(string)
	if !ok {
		t.Fatal("record has no prev_hash")
	}

	if _, err := verifyAll(AuditLog(), Link{Seq: from.Seq, Hash: prev}, line); err != nil {
		t.Errorf("Verify after its own prev_hash = %v, want no failure", err)
	}
}

// TestVerifyRefusesSeqOverflow injects the head that no record can follow: every record fails,
// and the reported seq does not wrap around.
func TestVerifyRefusesSeqOverflow(t *testing.T) {
	t.Parallel()

	line := auditLines(t, GenesisLink(), 1)[0]
	v := &Verifier{spec: AuditLog(), res: Result{Head: Link{Seq: math.MaxInt64, Hash: GenesisHash}}}

	for range 2 {
		var f *Failure
		if _, err := v.Verify(line); !errors.As(err, &f) || f.Seq != math.MaxInt64 || f.Reason != ReasonParseError {
			t.Errorf("Verify at the last seq = %v, want parse_error at seq %d", err, int64(math.MaxInt64))
		}
	}
}

// TestMalformedHashStringsFail: a hash, prev_hash or digest that is not "sha256:" and 64
// lower-case hex digits never verifies. Where a value to compare it with exists it is a mismatch;
// the digest of an erased member has none and is a parse_error.
func TestMalformedHashStringsFail(t *testing.T) {
	t.Parallel()

	line := auditLines(t, GenesisLink(), 1)[0]

	for _, bad := range []string{"", "x", strings.Repeat("0", 64), "sha256:" + strings.Repeat("AB", 32), GenesisHash + "0"} {
		for _, tc := range []struct {
			name string
			edit func(rec map[string]any)
			want Reason
		}{
			{"hash", func(rec map[string]any) { rec["hash"] = bad }, ReasonHashMismatch},
			{"prev_hash", func(rec map[string]any) {
				rec["prev_hash"] = bad
				rehash(t, AuditLog(), rec)
			}, ReasonPrevHashMismatch},
			{"digest of a present payload", func(rec map[string]any) {
				rec["payload_sha256"] = bad
				rehash(t, AuditLog(), rec)
			}, ReasonPayloadMismatch},
			{"digest of an erased payload", func(rec map[string]any) {
				rec["payload_sha256"] = bad
				delete(rec, "payload")
				rehash(t, AuditLog(), rec)
			}, ReasonParseError},
		} {
			rec := decode(t, line)
			tc.edit(rec)

			_, err := verifyAll(AuditLog(), GenesisLink(), [][]byte{encode(t, rec)})

			var f *Failure
			if !errors.As(err, &f) || f.Reason != tc.want {
				t.Errorf("%s %q: Verify = %v, want %s", tc.name, bad, err, tc.want)
			}
		}
	}
}

// auditLines appends n audit records after from and returns their lines.
func auditLines(tb testing.TB, from Link, n int) [][]byte {
	tb.Helper()

	a, err := NewAppender(AuditLog(), from)
	if err != nil {
		tb.Fatalf("NewAppender: %v", err)
	}

	lines := make([][]byte, 0, n)

	for i := range n {
		line, err := a.Append(map[string]any{"type": "x.y", "payload": map[string]any{"i": i, "text": "ä€😀"}})
		if err != nil {
			tb.Fatalf("Append: %v", err)
		}

		lines = append(lines, line)
	}

	return lines
}

// BenchmarkAppend is the cost of one audit record on the writing side.
func BenchmarkAppend(b *testing.B) {
	a, err := NewAppender(AuditLog(), GenesisLink())
	if err != nil {
		b.Fatalf("NewAppender: %v", err)
	}

	rec := map[string]any{"type": "x.y", "payload": map[string]any{"text": strings.Repeat("a", 512)}}

	b.ReportAllocs()

	for b.Loop() {
		if _, err := a.Append(rec); err != nil {
			b.Fatalf("Append: %v", err)
		}
	}
}

// BenchmarkVerify is the cost of a chain of 1000 audit records on the verifying side.
func BenchmarkVerify(b *testing.B) {
	lines := auditLines(b, GenesisLink(), 1000)

	size := 0
	for _, line := range lines {
		size += len(line)
	}

	b.SetBytes(int64(size))
	b.ReportAllocs()

	for b.Loop() {
		if _, err := verifyAll(AuditLog(), GenesisLink(), lines); err != nil {
			b.Fatalf("Verify: %v", err)
		}
	}
}

// FuzzVerify: arbitrary lines never panic, and a chain that verifies has a head whose seq counts
// its records.
func FuzzVerify(f *testing.F) {
	a, err := NewAppender(AuditLog(), GenesisLink())
	if err != nil {
		f.Fatalf("NewAppender: %v", err)
	}

	line, err := a.Append(map[string]any{"type": "x.y", "payload": map[string]any{"k": []any{1, "v"}}})
	if err != nil {
		f.Fatalf("Append: %v", err)
	}

	f.Add(line)
	f.Add(append(append(line, '\n'), line...))
	f.Add([]byte(`{"seq":1,"prev_hash":"` + GenesisHash + `","hash":"x","local":{},"payload_sha256":"y"}`))
	f.Add([]byte(`{"seq":1e400}`))
	f.Add([]byte(`{"seq":1e20}`))
	f.Add([]byte(`{"seq":1,"seq":1}`))

	chained := auditLines(f, GenesisLink(), 3)
	f.Add(bytes.Join(chained, []byte("\n")))
	f.Add(bytes.Join(chained, []byte("\r\n")))
	f.Add(bytes.Join([][]byte{chained[0], chained[2], chained[1]}, []byte("\n")))
	// An erased payload, and one whose digest is not a digest.
	f.Add(bytes.Replace(chained[0], []byte(`"payload":{"i":0,"text":"ä€😀"},`), nil, 1))
	f.Add([]byte(`{"hash":"` + GenesisHash + `","payload_sha256":"x","prev_hash":"` + GenesisHash + `","seq":1}`))
	f.Add([]byte("[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[["))

	f.Fuzz(func(t *testing.T, data []byte) {
		for _, spec := range []Spec{EventLog(), AuditLog()} {
			v, err := NewVerifier(spec, GenesisLink())
			if err != nil {
				t.Fatalf("NewVerifier: %v", err)
			}

			n := 0

			for l := range bytes.SplitSeq(data, []byte("\n")) {
				if _, err := v.Verify(l); err != nil {
					break
				}

				n++
			}

			res, err := v.Finish()
			if err == nil && (res.Records != n || res.Head.Seq != int64(n)) {
				t.Fatalf("Finish = %+v after %d verified lines", res, n)
			}
		}
	})
}
