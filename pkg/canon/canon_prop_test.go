// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package canon

import (
	"bytes"
	"encoding/json"
	"math"
	"math/rand/v2"
	"strconv"
	"testing"
)

// propIterations is the number of generated documents per property. The generator is seeded
// with a constant, so that every run checks the same documents.
const propIterations = 500

// alphabet mixes ASCII, control characters, characters that sort differently in UTF-8 and
// UTF-16, and a character outside the Basic Multilingual Plane.
const alphabet = "abB1 \"\\/\n\x01\x7f\u0080\u00f6\u20ac\u2028\ufb33\ufffd\U0001F600"

func genString(r *rand.Rand) string {
	chars := []rune(alphabet)
	rs := make([]rune, r.IntN(5))
	for i := range rs {
		rs[i] = chars[r.IntN(len(chars))]
	}
	return string(rs)
}

func genNumber(r *rand.Rand) float64 {
	switch r.IntN(3) {
	case 0:
		return float64(r.IntN(2001) - 1000)
	case 1:
		return r.NormFloat64() * math.Pow(10, float64(r.IntN(60)-30))
	default:
		for {
			f := math.Float64frombits(r.Uint64())
			if !math.IsNaN(f) && !math.IsInf(f, 0) {
				return f
			}
		}
	}
}

// genValue returns a random JSON value as decoded by encoding/json into any.
func genValue(r *rand.Rand, depth int) any {
	k := r.IntN(7)
	if depth > 3 {
		k = r.IntN(4)
	}
	switch k {
	case 0:
		return nil
	case 1:
		return r.IntN(2) == 0
	case 2:
		return genNumber(r)
	case 3:
		return genString(r)
	case 4, 5:
		m := map[string]any{}
		for range r.IntN(5) {
			m[genString(r)] = genValue(r, depth+1)
		}
		return m
	default:
		a := make([]any, r.IntN(4))
		for i := range a {
			a[i] = genValue(r, depth+1)
		}
		return a
	}
}

func space(r *rand.Rand, b *bytes.Buffer) {
	for range r.IntN(3) {
		b.WriteByte(" \t\n\r"[r.IntN(4)])
	}
}

func writeString(t *testing.T, r *rand.Rand, b *bytes.Buffer, s string) {
	t.Helper()
	if r.IntN(2) == 0 {
		// Every character as a \u escape (surrogate pairs outside the BMP).
		b.WriteByte('"')
		for _, c := range s {
			if c > 0xffff {
				c -= 0x10000
				b.WriteString(`\u` + strconv.FormatInt(int64(0xd800+(c>>10)), 16) + `\u` + strconv.FormatInt(int64(0xdc00+(c&0x3ff)), 16))
				continue
			}
			b.WriteString(`\u` + leftPad(strconv.FormatInt(int64(c), 16)))
		}
		b.WriteByte('"')
		return
	}
	enc, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	b.Write(enc)
}

func leftPad(h string) string {
	for len(h) < 4 {
		h = "0" + h
	}
	return h
}

// writeJSON writes v as JSON text with random member order, white space, string escapes and
// number notation.
func writeJSON(t *testing.T, r *rand.Rand, b *bytes.Buffer, v any) {
	t.Helper()
	space(r, b)
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case float64:
		b.WriteString(strconv.FormatFloat(x, "eEg"[r.IntN(3)], -1, 64))
	case string:
		writeString(t, r, b, x)
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			writeJSON(t, r, b, e)
		}
		space(r, b)
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		r.Shuffle(len(keys), func(i, j int) { keys[i], keys[j] = keys[j], keys[i] })
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			space(r, b)
			writeString(t, r, b, k)
			space(r, b)
			b.WriteByte(':')
			writeJSON(t, r, b, x[k])
		}
		space(r, b)
		b.WriteByte('}')
	default:
		t.Fatalf("unexpected generated type %T", v)
	}
	space(r, b)
}

// TestPropertyTransform checks, over generated documents: Transform is idempotent; two texts
// of the same value with different member order, white space, escapes and number notation
// give the same bytes; and Marshal of the value gives the same bytes as Transform of the text.
func TestPropertyTransform(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewPCG(8785, 1)) //nolint:gosec // G404: deterministic test generator, not a secret
	for i := range propIterations {
		v := genValue(r, 0)
		var t1, t2 bytes.Buffer
		writeJSON(t, r, &t1, v)
		writeJSON(t, r, &t2, v)

		out1, err := Transform(t1.Bytes())
		if err != nil {
			t.Fatalf("doc %d: Transform(%q): %v", i, t1.Bytes(), err)
		}
		again, err := Transform(out1)
		if err != nil || !bytes.Equal(again, out1) {
			t.Fatalf("doc %d: not idempotent: Transform(%q) = %q, %v", i, out1, again, err)
		}
		out2, err := Transform(t2.Bytes())
		if err != nil {
			t.Fatalf("doc %d: Transform(%q): %v", i, t2.Bytes(), err)
		}
		if !bytes.Equal(out1, out2) {
			t.Fatalf("doc %d: order changed the output:\n%q -> %q\n%q -> %q", i, t1.Bytes(), out1, t2.Bytes(), out2)
		}
		m, err := Marshal(v)
		if err != nil {
			t.Fatalf("doc %d: Marshal: %v", i, err)
		}
		if !bytes.Equal(m, out1) {
			t.Fatalf("doc %d: Marshal = %q, Transform = %q", i, m, out1)
		}
	}
}
