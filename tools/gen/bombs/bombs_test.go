// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package bombs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
	"unicode/utf8"
)

// TestGenerate checks the property that makes each generated input a bomb,
// and that generation is a pure function of the name.
func TestGenerate(t *testing.T) {
	t.Parallel()

	props := map[string]func(b []byte) bool{
		JSONNesting: func(b []byte) bool {
			return bytes.Count(b, []byte{'['}) == NestingLevels && bytes.Count(b, []byte{']'}) == NestingLevels
		},
		TOMLNesting: func(b []byte) bool {
			return bytes.HasPrefix(b, []byte("a = [")) && bytes.Count(b, []byte{'['}) == NestingLevels
		},
		FileTooLarge: func(b []byte) bool { return len(b) == 5*1024*1024+1 && utf8.Valid(b) },
		SingleLine: func(b []byte) bool {
			return len(b) == 1024*1024 && !bytes.ContainsAny(b, "\r\n")
		},
		InvalidUTF8: func(b []byte) bool { return !utf8.Valid(b) && !bytes.Contains(b, []byte{0}) },
		GitIndex: func(b []byte) bool {
			return len(b) == 12+20 && string(b[:4]) == "DIRC" && binary.BigEndian.Uint32(b[8:12]) == 1<<31
		},
	}

	names := Names()
	if len(names) != len(props) {
		t.Fatalf("Names() has %d names, the test knows %d", len(names), len(props))
	}

	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			a, err := Generate(name)
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}

			b, _ := Generate(name)
			if !bytes.Equal(a, b) {
				t.Error("two generations differ")
			}

			if prop, ok := props[name]; !ok || !prop(a) {
				t.Errorf("the generated input (%d bytes) does not have the property of the bomb", len(a))
			}
		})
	}
}

func TestGenerateRefusesAnUnknownName(t *testing.T) {
	t.Parallel()

	if b, err := Generate("no-such-bomb"); b != nil || !errors.Is(err, ErrUnknown) {
		t.Errorf("Generate = %d bytes, %v; want ErrUnknown", len(b), err)
	}
}
