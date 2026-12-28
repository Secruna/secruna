// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"strings"
	"testing"
)

// TestKeyedRedactionConsumedHint: the outer assignment must
// not consume the hint of an assignment inside its value and leave its tail.
func TestKeyedRedactionConsumedHint(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		"password =00000000",
		"password :00000000",
		"password :=00000000",
		"password =>00000000",
		"password\" =\"00000000\"",
		"password =${ACME:-00000000}",
		"password=password =00000000",
	} {
		key := "password"
		keyed := Detect(value, key)
		if len(keyed) == 0 {
			t.Fatal("regression input has no detected span")
		}
		for _, form := range []Form{FormLog, FormDisplay} {
			text := key + "=" + value
			set := Default()
			redact := func(s string) string { return set.Redact(s, form) }
			if err := checkKeyedRedaction(value, key, keyed, redact, form); err != nil {
				t.Fatal(err)
			}
			out := redact(text)
			if strings.Contains(out, "00000000") {
				t.Fatal("nested assignment value survived redaction")
			}
			padded := strings.Repeat(". ", 240) + text
			for limit := 480; limit <= 560; limit++ {
				full, tokens := set.redact(padded, "", form)
				short := set.RedactLimit(padded, form, limit)
				if len(short) > limit || !strings.HasPrefix(full, short) || strings.Contains(short, "00000000") {
					t.Fatal("nested assignment survived truncation or exceeded its limit")
				}
				for _, token := range tokens {
					if token[0] < len(short) && len(short) < token[1] {
						t.Fatal("truncation split a replacement token")
					}
				}
			}
		}
	}
}

func TestKeyedRedactionConsumedHintSwitches(t *testing.T) {
	t.Parallel()
	for _, config := range []struct{ disable, allow []string }{
		{disable: []string{"password_pair"}},
		{allow: []string{Fingerprint("password"), Fingerprint("00000000")}},
	} {
		set, err := NewSet(Patterns(), nil, config.disable, config.allow)
		if err != nil {
			t.Fatal(err)
		}
		text := "password=password =00000000"
		if len(set.Detect(text, "")) != 0 {
			t.Fatal("disabled or allow-listed findings were reported")
		}
		for _, form := range []Form{FormLog, FormDisplay} {
			if out := set.Redact(text, form); strings.Contains(out, "00000000") {
				t.Fatal("disabled or allow-listed value survived redaction")
			}
			out, err := set.RedactJSON(`{"password":"password =00000000"}`, form)
			if err != nil || strings.Contains(out, "00000000") {
				t.Fatal("nested assignment survived structured redaction")
			}
		}
	}
}
