// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"strings"
	"testing"
)

func TestOwnTokenFormats(t *testing.T) {
	for _, prefix := range []string{"sct_", "sgw_"} {
		token := prefix + strings.Repeat("A1", 20)
		for _, text := range []string{"credential " + token + " end", `{"summary":"` + token + `"}`} {
			got := Default().Redact(text, FormLog)
			if strings.Contains(got, token) || !strings.Contains(got, "[REDACTED:secruna_token]") {
				t.Fatal("own credential not redacted")
			}
		}
	}
}
