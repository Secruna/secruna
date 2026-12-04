// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"strings"
	"testing"
)

func TestPRBaseSchema(t *testing.T) {
	good := `{"schema":"secruna.pr-base/v1","base":"` + strings.Repeat("a", 40) + `","files":[{"path":".secruna/scan.yaml","present":false}]}`
	for _, doc := range []string{good, strings.Replace(good, strings.Repeat("a", 40), strings.Repeat("B", 64), 1)} {
		if err := Validate("pr-base-v1", []byte(doc)); err != nil {
			t.Fatal(err)
		}
	}
	for _, doc := range []string{strings.Replace(good, `"present":false`, `"present":null`, 1), strings.Replace(good, `"present":false`, `"extra":false`, 1), strings.Replace(good, `"files":`, `"baseline":"","files":`, 1), strings.Replace(good, `"files":`, `"unknown":true,"files":`, 1), strings.Replace(good, strings.Repeat("a", 40), strings.Repeat("a", 41), 1)} {
		if err := Validate("pr-base-v1", []byte(doc)); err == nil {
			t.Fatal("invalid manifest accepted")
		}
	}
}
