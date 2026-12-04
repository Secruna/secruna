// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/secrets"
)

func TestMarkdownLocationStrictLate(t *testing.T) {
	t.Parallel()
	for _, pointer := range []string{
		"/mcpServers/acme-tracker/env/ACME_API_KEY",
		"/mcpServers/acme-docs/headers/Authorization",
	} {
		t.Run(pointer, func(t *testing.T) {
			res := loadResult(t, sampleMarkdownResult)
			res.Findings[0].Location.Key = pointer
			data := []byte(renderMarkdown(t, res, MarkdownOptions{}))
			if !bytes.Contains(data, []byte(md(pointer))) {
				t.Fatal("escaped location pointer is missing")
			}
			var out bytes.Buffer
			diags, err := (SafeWriter{Stdout: &out, StrictLate: true}).ToStdout(t.Context(), Output{Format: "md", Data: data})
			if err != nil || len(diags) != 0 || !bytes.Equal(out.Bytes(), data) {
				t.Fatalf("location triggered late detection: diagnostics=%d error=%v", len(diags), err)
			}
		})
	}
}

func TestMarkdownStrictLateRejectsSecret(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewPCG(87, 1)) //nolint:gosec // G404: deterministic synthetic test values.
	for _, pattern := range []string{"openai_key", "password_pair", "bearer_literal"} {
		t.Run(pattern, func(t *testing.T) {
			value, _ := synthetic(r, pattern)
			res := loadResult(t, sampleMarkdownResult)
			res.Findings[0].Message = value
			data := []byte(renderMarkdown(t, res, MarkdownOptions{}))
			if !strings.Contains(string(data), value) || len(secrets.Detect(string(data), "")) == 0 {
				t.Fatal("negative control contains no detectable secret")
			}
			var out bytes.Buffer
			diags, err := (SafeWriter{Stdout: &out, StrictLate: true}).ToStdout(t.Context(), Output{Format: "md", Data: data})
			if !errors.Is(err, ErrLateRedaction) || len(diags) == 0 || out.Len() != 0 {
				t.Fatalf("secret was not refused: diagnostics=%d bytes=%d error=%v", len(diags), out.Len(), err)
			}
		})
	}
}
