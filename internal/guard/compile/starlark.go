// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ErrCodexAbsent reports that codex is not on PATH: the rules were not checked.
var ErrCodexAbsent = errors.New("codex is not installed; exec-policy rules not checked")

const (
	ownedBegin = "# >>> secruna (managed by secruna guard apply; do not edit) >>>"
	ownedEnd   = "# <<< secruna <<<"
)

// prefixRule is one forbidden Codex exec-policy rule: each pattern element is
// one token or a list of alternatives.
type prefixRule struct {
	Pattern       [][]string
	Justification string
}

// renderStarlark writes rules/secruna.rules (B.5.4): the ownership marker, the
// policy hash and one prefix_rule per rule, all with decision "forbidden".
func renderStarlark(hash string, rules []prefixRule) ([]byte, error) {
	hex, ok := strings.CutPrefix(hash, "sha256:")
	if !ok || len(hex) != 64 || strings.Trim(hex, "0123456789abcdef") != "" {
		return nil, fmt.Errorf("%w: policy hash", ErrInput)
	}
	var b bytes.Buffer
	b.WriteString(ownedBegin + "\n# policy " + hash + "\n\n")
	for _, r := range rules {
		elems := make([]string, 0, len(r.Pattern))
		for _, e := range r.Pattern {
			elems = append(elems, starlarkElem(e))
		}
		b.WriteString("prefix_rule(\n    pattern = [" + strings.Join(elems, ", ") + "],\n    decision = \"forbidden\",\n")
		b.WriteString("    justification = " + tomlString(r.Justification) + ",\n)\n")
	}
	b.WriteString(ownedEnd + "\n")
	return b.Bytes(), nil
}

func starlarkElem(alternatives []string) string {
	q := make([]string, 0, len(alternatives))
	for _, s := range alternatives {
		q = append(q, tomlString(s))
	}
	if len(q) == 1 {
		return q[0]
	}
	return "[" + strings.Join(q, ", ") + "]"
}

// renderTOMLRules writes the value of [rules] prefix_rules (B.5.5).
func renderTOMLRules(rules []prefixRule) string {
	var b strings.Builder
	b.WriteString("[\n")
	for _, r := range rules {
		elems := make([]string, 0, len(r.Pattern))
		for _, e := range r.Pattern {
			if len(e) == 1 {
				elems = append(elems, "{ token = "+tomlString(e[0])+" }")
				continue
			}
			elems = append(elems, "{ any_of = "+starlarkElem(e)+" }")
		}
		b.WriteString("  { pattern = [" + strings.Join(elems, ", ") + "], decision = \"forbidden\", justification = " + tomlString(r.Justification) + " },\n")
	}
	b.WriteString("]")
	return b.String()
}

// tomlString quotes s as a TOML basic string, which is also a valid Starlark
// string literal for the escapes it uses.
func tomlString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// tomlKey writes a bare TOML key when the name allows one, a quoted key otherwise.
func tomlKey(s string) string {
	if s == "" {
		return `""`
	}
	for _, r := range s {
		if !plainRune(r, "_-") {
			return tomlString(s)
		}
	}
	return s
}

// plainRune reports an ASCII letter or digit, or a rune of extra.
func plainRune(r rune, extra string) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(extra, r)
}

// ValidateRules checks a rules file with `codex execpolicy check --rules <temp
// file> -- true` (B.4, codex notes §2.2) within 5 s. It returns
// ErrCodexAbsent when codex is not on PATH; every other failure, including the
// timeout, is an error. Only a nil result means the Codex parser accepted it.
func ValidateRules(ctx context.Context, rules []byte) error {
	return validateRules(ctx, rules, 5*time.Second)
}

func validateRules(ctx context.Context, rules []byte, timeout time.Duration) error {
	bin, err := exec.LookPath("codex")
	if err != nil {
		return ErrCodexAbsent
	}
	dir, err := os.MkdirTemp("", "secruna-rules-")
	if err != nil {
		return fmt.Errorf("exec-policy check: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "secruna.rules")
	if err := os.WriteFile(path, rules, 0o600); err != nil {
		return fmt.Errorf("exec-policy check: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// The output is not echoed: it may quote the rules file.
	//nolint:gosec // G204: bin is codex from PATH (B.4); the arguments are fixed and the rules path is our temp file.
	if err := exec.CommandContext(ctx, bin, "execpolicy", "check", "--rules", path, "--", "true").Run(); err != nil {
		return fmt.Errorf("codex execpolicy check refused the rules: %w", err)
	}
	return nil
}
