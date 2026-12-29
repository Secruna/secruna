// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package secrets

import "strings"

// placeholderExprs returns the reference and placeholder expressions of
// guard-classification §8.3 (scan-rules-catalogue §2.2).
func placeholderExprs() []string {
	return []string{
		`^$`,
		`^\$\{[^}]*\}$`,
		`^\$[A-Za-z_][A-Za-z0-9_]*$`,
		`^\$\{\{[^}]*\}\}$`,
		`^%[A-Za-z_][A-Za-z0-9_]*%$`,
		`^<[^>]*>$`,
		// YOUR_ or your- (in any case) followed by one-case words; a literal
		// that only starts with your- is checked as a secret.
		`^(?i:your)[_-](?:[A-Z0-9_-]*|[a-z0-9_-]*)$`,
		// The whole value is runs of x (xxxx, XXX-XXX); a literal that only
		// starts with xxx is checked as a secret.
		`(?i)^x{3,}(?:[-_]x{3,})*$`,
		`^\*{3,}$`,
		`(?i)^changeme$`,
		// REDACTED or [REDACTED, upper case, then the end or a separator.
		`^\[?REDACTED(?:$|[^A-Za-z0-9])`,
		`^(?:…|\.\.\.)$`,
	}
}

// IsReference reports whether value is a reference to a secret held
// elsewhere (${VAR}, ${env:VAR}, ${input:name}, ${{ … }}, $VAR, %VAR%) or an
// obvious placeholder, and so never a secret finding. ${VAR:-default} is a
// reference only when its default is one. When the table does not compile,
// IsReference returns false, so that the value is checked as a literal.
func IsReference(value string) bool {
	t, err := builtin()
	return isReferenceWith(t, err, value)
}

func isReferenceWith(t *table, err error, value string) bool {
	if err != nil || t == nil {
		return false
	}
	return t.isReference(value)
}

func (t *table) isReference(v string) bool {
	if d, _, ok := defaultOf(v); ok {
		return t.isReference(d)
	}
	for _, re := range t.placeholders {
		if re.get().MatchString(v) {
			return true
		}
	}
	return false
}

// defaultOf returns the default of ${VAR:-default} and its offset in v.
func defaultOf(v string) (string, int, bool) {
	if !strings.HasPrefix(v, "${") || strings.HasPrefix(v, "${{") || !strings.HasSuffix(v, "}") {
		return "", 0, false
	}
	i := strings.Index(v, ":-")
	if i < 0 || strings.ContainsRune(v[2:i], '}') {
		return "", 0, false
	}
	return v[i+2 : len(v)-1], i + 2, true
}

// isPlainIdentifier reports whether run is an identifier rather than a
// random string (rules 1 to 4 of the earlier classifier, with S-R4).
func isPlainIdentifier(run string) bool {
	if strings.HasSuffix(run, "=") {
		return false
	}
	if isUUID(run) || isCamelWord(run) {
		return true
	}
	parts := strings.FieldsFunc(run, func(r rune) bool { return r == '-' || r == '_' || r == '/' })
	if len(parts) < 3 || len(parts) != strings.Count(run, "-")+strings.Count(run, "_")+strings.Count(run, "/")+1 {
		return false
	}
	for _, p := range parts {
		if !isPlainPart(p) {
			return false
		}
	}
	return true
}

// isPlainPart is one part of rule 4: at most 16 characters, all lower case
// with digits, all upper case with digits, capitalised or camelCase; or a
// part of any length that satisfies rule 3 (S-R4).
func isPlainPart(p string) bool {
	if isCamelWord(p) {
		return true
	}
	return len(p) <= 16 && (isClass(p, isLowerDigit) || isClass(p, isUpperDigit) || isCapitalised(p) || isCamelPart(p))
}

// isCamelWord is rule 3: letters only, at least three humps, each hump 2 to
// 16 letters long and containing a vowel.
func isCamelWord(w string) bool {
	if !isClass(w, isLetter) {
		return false
	}
	var humps []string
	start := 0
	for i := 1; i < len(w); i++ {
		if isUpper(w[i]) {
			humps = append(humps, w[start:i])
			start = i
		}
	}
	humps = append(humps, w[start:])
	if len(humps) < 3 {
		return false
	}
	for _, h := range humps {
		if len(h) < 2 || len(h) > 16 || !strings.ContainsAny(strings.ToLower(h), "aeiouy") {
			return false
		}
	}
	return true
}

// isCamelPart is a camelCase part of rule 4: lower-case start, at least one
// upper-case letter, each upper-case letter followed by a lower-case letter or
// digit.
func isCamelPart(p string) bool {
	if p == "" || !isLowerDigit(p[0]) || isDigit(p[0]) || !isClass(p, func(c byte) bool { return isLetter(c) || isDigit(c) }) {
		return false
	}
	upper := false
	for i := range len(p) {
		if isUpper(p[i]) {
			upper = true
			if i+1 == len(p) || isUpper(p[i+1]) {
				return false
			}
		}
	}
	return upper
}

func isCapitalised(p string) bool {
	return p != "" && isUpper(p[0]) && isClass(p[1:], isLowerDigit)
}

// isUUID reports an 8-4-4-4-12 hexadecimal UUID in any case.
func isUUID(v string) bool {
	groups := strings.Split(v, "-")
	if len(groups) != 5 {
		return false
	}
	for i, n := range []int{8, 4, 4, 4, 12} {
		if len(groups[i]) != n || !isHex(groups[i]) {
			return false
		}
	}
	return true
}

func isClass(v string, ok func(byte) bool) bool {
	for i := range len(v) {
		if !ok(v[i]) {
			return false
		}
	}
	return true
}

func isUpper(c byte) bool      { return c >= 'A' && c <= 'Z' }
func isDigit(c byte) bool      { return c >= '0' && c <= '9' }
func isLetter(c byte) bool     { return isUpper(c) || (c >= 'a' && c <= 'z') }
func isLowerDigit(c byte) bool { return (c >= 'a' && c <= 'z') || isDigit(c) }
func isUpperDigit(c byte) bool { return isUpper(c) || isDigit(c) }
