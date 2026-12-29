// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ErrInvalidSet is the error of NewSet for a configuration it refuses. No
// error repeats a regular expression, an allow entry or a name that failed
// validation. The valid name of a refused custom pattern is given, so that its
// author finds it.
var ErrInvalidSet = errors.New("invalid secret pattern set")

// Limits of a custom-pattern configuration (S2).
const (
	maxCustom      = 64
	maxCustomRegex = 1024
	// guardTextLen is the length of the ordinary text that no custom pattern
	// may match. It exceeds 1000, the largest repeat count of RE2.
	guardTextLen = 1024
)

// Custom is one entry of the policy's secrets.custom (guard-classification
// §8.5; policy-language owns the syntax).
type Custom struct {
	// Name becomes the pattern name custom:<Name>; 1 to 64 of A-Z a-z 0-9 _ . -.
	Name string
	// Regex is an RE2 expression. Without a group s it is wrapped as (?P<s>…);
	// a \Q in it then needs its \E.
	Regex string
	// MinLength is the minimum length of the span; 0 for none.
	MinLength int
	// EntropyMin is the minimum Shannon entropy in bits per character; 0 for
	// none.
	EntropyMin float64
}

// Set is a compiled pattern set: the built-in table, the custom patterns, the
// switched-off detections and the fingerprint allow-list (§8.5). A nil or zero
// Set fails closed: Detect reports the whole value and Redact replaces it.
type Set struct {
	t        *table
	err      error
	disabled map[int]bool
	allow    map[string]bool
}

// Default returns the set of the built-in table, with no custom pattern, no
// switch and no allow-list.
func Default() *Set {
	t, err := builtin()
	return &Set{t: t, err: err}
}

// NewSet compiles builtin (normally Patterns()) and custom into a set (§8.5).
// disabled names built-in detect patterns whose findings are switched off;
// their spans are still redacted. allow lists value fingerprints
// ("sha256:<64 hex>", see Fingerprint) whose findings are dropped; their
// values are still redacted. NewSet refuses an empty or invalid built-in
// table, a custom pattern that does not compile, matches the empty string,
// matches a built-in non-secret vector (SK-*, SN-05 to SN-17) or matches 1024
// bytes of ordinary text made of these vectors, an unknown disabled name and a
// malformed allow entry.
func NewSet(builtin []Pattern, custom []Custom, disabled, allow []string) (*Set, error) {
	if len(builtin) == 0 {
		return nil, fmt.Errorf("%w: no built-in patterns", ErrInvalidSet)
	}
	if len(custom) > maxCustom {
		return nil, fmt.Errorf("%w: more than %d custom patterns", ErrInvalidSet, maxCustom)
	}
	ps := slices.Clone(builtin)
	for i, c := range custom {
		p, err := customPattern(c, ps)
		if err != nil {
			return nil, fmt.Errorf("%w: custom pattern %d: %w", ErrInvalidSet, i+1, err)
		}
		ps = append(ps, p)
	}
	t, err := compileTable(ps, placeholderExprs())
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidSet, err)
	}
	s := &Set{t: t, disabled: map[int]bool{}, allow: map[string]bool{}}
	for _, name := range disabled {
		i := slices.IndexFunc(builtin, func(p Pattern) bool { return p.ID == name && p.Profile != ProfileRedact })
		if i < 0 {
			return nil, fmt.Errorf("%w: disable names no built-in detect pattern", ErrInvalidSet)
		}
		s.disabled[i] = true
	}
	for i, a := range allow {
		hexPart, ok := strings.CutPrefix(a, "sha256:")
		if !ok || len(hexPart) != 64 || !isHex(hexPart) {
			return nil, fmt.Errorf("%w: allow entry %d is not sha256:<64 hex>", ErrInvalidSet, i+1)
		}
		s.allow["sha256:"+strings.ToLower(hexPart)] = true
	}
	return s, nil
}

// customPattern validates c against the patterns so far and returns its
// table row.
func customPattern(c Custom, ps []Pattern) (Pattern, error) {
	if c.Name == "" || len(c.Name) > 64 || strings.Trim(c.Name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-") != "" {
		return Pattern{}, errors.New("name must be 1 to 64 of A-Z a-z 0-9 _ . -")
	}
	id := "custom:" + c.Name
	if slices.ContainsFunc(ps, func(p Pattern) bool { return p.ID == id }) {
		return Pattern{}, fmt.Errorf("%s: duplicate name", id)
	}
	if len(c.Regex) > maxCustomRegex || c.MinLength < 0 || c.EntropyMin < 0 || c.EntropyMin > 8 {
		return Pattern{}, fmt.Errorf("%s: regex longer than %d bytes or limits out of range", id, maxCustomRegex)
	}
	re, err := regexp.Compile(c.Regex)
	if err != nil {
		return Pattern{}, fmt.Errorf("%s: does not compile", id)
	}
	expr := c.Regex
	switch n := slices.Index(re.SubexpNames(), "s"); {
	case n < 0:
		// The checks below run on the wrapped expression, the one that scans.
		expr = "(?P<s>" + c.Regex + ")"
		if re, err = regexp.Compile(expr); err != nil {
			return Pattern{}, fmt.Errorf("%s: does not compile inside the group s; close \\Q with \\E", id)
		}
	case slices.Index(re.SubexpNames()[n+1:], "s") >= 0:
		return Pattern{}, fmt.Errorf("%s: more than one group s", id)
	}
	if re.MatchString("") {
		return Pattern{}, fmt.Errorf("%s: matches the empty string", id)
	}
	for _, v := range nonSecretVectors() {
		if re.MatchString(v.Value) {
			return Pattern{}, fmt.Errorf("%s: matches the non-secret vector %s", id, v.ID)
		}
	}
	if re.MatchString(guardText()) {
		return Pattern{}, fmt.Errorf("%s: matches any long text", id)
	}
	p := Pattern{ID: id, Expr: expr, MinLen: c.MinLength, Profile: ProfileDetect}
	if c.EntropyMin > 0 {
		p.Post = []string{"entropy_min:" + strconv.FormatFloat(c.EntropyMin, 'f', -1, 64)}
	}
	return p, nil
}

// table returns the compiled table, or an error for a nil or zero set.
func (s *Set) table() (*table, error) {
	if s == nil || (s.t == nil && s.err == nil) {
		return nil, errors.New("no pattern table")
	}
	return s.t, s.err
}

// Detect returns the findings in value (see the package function Detect),
// without the patterns of the redact profile, the disabled patterns and the
// allow-listed values (§8.1 step 4).
func (s *Set) Detect(value, keyName string) []Match {
	t, err := s.table()
	// The spans of a pattern that reports nothing are dropped before spans are
	// merged, so its search is left out.
	reports := func(i int) bool { return t.patterns[i].Profile != ProfileRedact && !s.disabled[i] }
	return t.collectFrom(err, value, keyName, reports, func(sp span) bool {
		return len(s.allow) == 0 || !s.allow[Fingerprint(value[sp.start:sp.end])]
	})
}

// collectAssignments retains the ordinary scan and also searches overlapping
// assignment contexts. A value may itself contain a key: in
// password=password =00000000, resuming after the first secret consumes the
// second hint. Both detection and redaction must retain that second span.
func collectAssignments(t *table, err error, value, keyName string, keep func(span) bool) []Match {
	return t.collectFrom(err, value, keyName, func(int) bool { return true }, keep)
}

// collectFrom is collectAssignments with only the patterns that search names.
func (t *table) collectFrom(err error, value, keyName string, search func(i int) bool, keep func(span) bool) []Match {
	if err != nil || t == nil {
		return collect(t, err, value, keyName, keep)
	}
	candidates := func(text string) []bool {
		possible := t.possible(text)
		for i := range possible {
			possible[i] = possible[i] && search(i)
		}
		return possible
	}
	possible := candidates(value)
	found := t.findPossible(value, 0, false, possible)
	found = append(found, t.assignmentsPossible(value, 0, possible)...)
	if t.keyedScan(keyName) {
		prefix := keyName + "="
		text := prefix + value
		possible := candidates(text)
		keyed := t.findPossible(text, len(prefix), true, possible)
		keyed = append(keyed, t.assignmentsPossible(text, len(prefix), possible)...)
		for _, sp := range keyed {
			sp.start -= len(prefix)
			sp.end -= len(prefix)
			found = append(found, sp)
		}
	}
	return merge(t, slices.DeleteFunc(found, func(sp span) bool { return !keep(sp) }))
}

// assignmentSpans resumes at the secret's start so its text can also serve
// as context for a later assignment. Filters still see the complete input;
// even a rejected match may contain the next hint. Advancement is independent
// of filter adjustments and always makes progress. Inside a value whose
// pattern has a tail, only the last tail bytes are searched again: a match
// that starts earlier in the value ends where the value ends. A long run of
// key names thus takes linear, not quadratic, time.
func (t *table) assignmentSpans(text string, from int) []span {
	return t.assignmentsPossible(text, from, t.possible(text))
}

// assignmentsPossible is assignmentSpans for the patterns that possible names,
// which retain the full regex search, overlapping contexts and post-filter
// behavior below.
func (t *table) assignmentsPossible(text string, from int, possible []bool) []span {
	var out []span
	for i, p := range t.patterns {
		if len(p.KeyHints) == 0 || !possible[i] {
			continue
		}
		endSeen := 0
		for pos := 0; pos <= len(text); {
			loc := p.re.FindStringSubmatchIndex(text[pos:])
			if loc == nil {
				break
			}
			next := pos + loc[1]
			if start := loc[2*p.group]; start >= 0 {
				start += pos
				end := pos + loc[2*p.group+1]
				// Only extend coverage beyond a previous raw match. In
				// particular, do not reinterpret a reference's contents as
				// an assignment after not_reference narrowed its default.
				if end > endSeen {
					if ns, ne, ok := p.accept(text, start, end); ok && ns >= from {
						out = append(out, span{idx: i, start: ns, end: ne})
					}
					endSeen = end
				}
				if end == len(text) {
					break
				}
				next = start
				if p.tail > 0 {
					next = max(start, end-p.tail)
				}
			}
			pos = max(pos+1, next)
		}
	}
	return out
}

// assignmentTail returns how many bytes at the end of a value of p can hold the
// key name and operator of an assignment whose own value lies past that end, or
// 0 when no bound is known. It is known for the built-in expressions: their
// value is a maximal run of one character class, so a later value either ends
// with the run or starts after it, and then its key name, which holds no
// operator, ends within the last bytes of the run. A hint without repetition
// matches at most one character, of up to four bytes, per byte of the hint.
func assignmentTail(p Pattern) int {
	if p.Expr != passwordPairExpr && p.Expr != highEntropyExpr {
		return 0
	}
	longest := 0
	for _, h := range p.KeyHints {
		if strings.ContainsAny(h, `*+{^=:.\`) {
			return 0
		}
		longest = max(longest, len(h))
	}
	return utf8.UTFMax*longest + len(":=")
}

// guardVector is one built-in non-secret vector of the custom-pattern guard.
type guardVector struct{ ID, Value string }

// guardText returns guardTextLen bytes of the non-secret vectors, joined by
// spaces and repeated. A pattern such as .{300,} is longer than every single
// vector, but it matches this text by its length alone.
func guardText() string {
	var b strings.Builder
	for b.Len() < guardTextLen {
		for _, v := range nonSecretVectors() {
			b.WriteString(v.Value + " ")
		}
	}
	return b.String()[:guardTextLen]
}

// nonSecretVectors returns the built-in non-secret vector set of §8.5: SK-01
// to SK-13 and SN-05 to SN-17 of testdata/conformance,
// compiled in from their parts so that the guard needs no file at run time
// (TestNonSecretGuardMatchesVectors keeps the two equal).
func nonSecretVectors() []guardVector {
	const (
		uuid1 = "3f2b0c1d-aaaa-4bbb-8ccc-0123456789ab"
		uuid2 = "0e0e0e0e-1111-4222-a333-444455556666"
	)
	return []guardVector{
		{"SK-01", "Acme SP behind service connection sc-acme-dev-001 is spn-acme-dev-001 (appId " + uuid1 +
			"); behind sc-acme-dev-sbx-001 (dev, workload identity) is spn-acme-dev-sbx-001 (appId " + uuid2 + ")."},
		{"SK-02", "az devops service-endpoint list + az ad sp show, 2026-10-22"},
		{"SK-03", "tenant " + "3F2B0C1D-AAAA-4BBB-8CCC-0123456789AB"},
		{"SK-04", "object id {" + uuid2 + "}"},
		{"SK-05", "the pipeline uses spn-ado-acme-platform-prod-weu-001"},
		{"SK-06", "resource group rg_acme_data_platform_dev_westeurope_01"},
		{"SK-07", "scope subscriptions/" + uuid1 + "/resourceGroups/rg-acme-dev"},
		{"SK-08", "the service principal for the build has the Contributor role"},
		{"SK-09", "ACM-12: the export runs at 02:00"},
		{"SK-10", "Bob asked for a token of thanks"},
		{"SK-11", "az roleEligibilityScheduleInstances on sub-acme-dev-p1-001 and az ad group show, 2026-11-10"},
		{"SK-12", "Acme PIM: Subscription-Owner excludes Microsoft.Authorization/*/write; group ACM-APP-DATA-READERS"},
		{"SK-13", "the call is listRoleEligibilityScheduleInstancesForSubscription"},
		{"SN-05", "commit " + "0123456789abcdef0123" + "456789abcdef01234567"},
		{"SN-06", "sha256:" + strings.Repeat("ab", 32)},
		{"SN-07", "md5 " + "d41d8cd98f00b204" + "e9800998ecf8427e"},
		{"SN-08", "pip install sk" + "-learn"},
		{"SN-09", "pass" + "word: see the vault"},
		{"SN-10", "the to" + "ken = unknown"},
		{"SN-11", "edit src/components/Authentication" + "ProviderWrapper/index"},
		{"SN-12", "xox" + "b-short"},
		{"SN-13", "gh" + "p_short"},
		{"SN-14", "ey" + "JhbGciOi"},
		{"SN-15", "AK" + "IAEXAMPLE"},
		{"SN-16", "arn:aws:iam::123456789012:role/acme-platform-deployer-role"},
		{"SN-17", "https://example.com/a/very/long/path/with/many/segments/inside/it"},
	}
}
