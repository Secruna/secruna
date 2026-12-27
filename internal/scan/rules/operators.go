// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/pkg/secrets"
)

// Limits of the matches operators (SEC-5): the length of a pattern in
// characters and the bytes of a string it is matched against.
const (
	MaxPatternLength = 1024
	MaxMatchInput    = 64 << 10
)

// ErrPattern is the load error of a regular expression that is not RE2, is
// longer than MaxPatternLength or uses look-around or back-references
// (scan-engine §4.15, SEC-5). It never carries the pattern.
var ErrPattern = errors.New("rules: a regular expression is not RE2, too long, or uses look-around or back-references")

// predicate evaluates one predicate (scan-engine §4.3, §4.4): it resolves
// the source path, value or each_key and applies the operator to every
// resolved value. It is T when a resolved value satisfies the operator;
// otherwise U when an Unknown was reached on the pointer path or the
// operator could not judge a value; otherwise F, or T for an operator that
// holds on an absent value. A source, modifier or operator that is not
// implemented, several sources and a malformed operand are U. This evaluator
// has no scan configuration, so in_config is U here.
func (c valueContext) predicate(p *Condition) verdict {
	if p.Transform != "" || (p.Every != nil && *p.Every) || p.Config != "" || p.Scan != "" || p.Evidence != nil || p.Let != "" {
		return unsupported()
	}
	sources := 0
	for _, set := range []bool{p.Path != nil, p.Value != nil, p.EachKey} {
		if set {
			sources++
		}
	}
	test, onAbsent, ok := operator(p, model.Value{})
	if !ok || sources != 1 {
		return unsupported()
	}
	var (
		res  model.Resolution
		err  error
		root = c.node
	)
	switch {
	case p.Path != nil:
		res, err = model.Resolve(root, *p.Path)
	case p.Value != nil:
		root = c.value
		res, err = model.Resolve(root, *p.Value)
	default: // each_key
		// Without each there is no key: not assessed, never an absent value.
		if c.pointer == "" {
			return unsupported()
		}
		res.Hits = []model.Hit{{Value: model.NewString(c.eachKey, "", model.Loc{})}}
	}
	if err != nil {
		return unsupported()
	}
	undecided := verdict{tri: False}
	for _, h := range res.Hits {
		switch v := test(h.Value); v.tri {
		case True:
			return v
		case Unknown:
			undecided = v
		case False:
		}
	}
	if len(res.Unknown) > 0 {
		return verdict{reason: reasonAt(root, res.Unknown[0])}
	}
	if undecided.tri == Unknown {
		return undecided
	}
	if len(res.Hits) == 0 && onAbsent {
		return verdict{tri: True}
	}
	return verdict{tri: False}
}

// opTest is the test of an operator on one resolved value: T, F, or U with
// the reason the value could not be judged.
type opTest = func(model.Value) verdict

// is returns T or F.
func is(b bool) verdict {
	if b {
		return verdict{tri: True}
	}
	return verdict{tri: False}
}

func boolTest(f func(model.Value) bool) opTest {
	return func(v model.Value) verdict { return is(f(v)) }
}

// operator returns the test of the one operator of p and whether the
// operator holds when no value resolved. ok is false unless exactly one
// operator is set, it is implemented and its operand is well formed. Every
// test is total: a value of the wrong type is F and an Unknown value is U
// (scan-engine §4.4, §4.5). not_in holds on an absent value because it is
// not_equals over a list; §4.4 states this for not_equals only. config is the effective scan configuration
// that in_config reads; the zero Value is a configuration not provided.
func operator(p *Condition, config model.Value) (test opTest, onAbsent, ok bool) {
	set := 0
	for _, raw := range []Raw{
		p.Equals, p.NotEquals, p.In, p.NotIn, p.Exists, p.Type, p.Secret, p.Reference,
		p.Matches, p.NotMatches, p.Prefix, p.Suffix, p.Contains, p.Glob, p.GT, p.GTE, p.LT, p.LTE, p.LengthGT,
		p.LengthLT, p.InList, p.InConfig, p.DangerousCommand, p.URLScheme, p.HostClass, p.CommitSHA, p.PathClass,
	} {
		if raw != nil {
			set++
		}
	}
	if set != 1 {
		return nil, false, false
	}
	inner, onAbsent, ok := operatorTest(p, config)
	if !ok {
		return nil, false, false
	}
	return func(v model.Value) verdict {
		if v.IsUnknown() {
			return verdict{reason: v.UnknownReason()}
		}
		return inner(v)
	}, onAbsent, true
}

func operatorTest(p *Condition, config model.Value) (test opTest, onAbsent, ok bool) {
	switch {
	case p.Equals != nil:
		want, ok := scalars(p.Equals, false)
		return boolTest(func(v model.Value) bool { return isScalar(v) && among(v, want) }), false, ok
	case p.NotEquals != nil:
		want, ok := scalars(p.NotEquals, false)
		return boolTest(func(v model.Value) bool { return isScalar(v) && !among(v, want) }), true, ok
	case p.In != nil:
		want, ok := scalars(p.In, true)
		return boolTest(func(v model.Value) bool { return isScalar(v) && among(v, want) }), false, ok
	case p.NotIn != nil:
		want, ok := scalars(p.NotIn, true)
		return boolTest(func(v model.Value) bool { return isScalar(v) && !among(v, want) }), true, ok
	case p.Exists != nil:
		want, ok := decode(p.Exists).(bool)
		return boolTest(func(model.Value) bool { return want }), !want, ok
	case p.Type != nil:
		want, ok := decode(p.Type).(string)
		ok = ok && slices.Contains([]string{"string", "number", "boolean", "object", "array", "null"}, want)
		return boolTest(func(v model.Value) bool { return typeName(v) == want }), false, ok
	case p.Secret != nil:
		test, ok := secretTest(decode(p.Secret))
		return boolTest(test), false, ok
	case p.Reference != nil:
		want, ok := decode(p.Reference).(bool)
		return boolTest(func(v model.Value) bool {
			s, isString := v.Str()
			_, isProbe := v.Secret() // the redacted form of a probe looks like a placeholder
			return isString && (!isProbe && secrets.IsReference(s)) == want
		}), false, ok
	case p.Matches != nil:
		return matchTest(p.Matches, false)
	case p.NotMatches != nil:
		return matchTest(p.NotMatches, true)
	case p.Prefix != nil:
		return affixTest(p.Prefix, strings.HasPrefix)
	case p.Suffix != nil:
		return affixTest(p.Suffix, strings.HasSuffix)
	case p.Contains != nil:
		return containsTest(p.Contains)
	case p.Glob != nil:
		return globTest(p.Glob)
	case p.GT != nil:
		return numberTest(p.GT, func(c int) bool { return c > 0 })
	case p.GTE != nil:
		return numberTest(p.GTE, func(c int) bool { return c >= 0 })
	case p.LT != nil:
		return numberTest(p.LT, func(c int) bool { return c < 0 })
	case p.LTE != nil:
		return numberTest(p.LTE, func(c int) bool { return c <= 0 })
	case p.LengthGT != nil:
		return lengthTest(p.LengthGT, func(n, k int64) bool { return n > k })
	case p.LengthLT != nil:
		return lengthTest(p.LengthLT, func(n, k int64) bool { return n < k })
	case p.InList != nil:
		return inListTest(p.InList)
	case p.InConfig != nil:
		return inConfigTest(p.InConfig, config)
	case p.DangerousCommand != nil:
		return dangerousTest(p.DangerousCommand)
	case p.URLScheme != nil:
		return urlSchemeTest(p.URLScheme)
	case p.HostClass != nil:
		return hostClassTest(p.HostClass)
	case p.CommitSHA != nil:
		want, ok := decode(p.CommitSHA).(bool)
		return textTest(func(s string) verdict { return is(isCommitSHA(s) == want) }), false, ok
	case p.PathClass != nil:
		return pathClassTest(p.PathClass)
	}
	return nil, false, false
}

// textTest applies f to the text of a string value. A value of another kind
// is F; a secret probe is U, because only its redacted form is in the model.
func textTest(f func(string) verdict) opTest {
	return func(v model.Value) verdict {
		if _, probe := v.Secret(); probe {
			return unsupported()
		}
		s, ok := v.Str()
		if !ok {
			return verdict{tri: False}
		}
		return f(s)
	}
}

// compilePattern compiles a matches operand: a non-empty RE2 pattern of at
// most MaxPatternLength characters. Go's regexp is RE2, so look-around and
// back-references do not compile (SEC-5).
func compilePattern(raw Raw) (*regexp.Regexp, bool) {
	s, ok := decode(raw).(string)
	if !ok || s == "" || utf8.RuneCountInString(s) > MaxPatternLength {
		return nil, false
	}
	re, err := regexp.Compile(s)
	return re, err == nil
}

// capped returns s cut to at most MaxMatchInput bytes and whether it was
// cut. Do not split a UTF-8 rune: regexp would interpret its partial bytes
// as replacement runes that were not present in the original string.
func capped(s string) (string, bool) {
	if len(s) > MaxMatchInput {
		end := MaxMatchInput
		for end > 0 && !utf8.RuneStart(s[end]) {
			end--
		}
		return s[:end], true
	}
	return s, false
}

// matchTest is matches (negate false) and not_matches: a string the pattern
// matches within its first MaxMatchInput bytes. On a cut string, a missing
// match or one ending at the cut is U (scan-engine §4.5): end anchors
// and word boundaries there may change with the unseen suffix. Matches
// ending before the cut have all their right-hand context in the prefix.
func matchTest(raw Raw, negate bool) (opTest, bool, bool) {
	re, ok := compilePattern(raw)
	return textTest(func(s string) verdict {
		s, cut := capped(s)
		match := re.FindStringIndex(s)
		switch {
		case cut && (match == nil || match[1] == len(s)):
			return verdict{reason: reasonLimit}
		case match != nil:
			return is(!negate)
		}
		return is(negate)
	}), false, ok
}

// stringsOperand returns a non-empty string operand, or a non-empty list of
// them; with listOnly a single string is malformed.
func stringsOperand(raw Raw, listOnly bool) ([]string, bool) {
	switch x := decode(raw).(type) {
	case string:
		return []string{x}, !listOnly && x != ""
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			s, ok := e.(string)
			if !ok || s == "" {
				return nil, false
			}
			out = append(out, s)
		}
		return out, len(out) > 0
	}
	return nil, false
}

// affixTest is prefix and suffix: a string that starts / ends with any of
// the operands.
func affixTest(raw Raw, has func(s, affix string) bool) (opTest, bool, bool) {
	want, ok := stringsOperand(raw, false)
	return textTest(func(s string) verdict {
		return is(slices.ContainsFunc(want, func(a string) bool { return has(s, a) }))
	}), false, ok
}

// containsTest is contains: a list with the scalar operand as an item, or a
// string with the string operand as a substring of its first MaxMatchInput
// bytes. A cut string that does not contain it, and a list with an Unknown
// item and no match, are U.
func containsTest(raw Raw) (opTest, bool, bool) {
	want, ok := scalars(raw, false)
	sub, isString := "", false
	if ok {
		sub, isString = want[0].(string)
	}
	str := textTest(func(s string) verdict {
		s, cut := capped(s)
		switch {
		case !isString:
			return verdict{tri: False}
		case strings.Contains(s, sub):
			return verdict{tri: True}
		case cut:
			return verdict{reason: reasonLimit}
		}
		return verdict{tri: False}
	})
	return func(v model.Value) verdict {
		if v.Kind() != model.KindList {
			return str(v)
		}
		out := verdict{tri: False}
		for _, item := range v.Items() {
			if item.IsUnknown() {
				out = verdict{reason: item.UnknownReason()}
			} else if isScalar(item) && among(item, want) {
				return verdict{tri: True}
			}
		}
		return out
	}, false, ok
}

// numberTest is gt, gte, lt and lte: a number whose comparison with the
// operand satisfies rel. An integer operand compares exactly.
func numberTest(raw Raw, rel func(int) bool) (opTest, bool, bool) {
	n, ok := decode(raw).(json.Number)
	if !ok {
		return nil, false, false
	}
	return boolTest(func(v model.Value) bool {
		x, isInt := v.Int()
		return isInt && rel(compareNumber(x, n))
	}), false, true
}

// compareNumber compares an integer with a validated JSON number exactly.
// Decimal digits avoid rounding fractional operands onto adjacent integers.
// Exponents are clamped beyond any order that could overlap an int64, so
// enormous exponents never allocate their implied sequence of zeroes.
func compareNumber(i int64, n json.Number) int {
	if j, err := n.Int64(); err == nil {
		return cmp.Compare(i, j)
	}
	s, negative := strings.CutPrefix(string(n), "-")
	exponent := int64(0)
	if at := strings.IndexAny(s, "eE"); at >= 0 {
		// ParseInt saturates on range errors. JSON validation already rules
		// out syntax errors; clamp even saturated results before adding.
		exponent, _ = strconv.ParseInt(s[at+1:], 10, 64)
		bound := int64(len(s)) + 32
		exponent = max(-bound, min(bound, exponent))
		s = s[:at]
	}
	whole, fraction, _ := strings.Cut(s, ".")
	digits := strings.TrimLeft(whole+fraction, "0")
	if digits == "" {
		return cmp.Compare(i, int64(0))
	}
	if negative && i >= 0 {
		return 1
	}
	if !negative && i <= 0 {
		return -1
	}
	left := strings.TrimPrefix(strconv.FormatInt(i, 10), "-")
	sign := cmp.Compare(i, int64(0))
	order := int64(len(digits)-len(fraction)) + exponent
	if c := cmp.Compare(int64(len(left)), order); c != 0 {
		return sign * c
	}
	for j := range max(len(left), len(digits)) {
		a, b := byte('0'), byte('0')
		if j < len(left) {
			a = left[j]
		}
		if j < len(digits) {
			b = digits[j]
		}
		if c := cmp.Compare(a, b); c != 0 {
			return sign * c
		}
	}
	return 0
}

// lengthTest is length_gt and length_lt: a string (in code points), list or
// map whose length satisfies rel with the operand. The length of a secret
// probe is not in the model, so it is U.
func lengthTest(raw Raw, rel func(n, k int64) bool) (opTest, bool, bool) {
	n, isNumber := decode(raw).(json.Number)
	k, err := n.Int64()
	if !isNumber || err != nil || k < 0 {
		return nil, false, false
	}
	str := textTest(func(s string) verdict { return is(rel(int64(utf8.RuneCountInString(s)), k)) })
	return func(v model.Value) verdict {
		switch v.Kind() {
		case model.KindString:
			return str(v)
		case model.KindList, model.KindMap:
			return is(rel(int64(v.Len()), k))
		case model.KindUnknown, model.KindNull, model.KindBool, model.KindInt:
		}
		return verdict{tri: False}
	}, false, true
}

// isCommitSHA reports whether s is 40 or 64 lower-case hexadecimal digits.
func isCommitSHA(s string) bool {
	return (len(s) == 40 || len(s) == 64) && strings.Trim(s, "0123456789abcdef") == ""
}

// configLists are the allow-lists of in_config and their place in the scan
// configuration (scan-engine §4.4, §7.1).
func configLists() map[string][]string {
	return map[string][]string{
		"trusted_hosts": {"trusted_hosts"}, "trusted_marketplaces": {"trusted_marketplaces"},
		"readonly_servers": {"readonly_servers"}, "trusted_helpers": {"trusted_helpers"},
		"accept_tag_pinning_for":    {"accept_tag_pinning_for"},
		"gha_expected_write_scopes": {"gha", "expected_write_scopes"},
	}
}

// inConfigTest is in_config: a string that is a member of the named
// allow-list; trusted_hosts entries match hosts and *. wildcards. A
// configuration that was not provided or is malformed is U; an allow-list
// that is absent from it is empty, so nothing is a member.
func inConfigTest(raw Raw, config model.Value) (opTest, bool, bool) {
	name, ok := decode(raw).(string)
	keys, known := configLists()[name]
	if !ok || !known {
		return nil, false, false
	}
	list, absent := config, false
	for _, key := range keys {
		if list.Kind() != model.KindMap {
			list = model.Value{} // not provided or malformed: Unknown
			break
		}
		var st model.Status
		if list, st = list.Get(key); st == model.StatusAbsent {
			absent = true
			break
		}
	}
	member := func(entry, s string) bool { return entry == s }
	if name == "trusted_hosts" {
		member = trustedHost
	}
	return textTest(func(s string) verdict {
		switch {
		case absent:
			return verdict{tri: False}
		case list.Kind() != model.KindList:
			return unsupported()
		}
		out := verdict{tri: False}
		for _, item := range list.Items() {
			entry, isString := item.Str()
			if _, probe := item.Secret(); !isString || probe {
				out = unsupported()
			} else if member(entry, s) {
				return verdict{tri: True}
			}
		}
		return out
	}), false, true
}

// dangerousTest is dangerous_command (patterns.go). A command that was not
// assessed is U, never F.
func dangerousTest(raw Raw) (opTest, bool, bool) {
	test, ok := (&Patterns{}).dangerousCommand(raw)
	if !ok {
		return nil, false, false
	}
	return func(v model.Value) verdict {
		switch test(v) {
		case True:
			return verdict{tri: True}
		case Unknown:
			return verdict{reason: reasonUnparsed}
		case False:
		}
		return verdict{tri: False}
	}, false, true
}

// checkPatterns is the load check of scan-engine §4.15 for regular
// expressions: every matches and not_matches operand of the rule, in its
// selector, branches, lets, joins and severity cases, compiles as RE2
// within MaxPatternLength. The error names the rule id, not the pattern.
func checkPatterns(r *Rule) error {
	var conds []*Condition
	sels := []*Selector{r.Match.Selector}
	for i := range r.Match.Branches {
		sels = append(sels, &r.Match.Branches[i].Selector)
	}
	for _, s := range sels {
		if s == nil {
			continue
		}
		for _, name := range slices.Sorted(maps.Keys(s.Let)) {
			c := s.Let[name]
			conds = append(conds, &c)
		}
		conds = append(conds, s.Where)
	}
	for i := range r.Severity.Cases {
		conds = append(conds, &r.Severity.Cases[i].When)
	}
	for len(conds) > 0 {
		c := conds[len(conds)-1]
		conds = conds[:len(conds)-1]
		if c == nil {
			continue
		}
		for _, raw := range []Raw{c.Matches, c.NotMatches} {
			if _, ok := compilePattern(raw); raw != nil && !ok {
				return fmt.Errorf("rules: %s: %w", r.ID, ErrPattern)
			}
		}
		for _, q := range []*UnitQuery{c.UnitHas, c.UnitLacks} {
			if q != nil {
				conds = append(conds, q.Where)
			}
		}
		for _, cs := range [][]Condition{c.AllOf, c.AnyOf, c.NoneOf} {
			for i := range cs {
				conds = append(conds, &cs[i])
			}
		}
	}
	return nil
}

// secretTest is the secret operator: the operand is true or a list of
// pattern names; the value is a secret probe (of one of the patterns). A
// name that is neither a built-in pattern of pkg/secrets nor custom:<name>
// makes the operand malformed, so a misspelled name is not assessed instead
// of never matching.
func secretTest(operand any) (test func(model.Value) bool, ok bool) {
	var names []string
	list, isList := operand.([]any)
	for _, x := range list {
		name, isString := x.(string)
		if !isString || !knownPattern(name) {
			return nil, false
		}
		names = append(names, name)
	}
	if operand != true && (!isList || len(names) == 0) {
		return nil, false
	}
	return func(v model.Value) bool {
		probe, isProbe := v.Secret()
		return isProbe && (!isList || slices.Contains(names, probe.Pattern()))
	}, true
}

// knownPattern reports whether name is a built-in pattern of pkg/secrets or
// a custom pattern name custom:<name> (guard-classification §8.5).
func knownPattern(name string) bool {
	if custom, ok := strings.CutPrefix(name, "custom:"); ok {
		return custom != "" && len(custom) <= 64 &&
			strings.Trim(custom, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-") == ""
	}
	return slices.ContainsFunc(secrets.Patterns(), func(p secrets.Pattern) bool { return p.ID == name })
}

// invalid is what decode returns for an operand that is not one JSON value;
// it has no JSON type, so no operator accepts it.
type invalid struct{}

// decode returns the operand as a JSON value with numbers kept as
// json.Number.
func decode(raw Raw) any {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var x any
	if err := dec.Decode(&x); err != nil {
		return invalid{}
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return invalid{}
	}
	return x
}

// scalars returns the operand as scalars: the one scalar, or the elements
// of a non-empty list when list is set.
func scalars(raw Raw, list bool) ([]any, bool) {
	xs := []any{decode(raw)}
	if list {
		var ok bool
		if xs, ok = xs[0].([]any); !ok || len(xs) == 0 {
			return nil, false
		}
	}
	for _, x := range xs {
		switch x.(type) {
		case nil, bool, string, json.Number:
		default:
			return nil, false
		}
	}
	return xs, true
}

func isScalar(v model.Value) bool {
	return slices.Contains([]model.Kind{model.KindNull, model.KindBool, model.KindInt, model.KindString}, v.Kind())
}

// among reports whether v equals one of the scalar operands. Strings are
// compared exactly; a secret probe is seen in its redacted form.
func among(v model.Value, want []any) bool {
	return slices.ContainsFunc(want, func(x any) bool {
		switch x := x.(type) {
		case nil:
			return v.Kind() == model.KindNull
		case bool:
			b, ok := v.Bool()
			return ok && b == x
		case string:
			s, ok := v.Str()
			return ok && s == x
		case json.Number:
			i, ok := v.Int()
			return ok && compareNumber(i, x) == 0
		}
		return false
	})
}

// typeName returns the JSON type name of v; a secret probe is a string.
func typeName(v model.Value) string {
	switch v.Kind() {
	case model.KindNull:
		return "null"
	case model.KindBool:
		return "boolean"
	case model.KindInt:
		return "number"
	case model.KindString:
		return "string"
	case model.KindList:
		return "array"
	case model.KindMap:
		return "object"
	case model.KindUnknown:
	}
	return ""
}
