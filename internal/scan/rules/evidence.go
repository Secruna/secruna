// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/pkg/secrets"
)

// DefaultMaxLength is the max_length, in characters, of an evidence field
// that sets none (scan-engine §5.4 step 3). It is also the most a field
// may set.
const DefaultMaxLength = 512

// Bounds of one evidence value (S2): it holds at most MaxEvidenceValues
// values, containers and scalars together, and nests at most
// MaxEvidenceDepth containers deep. A list or map beyond the bounds keeps
// its first items in model order; a container below the depth is null.
const (
	MaxEvidenceValues = 256
	MaxEvidenceDepth  = 8
)

// Fields computes the evidence fields of one finding (scan-engine §4.4,
// second table; §5.4): for every field of report.evidence, its fn applied to
// the source value that Aggregate put into the group. A field with from
// detector takes the entry of the same name in detector, the evidence of the
// detector's hit (nil for a declarative rule); an entry the detector did not
// give is null. With an aggregate other than none a field is the list of fn
// applied to the value of each hit, in context order.
//
// The result holds only JSON values: nil, bool, int64, string, []any,
// map[string]any and, for fn secret_summary, secrets.Summary. Every text
// taken from a source, map keys included, went through redact and was cut to
// max_length afterwards, in that order, so that a cut cannot leave an
// undetected part of a secret; a sha256 digest and a summary are not cut. A
// secret that pkg/secrets has no pattern for is not recognised and is output
// as text. A secret probe shows its summary only under fn secret_summary; fn
// count gives its length, fn bool gives true, fn sha256 and fn keys give
// null, and every other fn gives <secret:pattern>.
//
// Fields is total: an fn that does not apply to a value and an Unknown value
// give null, never the raw value and never an error. An fn that does not
// exist gives null too, but Compile refuses a rule file that names one.
func (p *Plan) Fields(g Group, detector map[string]model.Value) map[string]any {
	out := map[string]any{}
	if p == nil || p.Rule == nil {
		return out
	}
	if detector == nil && len(g.Hits) > 0 && g.Hits[0].Detector != nil {
		detector = g.Hits[0].Detector.Evidence
	}
	report := p.Rule.Report
	lists := report.Aggregate != "" && report.Aggregate != "none"
	for name, def := range report.Evidence {
		limit := def.MaxLength
		if limit <= 0 || limit > DefaultMaxLength {
			limit = DefaultMaxLength
		}
		compute := func(v model.Value) any {
			if def.From == "value_pointer" {
				v = safePointer(v)
			}
			return apply(def.Fn, v, limit)
		}
		v := g.Evidence[name]
		switch {
		case def.From == "detector":
			out[name] = compute(detector[name]) // an absent entry is the zero Value, Unknown
		case lists && v.Kind() == model.KindList:
			items := make([]any, 0, v.Len())
			for _, it := range v.Items() {
				items = append(items, compute(it))
			}
			out[name] = items
		default:
			out[name] = compute(v)
		}
	}
	return out
}

// UploadFields returns, in name order, the evidence fields that may leave
// the machine in the upload projection: those marked upload: true
// (scan-engine §4.4, §5.4 step 4). A mark that load-time validation
// refuses (§4.15) is not honoured here either: on fn redact and fn
// secret_summary, and on from value or capture with fn none.
func (p *Plan) UploadFields() []string {
	out := []string{}
	if p == nil || p.Rule == nil {
		return out
	}
	for name, def := range p.Rule.Report.Evidence {
		fn := cmp.Or(def.Fn, "none")
		raw := fn == "none" && (def.From == "value" || strings.HasPrefix(def.From, "capture:"))
		if def.Upload != nil && *def.Upload && fn != "redact" && fn != "secret_summary" && !raw {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// clip makes a text fit for output: redact first, then the first
// limit characters (scan-engine §5.4 step 3). The order matters: a secret
// that the cut went through would be too short to be detected afterwards.
func clip(s string, limit int) string { return cut(redact(s), limit) }

// gluedTokens returns, for every pattern of pkg/secrets that finds a token by
// its form alone and wants a separator before it, the expression of the token
// without its surroundings.
var gluedTokens = sync.OnceValues(func() ([]*regexp.Regexp, error) { //nolint:gochecknoglobals // immutable, compiled once
	var out []*regexp.Regexp
	for _, p := range secrets.Patterns() {
		_, token, ok := strings.Cut(p.Expr, "(?P<s>")
		if !ok || !strings.HasPrefix(p.Expr, "(?:^|[^") || len(p.KeyHints) > 0 || p.Profile == secrets.ProfileRedact {
			continue
		}
		token, _, _ = strings.Cut(token, "(?:$|")
		re, err := regexp.Compile("(" + token)
		if err != nil {
			return nil, err
		}
		out = append(out, re)
	}
	return out, nil
})

// redact is secrets.Redact that also replaces a token directly after a
// letter, a digit, an underscore, a hyphen or a percent escape, as in
// "?next=%2F<token>", where secrets.Redact wants a separator. A token that
// starts with sk- or xapp- counts there only when it has a digit and an
// upper-case letter, because words such as task- and linuxapp- end that way.
// When an expression does not compile, the whole text is replaced.
func redact(s string) string {
	s = secrets.Redact(s)
	tokens, err := gluedTokens()
	if err != nil {
		return "[REDACTED:" + secrets.InvalidTable + "]"
	}
	for _, re := range tokens {
		s = re.ReplaceAllStringFunc(s, func(token string) string {
			word := strings.HasPrefix(token, "sk-") || strings.HasPrefix(token, "xapp-")
			if word && (!strings.ContainsAny(token, "0123456789") || strings.ToLower(token) == token) {
				return token
			}
			return secrets.Redact(token) // alone, it has the separators; the post-filters apply
		})
	}
	return s
}

// cut returns the first limit characters of s.
func cut(s string, limit int) string {
	if utf8.RuneCountInString(s) <= limit {
		return s
	}
	return string([]rune(s)[:max(limit, 0)])
}

// safePointer returns a concrete pointer with every segment redacted in its
// unescaped form. The escape ~1 of a / puts a digit before what follows, and
// a secret in a member name behind it is then not detected in the pointer
// as a whole, which is why the model made no probe of it.
func safePointer(v model.Value) model.Value {
	s, isString := v.Str()
	if _, isProbe := v.Secret(); !isString || isProbe || !strings.Contains(s, "~") {
		return v
	}
	parts := strings.Split(s, "/")
	for i, part := range parts {
		part = redact(unescape(part))
		parts[i] = strings.ReplaceAll(strings.ReplaceAll(part, "~", "~0"), "/", "~1")
	}
	return model.NewString(strings.Join(parts, "/"), "", v.Loc())
}

// apply applies one fn (scan-engine §4.4) to one source value. The text
// of a secret probe is not available: Str gives <secret:pattern>, which the
// string functions return whole, as text this package made that holds no
// part of the secret and that max_length does not cut. count of a probe is
// its length (FR-1.8 shows it); sha256 of a probe is null, because the
// digest of a secret is shown only as the prefix in its summary.
func apply(fn string, v model.Value, limit int) any {
	s, isString := v.Str()
	probe, isProbe := v.Secret()
	text := isString && !isProbe
	switch fn {
	case "", "none", "redact":
		budget := MaxEvidenceValues
		return plain(v, limit, &budget, 0)
	case "secret_summary":
		if isProbe {
			sum := probe.Summary()
			return secrets.Summary{Pattern: sum.Pattern, Prefix4: sum.Prefix4, Length: sum.Length, SHA256Prefix: sum.SHA256Prefix}
		}
	case "sha256":
		if text {
			sum := sha256.Sum256([]byte(s))
			return "sha256:" + hex.EncodeToString(sum[:])
		}
	case "count":
		if isProbe {
			return int64(probe.Summary().Length)
		}
		if text {
			return int64(utf8.RuneCountInString(s))
		}
		if v.Kind() == model.KindList || v.Kind() == model.KindMap {
			return int64(v.Len())
		}
	case "keys":
		if v.Kind() == model.KindMap {
			keys := make([]string, 0, v.Len())
			for _, m := range v.Members() {
				keys = append(keys, clip(m.Key, limit))
			}
			slices.Sort(keys)
			keys = keys[:min(len(keys), MaxEvidenceValues)]
			out := make([]any, len(keys))
			for i, k := range keys {
				out[i] = k
			}
			return out
		}
	case "bool":
		return truthy(v)
	case "host", "basename", "dotted":
		if isString {
			return stringFn(fn, s, text, limit)
		}
	}
	return nil
}

// stringFn applies host, basename or dotted to a string. For a probe
// (text false) s is already <secret:pattern> and is returned as it is.
func stringFn(fn, s string, text bool, limit int) any {
	switch {
	case !text:
		return s
	case fn == "host":
		u, err := url.Parse(s)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return nil
		}
		// Lower case would hide an upper-case token from clip.
		if s = u.Hostname(); redact(s) == s {
			s = strings.ToLower(s)
		}
	case fn == "basename":
		s = s[strings.LastIndexAny(s, `/\`)+1:]
	case strings.HasPrefix(s, "/"): // dotted: /env/API_KEY is env.API_KEY
		parts := strings.Split(s[1:], "/")
		for i := range parts {
			parts[i] = unescape(parts[i])
		}
		s = strings.Join(parts, ".")
	}
	return clip(s, limit)
}

// truthy is fn bool: false for null, false, 0, "" and an empty list or map,
// true for every other known value, and null for Unknown.
func truthy(v model.Value) any {
	switch v.Kind() {
	case model.KindBool:
		b, _ := v.Bool()
		return b
	case model.KindInt:
		i, _ := v.Int()
		return i != 0
	case model.KindString:
		s, _ := v.Str() // never "" for a probe
		return s != ""
	case model.KindList, model.KindMap:
		return v.Len() > 0
	case model.KindNull:
		return false
	case model.KindUnknown:
	}
	return nil
}

// plain is fn none: the value as JSON types, every string and every map key
// through clip. A probe is <secret:pattern>, not cut; Unknown is null. Two
// keys that are the same after redaction keep the value of the later one.
// budget is the number of values still allowed and depth the number of
// containers around v (MaxEvidenceValues, MaxEvidenceDepth).
func plain(v model.Value, limit int, budget *int, depth int) any {
	*budget--
	if (v.Kind() == model.KindList || v.Kind() == model.KindMap) && depth >= MaxEvidenceDepth {
		return nil
	}
	switch v.Kind() {
	case model.KindBool:
		b, _ := v.Bool()
		return b
	case model.KindInt:
		i, _ := v.Int()
		return i
	case model.KindString:
		s, _ := v.Str()
		if _, isProbe := v.Secret(); isProbe {
			return s
		}
		return clip(s, limit)
	case model.KindList:
		out := make([]any, 0, min(v.Len(), *budget))
		for _, it := range v.Items() {
			if *budget <= 0 {
				break
			}
			out = append(out, plain(it, limit, budget, depth+1))
		}
		return out
	case model.KindMap:
		out := make(map[string]any, min(v.Len(), *budget))
		for _, m := range v.Members() {
			if *budget <= 0 {
				break
			}
			out[clip(m.Key, limit)] = plain(m.Value, limit, budget, depth+1)
		}
		return out
	case model.KindNull, model.KindUnknown:
	}
	return nil
}
