// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cibitbucket

import (
	"strconv"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
)

// maxTextBytes bounds the text that the values of one parse hold. Aliases
// let a file inside every YAML limit repeat a string of 1 MiB a thousand
// times, and each use becomes its own value.
const maxTextBytes = 2 * parse.MaxFileBytes

// member returns the value of a key of a mapping, nil when v is no mapping
// or has no such key.
func member(v *parse.YAMLValue, name string) *parse.YAMLValue {
	if v == nil || v.Kind != parse.YAMLMap {
		return nil
	}
	for _, m := range v.Members {
		if m.Name == name {
			return m.Value
		}
	}
	return nil
}

func pos(p parse.YAMLPos) model.Loc { return model.Loc{Line: p.Line, Col: p.Column} }

func loc(v *parse.YAMLValue) model.Loc {
	if v == nil {
		return model.Loc{}
	}
	return pos(v.Pos)
}

func str(s string) model.Value { return model.NewString(s, "", model.Loc{}) }

// isScalar reports whether v is a present value that is neither null, a
// list nor a mapping.
func isScalar(v *parse.YAMLValue) bool {
	return v != nil && v.Kind != parse.YAMLNull && v.Kind != parse.YAMLMap && v.Kind != parse.YAMLSeq
}

// charge spends n bytes of the text budget. Past the budget the parse
// fails with parse_limit_exceeded and charge reports false.
func (b *builder) charge(n int, at model.Loc) bool {
	b.spent += n
	if b.spent > maxTextBytes && b.failed == nil {
		b.fail(parse.CodeParseLimitExceeded, parse.YAMLPos{Line: at.Line, Column: at.Col}, "limit: "+string(LimitText))
		b.failed.Limit = LimitText
	}
	return b.failed == nil
}

// newString converts text of the file into a string value, redacted when it holds
// a credential. Its length is charged for every use, and the detector, which
// can take seconds for a megabyte, runs once for all the uses of an aliased
// string and not after the context has ended.
func (b *builder) newString(s, key string, at model.Loc) model.Value {
	if !b.charge(len(s), at) {
		return model.NewUnknown(reasonUnparsed, at)
	}
	k := textKey{s: s, key: key, at: at}
	v, seen := b.texts[k]
	if !seen {
		if !b.ok(parse.YAMLPos{Line: at.Line, Column: at.Col}) {
			return model.NewUnknown(reasonUnparsed, at)
		}
		v = b.convert(s, key, at)
		b.texts[k] = v
	}
	return v
}

// key is a name of the file used as a map key: <secret:pattern> when it
// holds a credential, as producer rule 4 asks for values.
func (b *builder) key(s string, at model.Loc) string {
	v := b.newString(s, "", at)
	if p, ok := v.Secret(); ok {
		return p.String()
	}
	if v.IsUnknown() {
		return ""
	}
	return s
}

// newMap builds a map whose keys came through key. A redacted key that
// another key already uses gets the smallest free suffix #n (n ≥ 2), so that
// no member merges into another and is lost.
func newMap(members []model.Member, at model.Loc) model.Value {
	used := make(map[string]bool, len(members))
	for _, m := range members {
		if !strings.HasPrefix(m.Key, "<secret:") {
			used[m.Key] = true
		}
	}
	for i, m := range members {
		if strings.HasPrefix(m.Key, "<secret:") {
			k := m.Key
			for n := 2; used[k]; n++ {
				k = m.Key + "#" + strconv.Itoa(n)
			}
			used[k] = true
			members[i].Key = k
		}
	}
	return model.NewMap(members, at)
}

// scalar converts a scalar into a string value (redacted when it holds a
// credential); an absent value is null and a list or mapping is Unknown.
func (b *builder) scalar(v *parse.YAMLValue, key string) model.Value {
	switch {
	case v == nil || v.Kind == parse.YAMLNull:
		return model.NewNull(loc(v))
	case !isScalar(v):
		return model.NewUnknown(reasonUnparsed, loc(v))
	}
	return b.newString(v.Text, key, loc(v))
}

// value converts any value: mappings and lists keep their shape, a boolean
// stays one and every other scalar is a string named by its key.
func (b *builder) value(v *parse.YAMLValue, key string) model.Value {
	switch {
	case v != nil && v.Kind == parse.YAMLMap:
		members := make([]model.Member, len(v.Members))
		for i, m := range v.Members {
			members[i] = model.Member{Key: b.key(m.Name, pos(m.KeyPos)), Value: b.value(m.Value, m.Name)}
		}
		return newMap(members, loc(v))
	case v != nil && v.Kind == parse.YAMLSeq:
		items := make([]model.Value, len(v.Elems))
		for i, e := range v.Elems {
			items[i] = b.value(e, key)
		}
		return model.NewList(items, loc(v))
	case v != nil && v.Kind == parse.YAMLBool:
		return model.NewBool(strings.EqualFold(v.Text, "true"), loc(v))
	}
	return b.scalar(v, key)
}

// reference is an unresolved CI reference with further members. Nothing it
// names is opened or fetched.
func reference(kind string, target model.Value, pin string, extra ...model.Member) model.Value {
	return model.NewMap(append(model.CIReference(kind, target, pin).Members(), extra...), target.Loc())
}

func isHex(s string, n int) bool {
	return len(s) == n && strings.Trim(s, "0123456789abcdefABCDEF") == ""
}

// versionParts counts the numeric parts of a version such as 1.4.2 or v2;
// zero when s is not one.
func versionParts(s string) int {
	parts := strings.Split(strings.TrimPrefix(s, "v"), ".")
	for _, p := range parts {
		if p == "" || strings.Trim(p, "0123456789") != "" {
			return 0
		}
	}
	return len(parts)
}

// pinOf classifies the reference of an image or a pipe and returns its
// version: the tag or the digest, null without one. A sha256 digest is a
// digest pin, a version of three parts an exact version, a shorter one a
// range, and no tag or latest no pin. A reference with a variable, another
// tag (a branch or a distribution name) or a malformed digest has an
// Unknown pin: the file does not say what it resolves to.
func (b *builder) pinOf(v *parse.YAMLValue) (string, model.Value) {
	at := loc(v)
	if !isScalar(v) || strings.Contains(v.Text, "$") {
		return "", model.NewNull(at)
	}
	name := strings.TrimPrefix(v.Text, "docker://")
	if i := strings.LastIndex(name, "@"); i >= 0 {
		digest := name[i+1:]
		if hex, ok := strings.CutPrefix(digest, "sha256:"); ok && isHex(hex, 64) {
			return model.CIPinDigest, b.newString(digest, "", at)
		}
		return "", b.newString(digest, "", at)
	}
	_, tag, found := strings.Cut(name[strings.LastIndex(name, "/")+1:], ":")
	if !found || tag == "" {
		return model.CIPinNone, model.NewNull(at)
	}
	number, _, _ := strings.Cut(tag, "-")
	pin := ""
	switch parts := versionParts(number); {
	case tag == "latest":
		pin = model.CIPinNone
	case parts >= 3:
		pin = model.CIPinExactVersion
	case parts > 0:
		pin = model.CIPinRange
	}
	return pin, b.newString(tag, "", at)
}

// importPin classifies import: <repository>:<branch or tag>:<pipeline>. A
// branch or a tag can move, so it is no pin; a reference with a variable,
// of another form or with a commit hash (whose support is not established)
// has an Unknown pin.
func importPin(v *parse.YAMLValue) string {
	if !isScalar(v) || strings.Contains(v.Text, "$") {
		return ""
	}
	if parts := strings.Split(v.Text, ":"); len(parts) != 3 || isHex(parts[1], 40) {
		return ""
	}
	return model.CIPinNone
}
