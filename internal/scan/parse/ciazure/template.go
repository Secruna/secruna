// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ciazure

import (
	"encoding/hex"
	"io"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
)

// loaded is a template file: its root, or the reason it is unresolved.
type loaded struct {
	root   *parse.YAMLValue
	reason string
}

// template resolves the template reference of item, read from s. A local
// file inside the unit is read and parsed once per pipeline file. Any other
// reference is recorded on the pipeline as unresolved, with a reason: remote
// (another repository's template, with the type, name and ref of its
// repository resource), outside_unit, cycle, depth, unreadable, unparsed or
// dynamic (an expression). Unresolved templates leave job and step kinds unparsed.
func (b *builder) template(item *parse.YAMLValue, s src) (*parse.YAMLValue, src, bool) {
	tv := get(item, "template")
	// Parameters are not substituted: stages, jobs or steps passed in as a
	// list or mapping are not modelled.
	if p := get(item, "parameters"); p != nil {
		b.incomplete = b.incomplete || p.Kind != parse.YAMLMap || slices.ContainsFunc(p.Members, func(m parse.YAMLMember) bool {
			return m.Value != nil && (m.Value.Kind == parse.YAMLMap || m.Value.Kind == parse.YAMLSeq)
		})
	}
	unresolved := func(reason, pin string, extra ...model.Member) (*parse.YAMLValue, src, bool) {
		b.incomplete = true
		if b.spend() {
			extra = append([]model.Member{
				{Key: "reason", Value: model.NewString(reason, "", loc(tv))},
				{Key: "source_file", Value: model.NewString(s.file, "", model.Loc{})},
			}, extra...)
			b.refs = append(b.refs, reference("template", str(tv, ""), pin, extra...))
		}
		return nil, src{}, false
	}
	ref := text(tv)
	if ref == "" || dynamic(ref) {
		return unresolved("dynamic", "")
	}
	file := ref
	if i := strings.LastIndex(ref, "@"); i >= 0 {
		file = ref[:i]
		if alias := ref[i+1:]; alias != "self" {
			repo, pin := b.repos[alias], ""
			if repo != nil {
				pin = refPin(get(repo, "ref"))
			}
			return unresolved("remote", pin,
				model.Member{Key: "repository", Value: str(get(repo, "name"), "")},
				model.Member{Key: "type", Value: str(get(repo, "type"), "")},
				model.Member{Key: "ref", Value: str(get(repo, "ref"), "")})
		}
	}
	target, ok := discover.AzureTemplatePath(s.file, file)
	switch {
	case !ok:
		return unresolved("outside_unit", "")
	case slices.Contains(s.chain, target):
		return unresolved("cycle", "")
	case len(s.chain) > MaxTemplateDepth:
		return unresolved("depth", "")
	case !b.take(&b.templates, 1, MaxTemplates):
		return nil, src{}, false
	}
	l, seen := b.cache[target]
	if !seen {
		l = b.read(target)
		b.cache[target] = l
	}
	if l.root == nil {
		return unresolved(l.reason, "")
	}
	return l.root, src{file: target, chain: append(slices.Clone(s.chain), target)}, true
}

// read opens and parses one template file. It reads one byte past the size
// limit at most, so that a larger file is refused unheld. No error text is kept.
func (b *builder) read(name string) loaded {
	if b.sourceBytes >= maxSourceBytes || b.stopped {
		b.take(&b.sourceBytes, 1, maxSourceBytes)
		return loaded{reason: "unparsed"}
	}
	if b.files == nil {
		return loaded{reason: "unreadable"}
	}
	rc, err := b.files.Open(name)
	if err != nil {
		return loaded{reason: "unreadable"}
	}
	limit := min(parse.MaxFileBytes+1, maxSourceBytes-b.sourceBytes+1)
	data, err := io.ReadAll(io.LimitReader(rc, int64(limit)))
	if cerr := rc.Close(); err != nil || cerr != nil {
		return loaded{reason: "unreadable"}
	}
	root, ok := b.parse(name, data)
	if !ok {
		return loaded{reason: "unparsed"}
	}
	return loaded{root: root}
}

// resources indexes a resources list by alias (the value of key) and records
// each entry: a repository with its type and ref, a container with its image.
func (b *builder) resources(list *parse.YAMLValue, key string) map[string]*parse.YAMLValue {
	out := map[string]*parse.YAMLValue{}
	if list == nil || list.Kind != parse.YAMLSeq {
		return out
	}
	for _, e := range list.Elems {
		alias := get(e, key)
		if text(alias) == "" || !b.spend() {
			continue
		}
		out[text(alias)] = e
		extra := model.Member{Key: "alias", Value: str(alias, "")}
		if key == "container" {
			b.refs = append(b.refs, reference("image", str(get(e, "image"), ""), imagePin(text(get(e, "image"))), extra))
			continue
		}
		target := get(e, "name")
		if target == nil {
			target = alias
		}
		b.refs = append(b.refs, reference("repository", str(target, ""), refPin(get(e, "ref")), extra,
			model.Member{Key: "type", Value: str(get(e, "type"), "")},
			model.Member{Key: "ref", Value: str(get(e, "ref"), "")}))
	}
	return out
}

// image returns the image of a container value (an image name, the alias of
// a resources.containers entry or a mapping with image) and its reference of
// the given kind: image for the job's own container, service for a service.
func (b *builder) image(c *parse.YAMLValue, kind string) (model.Value, []model.Value) {
	if c == nil {
		return model.NewNull(model.Loc{}), nil
	}
	v := c
	if c.Kind == parse.YAMLMap {
		v = get(c, "image")
	} else if res := b.containers[text(c)]; res != nil {
		v = get(res, "image")
	}
	ref := text(v)
	if ref == "" || !b.spend() {
		return model.NewUnknown(reasonImage, loc(c)), nil
	}
	refs := []model.Value{reference(kind, str(v, ""), imagePin(ref))}
	if dynamic(ref) {
		return model.NewUnknown(reasonImage, loc(v)), refs
	}
	return str(v, ""), refs
}

// services returns one reference of kind service per service container of a
// job. A service whose image the file does not name keeps an unknown target:
// it is never read as a job without that service.
func (b *builder) services(v *parse.YAMLValue) []model.Value {
	if v == nil || v.Kind == parse.YAMLNull {
		return nil
	}
	var refs []model.Value
	unread := func(c *parse.YAMLValue) {
		if b.spend() {
			refs = append(refs, reference("service", model.NewUnknown(reasonImage, loc(c)), ""))
		}
	}
	if v.Kind != parse.YAMLMap {
		unread(v)
	}
	for _, m := range v.Members {
		if _, r := b.image(m.Value, "service"); len(r) > 0 {
			refs = append(refs, r...)
		} else {
			unread(m.Value)
		}
	}
	return refs
}

// reference is an unresolved reference of the CI model with further members.
func reference(kind string, target model.Value, pin string, extra ...model.Member) model.Value {
	r := model.CIReference(kind, target, pin)
	return model.NewMap(append(r.Members(), extra...), r.Loc())
}

// dynamic reports a macro, a template expression or a runtime expression.
func dynamic(s string) bool {
	return strings.Contains(s, "$(") || strings.Contains(s, "${{") || strings.Contains(s, "$[")
}

// macroOnly reports exactly one macro, template or runtime expression.
func macroOnly(s string) bool {
	for _, marks := range [][2]string{{"$(", ")"}, {"${{", "}}"}, {"$[", "]"}} {
		if inner, ok := strings.CutPrefix(s, marks[0]); ok {
			inner, ok = strings.CutSuffix(inner, marks[1])
			return ok && !strings.Contains(inner, "$")
		}
	}
	return false
}

func isHex(s string, n int) bool {
	_, err := hex.DecodeString(s)
	return err == nil && len(s) == n
}

// refPin classifies a repository ref: a commit id, a tag (an exact version
// that can still be moved), a branch or no ref (no pin), else unknown ("").
func refPin(ref *parse.YAMLValue) string {
	t := text(ref)
	switch {
	case ref == nil:
		return model.CIPinNone
	case isHex(t, 40):
		return model.CIPinCommit
	case dynamic(t):
		return ""
	case strings.HasPrefix(t, "refs/tags/"):
		return model.CIPinExactVersion
	case strings.HasPrefix(t, "refs/heads/"):
		return model.CIPinNone
	}
	return ""
}

// imagePin classifies an image reference: a sha256 digest, a tag other
// than latest (an exact version that can still be moved), or no pin.
func imagePin(ref string) string {
	if ref == "" || dynamic(ref) {
		return ""
	}
	if _, digest, ok := strings.Cut(ref, "@"); ok {
		if d, found := strings.CutPrefix(digest, "sha256:"); found && isHex(d, 64) {
			return model.CIPinDigest
		}
		return ""
	}
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") && ref[i+1:] != "latest" {
		return model.CIPinExactVersion
	}
	return model.CIPinNone
}

// taskReference splits "name@version": a major alone follows its updates (a
// range), a full version is exact, none is no pin, anything else is unknown.
func taskReference(v *parse.YAMLValue) (name, version, major model.Value, pin string) {
	null := model.NewNull(loc(v))
	ref := text(v)
	if ref == "" {
		unknown := model.NewUnknown(reasonUnparsed, loc(v))
		return unknown, unknown, unknown, ""
	}
	i := strings.LastIndex(ref, "@")
	if i < 0 {
		return model.NewString(ref, "", loc(v)), null, null, model.CIPinNone
	}
	name, version = model.NewString(ref[:i], "", loc(v)), model.NewString(ref[i+1:], "", loc(v))
	parts := strings.Split(ref[i+1:], ".")
	for _, p := range parts {
		if p == "" || strings.Trim(p, "0123456789") != "" {
			return name, version, model.NewUnknown(reasonTaskVersion, loc(v)), ""
		}
	}
	pin = model.CIPinExactVersion
	if len(parts) == 1 {
		pin = model.CIPinRange
	}
	return name, version, model.NewString(parts[0], "", loc(v)), pin
}
