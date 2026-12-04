// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"

	"github.com/secruna/secruna/pkg/secrets"
)

// Limits of a finding message, in characters (scan-engine §5.1).
const (
	MaxMessageLength = 600
	MaxMessageValue  = 120
)

// ErrMessageField is the error of a message template that names something
// that is not an evidence field or a member of one. It carries no part of
// the template or of a value.
var ErrMessageField = errors.New("rules: a message template names something that is not an evidence field")

// Message renders report.message for one finding from the fields that
// Fields computed (scan-engine §5.1, §5.4 step 3). {{field}} is replaced
// by the field and {{field.member}} by a member of an object, such as
// {{secret.prefix4}}; a string is inserted as it is and any other value as
// JSON. Each value is redacted and then cut to 120 characters; the message is
// redacted and then cut to 600. What a value holds is never expanded again.
//
// A {{…}} that names no field or no member is ErrMessageField, so that the
// caller reports the rule as not assessed instead of printing half a
// message. A member of null is null, and a member of a list (a field of an
// aggregate) is the list of the members.
func (p *Plan) Message(fields map[string]any) (string, error) {
	if p == nil || p.Rule == nil {
		return "", ErrMessageField
	}
	return renderMessage(p.Rule.Report.Message, fields)
}

func renderMessage(tmpl string, fields map[string]any) (string, error) {
	var b strings.Builder
	for {
		open := strings.Index(tmpl, "{{")
		if open < 0 {
			break
		}
		end := strings.Index(tmpl[open:], "}}")
		if end < 0 {
			break
		}
		names := strings.Split(strings.TrimSpace(tmpl[open+2:open+end]), ".")
		v, ok := fields[names[0]]
		for _, name := range names[1:] {
			if !ok {
				break
			}
			v, ok = memberOf(v, name)
		}
		var text string
		if ok {
			text, ok = render(v)
		}
		if !ok {
			return "", ErrMessageField
		}
		b.WriteString(tmpl[:open])
		b.WriteString(clip(text, MaxMessageValue))
		tmpl = tmpl[open+end+2:]
	}
	b.WriteString(tmpl)
	return clip(b.String(), MaxMessageLength), nil
}

// memberOf returns the member name of an evidence value.
func memberOf(v any, name string) (any, bool) {
	switch x := v.(type) {
	case nil:
		return nil, true
	case secrets.Summary:
		return memberOf(map[string]any{"pattern": x.Pattern, "prefix4": x.Prefix4, "length": x.Length, "sha256_8": x.SHA256Prefix}, name)
	case map[string]any:
		out, ok := x[name]
		return out, ok
	case []any:
		out := make([]any, len(x))
		for i := range x {
			var ok bool
			if out[i], ok = memberOf(x[i], name); !ok {
				return nil, false
			}
		}
		return out, true
	}
	return nil, false
}

// render returns a value as message text: a string as it is, anything else
// as JSON without HTML escaping, so that <secret:pattern> stays readable.
func render(v any) (string, bool) {
	if s, ok := v.(string); ok {
		return s, true
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", false
	}
	return strings.TrimSuffix(buf.String(), "\n"), true
}
