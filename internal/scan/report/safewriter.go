// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

// CodeSecretRedactedLate is the code of the diagnostic that a late redaction
// emits (scan-engine §3.3, §5.4 step 5).
const CodeSecretRedactedLate = "secret_redacted_late"

// ErrLateRedaction is returned by a SafeWriter with StrictLate set when an
// output held text that looks like a secret. Nothing is written then.
var ErrLateRedaction = errors.New("report: secret redacted late")

// Output is one serialised output on its way to a file or a stream.
type Output struct {
	Format   string           // the output format: json, sarif, md, table, diagnostics, …; never empty
	Data     []byte           // the serialised bytes
	Findings []schema.Finding // the findings of the result, read only to name the rule of a late redaction
}

// SafeWriter is the last line of defence of scan-engine §5.4 step 5 and
// is to be the only writer of scan output: every renderer and every
// diagnostic sink hands its serialised bytes to it (the structure rule SEC-19
// of tools/repo-checks refuses another write path in this package and in
// internal/scan/sarif). One bypass is recorded debt, not yet closed: WriteJSON
// in json.go writes the JSON result without this wrapper, and the
// rule's ok line names it. Before the bytes are written they are scanned with
// secrets.Detect; each hit is replaced by <redacted:pattern> and reported as
// a diagnostic secret_redacted_late that names the output format, the pattern
// and, where a finding holds the text, its rule. Bytes without a hit are
// written unchanged. No provider is asked whether a hit is a real secret
// (FR-1.8): the wording is "looks like".
//
// A document that is valid JSON is scanned one string token at a time, each
// value with the member name that holds it as key name (secrets.Detect), so
// that a span never crosses a token and a value that looks like a secret
// only by its key is found; any other output is scanned as one text and, for
// md and table, also with the Markdown escapes and the table wrapping undone
// (lateMatches).
type SafeWriter struct {
	Stdout, Stderr io.Writer // nil selects the standard stream of the process
	// StrictLate is the test flag strict-late: a late redaction is the error
	// ErrLateRedaction and nothing is written. The rule test runner
	// (scan-engine §4.14) and the redaction corpus test (§13.5) are to
	// write every output through a SafeWriter with this field set, and to
	// fail the case on errors.Is(err, ErrLateRedaction).
	StrictLate bool
}

// ToStdout writes out to the standard output. It returns one diagnostic per
// replaced span. Errors wrap ErrWrite or ErrLateRedaction and never carry
// content; on an error nothing was written by this call.
func (w SafeWriter) ToStdout(ctx context.Context, out Output) ([]schema.Diagnostic, error) {
	return w.stream(ctx, cmp.Or[io.Writer](w.Stdout, os.Stdout), out)
}

// ToStderr writes out, the text of a diagnostic sink, to the standard error
// stream, as ToStdout does.
func (w SafeWriter) ToStderr(ctx context.Context, out Output) ([]schema.Diagnostic, error) {
	return w.stream(ctx, cmp.Or[io.Writer](w.Stderr, os.Stderr), out)
}

// ToFile writes out to path atomically (scan-engine §6), as ToStdout does.
func (w SafeWriter) ToFile(ctx context.Context, path string, out Output) ([]schema.Diagnostic, error) {
	data, diags, err := w.checked(ctx, out)
	if err != nil {
		return diags, err
	}

	return diags, writeAtomic(path, data)
}

func (w SafeWriter) stream(ctx context.Context, dst io.Writer, out Output) ([]schema.Diagnostic, error) {
	data, diags, err := w.checked(ctx, out)
	if err != nil {
		return diags, err
	}

	if _, err := dst.Write(data); err != nil {
		return diags, fmt.Errorf("%w: write: %w", ErrWrite, cause(err))
	}

	return diags, nil
}

// checked returns the bytes to write and the diagnostics of the late scan.
func (w SafeWriter) checked(ctx context.Context, out Output) ([]byte, []schema.Diagnostic, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrWrite, err)
	}

	if out.Format == "" {
		return nil, nil, fmt.Errorf("%w: the output names no format", ErrWrite)
	}

	isJSON := json.Valid(out.Data)

	matches := lateMatches(out.Data, isJSON, out.Format)
	if len(matches) == 0 {
		return out.Data, nil, nil
	}

	var b bytes.Buffer

	diags := make([]schema.Diagnostic, 0, len(matches))
	last := 0

	for _, m := range matches {
		b.Write(out.Data[last:m.Start])
		b.WriteString("<redacted:" + m.Pattern + ">")

		last = m.End

		diags = append(diags, schema.Diagnostic{
			Code: CodeSecretRedactedLate, Class: "warning", RuleID: ruleOf(out.Findings, m.text),
			Message: fmt.Sprintf("output format %s: text that looks like a secret of pattern %s was redacted when the output was written",
				out.Format, m.Pattern),
		})
	}

	b.Write(out.Data[last:])

	switch {
	case w.StrictLate:
		return nil, diags, fmt.Errorf("%w: %d spans in the %s output", ErrLateRedaction, len(diags), out.Format)
	case isJSON && !json.Valid(b.Bytes()):
		// A span that ends inside an escape sequence: the document would be
		// broken, so it is not written.
		return nil, diags, fmt.Errorf("%w: the %s output is no JSON document after a late redaction", ErrWrite, out.Format)
	}

	return b.Bytes(), diags, nil
}

// lateMatch is one span of the output bytes that looks like a secret; text
// is the span as detected, in the normalised view it was found in, and names
// the rule of the finding that holds it.
type lateMatch struct {
	Pattern    string
	Start, End int
	text       []byte
}

// lateMatches returns the spans of data that look like a secret, in order
// and without overlap.
// In a JSON document a span never leaves the string token it is found in,
// and a string value is scanned with the member name that holds it as key
// name (for an element of an array, the member name that holds the array),
// so that a value that is a secret only by its key is found as well.
// Any other output is scanned as one text and, for the formats md and table,
// also in the normalised views of normalisedViews, so that a secret that the
// renderer escaped or wrapped is still found; a hit in a view redacts the
// whole span of original bytes it stands for.
func lateMatches(data []byte, isJSON bool, format string) []lateMatch {
	if !isJSON {
		views := append(normalisedViews(data, format), identityView(data))

		var out []lateMatch

		for _, v := range views {
			for _, m := range secrets.Detect(string(v.text), "") {
				out = append(out, lateMatch{Pattern: m.Pattern, Start: v.start[m.Start], End: v.end[m.End-1], text: v.text[m.Start:m.End]})
			}
		}

		return mergeSpans(out)
	}

	var (
		out    []lateMatch
		keys   []string // per open array or object: the member name that holds it
		arrays []bool   // per open array or object: whether it is an array
		member string   // the member name of the value that comes next
		exempt = schemaMembers()
	)

	// The document is valid, so a quote outside a string opens one and every
	// string is closed; inside a string a backslash escapes the next byte.
	for i := 0; i < len(data); i++ {
		switch data[i] {
		case '{', '[':
			key := member
			if n := len(arrays); n > 0 && arrays[n-1] {
				key = keys[n-1]
			}

			keys, arrays, member = append(keys, key), append(arrays, data[i] == '['), ""
		case '}', ']':
			keys, arrays = keys[:len(keys)-1], arrays[:len(arrays)-1]
		case '"':
			start := i + 1
			for i++; data[i] != '"'; i++ {
				if data[i] == '\\' {
					i++
				}
			}

			isName := bytes.HasPrefix(bytes.TrimLeft(data[i+1:], " \t\r\n"), []byte(":"))

			key := member
			switch n := len(arrays); {
			case isName:
				key = ""
			case n > 0 && arrays[n-1]:
				key = keys[n-1]
			}

			for _, m := range secrets.Detect(string(data[start:i]), key) {
				out = append(out, lateMatch{Pattern: m.Pattern, Start: start + m.Start, End: start + m.End, text: data[start+m.Start : start+m.End]})
			}

			if isName {
				if member = memberName(data[start-1 : i+1]); exempt[member] {
					member = ""
				}
			}
		}
	}

	return out
}

// view is a normalised copy of output bytes: text[i] stands for the
// original bytes start[i] to end[i].
type view struct {
	text       []byte
	start, end []int
}

func (v *view) add(b byte, start, end int) {
	v.text, v.start, v.end = append(v.text, b), append(v.start, start), append(v.end, end)
}

// identityView is data as it is.
func identityView(data []byte) view {
	var v view
	for i, b := range data {
		v.add(b, i, i+1)
	}

	return v
}

// normalisedViews undoes what a renderer does to a value after the value is
// final (project decision): for md the backslash escapes and
// the character references of md(); for table the line breaks of wrap (see
// joinedView), once with hard cuts joined and once read as spaces only.
// Other formats have no view.
func normalisedViews(data []byte, format string) []view {
	switch format {
	case "md":
		return []view{markdownView(data)}
	case "table":
		return []view{joinedView(data, true), joinedView(data, false)}
	}

	return nil
}

// markdownView turns \X into X for ASCII punctuation X and &#N; into the
// ASCII character N.
func markdownView(data []byte) view {
	var v view

	for i := 0; i < len(data); i++ {
		if data[i] == '\\' && i+1 < len(data) && isASCIIPunct(data[i+1]) {
			v.add(data[i+1], i, i+2)
			i++

			continue
		}

		if c, n := charRef(data[i:]); n > 0 {
			v.add(c, i, i+n)
			i += n - 1

			continue
		}

		v.add(data[i], i, i+1)
	}

	return v
}

// charRef decodes a decimal character reference &#N; of an ASCII character
// at the start of b; n is 0 when there is none.
func charRef(b []byte) (c byte, n int) {
	if len(b) < 4 || b[0] != '&' || b[1] != '#' {
		return 0, 0
	}

	code := 0

	for j := 2; j < len(b) && j < 6; j++ {
		switch {
		case b[j] >= '0' && b[j] <= '9':
			code = code*10 + int(b[j]-'0')
		case b[j] == ';' && j > 2 && code < 0x80:
			return byte(code), j + 1
		default:
			return 0, 0
		}
	}

	return 0, 0
}

func isASCIIPunct(c byte) bool {
	return c > ' ' && c < 0x7f && (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z')
}

// joinedView reads every line break, together with the spaces that indent
// the next line, as one space, except that with hard set a break after a
// line of the full width is dropped: wrap cuts a line at a space, which it
// drops, or, when the part has no space, hard at the width, inside a token.
// The full width is the longest line without an escape sequence.
func joinedView(data []byte, hard bool) view {
	full := 0

	if hard {
		for line := range bytes.SplitSeq(data, []byte("\n")) {
			if bytes.IndexByte(line, 0x1b) < 0 {
				full = max(full, utf8.RuneCount(line))
			}
		}
	}

	var v view

	lineStart := 0

	for i := 0; i < len(data); i++ {
		if data[i] != '\n' {
			v.add(data[i], i, i+1)

			continue
		}

		j := i + 1
		for j < len(data) && data[j] == ' ' {
			j++
		}

		switch {
		case hard && utf8.RuneCount(data[lineStart:i]) == full && len(v.end) > 0:
			v.end[len(v.end)-1] = j // the dropped bytes go with the byte before them
		default:
			v.add(' ', i, j)
		}

		lineStart, i = i+1, j-1
	}

	return v
}

// mergeSpans sorts the spans and joins those that overlap, so that each
// original byte is replaced at most once; a joined span keeps the pattern
// and text of its first part.
func mergeSpans(ms []lateMatch) []lateMatch {
	slices.SortFunc(ms, func(a, b lateMatch) int {
		return cmp.Or(cmp.Compare(a.Start, b.Start), cmp.Compare(b.End, a.End), strings.Compare(a.Pattern, b.Pattern))
	})

	var out []lateMatch

	for _, m := range ms {
		if n := len(out); n > 0 && m.Start < out[n-1].End {
			out[n-1].End = max(out[n-1].End, m.End)

			continue
		}

		out = append(out, m)
	}

	return out
}

// schemaMembers returns the member names that the Go types of the result
// schema declare, such as location.key, whose value is a JSON pointer. Their
// values are output of the scanner, not configuration text, so their name is
// no key context (criterion 4); members of evidence and of the raw parts of
// the result are not among them and keep their key context.
func schemaMembers() map[string]bool {
	names := map[string]bool{}
	seen := map[reflect.Type]bool{}

	var walk func(t reflect.Type)

	walk = func(t reflect.Type) {
		for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Array || t.Kind() == reflect.Map {
			t = t.Elem()
		}

		if t.Kind() != reflect.Struct || seen[t] {
			return
		}

		seen[t] = true

		for f := range t.Fields() {
			if name, _, _ := strings.Cut(f.Tag.Get("json"), ","); name != "" && name != "-" {
				names[name] = true
			}

			walk(f.Type)
		}
	}
	walk(reflect.TypeFor[schema.Result]())

	return names
}

// memberName decodes a JSON string token; a token that does not decode is
// used as it is, so that its key words still count.
func memberName(token []byte) string {
	var s string
	if json.Unmarshal(token, &s) != nil {
		return string(token[1 : len(token)-1])
	}

	return s
}

// ruleOf names the rule of the first finding whose JSON form holds span, and
// "" when no finding holds it.
func ruleOf(findings []schema.Finding, span []byte) string {
	for _, f := range findings {
		if raw, err := json.Marshal(f); err == nil && bytes.Contains(raw, span) {
			return f.RuleID
		}
	}

	return ""
}
