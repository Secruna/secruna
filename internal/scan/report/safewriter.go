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
	"html"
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

// MaxOutputBytes is the default limit of one output: a larger one is not
// scanned and not written (fail closed). The wrapper holds about three copies
// of the bytes while it scans them.
const MaxOutputBytes = 256 << 20

// Output is one serialised output on its way to a file or a stream.
type Output struct {
	Format   string           // the output format: json, sarif, md, table, diagnostics, …; an empty one is refused with ErrWrite
	Data     []byte           // the serialised bytes
	Findings []schema.Finding // optional: the findings of the result, read only to name the rule and the location of a late redaction
}

// SafeWriter is the last line of defence of scan-engine §5.4 step 5 and the
// only code of this package and of internal/scan/sarif that writes to a
// stream or a file; WriteJSON writes through it. The structure rule SEC-19 of
// tools/repo-checks checks that. It reads the syntax only: it refuses the
// standard streams, the file functions of os, fmt.Print*, the types of writers
// that a renderer could be handed, and fmt, io and encoding/json writes to
// anything but a local buffer; a writer that a function of another package
// returns is not seen. Before the bytes are written they are scanned with
// secrets.Detect; each hit is replaced by <redacted:pattern> and reported as a
// diagnostic secret_redacted_late that names the output format, the pattern
// and, where a finding holds the text, its rule and its location (unit, path,
// line and column of the first such finding; a secret in the unit or the path
// is redacted there too). The diagnostics are returned and emitted (Warn).
// Bytes without a hit are written unchanged.
// No provider is asked whether a hit is a real secret (FR-1.8): the wording is
// "looks like".
//
// A document that is valid JSON is scanned one string token at a time, each
// value with the member name that holds it as key name (secrets.Detect), so
// that a span never crosses a token and a value that looks like a secret
// only by its key is found; any other output is scanned as one text and, for
// md, table and junit, also with the Markdown escapes, the table wrapping and
// the XML character references undone (lateMatches).
type SafeWriter struct {
	Stdout, Stderr io.Writer // nil selects the standard stream of the process
	// StrictLate is the test flag strict-late: a late redaction is the error
	// ErrLateRedaction, which counts the spans, and nothing is written, on
	// each of the three write paths; the diagnostics are returned, one per
	// span. The rule test runner (scan-engine §4.14) writes its outputs with
	// this field set and fails the case on the error; the redaction corpus
	// test (§13.5) fails on any secret_redacted_late of the built binary.
	StrictLate bool
	// Warn receives each secret_redacted_late of a write that succeeded
	// without StrictLate. When it is nil, a caller that set Stderr prints the
	// returned diagnostics itself, in its own form; with Stderr nil as well,
	// each is one line "warning: <code>: <message>" on the standard error
	// stream of the process, so that a caller that checks only the error
	// still leaves a trace. A diagnostic never holds the redacted text.
	Warn func(schema.Diagnostic)
	// Limit is the largest output in bytes; 0 selects MaxOutputBytes.
	Limit int
}

func (w SafeWriter) limit() int { return cmp.Or(w.Limit, MaxOutputBytes) }

// emit hands each diagnostic to Warn, or, when the caller set neither Warn
// nor Stderr, writes it to the standard error stream of the process. A failed
// warning is no error of the output, which is written already and holds no
// secret.
func (w SafeWriter) emit(diags []schema.Diagnostic) {
	for _, d := range diags {
		switch {
		case w.Warn != nil:
			w.Warn(d)
		case w.Stderr == nil:
			line := "warning: " + d.Code + ": " + d.Message
			if d.RuleID != "" {
				line += " (rule " + d.RuleID + place(d) + ")"
			}

			_, _ = io.WriteString(os.Stderr, line+"\n")
		}
	}
}

// place is the location of d for a terminal line, "" when it has none.
func place(d schema.Diagnostic) string {
	switch {
	case d.Path == "":
		return ""
	case d.Line == 0:
		return ", " + SanitiseTerminal(d.Path)
	default:
		return fmt.Sprintf(", %s:%d", SanitiseTerminal(d.Path), d.Line)
	}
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

	if err := writeAtomic(path, data); err != nil {
		return diags, err
	}

	w.emit(diags)

	return diags, nil
}

func (w SafeWriter) stream(ctx context.Context, dst io.Writer, out Output) ([]schema.Diagnostic, error) {
	data, diags, err := w.checked(ctx, out)
	if err != nil {
		return diags, err
	}

	if _, err := dst.Write(data); err != nil {
		return diags, fmt.Errorf("%w: write: %w", ErrWrite, cause(err))
	}

	w.emit(diags)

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

	if len(out.Data) > w.limit() {
		return nil, nil, fmt.Errorf("%w: the %s output has %d bytes, over the limit of %d", ErrWrite, out.Format, len(out.Data), w.limit())
	}

	isJSON := json.Valid(out.Data)

	matches := lateMatches(out.Data, isJSON, out.Format)
	if len(matches) == 0 {
		return out.Data, nil, nil
	}

	findings := findingTexts(out.Findings)

	var b bytes.Buffer

	diags := make([]schema.Diagnostic, 0, len(matches))
	last := 0

	for _, m := range matches {
		if m.Start < last || m.End < m.Start || m.End > len(out.Data) {
			// lateMatches promises sorted, disjoint spans; anything else is
			// not written rather than spliced wrongly.
			return nil, nil, fmt.Errorf("%w: the late spans of the %s output overlap", ErrWrite, out.Format)
		}

		b.Write(out.Data[last:m.Start])
		b.WriteString("<redacted:" + m.Pattern + ">")

		last = m.End

		f := findings.holding(m.texts)

		// The unit and the path are text of the scanned repository, and the
		// diagnostic does not pass the late scan: they are redacted here.
		diags = append(diags, schema.Diagnostic{
			Code: CodeSecretRedactedLate, Class: "warning", RuleID: f.RuleID,
			Unit: secrets.Redact(f.Unit), Path: secrets.Redact(f.Location.Path), Line: f.Location.StartLine, Column: f.Location.StartColumn,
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

// lateMatch is one span of the output bytes that looks like a secret; texts
// are the span as detected in each view that found it (mergeSpans joins
// them), and select the finding that holds one of them.
type lateMatch struct {
	Pattern    string
	Start, End int
	texts      [][]byte
}

// lateMatches returns the spans of data that look like a secret, in order
// and without overlap. secrets.Detect has no error result: when its pattern
// table is broken it reports the whole text as one span of the pattern
// secrets.InvalidTable, so nothing unscanned is written.
// In a JSON document a span never leaves the string token it is found in,
// and a string value is scanned with the member name that holds it as key
// name (for an element of an array, the member name that holds the array),
// so that a value that is a secret only by its key is found as well.
// Any other output is scanned as one text and, for the formats md, table and
// junit, also in the normalised views of normalisedViews, so that a secret that
// the renderer escaped or wrapped is still found; a hit in a view redacts the
// whole span of original bytes it stands for. In a table, a hit that ends
// where a line of the full width ends is extended (pastCuts).
func lateMatches(data []byte, isJSON bool, format string) []lateMatch {
	if !isJSON {
		var out []lateMatch

		for _, m := range secrets.Detect(string(data), "") {
			out = append(out, lateMatch{Pattern: m.Pattern, Start: m.Start, End: m.End, texts: [][]byte{data[m.Start:m.End]}})
		}

		// One view at a time, so that at most one copy of the output is held
		// besides data.
		for _, build := range normalisedViews(data, format) {
			v := build(data)
			for _, m := range secrets.Detect(v.text, "") {
				out = append(out, lateMatch{Pattern: m.Pattern, Start: v.origin(m.Start), End: v.endOf(m.End, len(data)), texts: [][]byte{[]byte(v.text[m.Start:m.End])}})
			}
		}

		if format == "table" && len(out) > 0 {
			full := fullWidth(data)
			for i := range out {
				out[i].End = pastCuts(data, out[i].End, full)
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
				out = append(out, lateMatch{Pattern: m.Pattern, Start: start + m.Start, End: start + m.End, texts: [][]byte{data[start+m.Start : start+m.End]}})
			}

			if isName {
				if member = memberName(data[start-1 : i+1]); exempt[member] {
					member = ""
				}
			}
		}
	}

	// Each Detect call merges its own spans and string tokens do not overlap,
	// so this changes nothing today; it keeps the order that checked needs.
	return mergeSpans(out)
}

// view is a normalised copy of output bytes with one offset per byte:
// text[i] stands for the original bytes from start[i] up to start[i+1], the
// last one up to the end of the output. RenderHTML checks its page with it;
// the late scan uses runView, which takes less memory.
type view struct {
	text  []byte
	start []int
}

func (v *view) add(c byte, start int) {
	v.text, v.start = append(v.text, c), append(v.start, start)
}

// endOf returns the end in the original bytes of a span of text that ends
// before text[i]; n is the length of the original bytes.
func (v *view) endOf(i, n int) int {
	if i < len(v.start) {
		return v.start[i]
	}

	return n
}

// runView is a normalised copy of output bytes. text[i] stands for the
// original bytes from origin(i) up to origin(i+1), the last one up to the end
// of the output: the view covers the output in order without a gap.
type runView struct {
	text string
	runs []viewRun
}

// viewRun is a stretch of view text whose bytes stand one for one for original
// bytes: text[at+k] is at start+k, up to the next run. Offsets are stored only
// where normalisation breaks a contiguous run.
type viewRun struct{ at, start int }

// origin returns the original position of text[i].
func (v runView) origin(i int) int {
	n, found := slices.BinarySearchFunc(v.runs, i, func(r viewRun, i int) int { return cmp.Compare(r.at, i) })
	if !found {
		n--
	}

	return v.runs[n].start + i - v.runs[n].at
}

// endOf returns the end in the original bytes of a span of text that ends
// before text[i]; n is the length of the original bytes.
func (v runView) endOf(i, n int) int {
	if i < len(v.text) {
		return v.origin(i)
	}

	return n
}

// viewBuilder builds a runView one byte at a time.
type viewBuilder struct {
	text strings.Builder
	runs []viewRun
	next int // the original position that continues the last run
}

func newViewBuilder(size int) *viewBuilder {
	var b viewBuilder

	b.text.Grow(size)

	return &b
}

func (b *viewBuilder) add(c byte, start int) {
	if len(b.runs) == 0 || start != b.next {
		b.runs = append(b.runs, viewRun{at: b.text.Len(), start: start})
	}

	b.text.WriteByte(c)

	b.next = start + 1
}

func (b *viewBuilder) view() runView { return runView{text: b.text.String(), runs: b.runs} }

// normalisedViews undoes what a renderer does to a value after the value is
// final (project decision): for md the backslash escapes and
// the character references of md(); for junit the references of the XML
// encoder; for table the line breaks of wrap (see joinedView), once with hard
// cuts joined and once read as spaces only.
// Other formats, and Markdown or JUnit without an escape, have no view. The views are
// returned unbuilt, so that the caller holds one at a time.
func normalisedViews(data []byte, format string) []func([]byte) runView {
	switch {
	case format == "md" && (bytes.IndexByte(data, '\\') >= 0 || bytes.Contains(data, []byte("&#"))):
		return []func([]byte) runView{markdownView}
	case format == "junit" && bytes.IndexByte(data, '&') >= 0:
		return []func([]byte) runView{xmlView}
	case format == "table":
		return []func([]byte) runView{
			func(d []byte) runView { return joinedView(d, true) },
			func(d []byte) runView { return joinedView(d, false) },
		}
	}

	return nil
}

// markdownView turns \X into X for ASCII punctuation X and &#N; into the
// ASCII character N.
func markdownView(data []byte) runView {
	v := newViewBuilder(len(data))

	for i := 0; i < len(data); i++ {
		if data[i] == '\\' && i+1 < len(data) && isASCIIPunct(data[i+1]) {
			v.add(data[i+1], i)
			i++

			continue
		}

		if c, n := charRef(data[i:]); n > 0 {
			v.add(c, i)
			i += n - 1

			continue
		}

		v.add(data[i], i)
	}

	return v.view()
}

// xmlView turns the character references that encoding/xml writes into the
// characters they stand for.
func xmlView(data []byte) runView {
	v := newViewBuilder(len(data))

	for i := 0; i < len(data); {
		c, n := xmlRef(data[i:])
		if n == 0 {
			c, n = data[i], 1
		}

		v.add(c, i)
		i += n
	}

	return v.view()
}

// xmlRef decodes a reference of encoding/xml at the start of b; n is 0 when
// there is none.
func xmlRef(b []byte) (c byte, n int) {
	for _, ref := range []struct {
		text string
		c    byte
	}{{"&amp;", '&'}, {"&lt;", '<'}, {"&gt;", '>'}, {"&#x9;", '\t'}, {"&#xA;", '\n'}, {"&#xD;", '\r'}} {
		if bytes.HasPrefix(b, []byte(ref.text)) {
			return ref.c, len(ref.text)
		}
	}

	return charRef(b)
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
func joinedView(data []byte, hard bool) runView {
	full := 0

	if hard {
		full = fullWidth(data)
	}

	v := newViewBuilder(len(data))

	lineStart := 0

	for i := 0; i < len(data); i++ {
		if data[i] != '\n' {
			v.add(data[i], i)

			continue
		}

		j := i + 1
		for j < len(data) && data[j] == ' ' {
			j++
		}

		// A dropped break goes with the byte before it: the next byte added
		// starts at j.
		if !hard || visibleWidth(data[lineStart:i]) != full || v.text.Len() == 0 {
			v.add(' ', i)
		}

		lineStart, i = i+1, j-1
	}

	return v.view()
}

// fullWidth is the width of a table: its longest line counted in visible
// characters (visibleWidth). RenderTable and AddComparisonTable pass every
// line through wrap at the same width, so no line is wider than the width and
// a line cut hard is a longest one, also when it carries the colour of a
// severity word.
func fullWidth(data []byte) int {
	full := 0
	for line := range bytes.SplitSeq(data, []byte("\n")) {
		full = max(full, visibleWidth(line))
	}

	return full
}

// pastCuts returns the end of a hit in a table that ends at end. A line of
// the full width can be cut hard or at a space, which the output does not
// tell apart, so no view joins a token cut hard that follows a keyword cut at
// a space. A hit that ends with such a line may therefore be the first part
// of a token only: it is extended over the first word of the next line, and
// on while that word ends a line of the full width as well.
func pastCuts(data []byte, end, full int) int {
	for end < len(data) && data[end] == '\n' {
		line := data[bytes.LastIndexByte(data[:end], '\n')+1 : end]
		if visibleWidth(line) != full {
			break
		}

		next := end + 1
		for next < len(data) && data[next] == ' ' {
			next++
		}

		n := bytes.IndexAny(data[next:], " \n")
		if n < 0 {
			n = len(data) - next
		}

		if n == 0 {
			break
		}

		end = next + n
	}

	return end
}

// visibleWidth is the number of characters of line without the colour
// sequences ESC [ … m that the table writes around a severity word.
func visibleWidth(line []byte) int {
	n := 0

	for i := 0; i < len(line); {
		if line[i] == 0x1b && i+1 < len(line) && line[i+1] == '[' {
			if j := bytes.IndexByte(line[i:], 'm'); j > 0 {
				i += j + 1

				continue
			}
		}

		_, size := utf8.DecodeRune(line[i:])
		i += size
		n++
	}

	return n
}

// mergeSpans sorts the spans and joins those that overlap, so that each
// original byte is replaced at most once; a joined span keeps the pattern of
// its first part and the texts of all parts.
func mergeSpans(ms []lateMatch) []lateMatch {
	slices.SortFunc(ms, func(a, b lateMatch) int {
		return cmp.Or(cmp.Compare(a.Start, b.Start), cmp.Compare(b.End, a.End), strings.Compare(a.Pattern, b.Pattern))
	})

	var out []lateMatch

	for _, m := range ms {
		if n := len(out); n > 0 && m.Start < out[n-1].End {
			out[n-1].End = max(out[n-1].End, m.End)
			out[n-1].texts = append(out[n-1].texts, m.texts...)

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

// findingJSON is each finding with its JSON form, without HTML escapes and
// without white space, for holding.
type findingJSON struct {
	findings []schema.Finding
	raw      [][]byte
}

func findingTexts(findings []schema.Finding) findingJSON {
	var fj findingJSON

	for _, f := range findings {
		if raw, err := marshalPlain(f); err == nil {
			fj.findings, fj.raw = append(fj.findings, f), append(fj.raw, squeeze(raw))
		}
	}

	return fj
}

// holding returns the first finding whose JSON form holds one of texts, or
// the zero finding when there is none. A text is looked for as it is (a span
// of a JSON output, or of a table, which shows a line break as \n) and as a
// JSON string (a span of a Markdown output), in both forms also with the
// character references of an HTML output decoded. White space is left out on
// both sides, because a view cannot always tell a wrapped line from a line cut
// inside a token. A span is also looked for without the punctuation at its
// end, which can be the renderer's: SARIF writes "title. message", Markdown
// "(field key)".
func (fj findingJSON) holding(texts [][]byte) schema.Finding {
	var want [][]byte

	for _, text := range texts {
		forms := []string{string(text)}
		if plain := html.UnescapeString(forms[0]); plain != forms[0] {
			forms = append(forms, plain)
		}

		for _, form := range forms {
			if bare := strings.TrimRight(form, ".,;:)"); bare != form {
				forms = append(forms, bare)
			}
		}

		for _, form := range forms {
			want = append(want, squeeze([]byte(form)))
			if enc, err := marshalPlain(form); err == nil {
				want = append(want, squeeze(enc[1:len(enc)-1]))
			}
		}
	}

	for i, raw := range fj.raw {
		for _, w := range want {
			if len(w) > 0 && bytes.Contains(raw, w) {
				return fj.findings[i]
			}
		}
	}

	return schema.Finding{}
}

// squeeze returns b without spaces, tabs and line breaks.
func squeeze(b []byte) []byte {
	return bytes.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			return -1
		}

		return r
	}, b)
}

// marshalPlain is json.Marshal without the HTML escapes of <, > and &, and
// without the final line break of an Encoder.
func marshalPlain(v any) ([]byte, error) {
	var b bytes.Buffer

	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)

	if err := enc.Encode(v); err != nil {
		return nil, err
	}

	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}
