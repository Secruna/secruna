// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Limits of one conformance file. A longer line, a larger file or a deeper
// nesting fails the load.
const (
	MaxLineBytes = 1 << 20
	MaxFileBytes = 32 << 20
	// MaxDepth is the deepest nesting of objects and lists in one line.
	MaxDepth = 32
)

// Errors of the loader. Every error names the file and, where there is one,
// the line; none repeats the content of a line.
var (
	ErrNoHeader    = errors.New("no valid provenance header record (ADR 0020 decision 2)")
	ErrDuplicateID = errors.New("duplicate id")
	ErrInvalid     = errors.New("invalid vector")
	ErrNoFiles     = errors.New("no conformance file (*.jsonl) found")
)

// Header is the provenance record on line 1 of every file.
type Header struct {
	// Origin names the specification section the vectors come from.
	Origin string `json:"origin"`
	// Date is the date of the record, YYYY-MM-DD.
	Date string `json:"date"`
	// ReviewedForClientNames states that the file was reviewed for client names.
	ReviewedForClientNames bool `json:"reviewed_for_client_names"`
	// ReviewedForConfidentialContent states that the file was reviewed for confidential content.
	ReviewedForConfidentialContent bool `json:"reviewed_for_confidential_content"`
}

// Placeholders are the values substituted for {HOME}, {W} and {FS}; {home}
// is Home case-folded. A placeholder that a vector uses and that has no value
// fails the load, and so does {home} when Home holds a backslash: write a
// Windows home with forward slashes.
type Placeholders struct {
	Home      string
	Workspace string
	FS        string
}

// Vector is one line of a conformance file after placeholder substitution.
type Vector struct {
	// Line is the 1-based line number in the file.
	Line int
	// ID, Origin, Status and Why are the common members of §9.1.
	ID, Origin, Status, Why string
	// Legacy is the legacy result of a changed vector, as it stands in Raw; nil
	// when absent.
	Legacy json.RawMessage
	// Parts are the stored pieces of a secret-shaped value; Joined is their
	// concatenation, the value a test uses ("" without parts).
	Parts  []string
	Joined string
	// Raw is the text of the line, for the area's own decoding. Only a string
	// that holds a placeholder is written anew; key order, spacing, numbers and
	// the other escapes stay as they are.
	Raw json.RawMessage
}

// Decode unmarshals the whole vector into dst.
func (v Vector) Decode(dst any) error {
	if err := json.Unmarshal(v.Raw, dst); err != nil {
		return fmt.Errorf("vector at line %d: %w", v.Line, err)
	}

	return nil
}

// File is one loaded conformance file.
type File struct {
	Name    string
	Header  Header
	Vectors []Vector
}

// LoadAll loads every *.jsonl file at the root of fsys (one file per area,
// guard-classification §9.1), in lexical order. Subdirectories are not read:
// they hold other vector sets in their own formats, some without the header.
// A root without such a file is an error.
func LoadAll(fsys fs.FS, p Placeholders) ([]File, error) {
	names, err := fs.Glob(fsys, "*.jsonl")
	if err != nil {
		return nil, fmt.Errorf("listing conformance files: %w", err)
	}

	if len(names) == 0 {
		return nil, ErrNoFiles
	}

	files := make([]File, 0, len(names))

	for _, name := range names {
		f, err := Load(fsys, name, p)
		if err != nil {
			return nil, err
		}

		files = append(files, f)
	}

	return files, nil
}

// Load loads one conformance file of fsys.
func Load(fsys fs.FS, name string, p Placeholders) (File, error) {
	r, err := fsys.Open(name)
	if err != nil {
		return File{}, fmt.Errorf("%s: %w", name, err)
	}

	f, err := Parse(name, r, p)
	if cerr := r.Close(); err == nil && cerr != nil {
		return File{}, fmt.Errorf("%s: %w", name, cerr)
	}

	return f, err
}

// Parse reads one conformance file; name is used in errors and in the result.
func Parse(name string, r io.Reader, p Placeholders) (File, error) {
	sc := bufio.NewScanner(io.LimitReader(r, MaxFileBytes+1))
	sc.Buffer(make([]byte, 0, 64<<10), MaxLineBytes)

	file := File{Name: name}
	seen := map[string]int{}
	size, line := 0, 0

	for sc.Scan() {
		line++
		size += len(sc.Bytes()) + 1

		if size > MaxFileBytes {
			return File{}, fmt.Errorf("%s: %w: larger than %d bytes", name, ErrInvalid, MaxFileBytes)
		}

		if line == 1 {
			h, err := parseHeader(sc.Bytes())
			if err != nil {
				return File{}, fmt.Errorf("%s: line 1: %w", name, err)
			}

			file.Header = h

			continue
		}

		v, err := parseVector(sc.Bytes(), p)
		if err != nil {
			return File{}, fmt.Errorf("%s: line %d: %w", name, line, err)
		}

		if first, dup := seen[v.ID]; dup {
			return File{}, fmt.Errorf("%s: %w at lines %d and %d", name, ErrDuplicateID, first, line)
		}

		seen[v.ID] = line
		v.Line = line
		file.Vectors = append(file.Vectors, v)
	}

	if err := sc.Err(); err != nil {
		return File{}, fmt.Errorf("%s: line %d: %w: %w", name, line+1, ErrInvalid, err)
	}

	if line == 0 {
		return File{}, fmt.Errorf("%s: line 1: %w", name, ErrNoHeader)
	}

	if len(file.Vectors) == 0 {
		return File{}, fmt.Errorf("%s: %w: the file has no vector", name, ErrInvalid)
	}

	return file, nil
}

func parseHeader(line []byte) (Header, error) {
	var rec struct {
		Provenance *Header `json:"provenance"`
	}

	if _, err := decodeLine(line); err != nil {
		return Header{}, ErrNoHeader
	}

	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()

	if dec.Decode(&rec) != nil || rec.Provenance == nil {
		return Header{}, ErrNoHeader
	}

	h := *rec.Provenance
	if _, err := time.Parse(time.DateOnly, h.Date); err != nil || strings.TrimSpace(h.Origin) == "" ||
		!h.ReviewedForClientNames || !h.ReviewedForConfidentialContent {
		return Header{}, ErrNoHeader
	}

	return h, nil
}

func parseVector(line []byte, p Placeholders) (Vector, error) {
	parsed, err := decodeLine(line)
	if err != nil {
		return Vector{}, err
	}

	walked, err := substitute(parsed, p)
	if err != nil {
		return Vector{}, err
	}

	obj, ok := walked.(map[string]any)
	if !ok {
		return Vector{}, fmt.Errorf("%w: not a JSON object", ErrInvalid)
	}

	v := Vector{}
	v.ID, _ = obj["id"].(string)
	v.Origin, _ = obj["origin"].(string)
	v.Status, _ = obj["status"].(string)
	v.Why, _ = obj["why"].(string)

	if err := checkCommon(obj, v); err != nil {
		return Vector{}, err
	}

	if raw, has := obj["parts"]; has {
		if v.Parts, err = stringList(raw); err != nil {
			return Vector{}, err
		}

		v.Joined = strings.Join(v.Parts, "")
	}

	if v.Raw, err = substituteRaw(line, p); err != nil {
		return Vector{}, err
	}

	var members map[string]json.RawMessage
	if err := json.Unmarshal(v.Raw, &members); err != nil {
		return Vector{}, fmt.Errorf("%w: not a JSON object", ErrInvalid)
	}

	v.Legacy = members["legacy"]

	return v, nil
}

// checkCommon checks the members of §9.1 that every vector carries.
func checkCommon(obj map[string]any, v Vector) error {
	status, hasStatus := obj["status"]
	_, statusIsString := status.(string)
	why, hasWhy := obj["why"]
	_, whyIsString := why.(string)

	switch {
	case v.ID == "":
		return fmt.Errorf("%w: missing or non-string id", ErrInvalid)
	case v.Origin != "new" && v.Origin != "v1":
		return fmt.Errorf("%w: origin is not \"new\" or \"v1\"", ErrInvalid)
	case hasStatus && !statusIsString:
		return fmt.Errorf("%w: status is not a string", ErrInvalid)
	case hasWhy && !whyIsString:
		return fmt.Errorf("%w: why is not a string", ErrInvalid)
	case v.Origin == "new" && hasStatus && v.Status != "new":
		return fmt.Errorf("%w: a new vector has status new or none", ErrInvalid)
	case v.Origin == "new":
		return nil
	}

	switch v.Status {
	case "kept":
	case "changed":
		if _, has := obj["legacy"]; !has || v.Why == "" {
			return fmt.Errorf("%w: a changed vector needs legacy and why", ErrInvalid)
		}
	case "changed_form":
		if v.Why == "" {
			return fmt.Errorf("%w: a vector of changed form needs why", ErrInvalid)
		}
	default:
		return fmt.Errorf("%w: an imported vector needs status kept, changed or changed_form", ErrInvalid)
	}

	return nil
}

func stringList(raw any) ([]string, error) {
	items, ok := raw.([]any)
	if !ok || len(items) == 0 {
		return nil, fmt.Errorf("%w: parts is not a non-empty list", ErrInvalid)
	}

	out := make([]string, 0, len(items))

	for _, item := range items {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("%w: parts holds a non-string", ErrInvalid)
		}

		out = append(out, s)
	}

	return out, nil
}

// substitute replaces the placeholders in every string of v, at any depth.
func substitute(v any, p Placeholders) (any, error) {
	switch t := v.(type) {
	case string:
		return substituteString(t, p)
	case map[string]any:
		// Sorted keys, so that the first error is the same on every run (NFR-0.10).
		keys := slices.Sorted(maps.Keys(t))
		out := make(map[string]any, len(t))

		for _, k := range keys {
			key, err := substituteString(k, p)
			if err != nil {
				return nil, err
			}

			// Two keys equal after substitution: which value survives would be
			// arbitrary, so the vector is refused.
			if _, dup := out[key]; dup {
				return nil, fmt.Errorf("%w: two object keys are equal after substitution", ErrInvalid)
			}

			s, err := substitute(t[k], p)
			if err != nil {
				return nil, err
			}

			out[key] = s
		}

		return out, nil
	case []any:
		for i, item := range t {
			s, err := substitute(item, p)
			if err != nil {
				return nil, err
			}

			t[i] = s
		}

		return t, nil
	default:
		return v, nil
	}
}

// substituteRaw replaces the placeholders in the string literals of line, which
// holds one valid JSON value, and copies everything else.
func substituteRaw(line []byte, p Placeholders) (json.RawMessage, error) {
	var out bytes.Buffer

	for {
		start := bytes.IndexByte(line, '"')
		if start < 0 {
			out.Write(line)

			return out.Bytes(), nil
		}

		end := start + 1
		for ; line[end] != '"'; end++ {
			if line[end] == '\\' {
				end++ // the escaped byte is not the closing quote
			}
		}

		literal := line[start : end+1]

		var stored string
		if err := json.Unmarshal(literal, &stored); err != nil {
			return nil, fmt.Errorf("%w: not one JSON value", ErrInvalid)
		}

		s, err := substituteString(stored, p)
		if err != nil {
			return nil, err
		}

		if s != stored {
			if literal, err = encodeString(s); err != nil {
				return nil, err
			}
		}

		out.Write(line[:start])
		out.Write(literal)

		line = line[end+1:]
	}
}

// encodeString is json.Marshal of s without the escapes for HTML.
func encodeString(s string) ([]byte, error) {
	var out bytes.Buffer

	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)

	if err := enc.Encode(s); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}

	return bytes.TrimSpace(out.Bytes()), nil
}

func substituteString(s string, p Placeholders) (string, error) {
	if strings.Contains(p.Home, `\`) && strings.Contains(s, "{home}") {
		return "", fmt.Errorf("%w: placeholder {home} needs a Home without backslashes", ErrInvalid)
	}

	// {home} folds with strings.ToLower, as step 9 of NormalisePath does (doc.go).
	placeholders := []struct{ token, value string }{
		{"{HOME}", p.Home}, {"{home}", strings.ToLower(p.Home)}, {"{W}", p.Workspace}, {"{FS}", p.FS},
	}
	pairs := make([]string, 0, 2*len(placeholders))

	for _, ph := range placeholders {
		if ph.value == "" && strings.Contains(s, ph.token) {
			return "", fmt.Errorf("%w: placeholder %s has no value", ErrInvalid, ph.token)
		}

		pairs = append(pairs, ph.token, ph.value)
	}

	// One pass, so that a value holding a placeholder token is not substituted again.
	return strings.NewReplacer(pairs...).Replace(s), nil
}

// decodeLine decodes the one JSON value of a line. It refuses what
// encoding/json would change without an error: a member name that occurs twice
// in one object (the last value wins) and invalid UTF-8 (replaced).
func decodeLine(line []byte) (any, error) {
	if !utf8.Valid(line) {
		return nil, fmt.Errorf("%w: not UTF-8", ErrInvalid)
	}

	if !json.Valid(line) {
		return nil, fmt.Errorf("%w: not one JSON value", ErrInvalid)
	}

	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()

	return decodeValue(dec, 0)
}

// decodeValue reads the next value of dec, which lies inside depth objects and
// lists.
func decodeValue(dec *json.Decoder, depth int) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: not one JSON value", ErrInvalid)
	}

	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}

	if depth == MaxDepth {
		return nil, fmt.Errorf("%w: nested deeper than %d levels", ErrInvalid, MaxDepth)
	}

	obj, list := map[string]any{}, []any{}

	for dec.More() {
		if delim == '[' {
			item, err := decodeValue(dec, depth+1)
			if err != nil {
				return nil, err
			}

			list = append(list, item)

			continue
		}

		name, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("%w: not one JSON value", ErrInvalid)
		}

		key, _ := name.(string)
		if _, dup := obj[key]; dup {
			return nil, fmt.Errorf("%w: a member name occurs twice in one object", ErrInvalid)
		}

		if obj[key], err = decodeValue(dec, depth+1); err != nil {
			return nil, err
		}
	}

	if _, err := dec.Token(); err != nil { // the closing delimiter
		return nil, fmt.Errorf("%w: not one JSON value", ErrInvalid)
	}

	if delim == '[' {
		return list, nil
	}

	return obj, nil
}
