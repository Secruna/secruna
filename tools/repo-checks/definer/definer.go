// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package definer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

const (
	maxMigration = 4 << 20 // bytes of one migration file
	maxAllowlist = 1 << 20 // bytes of the allow-list
	maxEntries   = 1000
	minNote      = 20 // a reviewer note says what the function maps and why it is safe
	maxNote      = 500
)

const ident = `(?:"(?:[^"]|"")+"|[A-Za-z_][A-Za-z0-9_$]*)`

// patterns are compiled once per run; the package keeps no global state.
type patterns struct {
	create, alter, definer, alterRisk, path, anyPath, relation, comment, entry, schema *regexp.Regexp
	security, invoker, quotedDefiner, quotedPath, digest                               *regexp.Regexp
}

func compile() patterns {
	return patterns{
		create:  regexp.MustCompile(`(?is)^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:FUNCTION|PROCEDURE)\s+(` + ident + `(?:\s*\.\s*` + ident + `)?)`),
		alter:   regexp.MustCompile(`(?is)^\s*ALTER\s+(?:FUNCTION|PROCEDURE|ROUTINE)\b`),
		definer: regexp.MustCompile(`(?i)\bSECURITY\s+DEFINER\b`),
		// A parameter name is case-insensitive, quoted or not.
		anyPath:   regexp.MustCompile(`(?i)\bSET\s+(?:search_path\b|"search_path")`),
		alterRisk: regexp.MustCompile(`(?i)\bSECURITY\s+DEFINER\b|\bRESET\b|\bSET\s+(?:search_path\b|"search_path")`),
		// In a body or a literal: the definer keyword, or SECURITY other than SECURITY INVOKER and ROW LEVEL
		// SECURITY, which is how dynamic SQL assembles the attribute from pieces; and any mention of search_path.
		security:      regexp.MustCompile(`(?i)\bSECURITY\b`),
		invoker:       regexp.MustCompile(`(?i)\bSECURITY\s+INVOKER\b|\bLEVEL\s+SECURITY\b`),
		quotedDefiner: regexp.MustCompile(`(?i)\bDEFINER\b`),
		quotedPath:    regexp.MustCompile(`(?i)search_path`),
		path: regexp.MustCompile(`(?is)\bSET\s+search_path\s*(?:=|\bTO\b)\s*(.*?)\s*(?:\$\$|\bSET\b|\bAS\b|\bLANGUAGE\b|` +
			`\bRETURNS\b|\bSECURITY\b|\bIMMUTABLE\b|\bSTABLE\b|\bVOLATILE\b|\bSTRICT\b|\bCALLED\b|\bPARALLEL\b|\bCOST\b|\bROWS\b|` +
			`\bLEAKPROOF\b|\bNOT\b|\bEXTERNAL\b|\bWINDOW\b|\bSUPPORT\b|\bTRANSFORM\b|$)`),
		relation: regexp.MustCompile(`(?i)\b(DISTINCT\s+)?(?:FROM|JOIN|UPDATE|INSERT\s+INTO)\s+(?:ONLY\s+)?(` + ident + `)(\s*[.(])?`),
		comment:  regexp.MustCompile(`--[^\n]*`),
		entry:    regexp.MustCompile(`^[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*$`),
		schema:   regexp.MustCompile(`^[a-z_][a-z0-9_]*$`),
		digest:   regexp.MustCompile(`^[0-9a-f]{64}$`),
	}
}

// statement is one top-level SQL statement: text without top-level comments (the reviewed definition); code, with
// each dollar-quoted body replaced by $$; bare, also with each string literal replaced by ”; the bodies and
// literals; the line of its first token.
type statement struct {
	line             int
	text, code, bare string
	bodies, quoted   []string
}

type problem struct {
	file string
	line int
	text string
}

// Main runs the lint: definer -migrations DIR -allowlist FILE.
func Main(_ context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("definer", flag.ContinueOnError)
	flags.SetOutput(stderr)
	dir := flags.String("migrations", "", "directory of the *.sql migrations")
	list := flags.String("allowlist", "", "reviewed allow-list of SECURITY DEFINER functions (YAML)")
	errOut := kit.NewPrinter(stderr)

	if err := flags.Parse(args); err != nil {
		return kit.ExitCannotRun
	}

	if *dir == "" || *list == "" || flags.NArg() > 0 {
		errOut.Printf("definer: usage: definer -migrations DIR -allowlist FILE\n")

		return kit.ExitCannotRun
	}

	allowed, err := readAllowlist(*list, compile())
	if err != nil {
		errOut.Printf("definer: allow-list %s: %v: the check did not run\n", filepath.ToSlash(*list), err)

		return kit.ExitCannotRun
	}

	return check(*dir, *list, allowed, stdout, stderr)
}

func check(dir, list string, allowed map[string]map[string]bool, stdout, stderr io.Writer) int {
	out, errOut := kit.NewPrinter(stdout), kit.NewPrinter(stderr)
	p := compile()

	var (
		problems []problem
		paths    []string
	)

	// Every *.sql file below dir is read; a file the lint cannot read as SQL but that may be a migration (a link,
	// another file type, an upper-case .SQL, a Go migration) is a problem, not skipped.
	info, err := os.Lstat(dir)
	if err == nil && !info.IsDir() {
		err = errors.New("not a directory")
	}

	if err == nil {
		err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			ext := filepath.Ext(path)

			switch {
			case err != nil || d.IsDir():
				return err
			case d.Type().IsRegular() && ext == ".sql":
				paths = append(paths, path)
			case !d.Type().IsRegular() || strings.EqualFold(ext, ".sql") || ext == ".go":
				problems = append(problems, problem{filepath.ToSlash(path), 0, "not a regular *.sql migration; the lint cannot check it"})
			}

			return nil
		})
	}

	if err != nil {
		errOut.Printf("definer: migrations %s cannot be read: the check did not run\n", filepath.ToSlash(dir))

		return kit.ExitCannotRun
	}

	used := map[string]bool{}
	files, functions := 0, 0

	for _, path := range paths {
		name := filepath.ToSlash(path)

		data, err := readLimited(path, maxMigration)

		var statements []statement
		if err == nil {
			statements, err = split(string(data))
		}

		if err != nil {
			errOut.Printf("definer: %s: %v: the check did not run\n", name, err)

			return kit.ExitCannotRun
		}

		files++

		for _, s := range statements {
			found, texts := p.inspect(s, allowed, used)
			functions += found

			for _, text := range texts {
				problems = append(problems, problem{name, s.line, text})
			}
		}
	}

	if files == 0 {
		errOut.Printf("definer: no *.sql migration in %s: the check did not run\n", filepath.ToSlash(dir))

		return kit.ExitCannotRun
	}

	sort.SliceStable(problems, func(i, j int) bool {
		if problems[i].file != problems[j].file {
			return problems[i].file < problems[j].file
		}

		return problems[i].line < problems[j].line
	})

	stale := make([]string, 0, len(allowed))

	for fn := range allowed {
		if !used[fn] {
			stale = append(stale, fn)
		}
	}

	sort.Strings(stale)

	for _, pr := range problems {
		if pr.line == 0 {
			out.Printf("%s: %s (SEC-52)\n", pr.file, pr.text)
		} else {
			out.Printf("%s:%d: %s (SEC-52)\n", pr.file, pr.line, pr.text)
		}
	}

	for _, fn := range stale {
		out.Printf("%s: allow-list entry %s names no SECURITY DEFINER function (SEC-52)\n", filepath.ToSlash(list), fn)
	}

	out.Printf("definer: %d migrations, %d SECURITY DEFINER functions, %d problems\n", files, functions, len(problems)+len(stale))

	switch {
	case out.Err() != nil || errOut.Err() != nil:
		return kit.ExitInternal
	case len(problems)+len(stale) > 0:
		return kit.ExitViolation
	default:
		return kit.ExitClean
	}
}

// inspect returns whether s creates a SECURITY DEFINER function and the problems of s.
func (p patterns) inspect(s statement, allowed map[string]map[string]bool, used map[string]bool) (int, []string) {
	var texts []string

	var definerText, pathText bool

	for _, text := range append(append([]string{}, s.bodies...), s.quoted...) {
		definerText = definerText || p.quotedDefiner.MatchString(text) ||
			len(p.security.FindAllStringIndex(text, -1)) > len(p.invoker.FindAllStringIndex(text, -1))
		pathText = pathText || p.quotedPath.MatchString(text)
	}

	if definerText {
		texts = append(texts, "SECURITY DEFINER outside a CREATE FUNCTION header (a quoted body or dynamic SQL) cannot be checked")
	}

	if pathText {
		texts = append(texts, "search_path in a quoted body or dynamic SQL cannot be checked; pin it in the CREATE FUNCTION header")
	}

	m := p.create.FindStringSubmatch(s.bare)

	switch {
	case m == nil && p.alter.MatchString(s.bare):
		if p.alterRisk.MatchString(s.bare) {
			texts = append(texts, "ALTER changes SECURITY DEFINER or search_path; declare both in CREATE OR REPLACE FUNCTION")
		}

		return 0, texts
	case m == nil:
		if p.definer.MatchString(s.bare) {
			texts = append(texts, "SECURITY DEFINER outside a CREATE FUNCTION header cannot be checked")
		}

		return 0, texts
	case !p.definer.MatchString(s.bare):
		return 0, texts
	}

	name := normalise(m[1])
	used[name] = true

	// The last SET of a parameter wins, so exactly one SET search_path clause is accepted, in the plain form.
	// Matched on the text without literals, so that a SET clause inside a string-literal body does not count.
	paths := p.path.FindAllStringSubmatch(s.bare, -1)
	if len(paths) != 1 || len(p.anyPath.FindAllStringIndex(s.bare, -1)) != 1 || !p.pinned(paths[0][1]) {
		texts = append(texts, name+": SECURITY DEFINER function does not pin search_path (SET search_path = <schemas>, pg_temp)")
	}

	// A listed name is reviewed per definition: a new body, signature or result needs its own hash in the entry.
	sum := sha256.Sum256([]byte(strings.TrimSpace(s.text)))
	digest := hex.EncodeToString(sum[:])
	hashes, listed := allowed[name]

	switch {
	case !listed:
		text := name + ": SECURITY DEFINER function is not in the allow-list; add it with a reviewer note and sha256 " + digest
		if objects := p.unqualified(s.bodies); len(objects) > 0 {
			text += "; unqualified: " + strings.Join(objects, ", ")
		}

		texts = append(texts, text)
	case !hashes[digest]:
		texts = append(texts, name+": definition sha256 "+digest+" is not reviewed in the allow-list; review it and add the hash to the entry")
	}

	return 1, texts
}

// pinned reports whether a search_path value lists at least one schema and then pg_temp, as unquoted names,
// without "$user" or another temporary schema, so that no schema the caller controls is searched before the
// function's own. A quoted value is refused: 'public, pg_temp' is one schema of that name.
func (p patterns) pinned(value string) bool {
	if strings.ContainsAny(value, `'"$\`) {
		return false
	}

	parts := strings.Split(value, ",")
	for i, part := range parts {
		part = strings.ToLower(strings.TrimSpace(part))
		last := i == len(parts)-1

		if !p.schema.MatchString(part) || last != (part == "pg_temp") ||
			(!last && (strings.HasPrefix(part, "pg_temp") || strings.HasPrefix(part, "pg_toast_temp"))) {
			return false
		}
	}

	return len(parts) >= 2
}

// unqualified lists, sorted, the relations a body names without a schema (a heuristic for the reviewer).
func (p patterns) unqualified(bodies []string) []string {
	seen := map[string]bool{}

	for _, body := range bodies {
		for _, m := range p.relation.FindAllStringSubmatch(p.comment.ReplaceAllString(body, ""), -1) {
			// IS DISTINCT FROM compares values; UPDATE SET is ON CONFLICT DO UPDATE SET.
			if name := normalise(m[2]); m[1] == "" && m[3] == "" && name != "set" {
				seen[name] = true
			}
		}
	}

	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}

	sort.Strings(out)

	return out
}

// normalise folds unquoted identifiers to lower case and keeps quoted ones as written, as PostgreSQL does.
func normalise(name string) string {
	var parts []string

	for rest := strings.TrimSpace(name); rest != ""; {
		if rest[0] != '"' {
			part, after, _ := strings.Cut(rest, ".")
			parts = append(parts, strings.ToLower(strings.TrimSpace(part)))
			rest = strings.TrimSpace(after)

			continue
		}

		end := 1
		for end < len(rest) && (rest[end] != '"' || strings.HasPrefix(rest[end:], `""`)) {
			if rest[end] == '"' {
				end++
			}

			end++
		}

		parts = append(parts, strings.ReplaceAll(rest[1:min(end, len(rest))], `""`, `"`))
		rest = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(rest[min(end+1, len(rest)):]), "."))
	}

	return strings.Join(parts, ".")
}

func readAllowlist(file string, p patterns) (map[string]map[string]bool, error) {
	data, err := readLimited(file, maxAllowlist)
	if err != nil {
		return nil, err
	}

	var doc struct {
		Functions []struct {
			Name   string   `yaml:"name"`
			Note   string   `yaml:"note"`
			SHA256 []string `yaml:"sha256"`
		} `yaml:"functions"`
	}

	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)

	if err := decoder.Decode(&doc); err != nil {
		return nil, errors.New("not a YAML document with a functions list")
	}

	if len(doc.Functions) > maxEntries {
		return nil, fmt.Errorf("more than %d entries", maxEntries)
	}

	out := make(map[string]map[string]bool, len(doc.Functions))

	for i, f := range doc.Functions {
		note := strings.TrimSpace(f.Note)
		switch {
		case !p.entry.MatchString(f.Name):
			return nil, fmt.Errorf("entry %d: name is not a lower-case schema-qualified function name", i+1)
		case out[f.Name] != nil:
			return nil, fmt.Errorf("entry %d: duplicate name", i+1)
		case len(note) < minNote || len(note) > maxNote || strings.ContainsFunc(note, isControl):
			return nil, fmt.Errorf("entry %d: reviewer note missing, shorter than %d or longer than %d characters", i+1, minNote, maxNote)
		}

		out[f.Name] = map[string]bool{}

		for _, h := range f.SHA256 {
			if !p.digest.MatchString(h) {
				return nil, fmt.Errorf("entry %d: sha256 is not 64 lower-case hexadecimal digits", i+1)
			}

			out[f.Name][h] = true
		}
	}

	return out, nil
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }

func readLimited(file string, limit int64) ([]byte, error) {
	info, err := os.Stat(file)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("cannot be read")
	}

	if info.Size() > limit {
		return nil, fmt.Errorf("larger than %d bytes", limit)
	}

	data, err := os.ReadFile(file)
	if err != nil {
		return nil, errors.New("cannot be read")
	}

	if int64(len(data)) > limit {
		return nil, fmt.Errorf("larger than %d bytes", limit)
	}

	return data, nil
}

// split cuts SQL text into top-level statements at semicolons outside comments, string literals, quoted
// identifiers and dollar quotes. An unterminated one is an error naming its line, never its text.
func split(src string) ([]statement, error) {
	var (
		out              []statement
		cur              statement
		text, code, bare strings.Builder
	)

	line := 1
	flush := func() {
		if strings.TrimSpace(bare.String()) != "" {
			cur.text, cur.code, cur.bare = text.String(), code.String(), bare.String()
			out = append(out, cur)
		}

		cur, text, code, bare = statement{}, strings.Builder{}, strings.Builder{}, strings.Builder{}
	}
	emit := func(t, s, b string) {
		if cur.line == 0 && strings.TrimSpace(b) != "" {
			cur.line = line
		}

		text.WriteString(t)
		code.WriteString(s)
		bare.WriteString(b)
	}

	for i := 0; i < len(src); {
		c, start := src[i], line
		next := byte(0)

		if i+1 < len(src) {
			next = src[i+1]
		}

		switch {
		case c == '-' && next == '-':
			end := strings.IndexByte(src[i:], '\n')
			if end < 0 {
				end = len(src) - i
			}

			i += end
		case c == '/' && next == '*':
			end, depth := i+2, 1
			for ; end < len(src) && depth > 0; end++ {
				switch {
				case strings.HasPrefix(src[end:], "/*"):
					depth++
					end++
				case strings.HasPrefix(src[end:], "*/"):
					depth--
					end++
				}
			}

			if depth > 0 {
				return nil, fmt.Errorf("line %d: unterminated block comment", start)
			}

			line += strings.Count(src[i:end], "\n")
			emit(" ", " ", " ")
			i = end
		case c == '\'' || c == '"':
			escapes := c == '\'' && i > 0 && (src[i-1] == 'e' || src[i-1] == 'E')
			end := i + 1

			for ; end < len(src); end++ {
				if escapes && src[end] == '\\' {
					end++

					continue
				}

				if src[end] == c {
					if end+1 < len(src) && src[end+1] == c {
						end++

						continue
					}

					break
				}
			}

			if end >= len(src) {
				return nil, fmt.Errorf("line %d: unterminated quote", start)
			}

			lit := src[i : end+1]
			line += strings.Count(lit, "\n")

			if c == '"' {
				emit(lit, lit, lit)
			} else {
				cur.quoted = append(cur.quoted, lit)
				emit(lit, lit, "''")
			}

			i = end + 1
		case c == '$' && (i == 0 || !isWord(src[i-1])):
			tag := dollarTag(src[i:])
			if tag == "" {
				emit("$", "$", "$")
				i++

				continue
			}

			end := strings.Index(src[i+len(tag):], tag)
			if end < 0 {
				return nil, fmt.Errorf("line %d: unterminated dollar quote", start)
			}

			body := src[i+len(tag) : i+len(tag)+end]
			line += strings.Count(body, "\n")
			cur.bodies = append(cur.bodies, body)
			emit(src[i:i+2*len(tag)+end], "$$", "$$")
			i += 2*len(tag) + end
		case c == ';':
			flush()
			i++
		default:
			if c == '\n' {
				line++
			}

			emit(string(c), string(c), string(c))
			i++
		}
	}

	flush()

	return out, nil
}

// dollarTag returns the opening tag ($$ or $name$) at the start of s, or "" if s does not start with one.
func dollarTag(s string) string {
	for end := 1; end < len(s); end++ {
		switch {
		case s[end] == '$':
			return s[:end+1]
		case !isWord(s[end]) || (end == 1 && s[end] >= '0' && s[end] <= '9'):
			return ""
		}
	}

	return ""
}

func isWord(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}
