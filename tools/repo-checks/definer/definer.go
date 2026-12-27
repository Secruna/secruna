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
	minNote      = 20 // a note says what bounds the function and names the test that proves it
	maxNote      = 500

	// openMark stands beside the hashes of an entry with "unqualified: true": an open finding, not an approval.
	openMark = "unqualified"
)

const ident = `(?:"(?:[^"]|"")+"|[A-Za-z_][A-Za-z0-9_$]*)`

// patterns are compiled once per run; the package keeps no global state.
type patterns struct {
	create, alter, definer, alterRisk, path, anyPath, relation, comment, entry, schema *regexp.Regexp
	security, invoker, quotedDefiner, quotedPath, digest                               *regexp.Regexp
	cte, columns, dynamic, dynamicObject, rowType, test, literal                       *regexp.Regexp
	rowLock, cursor, fromCall, fromWord, reset, setting                                *regexp.Regexp
}

func compile() patterns {
	return patterns{
		create:  regexp.MustCompile(`(?is)^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:FUNCTION|PROCEDURE)\s+(` + ident + `(?:\s*\.\s*` + ident + `)?)`),
		alter:   regexp.MustCompile(`(?is)^\s*ALTER\s+(?:FUNCTION|PROCEDURE|ROUTINE)\b`),
		definer: regexp.MustCompile(`(?i)\bSECURITY\s+DEFINER\b`),
		// A parameter name is case-insensitive, quoted or not.
		anyPath:   regexp.MustCompile(`(?i)\bSET\s+(?:search_path\b|"search_path")`),
		alterRisk: regexp.MustCompile(`(?i)\bSECURITY\s+DEFINER\b|\bSET\s+(?:search_path\b|"search_path")`),
		reset:     regexp.MustCompile(`(?i)\bRESET\b`),
		setting:   regexp.MustCompile(`^\s+([A-Za-z_][A-Za-z0-9_$.]*)(?:\s|$)`),
		// In a body or a literal: the definer keyword, or SECURITY other than SECURITY INVOKER and ROW LEVEL
		// SECURITY, which is how dynamic SQL assembles the attribute from pieces; and any mention of search_path.
		security:      regexp.MustCompile(`(?i)\bSECURITY\b`),
		invoker:       regexp.MustCompile(`(?i)\bSECURITY\s+INVOKER\b|\bLEVEL\s+SECURITY\b`),
		quotedDefiner: regexp.MustCompile(`(?i)\bDEFINER\b`),
		quotedPath:    regexp.MustCompile(`(?i)search_path`),
		path: regexp.MustCompile(`(?is)\bSET\s+search_path\s*(?:=|\bTO\b)\s*(.*?)\s*(?:\$\$|\bSET\b|\bAS\b|\bLANGUAGE\b|` +
			`\bRETURNS\b|\bSECURITY\b|\bIMMUTABLE\b|\bSTABLE\b|\bVOLATILE\b|\bSTRICT\b|\bCALLED\b|\bPARALLEL\b|\bCOST\b|\bROWS\b|` +
			`\bLEAKPROOF\b|\bNOT\b|\bEXTERNAL\b|\bWINDOW\b|\bSUPPORT\b|\bTRANSFORM\b|$)`),
		relation: regexp.MustCompile(`(?i)\b(DISTINCT\s+)?(?:FROM|JOIN|UPDATE|INSERT\s+INTO|LOCK\s+TABLE)\s+(?:(?:ONLY|LATERAL)\s+)?(` + ident + `)(\s*[.(])?`),
		comment:  regexp.MustCompile(`--[^\n]*`),
		entry:    regexp.MustCompile(`^[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*$`),
		schema:   regexp.MustCompile(`^[a-z_][a-z0-9_]*$`),
		digest:   regexp.MustCompile(`^[0-9a-f]{64}$`),
		test:     regexp.MustCompile(`\bTest[A-Z]\w*`),
		// In a body: names that stand for a query, literals that hold a statement (dynamic SQL) and the objects such
		// a statement names, with %I and %s as names, and row types.
		cte:           regexp.MustCompile(`(?i)(?:\bWITH\s+(?:RECURSIVE\s+)?|\)\s*,\s*)(` + ident + `)\s+AS\s*\(`),
		columns:       regexp.MustCompile(`(?i)(\b(?:INTO|TABLE)\s+` + ident + `)\s*\(`),
		literal:       regexp.MustCompile(`'(?:[^']|'')*'`),
		dynamic:       regexp.MustCompile(`(?i)^'\s*(?:SELECT|INSERT|UPDATE|DELETE|MERGE|WITH|CREATE|ALTER|DROP|GRANT|REVOKE|TRUNCATE|LOCK|COPY)\b`),
		dynamicObject: regexp.MustCompile(`(?i)\b(?:TABLE|OF|ON|FROM|JOIN|INTO|UPDATE)\s+(?:ONLY\s+)?(` + ident + `|%[Is])(\s*[.(])?`),
		rowType:       regexp.MustCompile(`(?i)(\.\s*)?(` + ident + `)%ROWTYPE`),
		// Where UPDATE and FROM introduce no relation: a row lock (OF names aliases), a FETCH or MOVE statement
		// (a column may have that name) and the functions whose arguments FROM separates.
		rowLock: regexp.MustCompile(`(?i)\bFOR\s+(?:NO\s+KEY\s+)?UPDATE\b(?:\s+OF\s+` + ident + `(?:\s*,\s*` + ident + `)*)?(?:\s+(?:NOWAIT|SKIP\s+LOCKED)\b)?`),
		cursor: regexp.MustCompile(`(?i)(^\s*|;\s*|\b(?:BEGIN|THEN|ELSE|LOOP)\s+)(?:FETCH|MOVE)\s+(?:(?:NEXT|PRIOR|FIRST|LAST|(?:ABSOLUTE|RELATIVE)\s+[-+]?\w+|(?:FORWARD|BACKWARD)(?:\s+\w+)?)\s+)?` +
			`FROM\s+` + ident),
		fromCall: regexp.MustCompile(`(?i)\b(?:EXTRACT|SUBSTRING|TRIM|OVERLAY)\s*\(`),
		fromWord: regexp.MustCompile(`(?i)^FROM\b`),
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

	seen := &inventory{allowed: allowed, used: map[string]map[string]bool{}, live: map[string]map[string]definition{}}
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
		down := downLine(string(data))

		for _, s := range statements {
			found, texts := p.inspect(s, seen, definition{file: name, line: s.line, down: s.line > down})
			functions += found

			for _, text := range texts {
				problems = append(problems, problem{name, s.line, text})
			}
		}
	}

	problems = append(problems, seen.unqualified()...)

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
		if seen.used[fn] == nil {
			stale = append(stale, fn+" names no SECURITY DEFINER function")

			continue
		}

		for digest := range allowed[fn] {
			switch {
			case seen.used[fn][digest]:
			case digest == openMark:
				stale = append(stale, fn+" is marked unqualified, but the definition in force names every schema")
			default:
				stale = append(stale, fn+" lists sha256 "+digest+", which is no definition in the migrations")
			}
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

	for _, text := range stale {
		out.Printf("%s: allow-list entry %s (SEC-52)\n", filepath.ToSlash(list), text)
	}

	out.Printf("definer: %d migrations, %d SECURITY DEFINER functions, %d problems, %d marked unqualified\n",
		files, functions, len(problems)+len(stale), seen.open)

	switch {
	case out.Err() != nil || errOut.Err() != nil:
		return kit.ExitInternal
	case len(problems)+len(stale) > 0:
		return kit.ExitViolation
	default:
		return kit.ExitClean
	}
}

// definition is one CREATE FUNCTION statement: where it is, whether in a Down section, and what its body lacks.
type definition struct {
	file string
	line int
	down bool
	text string // the problem to report when the definition is in force, or ""
	bare bool   // the problem is an object without its schema, which an entry may record as open
}

// inventory is what the migrations define: the hashes seen per allow-listed or other function name, and per name
// and argument list the definition that the Up sections leave in force.
type inventory struct {
	allowed, used map[string]map[string]bool
	live          map[string]map[string]definition
	open          int // definitions in force whose entry is marked unqualified
}

// unqualified returns the problems of the definitions in force.
func (v *inventory) unqualified() []problem {
	var out []problem

	for name, overloads := range v.live {
		for _, d := range overloads {
			switch {
			case d.bare && v.allowed[name][openMark]:
				v.used[name][openMark] = true
				v.open++
			case d.text != "":
				out = append(out, problem{d.file, d.line, name + ": " + d.text})
			}
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].text < out[j].text })

	return out
}

// downLine returns the line of the goose Down marker, or a line after the last one.
func downLine(src string) int {
	line := 0

	for text := range strings.SplitSeq(src, "\n") {
		line++

		if strings.HasPrefix(strings.TrimSpace(text), "-- +goose Down") {
			return line
		}
	}

	return line + 1
}

// arguments returns the argument list after a function's name, folded to one spelling, to tell overloads apart. Two
// spellings it does not fold count as two functions, which are then both checked.
func arguments(rest string) string {
	depth := 0

	for i, c := range rest {
		switch c {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return strings.ToLower(strings.Join(strings.Fields(strings.ReplaceAll(rest[:i], ",", " , ")), " "))
			}
		}
	}

	return rest
}

// inspect returns whether s creates a SECURITY DEFINER function and the problems of s, and records its definition.
func (p patterns) inspect(s statement, seen *inventory, at definition) (int, []string) {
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
	if m != nil && !at.down {
		// A replacement without SECURITY DEFINER takes the earlier definition out of force as well.
		delete(seen.live[normalise(m[1])], arguments(s.bare[len(m[0]):]))
	}

	switch {
	case m == nil && p.alter.MatchString(s.bare):
		if p.alterRisk.MatchString(s.bare) || p.resetsPath(s.bare) {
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

	// The last SET of a parameter wins, so exactly one SET search_path clause is accepted, in the plain form.
	// Matched on the text without literals, so that a SET clause inside a string-literal body does not count.
	paths := p.path.FindAllStringSubmatch(s.bare, -1)
	if len(paths) != 1 || len(p.anyPath.FindAllStringIndex(s.bare, -1)) != 1 || !p.pinned(paths[0][1]) {
		texts = append(texts, name+": SECURITY DEFINER function does not pin search_path (SET search_path = <schemas>, pg_temp)")
	}

	// A listed name is reviewed per definition: a new body, signature or result needs its own hash in the entry.
	sum := sha256.Sum256([]byte(strings.TrimSpace(s.text)))
	digest := hex.EncodeToString(sum[:])
	hashes, listed := seen.allowed[name]

	if seen.used[name] == nil {
		seen.used[name] = map[string]bool{}
	}

	seen.used[name][digest] = true

	objects := p.unqualified(s.bodies)

	switch {
	case len(s.bodies) == 0:
		at.text = "the body is not dollar-quoted, so its objects cannot be checked"
	case len(objects) > 0 && listed:
		at.bare, at.text = true, "the definition in force names objects without a schema: "+strings.Join(objects, ", ")
	}

	if !at.down {
		if seen.live[name] == nil {
			seen.live[name] = map[string]definition{}
		}

		seen.live[name][arguments(s.bare[len(m[0]):])] = at
	}

	switch {
	case !listed:
		text := name + ": SECURITY DEFINER function is not in the allow-list; add it with a note that names its test and sha256 " + digest
		if len(objects) > 0 {
			text += "; unqualified: " + strings.Join(objects, ", ")
		}

		texts = append(texts, text)
	case !hashes[digest]:
		texts = append(texts, name+": definition sha256 "+digest+" is not reviewed in the allow-list; review it and add the hash to the entry")
	}

	return 1, texts
}

// resetsPath reports whether an ALTER statement may reset search_path: every RESET counts except one that is followed
// by the plain, unquoted name of another setting.
func (p patterns) resetsPath(alter string) bool {
	for _, at := range p.reset.FindAllStringIndex(alter, -1) {
		m := p.setting.FindStringSubmatch(alter[at[1]:])
		if m == nil || strings.EqualFold(m[1], "all") || strings.EqualFold(m[1], "search_path") {
			return true
		}
	}

	return false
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

// unqualified lists, sorted, the relations a body names without a schema, in its statements, in its dynamic SQL and
// as row types. It is a pattern match, not a parser: a relation after a comma in FROM and an unqualified function
// call are not seen. The three pg_ relations are always found in pg_catalog, which PostgreSQL searches first.
func (p patterns) unqualified(bodies []string) []string {
	seen := map[string]bool{}

	for _, body := range bodies {
		// The parenthesis of a column list is taken out, so that it does not read as a function call.
		body = p.columns.ReplaceAllString(p.comment.ReplaceAllString(body, ""), "$1 ")
		// A set-returning function in FROM, a name of a WITH query and the words around UPDATE are no relations:
		// IS DISTINCT FROM compares values, UPDATE SET is ON CONFLICT DO UPDATE SET.
		local := map[string]bool{"set": true, "pg_class": true, "pg_inherits": true, "pg_namespace": true}

		for _, m := range p.cte.FindAllStringSubmatch(body, -1) {
			local[normalise(m[1])] = true
		}

		for _, literal := range p.literal.FindAllString(body, -1) {
			if !p.dynamic.MatchString(literal) {
				continue
			}

			for _, m := range p.dynamicObject.FindAllStringSubmatch(literal, -1) {
				if name := m[1]; m[2] == "" && !local[normalise(name)] {
					seen[name] = true
				}
			}
		}

		body = p.literal.ReplaceAllString(body, "''")
		body = p.cursor.ReplaceAllString(p.rowLock.ReplaceAllString(p.separators(body), " "), "$1 ")

		for _, m := range p.relation.FindAllStringSubmatch(body, -1) {
			if name := normalise(m[2]); m[1] == "" && m[3] == "" && !local[name] {
				seen[name] = true
			}
		}

		for _, m := range p.rowType.FindAllStringSubmatch(body, -1) {
			if m[1] == "" {
				seen[normalise(m[2])] = true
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

// separators returns body without the FROM that separates the arguments of extract, substring, trim and overlay. A FROM
// in deeper parentheses, which is that of a query, stays.
func (p patterns) separators(body string) string {
	out := []byte(body)

	for _, call := range p.fromCall.FindAllStringIndex(body, -1) {
		quoted := false

		for i, depth := call[1], 1; i < len(body) && depth > 0; i++ {
			switch {
			case body[i] == '"':
				quoted = !quoted
			case quoted:
			case body[i] == '(':
				depth++
			case body[i] == ')':
				depth--
			case depth == 1 && (body[i-1] == ' ' || body[i-1] == '\n' || body[i-1] == '\t' || body[i-1] == ')') && p.fromWord.MatchString(body[i:]):
				copy(out[i:], "    ")
			}
		}
	}

	return string(out)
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
			Open   bool     `yaml:"unqualified"`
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
		case !p.test.MatchString(note):
			return nil, fmt.Errorf("entry %d: the note names no test that proves what bounds the function", i+1)
		}

		out[f.Name] = map[string]bool{}
		if f.Open {
			out[f.Name][openMark] = true
		}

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
