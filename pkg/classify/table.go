// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"bytes"
	_ "embed" // table.yaml is embedded
	json "encoding/json/v2"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// TableSchema is the schema name of the classification table
// (guard-classification §6.7).
const TableSchema = "secruna.classify-table/v1"

// Limits of a table document. The built-in table has about 48 KiB and nests
// seven levels deep.
const (
	maxTableBytes = 1 << 18
	maxTableDepth = 16
)

// Class is the class of a command or segment (§6.6).
type Class string

// Classes, least severe first.
const (
	ClassRead     Class = "read"
	ClassLocal    Class = "local"
	ClassUnknown  Class = "unknown"
	ClassPublish  Class = "publish"
	ClassOutbound Class = "outbound"
)

// UnmarshalJSON accepts the five class names and nothing else.
func (c *Class) UnmarshalJSON(b []byte) error {
	switch s := string(b); s {
	case `"read"`, `"local"`, `"unknown"`, `"publish"`, `"outbound"`:
		*c = Class(s[1 : len(s)-1])
		return nil
	}
	return errTableMember
}

// Errors of LoadTable. None of them carries text of the table.
var (
	errTableInput   = errors.New("classify: the table is larger than 262144 bytes or is not UTF-8")
	errTableYAML    = errors.New("classify: the table is outside the supported YAML subset")
	errTableMember  = errors.New("classify: the table has an unknown member or a member of the wrong type")
	errTableSchema  = errors.New("classify: the table is not a secruna.classify-table/v1 document")
	errTableProgram = errors.New("classify: the table has a program or entry whose name, alias_of, id, sub or class is missing, repeated or unknown")
)

// Table is the classification table of guard-classification §6.7. A
// Table comes from LoadTable or Builtin and is not changed afterwards.
//
// How MatchEntry reads the table (§6.7 names the members; where it leaves
// the meaning open, this is the meaning implemented):
//
//   - sub: the patterns are matched, in order, against the words that follow
//     the program's global options. A pattern is a list of alternatives
//     separated by "|"; an alternative is one or more words separated by a
//     space; a word is literal (it may be an option, such as --version), "*"
//     (any word that is not an option) or "prefix-*" (a word that is not an
//     option and has the prefix). The first alternative that matches wins.
//     The first sub-command word must be the first word after global
//     options. Between sub-command words, options and their declared
//     values are skipped for every class; -- ends options. An unknown
//     option is treated as a flag, and for a protective (non-read) entry
//     may also consume one following operand, conservatively accounting
//     for its unknown arity. Skipped words remain visible to when.
//   - A when condition looks at the words after the sub-command. An option
//     is a word of two or more characters that begins with "-" (or "/" for
//     cmd) and stands before "--". Its name is the text before "="; for an
//     option that the entry or the program declares to take a value
//     (global_options.value, value_options, target_option, write_options,
//     read_options, the keys of option_value) the value is the text after
//     "=", the rest of a -ovalue word or the next word. Any other
//     single-dash word longer than two characters is also read as a cluster
//     of one-letter flags. A declared value option ends a cluster; its
//     attached suffix or following word is the value, never more flags.
//     Script option arity is shared by all entries of the same program.
//   - Alternatives; when several are present, one of them must hold:
//     any_option (an option name or a cluster letter is listed),
//     any_option_prefix (an option word begins with a listed text),
//     any_option_cluster_has (a single-dash option, or the first word when
//     it is not an option, contains a listed letter), any_word (a word,
//     "--" included, is listed), any_word_prefix (a word that is not an
//     option begins with a listed text), option_value (a listed option has a
//     value that matches its pattern), or_uri_param (the first word that is
//     not an option, the database operand, is a "file:" URI whose query,
//     up to "#" and without a percent escape, has a listed key=value and no
//     other value for that key), script_has_write_command and script_matches
//     (the expression matches a word that is not an option or the value of
//     -e, --expression or --source, which then take a value), sql_matches,
//     any_arg_matches (the expression matches a word that is not an
//     option), any_word_matches (it matches any word),
//     last_sub_word and any_sub_word (the pattern matches the last, or any,
//     word of the run of words that starts at the sub-command and ends
//     before the first option).
//   - Restrictions; every one that is present must hold: only_options (every
//     option name and every other word is listed), only_words (the first
//     word that is not an option, or "" when there is none, is listed and
//     every option name is), no_option, no_word, no_args (no word follows),
//     all_options_in (every option name is listed and no positional operands
//     remain), require_option_or_sub
//     (the first sub-command word or an option name is listed there or in
//     the program's frozen_options).
//   - cwd_option: the last value wins, except Git -C composes relative paths,
//     resets on an absolute path and ignores an empty value.
//   - alias_of: the program uses the target's global_options, cwd_option,
//     entries and default; its own extra_entries are tried first.
type Table struct {
	Schema                  string    `json:"schema"`
	Version                 int       `json:"version"`
	SensitiveWords          []string  `json:"sensitive_words"`
	CredentialVariableWords []string  `json:"credential_variable_words"`
	DeployWords             []string  `json:"deploy_words"`
	WriteMarkers            markerRow `json:"write_markers"`
	// These members keep their map representation for downstream consumers;
	// checkRows validates their rows before LoadTable returns them.
	Wrappers            []map[string]any `json:"wrappers"`
	Shells              map[string]any   `json:"shells"`
	Interpreters        []map[string]any `json:"interpreters"`
	IndirectionPrograms []map[string]any `json:"indirection_programs"`
	DNSPrograms         map[string]any   `json:"dns_programs"`
	APIDestinations     []map[string]any `json:"api_destinations"`
	DirectoryPrograms   []string         `json:"directory_programs"`
	ReadPrograms        readRow          `json:"read_programs"`
	Programs            []*progRow       `json:"programs"`

	byName   map[string]*progRow
	noWhen   when       // the conditions of an entry that has none
	patterns []*progRow // programs whose name ends in "*", in file order
}

// markerRow is write_markers.
type markerRow struct {
	Words            []string `json:"words"`
	Options          []string `json:"options"`
	MethodOptions    []string `json:"method_options"`
	ArgumentPrefixes []string `json:"argument_prefixes"`
}

// readRow is read_programs.
type readRow struct {
	Class        Class                   `json:"class"`
	Programs     []string                `json:"programs"`
	WriteOptions map[string][]pathOption `json:"write_options"`
	Paths        string                  `json:"paths"`
}

// optionRow is global_options of a program.
type optionRow struct {
	Value []string `json:"value"`
	Flag  []string `json:"flag"`
}

// progRow is one row of programs.
type progRow struct {
	Program       string      `json:"program"`
	AliasOf       string      `json:"alias_of"`
	GlobalOptions optionRow   `json:"global_options"`
	CwdOption     string      `json:"cwd_option"`
	FrozenOptions []string    `json:"frozen_options"`
	Detector      string      `json:"detector"`
	Default       Class       `json:"default"`
	Entries       []*entryRow `json:"entries"`
	ExtraEntries  []*entryRow `json:"extra_entries"`

	base *progRow // the target of alias_of, or the program itself
}

// entryRow is one row of entries. The members after When are loaded and not
// used yet: they belong to the raise rules, paths and hosts (§6.6, §4, §7).
type entryRow struct {
	ID              string       `json:"id"`
	Sub             []string     `json:"sub"`
	When            *when        `json:"when"`
	Class           Class        `json:"class"`
	Tags            []string     `json:"tags"`
	WriteOptions    []pathOption `json:"write_options"`
	ReadOptions     []pathOption `json:"read_options"`
	ValueOptions    []string     `json:"value_options"`
	TargetOption    []string     `json:"target_option"`
	Paths           any          `json:"paths"`
	PathOp          string       `json:"path_op"`
	Hosts           any          `json:"hosts"`
	DeployWordCheck bool         `json:"deploy_word_check"`
	Detector        string       `json:"detector"`
	CredentialIf    string       `json:"credential_if_word"`
	RootTargets     Class        `json:"root_targets_class"`
	Inner           string       `json:"inner"`
	PipeIntoShell   []string     `json:"pipe_into_shell_tags"`

	once sync.Once
	res  [5]*regexp.Regexp // script, sql, any_arg, any_word, sed write command
	err  error
}

// pathOption is one row of write_options or read_options.
type pathOption struct {
	Opt     string   `json:"opt"`
	Target  string   `json:"target"`
	OnlySub []string `json:"only_sub"`
}

// when holds the conditions of an entry; a member that is absent is no
// condition. The doc comment of Table defines each kind.
type when struct {
	AnyOption           []string          `json:"any_option"`
	AnyOptionPrefix     []string          `json:"any_option_prefix"`
	AnyOptionClusterHas []string          `json:"any_option_cluster_has"`
	AnyWord             []string          `json:"any_word"`
	AnyWordPrefix       []string          `json:"any_word_prefix"`
	OptionValue         map[string]string `json:"option_value"`
	OrURIParam          []string          `json:"or_uri_param"`
	ScriptHasWrite      bool              `json:"script_has_write_command"`
	ScriptMatches       string            `json:"script_matches"`
	SQLMatches          string            `json:"sql_matches"`
	AnyArgMatches       string            `json:"any_arg_matches"`
	AnyWordMatches      string            `json:"any_word_matches"`
	LastSubWord         string            `json:"last_sub_word"`
	AnySubWord          string            `json:"any_sub_word"`
	OnlyOptions         []string          `json:"only_options"`
	OnlyWords           []string          `json:"only_words"`
	NoOption            []string          `json:"no_option"`
	NoWord              []string          `json:"no_word"`
	NoArgs              bool              `json:"no_args"`
	AllOptionsIn        []string          `json:"all_options_in"`
	RequireOptionOrSub  []string          `json:"require_option_or_sub"`
}

// sedWriteCommand finds a sed w or W command, or the w flag of s///, in a
// script. It is a heuristic over text that errs towards a match.
const sedWriteCommand = `(^|[;{}\s\d$/,!gpiIme])[wW]\s+\S`

// compile compiles the expressions of the entry on first use (§1 rule 2).
func (e *entryRow) compile() error {
	e.once.Do(func() {
		exprs := [5]string{e.When.ScriptMatches, e.When.SQLMatches, e.When.AnyArgMatches, e.When.AnyWordMatches}
		if e.When.ScriptHasWrite {
			exprs[4] = sedWriteCommand
		}
		for i, x := range exprs {
			if x == "" {
				continue
			}
			if e.res[i], e.err = regexp.Compile(x); e.err != nil {
				return
			}
		}
	})
	return e.err
}

//go:embed table.yaml
var builtinYAML []byte

// loadBuiltin builds the built-in table once per process, on first use
// (sync.OnceValues is a sync.Once that keeps the result). Every hook call is a
// new process, so the rows come from table.gen.go instead of a parse of the
// file; TestGeneratedTable compares them with what LoadTable reads.
//
//nolint:gochecknoglobals // guard-classification §1 rule 2 requires one table per process under sync.Once
var loadBuiltin = sync.OnceValues(func() (*Table, error) {
	t := generatedTable()
	if err := t.index(); err != nil {
		return nil, err
	}
	return t, nil
})

// Builtin returns the built-in table, pkg/classify/table.yaml. The first call
// builds it; later calls return the same table.
func Builtin() (*Table, error) { return loadBuiltin() }

// LoadTable reads a table of schema secruna.classify-table/v1. The input is
// the strict YAML subset the built-in table is written in: block mappings
// and sequences, flow collections on one line, plain and double-quoted
// scalars (escapes \\ and \" only) and comments. Anything else is an error
// and no table: anchors, aliases, tags, block scalars, single quotes, null,
// tabs, repeated keys, a second document, unknown members, members of the
// wrong type, unknown classes, repeated program names or entry ids, and an
// alias_of that names no program, an alias, or stands beside entries. The
// rows of the members Table keeps as maps are checked against typed shapes.
// A partial table is accepted. Regular expressions stay lazy; Validate
// compiles them all.
func LoadTable(yaml []byte) (*Table, error) {
	text, err := yamlToJSON(yaml)
	if err != nil {
		return nil, err
	}
	t := &Table{}
	if json.Unmarshal(text, t, json.RejectUnknownMembers(true)) != nil {
		return nil, errTableMember
	}
	if err := t.index(); err != nil {
		return nil, err
	}
	if err := t.checkRows(); err != nil {
		return nil, err
	}
	return t, nil
}

// index checks what the decoder cannot and resolves names and aliases.
func (t *Table) index() error {
	if t.Schema != TableSchema || t.Version < 1 {
		return errTableSchema
	}
	t.byName = make(map[string]*progRow, len(t.Programs))
	ids := make(map[string]bool, 512)
	for _, p := range t.Programs {
		if p == nil || p.Program == "" || t.byName[p.Program] != nil {
			return errTableProgram
		}
		t.byName[p.Program], p.base = p, p
		if strings.HasSuffix(p.Program, "*") {
			t.patterns = append(t.patterns, p)
		}
		for _, list := range [2][]*entryRow{p.ExtraEntries, p.Entries} {
			for _, e := range list {
				if e == nil || e.ID == "" || ids[e.ID] || e.Class == "" || e.Sub == nil {
					return errTableProgram
				}
				if e.When == nil {
					e.When = &t.noWhen
				}
				ids[e.ID] = true
			}
		}
	}
	for _, p := range t.Programs {
		if target := t.byName[p.AliasOf]; p.AliasOf != "" {
			if target == nil || target.AliasOf != "" || p.Entries != nil {
				return errTableProgram
			}
			p.base = target
		}
	}
	return nil
}

// Validate compiles every regular expression of the table and reports the
// first that is not RE2 (guard-classification §1 rule 3). The error names
// the position, never the expression.
func (t *Table) Validate() error {
	if err := t.checkRows(); err != nil {
		return err
	}
	for i, p := range t.Programs {
		for _, list := range [2][]*entryRow{p.ExtraEntries, p.Entries} {
			for j, e := range list {
				if e.compile() != nil {
					return fmt.Errorf("classify: table program %d, entry %d: an expression does not compile", i, j)
				}
			}
		}
	}
	for i, d := range t.APIDestinations {
		for _, member := range [2]string{"path", "body_matches"} {
			x, _ := d[member].(string)
			if _, err := regexp.Compile(x); err != nil {
				return fmt.Errorf("classify: table api destination %d: an expression does not compile", i)
			}
		}
	}
	return nil
}

// Typed shapes check the map-backed members without changing the map values
// (notably []any and string classes) used by existing consumers.
type wrapperShape struct {
	Program         string    `json:"program"`
	SkipAssignments bool      `json:"skip_assignments"`
	ValueOptions    []string  `json:"value_options"`
	FlagOptions     []string  `json:"flag_options"`
	QueryOptions    []string  `json:"query_options"`
	QueryClass      Class     `json:"query_class"`
	TagsIfAlone     tableTags `json:"tags_if_alone"`
	AloneClass      Class     `json:"alone_class"`
	PositionalSkip  uint      `json:"positional_skip"`
	Tags            tableTags `json:"tags"`
	InnerClassFloor Class     `json:"inner_class_floor"`
	DefaultInner    string    `json:"default_inner"`
}

type shellShape struct {
	Programs        []string  `json:"programs"`
	CommandOption   string    `json:"command_option"`
	LoginFlags      []string  `json:"login_flags"`
	InnerClassFloor Class     `json:"inner_class_floor"`
	Tags            tableTags `json:"tags"`
	StdinClass      Class     `json:"stdin_class"`
	StdinTags       tableTags `json:"stdin_tags"`
	FileClass       Class     `json:"file_class"`
	FileTags        tableTags `json:"file_tags"`
}

type interpreterShape struct {
	Programs       []string  `json:"programs"`
	InlineOptions  []string  `json:"inline_options"`
	ModuleOption   string    `json:"module_option"`
	VersionOptions []string  `json:"version_options"`
	Detector       string    `json:"detector"`
	Class          Class     `json:"class"`
	Tags           tableTags `json:"tags"`
}

type indirectionShape struct {
	Program           string    `json:"program"`
	Class             Class     `json:"class"`
	Tags              tableTags `json:"tags"`
	When              *when     `json:"when"`
	PipeIntoShellTags tableTags `json:"pipe_into_shell_tags"`
}

type dnsShape struct {
	Programs []string  `json:"programs"`
	Class    Class     `json:"class"`
	Tags     tableTags `json:"tags"`
	Hosts    string    `json:"hosts"`
}

type destinationShape struct {
	ID           tableID  `json:"id"`
	Host         string   `json:"host"`
	Path         string   `json:"path"`
	NeedsWrite   bool     `json:"needs_write"`
	BodyMatches  string   `json:"body_matches"`
	Word         string   `json:"word"`
	ProgramsOnly []string `json:"programs_only"`
}

type tableID string

// validTableID checks the schema's stable identifier syntax.
func validTableID(s string) bool {
	if s == "" {
		return false
	}
	for i, c := range s {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || i > 0 && strings.ContainsRune("._-", c) {
			continue
		}
		return false
	}
	return true
}

type tableTags []string

// checkRow validates decoded values against a typed shape without another
// JSON round trip. A shape field must use one of the types checked below;
// an unsupported type is rejected rather than silently left unchecked.
func checkRow[T any](row map[string]any, required ...string) error {
	for _, key := range required {
		if row[key] == nil {
			return errTableMember
		}
	}
	shape, found := reflect.TypeFor[T](), 0
	for i := range shape.NumField() {
		f := shape.Field(i)
		v, present := row[f.Tag.Get("json")]
		if !present {
			continue
		}
		if !matchesRowType(v, f.Type) {
			return errTableMember
		}
		found++
	}
	if found != len(row) {
		return errTableMember
	}
	return nil
}

func matchesRowType(v any, typ reflect.Type) bool {
	switch typ {
	case reflect.TypeFor[Class]():
		s, ok := v.(string)
		return ok && slices.Contains([]string{"read", "local", "unknown", "publish", "outbound"}, s)
	case reflect.TypeFor[tableID]():
		s, ok := v.(string)
		return ok && validTableID(s)
	case reflect.TypeFor[*when]():
		// Conditions have their own strict decoder, including all value types.
		if _, ok := v.(map[string]any); !ok {
			return false
		}
		data, err := json.Marshal(v)
		var w when
		return err == nil && json.Unmarshal(data, &w, json.RejectUnknownMembers(true)) == nil
	case reflect.TypeFor[[]string](), reflect.TypeFor[tableTags]():
		list, ok := v.([]any)
		if !ok {
			return false
		}
		seen := make(map[string]bool)
		for _, item := range list {
			s, ok := item.(string)
			if !ok {
				return false
			}
			if typ == reflect.TypeFor[tableTags]() {
				if s == "" || seen[s] {
					return false
				}
				seen[s] = true
				for _, c := range s {
					if c != '_' && (c < 'a' || c > 'z') {
						return false
					}
				}
			}
		}
		return true
	case reflect.TypeFor[string]():
		_, ok := v.(string)
		return ok
	case reflect.TypeFor[bool]():
		_, ok := v.(bool)
		return ok
	case reflect.TypeFor[uint]():
		f, ok := v.(float64)
		return ok && f >= 0 && f == float64(int64(f))
	}
	return false
}

func (t *Table) checkRows() error {
	for _, row := range t.Wrappers {
		if err := checkRow[wrapperShape](row, "program"); err != nil {
			return err
		}
	}
	if t.Shells != nil {
		if err := checkRow[shellShape](t.Shells, "programs", "command_option"); err != nil {
			return err
		}
	}
	for _, row := range t.Interpreters {
		if err := checkRow[interpreterShape](row, "programs", "inline_options"); err != nil {
			return err
		}
	}
	for _, row := range t.IndirectionPrograms {
		if err := checkRow[indirectionShape](row, "program", "class"); err != nil {
			return err
		}
	}
	if t.DNSPrograms != nil {
		if err := checkRow[dnsShape](t.DNSPrograms, "programs", "class"); err != nil {
			return err
		}
	}
	for _, row := range t.APIDestinations {
		if err := checkRow[destinationShape](row, "id", "needs_write"); err != nil {
			return err
		}
		if row["host"] == nil && row["word"] == nil {
			return errTableMember
		}
	}
	return nil
}

// yamlLine is one line that has content, without indentation and comment.
type yamlLine struct {
	indent, no int
	text       []byte
}

// yamlReader transcodes the YAML subset of LoadTable to JSON.
type yamlReader struct {
	lines []yamlLine
	n     int    // the next line to read
	at    int    // source line number of the line being read
	out   []byte // the JSON text
	seen  []int  // offsets in out of the keys of the open mappings
}

// yamlToJSON returns the document as JSON text; the top level is a mapping.
func yamlToJSON(src []byte) ([]byte, error) {
	if len(src) > maxTableBytes || !utf8.Valid(src) {
		return nil, errTableInput
	}
	y := yamlReader{out: make([]byte, 0, len(src)+len(src)/2), at: 1}
	y.lines = make([]yamlLine, 0, bytes.Count(src, []byte{'\n'})+1)
	for no := 1; len(src) > 0; no++ {
		line := src
		if i := bytes.IndexByte(src, '\n'); i >= 0 {
			line, src = src[:i], src[i+1:]
		} else {
			src = nil
		}
		ln, ok := cutLine(line)
		if !ok {
			return nil, fmt.Errorf("%w (line %d)", errTableYAML, no)
		}
		if ln.no = no; len(ln.text) > 0 {
			y.lines = append(y.lines, ln)
		}
	}
	if len(y.lines) == 0 || y.lines[0].indent != 0 || y.mapping(0, 0) != nil {
		return nil, fmt.Errorf("%w (line %d)", errTableYAML, y.at)
	}
	return y.out, nil
}

// cutLine removes indentation, a comment and trailing spaces. A control
// character, a tab included, is refused.
func cutLine(line []byte) (yamlLine, bool) {
	indent := 0
	for indent < len(line) && line[indent] == ' ' {
		indent++
	}
	end, quoted := len(line), false
	for i := indent; i < end; i++ {
		switch c := line[i]; {
		case c < 0x20:
			return yamlLine{}, false
		case quoted && c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case c == '#' && !quoted && (i == indent || line[i-1] == ' '):
			end = i
		}
	}
	return yamlLine{indent: indent, text: bytes.TrimRight(line[indent:end], " ")}, true
}

// mapping reads the block mapping whose keys stand at indent.
func (y *yamlReader) mapping(indent, depth int) error {
	y.out = append(y.out, '{')
	base := len(y.seen)
	for n := 0; y.n < len(y.lines) && y.lines[y.n].indent == indent; n++ {
		if n > 0 {
			y.out = append(y.out, ',')
		}
		y.at = y.lines[y.n].no
		rest, err := y.key(y.lines[y.n].text, false, base)
		if err != nil {
			return err
		}
		y.n++
		if len(rest) > 0 {
			if rest, err = y.value(rest, false, depth+1); err != nil || len(rest) > 0 {
				return errTableYAML
			}
			continue
		}
		if y.n == len(y.lines) || y.lines[y.n].indent <= indent {
			return errTableYAML // a key without a value is null
		}
		if err := y.block(y.lines[y.n].indent, depth+1); err != nil {
			return err
		}
	}
	y.out, y.seen = append(y.out, '}'), y.seen[:base]
	return y.dedent(indent)
}

// dedent refuses a line that is indented deeper than the block it follows.
func (y *yamlReader) dedent(indent int) error {
	if y.n < len(y.lines) && y.lines[y.n].indent > indent {
		y.at = y.lines[y.n].no
		return errTableYAML
	}
	return nil
}

// block reads the nested mapping or sequence that starts at the next line.
func (y *yamlReader) block(indent, depth int) error {
	if depth > maxTableDepth {
		return errTableYAML
	}
	if !bytes.HasPrefix(y.lines[y.n].text, []byte("- ")) {
		return y.mapping(indent, depth)
	}
	y.out = append(y.out, '[')
	for n := 0; y.n < len(y.lines) && y.lines[y.n].indent == indent; n++ {
		ln := &y.lines[y.n]
		y.at = ln.no
		if !bytes.HasPrefix(ln.text, []byte("- ")) {
			return errTableYAML
		}
		if n > 0 {
			y.out = append(y.out, ',')
		}
		item := bytes.TrimLeft(ln.text[2:], " ")
		if c := item[0]; c != '[' && c != '{' && c != '"' && (item[len(item)-1] == ':' || bytes.Contains(item, []byte(": "))) {
			// "- key: value" starts a mapping whose keys stand at the key.
			ln.indent, ln.text = indent+len(ln.text)-len(item), item
			if err := y.mapping(ln.indent, depth+1); err != nil {
				return err
			}
			continue
		}
		y.n++
		if rest, err := y.value(item, false, depth+1); err != nil || len(rest) > 0 {
			return errTableYAML
		}
	}
	y.out = append(y.out, ']')
	return y.dedent(indent)
}

// key reads a mapping key and its colon; a repeated key is an error. The
// keys of this mapping are those of seen from base on.
func (y *yamlReader) key(s []byte, flow bool, base int) ([]byte, error) {
	start := len(y.out)
	s, err := y.scalar(s, flow, true)
	if err != nil || len(s) == 0 || s[0] != ':' {
		return nil, errTableYAML
	}
	for i := base; i < len(y.seen); i += 2 {
		if bytes.Equal(y.out[y.seen[i]:y.seen[i+1]], y.out[start:]) {
			return nil, errTableYAML
		}
	}
	y.seen = append(y.seen, start, len(y.out))
	y.out = append(y.out, ':')
	return bytes.TrimLeft(s[1:], " "), nil
}

// value reads a flow collection or a scalar and returns what follows it.
func (y *yamlReader) value(s []byte, flow bool, depth int) ([]byte, error) {
	if len(s) == 0 || depth > maxTableDepth {
		return nil, errTableYAML
	}
	if s[0] != '[' && s[0] != '{' {
		return y.scalar(s, flow, false)
	}
	closing := s[0] + 2 // ']' follows '[' and '}' follows '{' at distance 2
	y.out = append(y.out, s[0])
	isMap, s := s[0] == '{', bytes.TrimLeft(s[1:], " ")
	base := len(y.seen)
	for n := 0; ; n++ {
		if len(s) > 0 && s[0] == closing {
			y.out, y.seen = append(y.out, closing), y.seen[:base]
			return s[1:], nil
		}
		if n > 0 {
			if len(s) == 0 || s[0] != ',' {
				return nil, errTableYAML
			}
			y.out = append(y.out, ',')
			s = bytes.TrimLeft(s[1:], " ")
		}
		var err error
		if isMap {
			if s, err = y.key(s, true, base); err != nil {
				return nil, err
			}
		}
		if s, err = y.value(s, true, depth+1); err != nil {
			return nil, err
		}
		s = bytes.TrimLeft(s, " ")
	}
}

// scalar reads one scalar and appends its JSON form. A double-quoted scalar
// is a string. A plain scalar ends at a colon that a space or the end
// follows and, in a flow collection, at a comma or a closing bracket; it is
// true, false, an integer or a string, and a key is always a string.
func (y *yamlReader) scalar(s []byte, flow, key bool) ([]byte, error) {
	if len(s) > 0 && s[0] == '"' {
		for i := 1; i < len(s); i++ {
			switch s[i] {
			case '"':
				y.out = append(y.out, s[:i+1]...) // both escapes mean the same in JSON
				return s[i+1:], nil
			case '\\':
				if i++; i == len(s) || (s[i] != '\\' && s[i] != '"') {
					return nil, errTableYAML
				}
			}
		}
		return nil, errTableYAML
	}
	end := len(s)
scan:
	for i, c := range s {
		switch c {
		case ':':
			if i+1 == len(s) || s[i+1] == ' ' {
				end = i
				break scan
			}
		case '[', '{':
			if flow {
				return nil, errTableYAML
			}
		case ',', ']', '}':
			if flow {
				end = i
				break scan
			}
		case '"', '\\':
			return nil, errTableYAML
		}
	}
	word := bytes.TrimRight(s[:end], " ")
	if len(word) == 0 {
		return nil, errTableYAML
	}
	literal := false
	switch c := word[0]; c {
	case '&', '*', '!', '|', '>', '\'', '%', '@', '`', '{', '}', '[', ']', ',', '#', '?', '~':
		return nil, errTableYAML // an indicator of YAML that this subset does not have
	case '-', '+', '.', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		if c == '-' && (len(word) == 1 || word[1] == ' ') {
			return nil, errTableYAML
		}
		if c >= '0' && c <= '9' || len(word) > 1 && word[1] >= '0' && word[1] <= '9' {
			digits := bytes.TrimPrefix(word, []byte("-"))
			if len(digits) > 9 || len(digits) > 1 && digits[0] == '0' || len(bytes.Trim(digits, "0123456789")) > 0 {
				return nil, errTableYAML // a number that is not a plain integer
			}
			literal = true
		}
	}
	switch string(word) {
	case "true", "false":
		literal = true
	case "null", "Null", "NULL", "True", "TRUE", "False", "FALSE":
		return nil, errTableYAML // null, and spellings another YAML reader takes for a boolean
	}
	if literal && !key {
		y.out = append(y.out, word...)
		return s[end:], nil
	}
	y.out = append(append(append(y.out, '"'), word...), '"')
	return s[end:], nil
}
