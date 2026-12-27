// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/pkg/schema"
	builtin "github.com/secruna/secruna/rules"
)

// MaxRuleSize is the largest rule file Parse accepts, in bytes.
const MaxRuleSize = 256 << 10

// maxRuleDepth is the deepest nesting of a rule file, aliases expanded.
const maxRuleDepth = 64

// maxExpandedSize bounds what a rule file holds once its aliases are expanded:
// one for each node and one for each byte of its scalars. The YAML library
// limits how many nodes aliases add, not how much text they repeat. A file
// within MaxRuleSize and without an alias stays below it.
const maxExpandedSize = 4 * MaxRuleSize

var catalogueLoads atomic.Uint64 //nolint:gochecknoglobals // process-wide lazy-load instrumentation

// LoadCounts reports actual rule catalogue and embedded data-list loads.
// Reading the counters does not trigger either loader.
func LoadCounts() (catalogues, dataLists uint64) {
	return catalogueLoads.Load(), dataListLoads.Load()
}

// Errors of Parse. None of them carries any part of the file (SEC-4).
var (
	ErrNotYAML  = errors.New("rules: rule file is not exactly one YAML mapping with string keys")
	ErrTooLarge = errors.New("rules: rule file too large")
	ErrTooDeep  = errors.New("rules: rule file nested too deeply")
	errFileName = errors.New("rules: the rule id is not the file name")
	errDecode   = errors.New("rules: validated rule does not decode into the rule types")
)

// Parse converts one rule file from YAML to JSON, validates it against
// secruna.rule/v1 and decodes it (scan-engine §4.2). It returns a rule only
// when every step succeeds; a schema fault is a *schema.ValidationError that
// names the JSON pointer and keyword of each fault, wrapped with the lines of
// the faulty members. The semantic checks of §4.15 are not made here.
func Parse(data []byte) (*Rule, error) {
	doc, err := toJSON(data)
	if err != nil {
		return nil, err
	}

	if !validRule(doc) {
		if err := schema.Validate(schema.RuleV1, doc); err != nil {
			return nil, fmt.Errorf("rules: %w", faultLines(data, requiredMemberDetails(doc, err)))
		}
	}

	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.DisallowUnknownFields()

	var r Rule
	if err := dec.Decode(&r); err != nil {
		return nil, errDecode
	}

	return &r, nil
}

// requiredMemberDetails supplements root required faults with member pointers.
// Names come only from the embedded schema, never from document values. Keep
// the original error intact: it can also describe conditional or nested faults.
func requiredMemberDetails(doc []byte, err error) error {
	var verr *schema.ValidationError
	if !errors.As(err, &verr) || !slices.Contains(verr.Problems, schema.Problem{Pointer: "", Keyword: "required"}) {
		return err
	}

	src, ok := schema.Source(schema.RuleV1)
	if !ok {
		return err
	}

	var shape struct {
		Required []string `json:"required"`
	}

	var members map[string]json.RawMessage
	if json.Unmarshal(src, &shape) != nil || json.Unmarshal(doc, &members) != nil {
		return err
	}

	var details []string

	for _, name := range shape.Required {
		if _, present := members[name]; !present {
			pointer := "/" + strings.ReplaceAll(strings.ReplaceAll(name, "~", "~0"), "/", "~1")
			details = append(details, pointer+" (required)")
		}
	}

	if len(details) == 0 {
		return err
	}

	slices.Sort(details)

	return fmt.Errorf("%s: %w", strings.Join(details, "; "), err)
}

// toJSON converts exactly one YAML document whose mappings have string keys
// into JSON. Library errors are dropped, because they can quote the file.
func toJSON(data []byte) ([]byte, error) {
	if len(data) > MaxRuleSize {
		return nil, ErrTooLarge
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))

	var root yaml.Node
	if err := dec.Decode(&root); err != nil {
		return nil, ErrNotYAML
	}

	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, ErrNotYAML
	}

	budget := maxExpandedSize
	if err := checkExpansion(&root, 0, &budget); err != nil {
		return nil, err
	}

	var v any
	if err := root.Decode(&v); err != nil {
		return nil, ErrNotYAML
	}

	if _, ok := v.(map[string]any); !ok {
		return nil, ErrNotYAML
	}

	out, err := json.Marshal(v)
	if err != nil {
		return nil, ErrNotYAML
	}

	return out, nil
}

// checkExpansion walks n as the decoder would, following aliases, and refuses
// a document that is nested deeper than maxRuleDepth or that spends budget. An
// alias inside its own anchor never ends and is refused by the depth.
func checkExpansion(n *yaml.Node, depth int, budget *int) error {
	if depth > maxRuleDepth {
		return ErrTooDeep
	}

	if n.Kind == yaml.AliasNode {
		return checkExpansion(n.Alias, depth+1, budget)
	}

	if *budget -= 1 + len(n.Value); *budget < 0 {
		return ErrTooLarge
	}

	for _, c := range n.Content {
		if err := checkExpansion(c, depth+1, budget); err != nil {
			return err
		}
	}

	return nil
}

// faultLines puts the lines of the faulty members of a schema fault before
// err. A fault of the whole document, such as a missing member, has no line.
// The original error stays intact.
func faultLines(data []byte, err error) error {
	var verr *schema.ValidationError

	var root yaml.Node
	if !errors.As(err, &verr) || yaml.Unmarshal(data, &root) != nil || len(root.Content) != 1 {
		return err
	}

	var lines []int

	for _, p := range verr.Problems {
		if line := lineOf(root.Content[0], p.Pointer); line > 0 {
			lines = append(lines, line)
		}
	}

	if len(lines) == 0 {
		return err
	}

	slices.Sort(lines)

	var sb strings.Builder
	for i, line := range slices.Compact(lines) {
		if i > 0 {
			sb.WriteString(", ")
		}

		sb.WriteString(strconv.Itoa(line))
	}

	return fmt.Errorf("at line %s: %w", sb.String(), err)
}

// lineOf returns the line of the member that the JSON pointer ptr names below
// n: of its key in a mapping, of the item in a list. It returns 0 for the
// document itself and for a member that is not written in place (a merge key).
func lineOf(n *yaml.Node, ptr string) int {
	line := 0

	for _, token := range strings.Split(ptr, "/")[1:] {
		for n.Kind == yaml.AliasNode {
			n = n.Alias
		}

		token = strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")

		var next *yaml.Node

		if n.Kind == yaml.MappingNode {
			for k := 0; k+1 < len(n.Content); k += 2 {
				if n.Content[k].Value == token {
					line, next = n.Content[k].Line, n.Content[k+1]
				}
			}
		} else if k, err := strconv.Atoi(token); err == nil && k >= 0 && k < len(n.Content) {
			line, next = n.Content[k].Line, n.Content[k]
		}

		if next == nil {
			return 0
		}

		n = next
	}

	return line
}

// BuildRelease is the release of the binary this build is (overview §9).
// Catalogue.Rules returns only the built-in rules of this release and of
// earlier ones; a rule file of a later release is embedded and tested, but
// not active. It becomes "guard-0.1" at the Guard v0.1 release.
const BuildRelease = "scan-0.1"

// errUnknownRelease: a built-in rule or a build names a release outside the
// order of overview §9. Such a rule is never active.
var errUnknownRelease = errors.New("rules: unknown release")

// InBuild reports whether a built-in rule of release rel is active in a build
// of release build: rel is build or an earlier release. The order is the
// release map of overview §9: scan-0.1, scan-0.2, guard-0.1. "custom" and
// any other value are an error, never active.
func InBuild(rel, build string) (bool, error) {
	order := []string{"scan-0.1", "scan-0.2", "guard-0.1"}
	r, b := slices.Index(order, rel), slices.Index(order, build)
	if r < 0 || b < 0 {
		return false, fmt.Errorf("%w: rule %q, build %q", errUnknownRelease, rel, build)
	}

	return r <= b, nil
}

// Catalogue holds the built-in rules, loaded on the first call of Rules or
// All and never before: a catalogue that is never asked reads and allocates
// nothing. The zero value is ready to use.
type Catalogue struct {
	once  sync.Once
	fsys  fs.FS   // nil: the embedded rules/SCN-*.yaml
	all   []*Rule // every rule file, whatever its release
	rules []*Rule // the rules active in BuildRelease
	err   error
}

// Rules returns the rules active in a build of BuildRelease, sorted by id.
// One file that does not load, whose id is not its file name, or that names an
// unknown release, fails the whole catalogue: no partial set is returned. A built-in rule that fails
// here fails TestLoadBuiltin, so it never reaches a release.
func (c *Catalogue) Rules() ([]*Rule, error) {
	c.load()

	return c.rules, c.err
}

// All returns every built-in rule file sorted by id, whatever its release:
// the rule test runner tests the rules of a later release too. It fails as
// Rules does.
func (c *Catalogue) All() ([]*Rule, error) {
	c.load()

	return c.all, c.err
}

func (c *Catalogue) load() {
	c.once.Do(func() {
		fsys := c.fsys
		if fsys == nil {
			fsys = builtin.Files
		}

		all, err := loadAll(fsys)
		if err != nil {
			c.err = err

			return
		}

		active := make([]*Rule, 0, len(all))
		for _, r := range all {
			in, err := InBuild(r.Release, BuildRelease)
			if err != nil {
				c.err = fmt.Errorf("rules: %s: %w", r.ID, err)

				return
			}

			if in {
				active = append(active, r)
			}
		}

		c.all, c.rules = all, active
	})
}

func loadAll(fsys fs.FS) ([]*Rule, error) {
	catalogueLoads.Add(1)

	names, err := fs.Glob(fsys, "SCN-*.yaml")
	if err != nil {
		return nil, fmt.Errorf("rules: list rule files: %w", err)
	}

	datas := make([][]byte, len(names))

	for i, name := range names {
		if datas[i], err = fs.ReadFile(fsys, name); err != nil {
			return nil, fmt.Errorf("rules: read %s: %w", name, err)
		}
	}

	// Parse validates each file against the rule schema, the costly step of
	// a scan's start; the files parse in parallel and the first error in
	// file-name order is reported.
	out := make([]*Rule, len(names))
	errs := make([]error, len(names))
	next := atomic.Int64{}

	var wg sync.WaitGroup
	for range min(runtime.GOMAXPROCS(0), len(names)) {
		wg.Go(func() {
			for i := int(next.Add(1) - 1); i < len(names); i = int(next.Add(1) - 1) {
				out[i], errs[i] = Parse(datas[i])
			}
		})
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			return nil, fmt.Errorf("rules: %s: %w", names[i], err)
		}

		if out[i].ID+".yaml" != names[i] {
			return nil, fmt.Errorf("%w: %s", errFileName, names[i])
		}
	}

	slices.SortFunc(out, func(a, b *Rule) int { return strings.Compare(a.ID, b.ID) })

	return out, nil
}
