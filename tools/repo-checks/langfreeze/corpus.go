// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package langfreeze

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/schema/conformance"
)

const (
	conformanceDir = "testdata/conformance"
	actionsFile    = "policy-examples.jsonl"
	examplesDoc    = conformanceDir + "/policy-example-rows.md"
	corpusDir      = conformanceDir + "/policy-v1/"
	baseDir        = corpusDir + "base/"
	casesDir       = corpusDir + "cases/"
	digestsFile    = corpusDir + "frozen.json"

	// validationDay is the date the cases are validated at, that of the recorded actions.
	validationDay = "2026-11-24"
)

// sourceDirs are the directories whose *.yaml files must each have a case, with the prefix of
// the case names: the example documents of the policy language, the malformed ones and the
// policy templates.
func sourceDirs() [][2]string {
	return [][2]string{
		{"docs/examples/policy", "example-"},
		{"docs/examples/policy/rejected", "rejected-"},
		{"policies", "template-"},
	}
}

// placement is where a source document stands: its layer, its team and whether it is
// evaluated on top of base/org.yaml.
type placement struct {
	layer policy.Layer
	team  string
	onOrg bool
}

// placementOf returns the placement that the comment of the document or its embedded tests
// state. guard init installs a template as the policy of the user, without an organisation.
func placementOf(source string) placement {
	switch path.Base(source) {
	case "08a-team-payments.yaml":
		return placement{policy.LayerTeam, "payments", true}
	case "08b-team-docs.yaml", "08c-team-docs-rejected.yaml":
		return placement{policy.LayerTeam, "docs", true}
	case "09-repo-exception.yaml":
		return placement{policy.LayerRepo, "", true}
	case "11-user-exceptions.yaml":
		return placement{policy.LayerUser, "", true}
	}

	if path.Dir(source) == "policies" {
		return placement{policy.LayerUser, "", false}
	}

	return placement{policy.LayerOrg, "", false}
}

// result is the recorded outcome of one case. A document that is not valid has no decisions.
type result struct {
	Source    string            `json:"source"`
	Valid     bool              `json:"valid"`
	Codes     []string          `json:"codes"` // errors and warnings, in the order of guard validate
	Decisions map[string]string `json:"decisions"`
	// Enforced are the decisions of the document with mode enforce, for a document that has
	// another mode: under an enforcing organisation its own rules decide nothing otherwise.
	Enforced map[string]string `json:"enforced,omitempty"`
}

// digests are the recorded SHA-256 digests of what the results are computed from, so that an
// action or a document cannot change, and a case cannot go, without a change of a record.
type digests struct {
	Files   map[string]string `json:"files"`   // by path below corpusDir
	Actions map[string]string `json:"actions"` // by action id
}

// recordedAction is one action of the conformance vectors with its context.
type recordedAction struct {
	id   string
	test policy.Test
}

// corpus is what every case is evaluated with.
type corpus struct {
	fsys    fs.FS
	builtin *policy.Document
	base    []byte
	org     *policy.Document
	actions []recordedAction
	digests digests // as recorded
}

func openCorpus(fsys fs.FS) (*corpus, error) {
	c := &corpus{fsys: fsys}

	builtin, err := fs.ReadFile(fsys, baseDir+"builtin.yaml")
	if err != nil {
		return nil, err
	}

	if c.base, err = fs.ReadFile(fsys, baseDir+"org.yaml"); err != nil {
		return nil, err
	}

	if c.builtin, err = policy.Parse(builtin, policy.Options{File: "builtin", Layer: policy.LayerBuiltin}); err != nil {
		return nil, fmt.Errorf("%sbuiltin.yaml: %w", baseDir, err)
	}

	if c.org, err = policy.Parse(c.base, policy.Options{File: "org", Layer: policy.LayerOrg}); err != nil {
		return nil, fmt.Errorf("%sorg.yaml: %w", baseDir, err)
	}

	// The actions of the example vectors and those that only the corpus has.
	for _, name := range []string{conformanceDir + "/" + actionsFile, corpusDir + "actions.jsonl"} {
		actions, err := readActions(fsys, name)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}

		for _, a := range actions {
			if slices.ContainsFunc(c.actions, func(b recordedAction) bool { return a.id == b.id }) {
				return nil, fmt.Errorf("%s: a second action %s", name, a.id)
			}

			c.actions = append(c.actions, a)
		}
	}

	if err := readRecord(fsys, digestsFile, &c.digests); err != nil {
		return nil, fmt.Errorf("%s: %w", digestsFile, err)
	}

	if c.digests.Files == nil || c.digests.Actions == nil {
		return nil, errors.New(digestsFile + ": files or actions is missing")
	}

	return c, nil
}

// readActions reads the actions of one vector file; a further action of a vector gets the id
// of the vector with its number.
func readActions(fsys fs.FS, name string) ([]recordedAction, error) {
	sub, err := fs.Sub(fsys, path.Dir(name))
	if err != nil {
		return nil, err
	}

	file, err := conformance.Load(sub, path.Base(name), conformance.Placeholders{})
	if err != nil {
		return nil, err
	}

	var out []recordedAction

	for _, line := range file.Vectors {
		var v struct {
			ID string `json:"id"`
			policy.Test
			Also []policy.Test `json:"also"`
		}

		if err := json.Unmarshal(line.Raw, &v); err != nil {
			return nil, fmt.Errorf("line %d: %w", line.Line, err)
		}

		out = append(out, recordedAction{v.ID, v.Test})
		for i, also := range v.Also {
			out = append(out, recordedAction{fmt.Sprintf("%s+%d", v.ID, i+1), also})
		}
	}

	if len(out) == 0 {
		return nil, errors.New("no recorded action")
	}

	for i := range out {
		// RunTests needs an expectation; the record is compared here, not there.
		out[i].test.Expect = policy.Expect{Decision: policy.DecisionAuto}
	}

	return out, nil
}

// evaluate validates one document and, when it is valid, evaluates every recorded action.
func (c *corpus) evaluate(source string, text []byte) (result, error) {
	at := placementOf(source)
	out := result{Source: source, Codes: []string{}, Decisions: map[string]string{}}
	inputs := []policy.Input{{Data: text, File: "case", Layer: at.layer, Team: at.team}}

	var under []policy.Source

	if at.onOrg {
		inputs = slices.Insert(inputs, 0, policy.Input{Data: c.base, File: "org", Layer: policy.LayerOrg})
		under = []policy.Source{{Doc: c.org}}
	}

	res := policy.Validate(inputs, policy.CheckOptions{
		Builtin: c.builtin, Merge: policy.MergeOptions{RepoTrusted: true}, Checks: policy.ValidateOptions{Today: validationDay},
	})
	out.Valid = res.Valid

	for _, d := range res.Diagnostics {
		if d.File == "case" && !strings.HasPrefix(d.Code, "POL-I") {
			out.Codes = append(out.Codes, d.Code)
		}
	}

	if !res.Valid {
		return out, nil
	}

	doc, err := policy.Parse(text, policy.Options{File: "case", Layer: at.layer})
	if err != nil {
		return result{}, err
	}

	doc.Tests = make([]policy.Test, len(c.actions))
	for i, a := range c.actions {
		doc.Tests[i] = a.test
	}

	if out.Decisions, err = c.decide(policy.Source{Doc: doc, Team: at.team}, under); err != nil {
		return result{}, err
	}

	if doc.Mode != policy.ModeEnforce {
		doc.Mode = policy.ModeEnforce

		if out.Enforced, err = c.decide(policy.Source{Doc: doc, Team: at.team}, under); err != nil {
			return result{}, err
		}
	}

	return out, nil
}

// decide returns the decision of a document for every recorded action, which are its tests.
func (c *corpus) decide(doc policy.Source, under []policy.Source) (map[string]string, error) {
	out := map[string]string{}

	for i, r := range policy.RunTests(doc, policy.TestOptions{Builtin: c.builtin, Base: under}) {
		if r.Record.Schema == "" {
			return nil, fmt.Errorf("action %s cannot be evaluated", c.actions[i].id)
		}

		text, err := render(r.Record)
		if err != nil {
			return nil, err
		}

		out[c.actions[i].id] = text
	}

	return out, nil
}

// render states the parts of a decision record that the policy language determines.
func render(d schema.Decision) (string, error) {
	text := strings.TrimSpace(d.Decision+" "+d.Route) + " by " + d.RuleID
	if !d.Enforced {
		text += ", observed"
	}

	if d.ExceptionID != "" {
		text += ", exception " + d.ExceptionID
	}

	if d.Would != nil {
		text += ", would be " + strings.TrimSpace(d.Would.Decision+" "+d.Would.Route) + " by " + d.Would.RuleID
	}

	if d.Ask != nil {
		ask, err := json.Marshal(d.Ask)
		if err != nil {
			return "", err
		}

		text += ", " + string(ask)
	}

	return text, nil
}

// check evaluates every case again and compares it with its recorded result.
func (c *corpus) check(report *Report) error {
	if err := c.checkDigests(report); err != nil {
		return err
	}

	documents, err := fs.Glob(c.fsys, casesDir+"*.yaml")
	if err != nil {
		return err
	}

	if len(documents) == 0 {
		return errors.New(casesDir + ": no case")
	}

	results, err := fs.Glob(c.fsys, casesDir+"*.json")
	if err != nil {
		return err
	}

	for _, name := range results {
		if document := strings.TrimSuffix(name, ".json") + ".yaml"; !slices.Contains(documents, document) {
			report.add("%s: the document of the recorded result is missing", document)
		}
	}

	for _, document := range documents {
		name := strings.TrimSuffix(document, ".yaml") + ".json"

		text, err := fs.ReadFile(c.fsys, document)
		if err != nil {
			return err
		}

		recorded, err := readResult(c.fsys, name)
		if err != nil {
			report.add("%s: no readable recorded result: %v", name, err)
			continue
		}

		now, err := c.evaluate(recorded.Source, text)
		if err != nil {
			report.add("%s: %v", name, err)
			continue
		}

		report.Cases++
		report.Decisions += len(now.Decisions) + len(now.Enforced)
		at := fmt.Sprintf("%s (example %s)", name, strings.TrimSuffix(path.Base(recorded.Source), ".yaml"))
		compareResult(report, at, recorded, now)
	}

	return c.checkSources(report)
}

func compareResult(report *Report, at string, recorded, now result) {
	if recorded.Valid != now.Valid {
		report.add("%s: valid was %t, is %t", at, recorded.Valid, now.Valid)
	}

	if !slices.Equal(recorded.Codes, now.Codes) {
		report.add("%s: the validation codes were %v, are %v", at, recorded.Codes, now.Codes)
	}

	compareDecisions(report, at, recorded.Decisions, now.Decisions)
	compareDecisions(report, at+" with mode enforce", recorded.Enforced, now.Enforced)
}

func compareDecisions(report *Report, at string, recorded, now map[string]string) {
	for _, id := range eitherKey(recorded, now) {
		was, had := recorded[id]
		is, has := now[id]

		switch {
		case !had:
			report.add("%s: %s has no recorded decision (add it with -record)", at, id)
		case !has:
			report.add("%s: %s has no recorded action, or the document is no longer valid", at, id)
		case was != is:
			report.add("%s: the decision for %s was %q, is %q", at, id, was, is)
		}
	}
}

// eitherKey returns the keys of both maps, sorted.
func eitherKey(a, b map[string]string) []string {
	keys := slices.AppendSeq(slices.Collect(maps.Keys(a)), maps.Keys(b))
	slices.Sort(keys)

	return slices.Compact(keys)
}

// currentDigests computes the digests of the documents and the actions of the tree.
func (c *corpus) currentDigests() (digests, error) {
	out := digests{Files: map[string]string{}, Actions: map[string]string{}}

	for _, dir := range []string{baseDir, casesDir} {
		names, err := fs.Glob(c.fsys, dir+"*.yaml")
		if err != nil {
			return digests{}, err
		}

		for _, name := range names {
			text, err := fs.ReadFile(c.fsys, name)
			if err != nil {
				return digests{}, err
			}

			out.Files[strings.TrimPrefix(name, corpusDir)] = digest(text)
		}
	}

	for _, a := range c.actions {
		text, err := actionText(a.test)
		if err != nil {
			return digests{}, fmt.Errorf("action %s: %w", a.id, err)
		}

		out.Actions[a.id] = digest(text)
	}

	return out, nil
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)

	return "sha256:" + hex.EncodeToString(sum[:])
}

// actionText is the canonical text of an action with its context, as it is evaluated. Members
// without a value are left out, so that a new member of policy.Test changes no digest.
func actionText(t policy.Test) ([]byte, error) {
	data, err := json.Marshal(t)
	if err != nil {
		return nil, err
	}

	var members map[string]any
	if err := json.Unmarshal(data, &members); err != nil {
		return nil, err
	}

	delete(members, "name")
	delete(members, "expect")

	return json.Marshal(withoutEmpty(members))
}

// withoutEmpty removes the members that are null, an empty string or an empty collection, at
// any depth. False and zero are values.
func withoutEmpty(members map[string]any) map[string]any {
	maps.DeleteFunc(members, func(_ string, v any) bool {
		switch v := v.(type) {
		case nil:
			return true
		case string:
			return v == ""
		case []any:
			return len(v) == 0
		case map[string]any:
			return len(withoutEmpty(v)) == 0
		}

		return false
	})

	return members
}

// checkDigests reports a document or an action that is not the recorded one.
func (c *corpus) checkDigests(report *Report) error {
	now, err := c.currentDigests()
	if err != nil {
		return err
	}

	for _, kind := range []struct {
		name          string
		recorded, now map[string]string
	}{
		{"document", c.digests.Files, now.Files},
		{"action", c.digests.Actions, now.Actions},
	} {
		for _, key := range eitherKey(kind.recorded, kind.now) {
			was, had := kind.recorded[key]
			is, has := kind.now[key]

			switch {
			case !had:
				report.add("%s: the %s %s has no recorded digest (add it with -record)", digestsFile, kind.name, key)
			case !has:
				report.add("%s: the recorded %s %s is missing", digestsFile, kind.name, key)
			case was != is:
				report.add("%s: the recorded %s %s changed", digestsFile, kind.name, key)
			}
		}
	}

	return nil
}

// readRecord decodes a file that -record writes. An unknown member or a second value is an error.
func readRecord(fsys fs.FS, name string, out any) error {
	data, err := fs.ReadFile(fsys, name)
	if err != nil {
		return err
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	if err := dec.Decode(out); err != nil {
		return err
	}

	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("more than one JSON value")
	}

	return nil
}

func readResult(fsys fs.FS, name string) (result, error) {
	var out result
	if err := readRecord(fsys, name, &out); err != nil {
		return result{}, err
	}

	if out.Source == "" || out.Codes == nil || out.Decisions == nil {
		return result{}, errors.New("source, codes or decisions is missing")
	}

	return out, nil
}

// checkSources reports a source document without a case that holds the same bytes, and an
// example of the decision tables without a document.
func (c *corpus) checkSources(report *Report) error {
	missing, err := c.missing()
	if err != nil {
		return err
	}

	for _, source := range missing {
		report.add("%s: no case of the corpus holds this document (add it with -record)", source)
	}

	tables, err := fs.ReadFile(c.fsys, examplesDoc)
	if err != nil {
		return err
	}

	examples := regexp.MustCompile(`(?m)^### Example ([0-9]+) `).FindAllSubmatch(tables, -1)
	if len(examples) == 0 {
		return errors.New(examplesDoc + ": no example")
	}

	for _, m := range examples {
		number, err := strconv.Atoi(string(m[1]))
		if err != nil {
			return err
		}

		files, err := fs.Glob(c.fsys, fmt.Sprintf("docs/examples/policy/%02d*.yaml", number))
		if err != nil {
			return err
		}

		if len(files) == 0 {
			report.add("%s: Example %s has no document in docs/examples/policy", examplesDoc, m[1])
		}
	}

	return nil
}

// missing returns the source documents that no case holds byte for byte.
func (c *corpus) missing() ([]string, error) {
	held := map[string]bool{} // source and text

	names, err := fs.Glob(c.fsys, casesDir+"*.json")
	if err != nil {
		return nil, err
	}

	for _, name := range names {
		recorded, err := readResult(c.fsys, name)
		if err != nil {
			continue // reported by check
		}

		text, err := fs.ReadFile(c.fsys, strings.TrimSuffix(name, ".json")+".yaml")
		if err == nil {
			held[recorded.Source+"\x00"+string(text)] = true
		}
	}

	var out []string

	for _, dir := range sourceDirs() {
		sources, err := fs.Glob(c.fsys, dir[0]+"/*.yaml")
		if err != nil {
			return nil, err
		}

		if len(sources) == 0 {
			return nil, errors.New(dir[0] + ": no policy document")
		}

		for _, source := range sources {
			text, err := fs.ReadFile(c.fsys, source)
			if err != nil {
				return nil, err
			}

			if !held[source+"\x00"+string(text)] {
				out = append(out, source)
			}
		}
	}

	return out, nil
}

// Record adds to the repository at root a case for every source document without one and, to
// the existing cases, the decisions for new recorded actions, and the digests of both. It
// changes no recorded result or digest. It returns the records it wrote, sorted.
func Record(root string) ([]string, error) {
	c, err := openCorpus(os.DirFS(root))
	if err != nil {
		return nil, err
	}

	missing, err := c.missing()
	if err != nil {
		return nil, err
	}

	var written []string

	for _, source := range missing {
		text, err := fs.ReadFile(c.fsys, source)
		if err != nil {
			return nil, err
		}

		name, err := c.freeName(source)
		if err != nil {
			return nil, err
		}

		now, err := c.evaluate(source, text)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", source, err)
		}

		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(name+".yaml")), text, 0o600); err != nil {
			return nil, err
		}

		if err := writeRecord(root, name+".json", now); err != nil {
			return nil, err
		}

		written = append(written, name+".json")
	}

	names, err := fs.Glob(c.fsys, casesDir+"*.json")
	if err != nil {
		return nil, err
	}

	for _, name := range names {
		added, err := c.complete(root, name)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}

		if added {
			written = append(written, name)
		}
	}

	added, err := c.completeDigests(root)
	if err != nil {
		return nil, err
	}

	if added {
		written = append(written, digestsFile)
	}

	slices.Sort(written)

	return written, nil
}

// complete adds to one recorded result the decisions it does not have.
func (c *corpus) complete(root, name string) (bool, error) {
	recorded, err := readResult(c.fsys, name)
	if err != nil {
		return false, err
	}

	text, err := fs.ReadFile(c.fsys, strings.TrimSuffix(name, ".json")+".yaml")
	if err != nil {
		return false, err
	}

	now, err := c.evaluate(recorded.Source, text)
	if err != nil {
		return false, err
	}

	added := addMissing(&recorded.Decisions, now.Decisions)
	if addMissing(&recorded.Enforced, now.Enforced) {
		added = true
	}

	if !added {
		return false, nil
	}

	return true, writeRecord(root, name, recorded)
}

// completeDigests adds the digests that are not recorded.
func (c *corpus) completeDigests(root string) (bool, error) {
	now, err := c.currentDigests()
	if err != nil {
		return false, err
	}

	added := addMissing(&c.digests.Files, now.Files)
	if addMissing(&c.digests.Actions, now.Actions) {
		added = true
	}

	if !added {
		return false, nil
	}

	return true, writeRecord(root, digestsFile, c.digests)
}

// addMissing adds the entries of now that recorded does not have, and changes none.
func addMissing(recorded *map[string]string, now map[string]string) bool {
	added := false

	for key, value := range now {
		if _, had := (*recorded)[key]; had {
			continue
		}

		if *recorded == nil {
			*recorded = map[string]string{}
		}

		(*recorded)[key], added = value, true
	}

	return added
}

// freeName is the name of a new case without its extension: that of the source, with a number
// from 2 when an earlier text of the source already has a case.
func (c *corpus) freeName(source string) (string, error) {
	prefix := ""

	for _, dir := range sourceDirs() {
		if dir[0] == path.Dir(source) {
			prefix = dir[1]
		}
	}

	stem := casesDir + prefix + strings.TrimSuffix(path.Base(source), ".yaml")
	for n, name := 2, stem; ; n++ {
		files, err := fs.Glob(c.fsys, name+".*")
		if err != nil {
			return "", err
		}

		if len(files) == 0 {
			return name, nil
		}

		name = fmt.Sprintf("%s-%d", stem, n)
	}
}

func writeRecord(root, name string, r any) error {
	var b bytes.Buffer

	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")

	if err := enc.Encode(r); err != nil {
		return err
	}

	return os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), b.Bytes(), 0o600)
}
