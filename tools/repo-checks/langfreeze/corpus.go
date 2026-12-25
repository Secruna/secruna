// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package langfreeze

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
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
	baseDir        = conformanceDir + "/policy-v1/base/"
	casesDir       = conformanceDir + "/policy-v1/cases/"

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

	if c.actions, err = readActions(fsys); err != nil {
		return nil, fmt.Errorf("%s/%s: %w", conformanceDir, actionsFile, err)
	}

	return c, nil
}

// readActions reads the actions of the example vectors; a further action of a vector gets the
// id of the vector with its number.
func readActions(fsys fs.FS) ([]recordedAction, error) {
	sub, err := fs.Sub(fsys, conformanceDir)
	if err != nil {
		return nil, err
	}

	file, err := conformance.Load(sub, actionsFile, conformance.Placeholders{})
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

	for i, r := range policy.RunTests(policy.Source{Doc: doc, Team: at.team}, policy.TestOptions{Builtin: c.builtin, Base: under}) {
		if r.Record.Schema == "" {
			return result{}, fmt.Errorf("action %s cannot be evaluated", c.actions[i].id)
		}

		if out.Decisions[c.actions[i].id], err = render(r.Record); err != nil {
			return result{}, err
		}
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
		report.Decisions += len(now.Decisions)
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

	ids := slices.AppendSeq(slices.Collect(maps.Keys(recorded.Decisions)), maps.Keys(now.Decisions))
	slices.Sort(ids)

	for _, id := range slices.Compact(ids) {
		was, had := recorded.Decisions[id]
		is, has := now.Decisions[id]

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

func readResult(fsys fs.FS, name string) (result, error) {
	data, err := fs.ReadFile(fsys, name)
	if err != nil {
		return result{}, err
	}

	var out result

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	if err := dec.Decode(&out); err != nil {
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
// the existing cases, the decisions for new recorded actions. It changes no recorded result.
// It returns the results it wrote, sorted.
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

		if err := writeResult(root, name+".json", now); err != nil {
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

	before := len(recorded.Decisions)

	for id, decision := range now.Decisions {
		if _, had := recorded.Decisions[id]; !had {
			recorded.Decisions[id] = decision
		}
	}

	if len(recorded.Decisions) == before {
		return false, nil
	}

	return true, writeResult(root, name, recorded)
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

func writeResult(root, name string, r result) error {
	var b bytes.Buffer

	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")

	if err := enc.Encode(r); err != nil {
		return err
	}

	return os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), b.Bytes(), 0o600)
}
