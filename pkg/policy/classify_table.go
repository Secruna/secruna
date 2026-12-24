// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import "github.com/secruna/secruna/pkg/classify"

// ClassifyTable is the classification table that decides under c: the built-in table extended
// by the classify entries of c, layer by layer, and by the downgrades that
// allow_classify_downgrade permits (guard-classification §6.8). Without entries it is the shared table of classify.Builtin, not a copy. The hook, guard explain, guard replay
// and the embedded tests all take their table from here. On an error a caller must fail closed,
// never classify with the built-in table instead: an entry may raise a class.
func (c *Compiled) ClassifyTable() (*classify.Table, error) {
	if c == nil {
		return nil, errClassify
	}

	builtin, err := classify.Builtin()
	if err != nil {
		return nil, errClassify
	}

	if len(c.Classify) == 0 {
		return builtin, nil
	}

	table := builtin.Clone()
	byLayer := map[Layer][]classify.PolicyEntry{}

	var layers []Layer

	for _, x := range c.Classify {
		if _, seen := byLayer[x.Layer]; !seen {
			layers = append(layers, x.Layer)
		}

		byLayer[x.Layer] = append(byLayer[x.Layer], classify.PolicyEntry{
			Program: x.Entry.Program, Subcommand: x.Entry.Subcommand, ArgsMatch: x.Entry.ArgsMatch,
			Class: classify.Class(x.Entry.Class), Tags: x.Entry.Tags,
		})
	}

	for _, l := range layers {
		if table.Extend(byLayer[l], string(l)) != nil {
			return nil, errClassify
		}
	}

	for _, g := range c.AllowClassifyDowngrade {
		by := make([]string, len(g.By))
		for i, l := range g.By {
			by[i] = string(l)
		}

		// The merged list does not name the layer that permits. Only org and system may, so the
		// lower of the two stands for both. A permission that the table refuses permits nothing,
		// which is the strict outcome.
		_ = table.AllowDowngrade(string(LayerSystem), g.Entry, by...)
	}

	return table, nil
}

// effectiveTable is ClassifyTable for the embedded tests, which evaluate an effective policy
// without compiling it: the entries are those that Compile keeps.
func effectiveTable(e *Effective) (*classify.Table, error) {
	list := make([]compiledClassify, 0, len(e.Classify))
	for _, x := range e.Classify {
		list = append(list, compiledClassify(x))
	}

	list, err := permitted(list, e.AllowClassifyDowngrade, BuiltinDowngrades)
	if err != nil {
		return nil, errClassify
	}

	return (&Compiled{Classify: list, AllowClassifyDowngrade: e.AllowClassifyDowngrade}).ClassifyTable()
}
