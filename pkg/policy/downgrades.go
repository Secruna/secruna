// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import "github.com/secruna/secruna/pkg/classify"

// BuiltinDowngrades is the check for CompileOptions.Downgrades: the ids of the publish and
// outbound entries of the classification table of this binary that the classify entry x lowers
// (guard-classification §6.8 rule 2). A program written as a path is compared by its base
// name, as POL-E027 does. An entry that cannot be compared is an error.
func BuiltinDowngrades(x LayerClassify) ([]string, error) {
	table, err := classify.Builtin()
	if err != nil {
		return nil, err
	}

	overlaps, err := table.Overlaps(classify.PolicyEntry{
		Program: x.Entry.Program, Subcommand: x.Entry.Subcommand, ArgsMatch: x.Entry.ArgsMatch,
		Class: classify.Class(x.Entry.Class), Tags: x.Entry.Tags,
	})
	if err != nil {
		return nil, err
	}

	var lowered []string

	for _, o := range overlaps {
		if o.Lowers {
			lowered = append(lowered, o.Entry)
		}
	}

	return lowered, nil
}
