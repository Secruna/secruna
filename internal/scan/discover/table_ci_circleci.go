// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

// CircleCIRows are the discovery rows of CircleCI (scan-rules-catalogue
// §3): the configuration file and every YAML file below .circleci at the
// unit root, where the configurations a setup workflow continues with are
// kept. A file that both rows match is a candidate of the first. The
// catalogue gives no depth of its own: the glob spans every level the
// repository walk enters.
func CircleCIRows() []Row {
	row := func(p string, depth int) Row {
		return Row{
			Client: "circleci", Scope: FindingProject, Base: BaseRepo, Path: same(p), MaxDepth: depth,
			Format: "yaml", Parser: "cicircleci", Nodes: []string{"file", "ci_pipeline", "ci_job", "ci_step"},
		}
	}
	return []Row{row(".circleci/config.yml", 0), row(".circleci/**/*.y*ml", MaxWalkDepth)}
}
