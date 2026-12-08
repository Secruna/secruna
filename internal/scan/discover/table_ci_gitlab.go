// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

// GitLabCIRows are the discovery rows of GitLab CI (scan-rules-catalogue
// §3): the pipeline file at the unit root. The local files it names in
// include: have no fixed location, so no glob matches them; the parser
// reads them through the reader of the unit.
func GitLabCIRows() []Row {
	return []Row{{
		Client: "gitlab-ci", Scope: FindingProject, Base: BaseRepo, Path: same(".gitlab-ci.yml"),
		Format: "yaml", Parser: "cigitlab", Nodes: []string{"file", "ci_pipeline", "ci_job", "ci_step"},
	}}
}
