// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

// BitbucketCIRows are the discovery rows of Bitbucket Pipelines
// (scan-rules-catalogue §3): the pipeline file at the unit root. The file
// names no other file of the repository, so the row is the only one.
func BitbucketCIRows() []Row {
	return []Row{{
		Client: "bitbucket-pipelines", Scope: FindingProject, Base: BaseRepo, Path: same("bitbucket-pipelines.yml"),
		Format: "yaml", Parser: "cibitbucket", Nodes: []string{"file", "ci_pipeline", "ci_job", "ci_step"},
	}}
}
