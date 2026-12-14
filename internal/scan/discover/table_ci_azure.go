// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"path"
	"strings"
)

// ClientAzurePipelines is the client name of Azure Pipelines files.
const ClientAzurePipelines = "azure-pipelines"

// CIAzureRows are the discovery rows of Azure Pipelines: the pipeline file
// at the unit root in both spellings, and the YAML files under
// .azure-pipelines. Which YAML files are pipelines is a setting outside the
// repository, so these are the conventional locations only. The local
// template files a pipeline names are not found by the walk; the parser
// opens them by the path that AzureTemplatePath resolves.
func CIAzureRows() []Row {
	nodes := []string{"file", "ci_pipeline", "ci_job", "ci_step"}
	row := func(p string, depth int) Row {
		return Row{
			Client: ClientAzurePipelines, Scope: FindingProject, Base: BaseRepo, Path: same(p), MaxDepth: depth,
			Format: "yaml", Parser: "yaml", Nodes: nodes,
		}
	}
	return []Row{
		row("azure-pipelines.yml", 0),
		row("azure-pipelines.yaml", 0),
		row(".azure-pipelines/**/*.yml", 4),
		row(".azure-pipelines/**/*.yaml", 4),
	}
}

// AzureTemplatePath resolves a local template reference of the file
// includer (a unit-relative path) to a unit-relative path. The reference is
// relative to the including file; a leading "/" means the unit root. ok is
// false for a path that is empty or leaves the unit: such a file is never
// opened.
func AzureTemplatePath(includer, ref string) (string, bool) {
	// Reject Windows separators, volume names and streams before cleaning:
	// path treats them as ordinary characters even on Windows.
	if ref == "" || strings.ContainsAny(ref, "\\:\x00") || strings.ContainsAny(includer, "\\:\x00") {
		return "", false
	}
	p := path.Join(path.Dir(includer), ref)
	if strings.HasPrefix(ref, "/") {
		p = path.Clean(strings.TrimLeft(ref, "/"))
	}
	if p == "." || p == ".." || strings.HasPrefix(p, "../") || path.IsAbs(p) {
		return "", false
	}
	return p, true
}
