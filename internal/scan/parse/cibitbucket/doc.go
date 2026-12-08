// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package cibitbucket turns a bitbucket-pipelines.yml into the
// platform-neutral CI model: one ci_pipeline node for the file, one ci_job
// node per step of each pipeline and one ci_step node per item of script
// and after-script.
//
// YAML anchors, aliases and merge keys are expanded, so a step defined once
// under definitions is modelled wherever it is used. The section of a
// pipeline (default, branches, tags, pull-requests, custom) sets its trigger
// class. A pipe, an image and an imported pipeline are recorded as
// unresolved references with their version; none is opened or fetched, and
// the package reads no file. A file that does not parse yields a diagnostic
// and no node.
//
// Design notes (private): scan-engine §3; the Bitbucket Pipelines
// integration reference.
package cibitbucket
