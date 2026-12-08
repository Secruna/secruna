// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package cicircleci turns a CircleCI configuration file (.circleci/config.yml or another YAML file below
// .circleci) into the platform-neutral CI model: one ci_pipeline node, one ci_job node per job a workflow runs
// and one ci_step node per step.
//
// The parser reads the bytes of one file; it has no reader and opens no file or connection. Inline commands and
// executors, YAML anchors and merge keys are expanded. What the file does not hold is an unresolved reference: an
// orb with its version form, the jobs, commands and executors of an orb, a command that calls itself, a name that
// is not defined, the configuration a setup workflow continues with. Templates (<< … >>) are kept as written.
// Filters and workflow conditions give the trigger class; the contexts of a workflow job are recorded. A file that
// does not parse, or that expands beyond the limits, yields a diagnostic and no node.
//
// Design notes (private): scan-engine §3; the CircleCI integration reference.
package cicircleci
