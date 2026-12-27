// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package ciazure turns Azure Pipelines files into the platform-neutral CI
// model: one ci_pipeline node per pipeline file, one ci_job node per job and
// one ci_step node per step.
//
// Local template references are resolved inside the unit, at most
// MaxTemplateDepth levels deep and never through a cycle. A template of
// another repository, a path that leaves the unit and every other reference
// that cannot be resolved is recorded as an unresolved reference; nothing is
// fetched and no file outside the unit is opened. Every file is parsed under
// the limits of the YAML parser, and a file that does not parse yields a
// diagnostic and an Unparsed record, never an error.
//
// A job's reachable_variables holds the names (vars), the variable groups
// (groups) and the values of the named variables: entries (env), scoped
// pipeline, stage, job and template, an inner entry overriding an outer one;
// a value that is not a scalar, or a conditional entry, is Unknown and a
// credential-shaped one is redacted. When a template file holds one of the
// values, env_files names the file of that value and of each later one. Group
// values, queue-time values and task.setvariable are not in the file. A ResourceTrigger lists the names of the webhook resources.
//
// Design notes (private): scan-engine §3; the Azure Pipelines integration
// reference.
package ciazure
