// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package cigitlab turns a .gitlab-ci.yml and the local files it includes
// into the platform-neutral CI model: one ci_pipeline node, one ci_job node
// per job and one ci_step node per script line, those of
// hooks:pre_get_sources_script included. The commands of run: are not
// modelled and give one Unknown step.
//
// Local includes are read through the injected reader of the unit, at most
// five levels deep; a cycle, a path outside the unit and every project,
// remote, template and component include is recorded as an unresolved
// reference and never opened or fetched. extends, YAML anchors and merge
// keys are expanded. A wildcard or a variable in a local include is not
// expanded: the include is unresolved. A file that does not parse yields a
// diagnostic and no node.
//
// A job that several files define carries the file and position of the last
// one that defines it; a step carries the file of its script. Pins are read
// from the form of a reference alone: a tag or a branch named like a version
// counts as exact_version, which may move.
//
// Design notes (private): scan-engine §3; the GitLab CI integration reference.
package cigitlab
