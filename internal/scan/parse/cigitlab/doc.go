// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package cigitlab turns a .gitlab-ci.yml and the local files it includes
// into the platform-neutral CI model: one ci_pipeline node, one ci_job node
// per job and one ci_step node per script line.
//
// Local includes are read through the injected reader of the unit, at most
// five levels deep; a cycle, a path outside the unit and every project,
// remote, template and component include is recorded as an unresolved
// reference and never opened or fetched. extends, YAML anchors and merge
// keys are expanded. A file that does not parse yields a diagnostic and no
// node.
//
// Design notes (private): scan-engine §3; the GitLab CI integration reference.
package cigitlab
