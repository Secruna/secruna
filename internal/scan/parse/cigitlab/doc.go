// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package cigitlab turns a .gitlab-ci.yml and the local files it includes
// into the platform-neutral CI model: one ci_pipeline node, one ci_job node
// per job and one ci_step node per entry of a script, those of
// hooks:pre_get_sources_script included: a multi-line block is one step, as
// GitLab runs it, and its text keeps the variables it names. The commands of
// run: are not modelled and give one Unknown step.
//
// Local includes are read through the injected reader of the unit, at most
// five levels deep; a cycle, a path outside the unit and every project,
// remote, template and component include is recorded as an unresolved
// reference and never opened or fetched. extends, YAML anchors and merge
// keys are expanded. A wildcard or a variable in a local include is not
// expanded: the include is unresolved. A file that does not parse yields a
// diagnostic and no node.
//
// A job takes the image, services, scripts, hooks and id_tokens of default:
// and the top-level variables as its inherit: allows. The other keywords of
// default: (artifacts, cache, interruptible, retry, tags, timeout) are not in
// the model.
//
// A job that several files define carries the file and position of the last
// one that defines it; a step carries the file of its script.
//
// What the model does not hold is Unknown or marked incomplete, never absent:
//   - A !reference tag is not expanded. In a script it is an Unknown step;
//     for a whole default, inherit, image, services, variables, secrets,
//     id_tokens, hooks, parallel or matrix key the job lists the entry it
//     names under extends_unresolved.
//   - An input ($[[ inputs.x ]]) is not interpolated, neither with the default
//     of the spec: header nor with the inputs: of an include. In a text it
//     stays as written; where it stands for a whole list or mapping the job
//     lists it under extends_unresolved. A file included twice with other
//     inputs is modelled once.
//   - The rules: of an include are not evaluated: the file is read, its
//     reference is conditional and the pipeline is incomplete.
//   - A variable of parallel:matrix has another value in each generated job:
//     its name is in the model and its value is Unknown.
//   - The external_references of a trigger: job name the downstream project
//     or the configuration of the child pipeline. The jobs of a child
//     pipeline are not modelled, so its job and pipeline are incomplete.
//   - A local include whose name holds a backslash or a colon means another
//     file on Windows: it is not read on any system (unsupported_path).
//   - agent_steps is Unknown; the rules look for agent commands in the steps.
//
// The pin class of a reference is read from its form alone. A 40- or
// 64-digit hexadecimal ref is a commit; v1.2.3 is an exact version, although
// a tag or a branch of that name may move; any other project ref has no pin.
// A component version of one or two parts and ~latest are ranges, and one with
// a pre-release or build suffix (1.2.3-rc.1) is exact. An image tag other than
// latest is an exact version. A name with a variable has an Unknown pin, and
// a local file has the commit of the pipeline.
//
// Design notes (private): scan-engine §3; the GitLab CI integration reference.
package cigitlab
