// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Command reusable runs package workflows on a tree that holds reusable workflows only, such as
// tools/release-workflows: "reusable -root DIR". Every workflow of the tree must start on
// workflow_call and on nothing else; otherwise the check does not run (exit code 2), because a
// repository whose workflows start on events is checked with "repo-checks workflows", which also
// reads its ci.yml, platforms.yml and pull_request_target workflows.
package main
