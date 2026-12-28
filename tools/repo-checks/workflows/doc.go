// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package workflows is the workflow hardening check for .github/workflows.
//
// Most rules read workflow files as lines of text; W12 reads the environments of the jobs, and
// W13 the jobs and steps, from the decoded YAML. It is strict on
// purpose: a construct it does not recognise is a violation. A workflow that
// needs more than the rules allow needs a change to this check first.
//
// Design: design notes, private: sdl §2.3 (workflow hardening rules) and §2.1 (gate
// G13); requirement SEC-127. The check also covers privileged triggers with a
// head checkout and secrets in jobs that run fork code: in such a workflow every
// command is on an allow-list and a script redirects only below the temporary
// directory (W4). Rule W12: the environment release is named only in release.yml, which
// starts on a tag or on workflow_dispatch and calls no workflow of another repository but the
// signing one, never with secrets: inherit (sdl.md §5.4). W13 confines public
// channels to public mode and generated keys to the private dry run (ADR 0029).
// W14 checks the image publication, signature and SPDX attestation protocol
// (tech-stack.md §8, sdl.md §5.3). W16 keeps the release rehearsal (release-rehearsal.yml, input
// dry-run of the signing workflow) from writing anything outside the runner.
package workflows
