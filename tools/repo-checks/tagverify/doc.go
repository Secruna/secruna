// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

// Package tagverify is the release workflow's tag check (gate "tag-verify"):
// the tag of a release is an annotated tag signed with an SSH key from the
// allowed-signers list of environment `release`, it names the commit that is
// built, and that commit is an ancestor of main.
//
// The SSH signature (PROTOCOL.sshsig, namespace "git") is verified with the
// standard library; no ssh-keygen and no gpg is needed on the runner. Key
// types: ssh-ed25519 and sk-ssh-ed25519@openssh.com with user presence.
//
// Design: design notes, private: sdl §5.1 and §5.4, §6 item 10; requirement SEC-129.
package tagverify
