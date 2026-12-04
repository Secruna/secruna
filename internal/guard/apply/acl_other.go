// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package apply

// restrictToUser has nothing to add on macOS and Linux: the directories of SECRUNA_HOME are
// created with mode 0700 (guard-runtime §18). acl_windows.go is the Windows form (§16).
func restrictToUser(string) error { return nil }
