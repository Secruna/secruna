// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package controlclient

// restrictHome has nothing to add on macOS and Linux: the directories of SECRUNA_HOME are created with mode 0700.
func restrictHome(string) error { return nil }
