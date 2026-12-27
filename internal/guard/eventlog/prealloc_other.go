// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package eventlog

import "os"

// preallocate does nothing: only Linux has fallocate.
func preallocate(*os.File) {}
