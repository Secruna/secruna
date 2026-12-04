// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package hook

// testHome is an absolute --home that the tests never create: parseArgs only
// checks filepath.IsAbs, which on Windows needs a volume name.
const testHome = `C:\secruna-test\secruna-home`
