// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build !darwin && !windows

package keychain

// platformBackend is the store of a platform without one in this build. Linux Secret Service is not implemented
// yet, so every key goes to the file with the warning.
func platformBackend() Backend { return unavailable{} }
