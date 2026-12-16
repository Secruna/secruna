// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package clean

// key reads the framework key from the mapping: one generator serves every framework.
func key(m map[string]string) string { return m["key"] }
